#!/usr/bin/env python3
# ============================================================================
# vm1diag.py -- non-destructive diagnosis of the wedged Office 2010 setup.exe
# running inside VM1.  It never writes to the guest; it only reads guest
# physical RAM over QMP (pmemsave) and reconstructs, entirely from memory:
#
#   1. the setup.exe EPROCESS object (found by scanning for its image name and
#      validating the kernel dispatcher header + a sane page-directory base),
#   2. that process's CR3 / page tables (classic non-PAE 2-level x86 paging),
#   3. the loaded-module map read from the PEB loader data (InLoadOrderModuleList),
#   4. every user thread, discovered by probing the TEB self-pointer chain, and
#   5. a CALL-validated backtrace of each thread's user stack -- i.e. only stack
#      slots whose preceding bytes decode as a CALL instruction are reported,
#      which filters stale values and yields the real caller chain.
#
# The resulting per-thread backtrace shows which module + wait primitive the
# process is parked in, so we can tell *what* setup.exe is blocked waiting on.
#
# The QMP socket is shared with the Office install monitor, so every transfer
# retries with reconnect.  Offsets are for Windows 2000 5.0.2195 (x86).
# ============================================================================
import socket, json, os, struct, sys, time

SOCK             = "/home/claude/vm/mon-fresh.sock"
GUEST_RAM        = 0x40000000          # 1 GiB (-m 1024); all RAM is below this
SCAN_WINDOW      = 0x08000000          # 128 MiB RAM-scan chunks
PROC_IMAGE_NAME  = b"setup.exe\x00"    # EPROCESS.ImageFileName, NUL-terminated
EPROC_NAME_OFF   = 0x1FC               # EPROCESS.ImageFileName  (W2K 5.0.2195)
KPROC_CR3_OFF    = 0x18                # KPROCESS.DirectoryTableBase[0] == CR3
PEB_BASE_VA      = 0x7FFDF000          # PEB is fixed here for the first process
TEB_TOP_VA       = 0x7FFDE000          # first thread's TEB; others grow downward
TEB_FLOOR_VA     = 0x7FF50000          # probe this far down for more threads
CHUNK_FILE       = "/tmp/claude-0/vm1_scan.bin"
PAGE_FILE        = "/tmp/claude-0/vm1_page.bin"

# ---------------------------------------------------------------------------
# QMP transport.  pmemsave writes the requested guest-physical range to a host
# file; we reconnect and retry because the Office monitor also pokes this socket.
# ---------------------------------------------------------------------------
class Qmp:
    def __init__(self, path):
        self.path = path
        self._open()
    def _open(self):
        s = socket.socket(socket.AF_UNIX); s.settimeout(240); s.connect(self.path)
        f = s.makefile("rwb", buffering=0); f.readline()
        f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
        self.sock, self.f = s, f
    def pmemsave(self, addr, size, path):
        for _ in range(6):
            try:
                self.f.write(json.dumps({"execute": "pmemsave",
                    "arguments": {"val": addr, "size": size, "filename": path}}
                    ).encode() + b"\n")
                while True:
                    m = json.loads(self.f.readline())
                    if "return" in m: return True
                    if "error"  in m: return False
            except Exception:
                time.sleep(1.5)
                try: self._open()
                except Exception: time.sleep(2.0)
        return False

qmp = Qmp(SOCK)

# ---------------------------------------------------------------------------
# Physical memory reads, cached by 4 KiB page (an unreadable page caches empty).
# ---------------------------------------------------------------------------
_page_cache = {}
def phys(addr, n):
    out = b""
    while n > 0:
        page = addr & ~0xFFF
        off  = addr & 0xFFF
        take = min(n, 0x1000 - off)
        if page not in _page_cache:
            if qmp.pmemsave(page, 0x1000, PAGE_FILE):
                try:    _page_cache[page] = open(PAGE_FILE, "rb").read(0x1000)
                except Exception: _page_cache[page] = b""
            else:
                _page_cache[page] = b""
        data = _page_cache[page]
        if len(data) < off + take:
            return out
        out += data[off:off + take]; addr += take; n -= take
    return out

def u32(b, o=0): return struct.unpack_from("<I", b, o)[0] if len(b) >= o + 4 else 0
def u16(b, o=0): return struct.unpack_from("<H", b, o)[0] if len(b) >= o + 2 else 0

# ---------------------------------------------------------------------------
# 1. Locate the setup.exe EPROCESS(es) by scanning RAM for the image name.
# ---------------------------------------------------------------------------
# Every EPROCESS begins with a KPROCESS whose DISPATCHER_HEADER is
# {Type=0x03 (ProcessObject), Absolute=0, Size=0x1b DWORDs, Inserted=0} ==
# the 4-byte signature "03 00 1b 00".  Scanning for that finds ALL processes
# regardless of image name/case, which is far more reliable than name matching.
KPROCESS_SIG = b"\x03\x00\x1b\x00"

def find_processes():
    procs, base = [], 0
    while base < GUEST_RAM:
        size = min(SCAN_WINDOW, GUEST_RAM - base)
        if not qmp.pmemsave(base, size, CHUNK_FILE):
            base += size; continue
        data = open(CHUNK_FILE, "rb").read(); n = len(data); start = 0
        while True:
            i = data.find(KPROCESS_SIG, start)
            if i < 0: break
            start = i + 1
            if i + 0x300 >= n:                        # need name+cr3 within chunk
                continue
            cr3 = u32(data, i + KPROC_CR3_OFF)
            if cr3 == 0 or (cr3 & 0xFFF) or cr3 >= GUEST_RAM:
                continue
            raw = data[i + EPROC_NAME_OFF : i + EPROC_NAME_OFF + 16]
            nm  = raw.split(b"\x00")[0]
            if nm and all(0x20 <= c < 0x7F for c in nm):
                procs.append((base + i, cr3, nm.decode("latin1")))
        base += size - 0x1000          # overlap so no EPROCESS is lost at a boundary
    try: os.remove(CHUNK_FILE)
    except Exception: pass
    uniq = {}                                          # de-dup by (cr3, name)
    for ep, cr3, nm in procs:
        uniq.setdefault((cr3, nm), (ep, cr3, nm))
    return sorted(uniq.values(), key=lambda p: p[2].lower())

# ---------------------------------------------------------------------------
# 2. Per-process virtual address translation (non-PAE, 2-level) and vread.
# ---------------------------------------------------------------------------
def translator(cr3):
    def v2p(va):
        pde = u32(phys((cr3 & 0xFFFFF000) + ((va >> 22) & 0x3FF) * 4, 4))
        if not (pde & 1): return None
        if pde & 0x80:                                   # 4 MiB large page
            return (pde & 0xFFC00000) | (va & 0x3FFFFF)
        pte = u32(phys((pde & 0xFFFFF000) + ((va >> 12) & 0x3FF) * 4, 4))
        if not (pte & 1): return None
        return (pte & 0xFFFFF000) | (va & 0xFFF)
    return v2p

def reader(v2p):
    def vread(va, n):
        out = b""
        while n > 0:
            p = v2p(va)
            if p is None: break
            k = min(n, 0x1000 - (va & 0xFFF))
            d = phys(p, k); out += d
            if len(d) < k: break
            va += k; n -= k
        return out
    return vread

# ---------------------------------------------------------------------------
# 3. Loaded-module map from PEB -> Ldr -> InLoadOrderModuleList.
# ---------------------------------------------------------------------------
def module_map(vread):
    peb = vread(PEB_BASE_VA, 0x40)
    if len(peb) < 0x10: return []
    ldr = u32(peb, 0x0C)
    if not ldr: return []
    head = ldr + 0x0C                                    # InLoadOrderModuleList
    flink = u32(vread(head, 4))
    mods, seen = [], set()
    for _ in range(256):
        if not flink or flink == head: break
        ent = vread(flink, 0x34)
        if len(ent) < 0x34: break
        base = u32(ent, 0x18); size = u32(ent, 0x20)
        nlen = u16(ent, 0x2C); nbuf = u32(ent, 0x30)
        name = ""
        if nbuf and nlen:
            name = vread(nbuf, min(nlen, 0x200)).decode("utf-16le", "replace")
        if base and (base, size) not in seen:
            seen.add((base, size))
            mods.append((base, base + max(size, 0x1000), name))
        flink = u32(ent, 0)
    return mods

def command_line(vread):
    # PEB(+0x10)=ProcessParameters ; RTL_USER_PROCESS_PARAMETERS(+0x40)=CommandLine
    peb = vread(PEB_BASE_VA, 0x20)
    if len(peb) < 0x14: return ""
    pp = u32(peb, 0x10)
    if not pp: return ""
    us = vread(pp + 0x40, 8)
    if len(us) < 8: return ""
    ln, buf = u16(us, 0), u32(us, 4)
    if not buf or not ln: return ""
    return vread(buf, min(ln, 0x400)).decode("utf-16le", "replace")

def classify(mods, v):
    for lo, hi, name in mods:
        if lo <= v < hi:
            return "%s+0x%x" % (name or ("0x%08x" % lo), v - lo)
    return None

# ---------------------------------------------------------------------------
# 4. Enumerate threads by probing the TEB self-pointer (NtTib.Self == TEB base).
# ---------------------------------------------------------------------------
def thread_stacks(vread):
    out, va = [], TEB_TOP_VA
    while va >= TEB_FLOOR_VA:
        t = vread(va, 0x20)
        if len(t) >= 0x1C and u32(t, 0x18) == va:
            sb, sl = u32(t, 0x04), u32(t, 0x08)          # StackBase, StackLimit
            if 0x10000 < sl < sb < 0x80000000 and 0 < sb - sl < 0x1000000:
                out.append((va, sl, sb))
        va -= 0x1000
    return out

# ---------------------------------------------------------------------------
# 5. A stack slot is a real return address iff the bytes just before it decode
#    as a CALL.  We recognise the common near-call encodings.
# ---------------------------------------------------------------------------
def is_return_addr(vread, v):
    b = vread(v - 7, 7)                  # b[6]=v-1, b[5]=v-2, ... b[0]=v-7
    if len(b) < 7: return False
    if b[2] == 0xE8:                                     # E8 rel32   (call @ v-5)
        return True
    if b[1] == 0xFF and b[2] == 0x15:                    # FF 15 disp32(call @ v-6)
        return True
    if b[5] == 0xFF and 0xD0 <= b[6] <= 0xD7:            # FF D0..D7  (call reg)
        return True
    if b[5] == 0xFF and (b[6] & 0x38) == 0x10 and (b[6] & 0xC0) == 0x00:
        return True                                      # FF /2 [reg] (call @ v-2)
    if b[4] == 0xFF and (b[5] & 0x38) == 0x10 and (b[5] & 0xC0) == 0x40:
        return True                                      # FF /2 [reg+disp8]
    if b[1] == 0xFF and (b[2] & 0x38) == 0x10 and (b[2] & 0xC0) == 0x80:
        return True                                      # FF /2 [reg+disp32]
    return False

def backtrace(vread, mods, sl, sb, limit=48):
    frames, last = [], None
    va = sl & ~3
    while va < sb and len(frames) < limit:
        v = u32(vread(va, 4))
        if v and classify(mods, v) and is_return_addr(vread, v):
            tag = classify(mods, v)
            if tag != last:                               # collapse repeats
                frames.append((va, v, tag)); last = tag
        va += 4
    return frames

# ---------------------------------------------------------------------------
def main():
    print("[*] scanning %d MiB of guest RAM for EPROCESS objects ..." % (GUEST_RAM >> 20))
    procs = find_processes()
    print("[*] processes found: %d" % len(procs))
    for ep, cr3, nm in procs:
        cl = command_line(reader(translator(cr3)))
        print("    %-16s EPROCESS=0x%08x  CR3=0x%08x  cmd=%s" % (nm, ep, cr3, cl[:140]))
    if not procs:
        print("    none found"); return
    # Diagnose the Office-install-related processes; if none match, diagnose all.
    keys = ("setup", "ose", "ospp", "msiexec", "office", "msi")
    targets = [p for p in procs if any(k in p[2].lower() for k in keys)]
    if not targets:
        print("[!] no install-related process name matched; diagnosing all")
        targets = procs
    for ep, cr3, nm in targets:
        print("\n" + "=" * 72)
        print("%s   EPROCESS @ phys 0x%08x   CR3 = 0x%08x" % (nm, ep, cr3))
        v2p   = translator(cr3)
        vread = reader(v2p)
        mods  = module_map(vread)
        print("  loaded modules: %d" % len(mods))
        for lo, hi, name in sorted(mods):
            print("    0x%08x-0x%08x  %s" % (lo, hi, name))
        stacks = thread_stacks(vread)
        print("  threads (by TEB self-pointer): %d" % len(stacks))
        for teb, sl, sb in stacks:
            bt = backtrace(vread, mods, sl, sb)
            print("  --- thread TEB=0x%08x  stack 0x%08x-0x%08x  (%d frames) ---"
                  % (teb, sl, sb, len(bt)))
            for addr, val, tag in bt:
                print("      [0x%08x] -> 0x%08x  %s" % (addr, val, tag))

if __name__ == "__main__":
    main()
