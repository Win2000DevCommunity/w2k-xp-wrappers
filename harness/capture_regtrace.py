# capture_regtrace.py -- GDB script (gdb -q -batch -x this)
#
# Trace every registry key/value that OSPPSVC.EXE reads while it builds the SPP
# product-config collection for the proof-of-purchase. The collection comes up
# EMPTY on Windows 2000 (error 25004); this shows WHICH registry source osppsvc
# consults and which one comes back empty/missing -- the concrete gap to fix.
#
# Why a registry trace: the config LOADER in osppobjs.dll is Warbird-encrypted
# (only cleartext at runtime), so it cannot be read statically. But its calls to
# ADVAPI32 RegOpenKeyExW / RegQueryValueExW / RegEnumKeyExW are ordinary imported
# calls; breaking on the advapi32 entry points and logging the arguments reveals
# the config sources without needing to read the obfuscated code.
#
# Method:
#   1. hardware-break the PoP validator (0x6f07c056) to catch osppsvc mid-PoP and
#      learn osppsvc's CR3 (so we can ignore other processes sharing advapi32).
#   2. from osppsvc's PEB loader list, find ADVAPI32.dll's base and resolve the
#      Reg* export addresses from its export table (no symbols needed).
#   3. set breakpoints on those exports; at each hit whose CR3 == osppsvc's and
#      whose return address is inside osppobjs (0x6f000000..0x6f0c0000), log the
#      subkey/value name (UTF-16) from the stack arguments.
#
# All reads are guarded; any failure degrades to "?" rather than aborting.

import gdb, struct

VALIDATOR_VA = 0x6f07c056
OSPPOBJS_LO  = 0x6f000000
OSPPOBJS_HI  = 0x6f0c0000

# 32-bit TEB/PEB offsets (W2K == XP)
TEB_PEB        = 0x30
PEB_LDR        = 0x0c
LDR_INLOADORDER= 0x0c   # PEB_LDR_DATA.InLoadOrderModuleList (LIST_ENTRY)
# LDR_DATA_TABLE_ENTRY (InLoadOrder links at +0x00):
MOD_DLLBASE    = 0x18
MOD_BASEDLLNAME= 0x2c   # UNICODE_STRING (Length, MaxLen, Buffer)

def out(s):
    gdb.write(s); gdb.flush()

def mem(addr, n):
    try:
        return bytes(gdb.selected_inferior().read_memory(addr, n))
    except Exception:
        return None

def u16(b,o=0):
    return struct.unpack_from("<H", b, o)[0] if b and len(b) >= o+2 else 0
def u32(b,o=0):
    return struct.unpack_from("<I", b, o)[0] if b and len(b) >= o+4 else 0
def reg(n):
    return int(gdb.parse_and_eval("$"+n)) & 0xffffffff

def rdwstr(addr, maxb=0x208):
    if not addr: return ""
    raw = mem(addr, maxb)
    if not raw: return ""
    out_chars = []
    i = 0
    while i+1 < len(raw):
        c = raw[i] | (raw[i+1] << 8)
        if c == 0: break
        out_chars.append(chr(c))
        i += 2
    return "".join(out_chars)

def fs_base():
    try:
        return int(gdb.parse_and_eval("$fs_base")) & 0xffffffff
    except Exception:
        return 0

def find_module_base(peb, want):
    """Walk the PEB InLoadOrder module list; return base of the module whose
    base name matches `want` (case-insensitive)."""
    ldr = u32(mem(peb + PEB_LDR, 4))
    if not ldr: return 0
    head = ldr + LDR_INLOADORDER
    first = u32(mem(head, 4))
    cur = first
    for _ in range(64):
        if not cur or cur == head: break
        base = u32(mem(cur + MOD_DLLBASE, 4))
        nlen = u16(mem(cur + MOD_BASEDLLNAME, 2))
        nbuf = u32(mem(cur + MOD_BASEDLLNAME + 4, 4))
        name = rdwstr(nbuf, nlen) if nbuf and nlen else ""
        if name.lower() == want.lower():
            return base
        cur = u32(mem(cur, 4))   # Flink
    return 0

def resolve_exports(modbase, names):
    """Read the PE export directory of the module at modbase and return
    {name: VA} for the requested export names."""
    res = {}
    dos = mem(modbase, 0x40)
    if not dos or dos[:2] != b'MZ': return res
    e_lfanew = u32(dos, 0x3c)
    pe = mem(modbase + e_lfanew, 0x78)
    if not pe or pe[:4] != b'PE\0\0': return res
    opt = 4 + 20
    magic = u16(pe, opt)
    ddir = opt + (96 if magic == 0x10b else 112)
    exp_rva = u32(pe, ddir)        # export table is data dir 0
    if not exp_rva: return res
    ed = mem(modbase + exp_rva, 0x28)
    nfunc = u32(ed, 0x14); nname = u32(ed, 0x18)
    af = modbase + u32(ed, 0x1c)   # AddressOfFunctions
    an = modbase + u32(ed, 0x20)   # AddressOfNames
    ao = modbase + u32(ed, 0x24)   # AddressOfNameOrdinals
    want = set(names)
    for i in range(nname):
        nrva = u32(mem(an + i*4, 4))
        nm = b''
        p = modbase + nrva
        for k in range(0, 64):
            ch = mem(p+k, 1)
            if not ch or ch == b'\0': break
            nm += ch
        nm = nm.decode('latin1')
        if nm in want:
            ordv = u16(mem(ao + i*2, 2))
            frva = u32(mem(af + ordv*4, 4))
            res[nm] = modbase + frva
    return res

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :1234")
out("CONNECTED\n")

# Phase 1: catch osppsvc at the validator to get its CR3 + PEB.
gdb.execute("hbreak *0x%x" % VALIDATOR_VA)
out("waiting for PoP validator to identify osppsvc...\n")
gdb.execute("continue")
osp_cr3 = reg("cr3")
peb = u32(mem(fs_base() + TEB_PEB, 4))
out("osppsvc cr3=0x%x peb=0x%x\n" % (osp_cr3, peb))

adv = find_module_base(peb, "ADVAPI32.dll") or find_module_base(peb, "advapi32.dll")
out("advapi32 base = 0x%x\n" % adv)
exports = resolve_exports(adv, ["RegOpenKeyExW", "RegQueryValueExW", "RegEnumKeyExW", "RegOpenKeyExA"]) if adv else {}
for k,v in exports.items():
    out("  resolved %s = 0x%x\n" % (k, v))

# Phase 2: this validator hit already has the (empty) collection built, so the
# config reads happened BEFORE it. Re-run the scenario would be needed to catch
# them from the start; instead we arm the Reg* breakpoints now and let the NEXT
# PoP validation (osppsvc validates several SKUs / retries) drive fresh reads.
bps = {}
for nm, va in exports.items():
    if nm in ("RegOpenKeyExW", "RegQueryValueExW"):
        try:
            b = gdb.Breakpoint("*0x%x" % va, type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)
            bps[va] = nm
        except Exception as e:
            out("  (could not set bp on %s: %s)\n" % (nm, e))

out("tracing registry reads from osppsvc (ret-addr in osppobjs)...\n")
hits = 0
for _ in range(4000):
    gdb.execute("continue")
    pc = reg("pc")
    if pc == VALIDATOR_VA:
        # another PoP validation; keep going
        continue
    nm = bps.get(pc)
    if nm is None:
        out("stopped at unexpected pc=0x%x; ending\n" % pc)
        break
    if reg("cr3") != osp_cr3:
        continue  # different process sharing advapi32
    esp = reg("esp")
    retaddr = u32(mem(esp, 4))
    a1 = u32(mem(esp+4, 4))   # hKey
    a2 = u32(mem(esp+8, 4))   # lpSubKey / lpValueName
    name = rdwstr(a2)
    inospp = OSPPOBJS_LO <= retaddr < OSPPOBJS_HI
    tag = "osppobjs" if inospp else "0x%x" % retaddr
    # Only log SPP-relevant or osppobjs-originated reads to keep it readable.
    if inospp or "Office" in name or "SoftwareProtection" in name or "Plugin" in name:
        hits += 1
        out("  [%s] %s  hKey=0x%x  name=%r\n" % (nm, tag, a1, name))
    if hits >= 200:
        out("  (200 reads logged; stopping)\n")
        break

out("=== registry trace complete (relevant reads=%d) ===\n" % hits)
try: gdb.execute("detach")
except Exception: pass
gdb.execute("quit")
