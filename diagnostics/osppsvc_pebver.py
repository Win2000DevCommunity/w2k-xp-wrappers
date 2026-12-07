#!/usr/bin/env python3
# osppsvc_pebver.py -- read the OS-version fields from the PEB of a named process
# in the live guest, straight out of physical RAM via QMP pmemsave. Purpose:
# determine whether ExCompat actually stamped osppsvc.exe's PEB to Windows XP
# (5.1.2600) or whether it is still the real Windows 2000 (5.0.2195) -- i.e. does
# the /set osppsvc.exe xpsp3 compat entry actually reach the SPP service at run time.
# Read-only; based on the validated EPROCESS offsets from kstack.py.
import socket, json, os, struct, sys

SOCK = "/home/claude/vm/mon-fresh.sock"
TOTAL = 0x40000000            # 1 GiB guest
WIN   = 0x08000000            # 128 MiB scan window
TMP   = "/tmp/claude-0/pv_chunk.bin"; TMP2 = "/tmp/claude-0/pv_small.bin"
EP_IMAGENAME_OFF = 0x1FC      # _EPROCESS.ImageFileName (W2K, validated in kstack.py)
EP_CR3_OFF       = 0x18       # _KPROCESS.DirectoryTableBase
NAME = (sys.argv[1] if len(sys.argv) > 1 else "osppsvc.exe")

def conn():
    s = socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(120)
    f = s.makefile("rwb", buffering=0); f.readline()
    f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline(); return f

def pmemsave(f, addr, size, path):
    f.write(json.dumps({"execute":"pmemsave",
        "arguments":{"val":addr,"size":size,"filename":path}}).encode()+b"\n")
    while True:
        m = json.loads(f.readline())
        if "return" in m or "error" in m: return m

f = conn()
def phys_read(addr, n):
    if "error" in pmemsave(f, addr, n, TMP2): return b""
    d = open(TMP2,"rb").read()
    try: os.remove(TMP2)
    except: pass
    return d

# --- find the named process's EPROCESS + CR3 by scanning for ImageFileName ---
needle = NAME.encode()
cands = []; base = 0
while base < TOTAL:
    sz = min(WIN, TOTAL-base)
    if "error" in pmemsave(f, base, sz, TMP): base += sz; continue
    data = open(TMP,"rb").read(); start = 0
    while True:
        i = data.find(needle, start)
        if i < 0: break
        cands.append(base+i-EP_IMAGENAME_OFF); start = i+1
    os.remove(TMP); base += sz
print("candidate EPROCESS matches for %s: %d" % (NAME, len(cands)))

def v2p_factory(cr3):
    def v2p(va):
        pdb = cr3 & 0xFFFFF000
        d = phys_read(pdb+((va>>22)&0x3FF)*4, 4)
        if len(d) < 4: return None
        pde = struct.unpack_from("<I", d, 0)[0]
        if not (pde & 1): return None
        if pde & 0x80: return (pde & 0xFFC00000)|(va & 0x3FFFFF)
        d = phys_read((pde & 0xFFFFF000)+((va>>12)&0x3FF)*4, 4)
        if len(d) < 4: return None
        pte = struct.unpack_from("<I", d, 0)[0]
        if not (pte & 1): return None
        return (pte & 0xFFFFF000)|(va & 0xFFF)
    return v2p

found = False
for ep in cands:
    if ep <= 0 or ep+0x300 > TOTAL: continue
    c = phys_read(ep+EP_CR3_OFF, 4)
    if len(c) < 4: continue
    cr3 = struct.unpack_from("<I", c, 0)[0]
    if not cr3 or (cr3 & 0xFFF) or cr3 >= TOTAL: continue
    v2p = v2p_factory(cr3)
    # Locate the PEB by probing the known high-VA band and validating the OS-version block.
    for peb in range(0x7FFDF000, 0x7FFD0000-1, -0x1000):
        p = v2p(peb+0xA4)
        if p is None: continue
        blk = phys_read(p, 0x10)            # [+0xA4 major][+0xA8 minor][+0xAC build(16)|csd(16)][+0xB0 platform]
        if len(blk) < 0x10: continue
        major = struct.unpack_from("<I", blk, 0)[0]
        minor = struct.unpack_from("<I", blk, 4)[0]
        build = struct.unpack_from("<H", blk, 8)[0]
        plat  = struct.unpack_from("<I", blk, 0xC)[0]
        if plat == 2 and major in (4,5,6) and 1000 <= build <= 30000:
            print("EPROCESS=0x%x CR3=0x%x PEB=0x%x" % (ep, cr3, peb))
            print(">>> osppsvc PEB OS version = %d.%d.%d  (platformId=%d)" % (major, minor, build, plat))
            if (major, minor) == (5, 1):
                print(">>> VERDICT: spoofed to Windows XP -> ExCompat /set DID reach osppsvc.")
            elif (major, minor) == (5, 0):
                print(">>> VERDICT: real Windows 2000 -> ExCompat /set did NOT reach osppsvc's PEB.")
            else:
                print(">>> VERDICT: unexpected version.")
            found = True; break
    if found: break
if not found:
    print("osppsvc.exe PEB not found (process may have exited, or no valid PEB match).")
