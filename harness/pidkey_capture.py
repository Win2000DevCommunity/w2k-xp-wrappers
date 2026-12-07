#!/usr/bin/env python3
"""pidkey_capture.py -- late-attach GDB capture of the OSPPOBJS product-key
validator (Error 25004), reusing w2kdbg.Dbg's proven gdb-remote handling over
TCP (qemu -s = tcp::1234).

Answers the open 25004 question: is the validator's in-memory config collection
[this+0x48] EMPTY (configs not loaded on W2K) or POPULATED-but-mismatched?

The install runs full speed under the stub; the diagnostic ExRpcrt4 emits
'EXRPC-PAUSE-READY' on COM1 right before the SLInstallProofOfPurchase handler
and idles ~40s. This waits for the marker, attaches, sets HW breakpoints in the
matcher (OSPPOBJS base 0x6f000000, no ASLR on W2K), and dumps the validator
state at each hit.
"""
import socket, sys, time, importlib.util

spec = importlib.util.spec_from_file_location("w2kdbg", "/home/claude/vm/w2kdbg.py")
w2kdbg = importlib.util.module_from_spec(spec); spec.loader.exec_module(w2kdbg)

SERIAL = "/home/claude/vm/w2krun-serial.log"
BASE = 0x6F000000
BP = {
    BASE + 0x7c056: "0x7c056 validator-dispatch (ecx=this; collection=[this+0x48])",
    BASE + 0x7b32b: "0x7b32b group-lookup-loop",
    BASE + 0x7be7f: "0x7be7f final-matcher (esi=result; count=[esi+0x58])",
}

class DbgTcp(w2kdbg.Dbg):
    """w2kdbg.Dbg over TCP instead of a unix socket."""
    def __init__(self, host="127.0.0.1", port=1234, timeout=120):
        self.host, self.port = host, port
        super().__init__(path=None, connect=True, timeout=timeout)
    def connect(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.settimeout(self.timeout); self.s.connect((self.host, self.port))
        self.buf = b""; self.stopped = True
        self._cmd("qSupported"); self._cmd("?")

def hexdump(b, base=0):
    rows = []
    for i in range(0, len(b), 16):
        r = b[i:i+16]
        rows.append("    %08x: %s" % (base+i, " ".join("%02x" % x for x in r)))
    return "\n".join(rows)

def safe_mem(g, addr, n):
    try: return g.read_mem(addr, n)
    except Exception as e: return b""

def main():
    print("[*] waiting for EXRPC-PAUSE-READY ...", flush=True)
    t0 = time.time()
    while time.time() - t0 < 2400:
        try:
            if b"EXRPC-PAUSE-READY" in open(SERIAL, "rb").read().replace(b"\x00", b""):
                print("[*] marker at +%.0fs" % (time.time()-t0), flush=True); break
        except FileNotFoundError:
            pass
        time.sleep(1)
    else:
        print("[!] marker never appeared"); return 1

    g = DbgTcp()
    print("[*] attached (guest halted in pause loop); setting breakpoints", flush=True)
    for a in BP:
        print("    Z1 %08x %s -> %s" % (a, BP[a], g.set_hwbp(a)))

    for hit in range(16):
        try:
            g.cont()                    # resume; returns on next breakpoint/stop
        except Exception as e:
            print("[!] cont error:", e); break
        try:
            r = g.read_regs()
        except Exception as e:
            print("[!] regs error:", e); break
        eip = r.get("eip", 0)
        print("\n=== HIT #%d eip=%08x %s ===" % (hit, eip, BP.get(eip, "(unexpected)")), flush=True)
        print("    eax=%08x ecx=%08x edx=%08x ebx=%08x esi=%08x edi=%08x ebp=%08x esp=%08x"
              % (r['eax'], r['ecx'], r['edx'], r['ebx'], r['esi'], r['edi'], r['ebp'], r['esp']))
        if eip == BASE + 0x7c056:
            this = r['ecx']
            print("    this(ecx)=%08x  [this+0x40..0x68]:" % this)
            print(hexdump(safe_mem(g, this+0x40, 0x28), this+0x40))
            coll = None
            m = safe_mem(g, this+0x48, 4)
            if len(m) == 4:
                coll = int.from_bytes(m, "little")
                print("    collection [this+0x48] = %08x" % coll)
                if coll:
                    print("    *collection [+0..0x30]:")
                    print(hexdump(safe_mem(g, coll, 0x30), coll))
        elif eip == BASE + 0x7b32b:
            print("    [esp..esp+0x24]:")
            print(hexdump(safe_mem(g, r['esp'], 0x24), r['esp']))
        elif eip == BASE + 0x7be7f:
            esi = r['esi']
            m = safe_mem(g, esi+0x58, 4)
            cnt = int.from_bytes(m, "little") if len(m) == 4 else None
            print("    result esi=%08x  match-count [esi+0x58]=%s" % (esi, cnt))
            print("    [esi+0x40..0x60]:")
            print(hexdump(safe_mem(g, esi+0x40, 0x20), esi+0x40))
    print("\n[*] capture done", flush=True)
    try: g.cont(wait=False)             # let the guest run on
    except Exception: pass
    return 0

if __name__ == "__main__":
    sys.exit(main())
