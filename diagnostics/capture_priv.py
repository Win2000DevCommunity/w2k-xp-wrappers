# capture_priv.py -- gdb Python against the VM2 gdbstub. Breaks on
# advapi32!LookupPrivilegeValueW/A, reads the privilege NAME argument, then (via a
# finish-breakpoint) the BOOL return, and logs "name => ok/FAIL (caller=...)".
# The FAIL calls whose caller is in msi.dll / msiexec are the XP-era privileges
# Windows 2000 does not know -- the exact names the 4.5 handoff aborts on.
import gdb, struct

def w(s):
    gdb.write(s); gdb.flush()

LPVW = 0x7c2d5673   # advapi32!LookupPrivilegeValueW
LPVA = 0x7c2ddf4e   # advapi32!LookupPrivilegeValueA

MODS = [("MSI", 0x745e0000, 0x748a6000), ("MSIEXEC", 0x00400000, 0x00460000),
        ("ADVAPI", 0x7c2d0000, 0x7c334000), ("KERNEL32", 0x7c4e0000, 0x7c59c000),
        ("OLE32", 0x77a50000, 0x77b47000), ("RPCRT4", 0x77d30000, 0x77da3000)]
def modname(v):
    for n, lo, hi in MODS:
        if lo <= v < hi:
            return "%s+0x%x" % (n, v - lo)
    return "0x%x" % v

def readstr(ptr, wide):
    try:
        inf = gdb.selected_inferior(); out = b""
        step = 2 if wide else 1
        for i in range(0, 512, step):
            ch = bytes(inf.read_memory(ptr + i, step))
            if (wide and ch == b"\x00\x00") or (not wide and ch == b"\x00"):
                break
            out += ch
        return out.decode("utf-16le" if wide else "latin1", "replace")
    except Exception as e:
        return "<err %s>" % e

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")

    class Fin(gdb.FinishBreakpoint):
        def __init__(self, name):
            super().__init__(internal=True); self.name = name
        def stop(self):
            try:
                eax = int(gdb.parse_and_eval("$eax")) & 0xffffffff
                pc = int(gdb.parse_and_eval("$pc")) & 0xffffffff
                w("PRIV name=%-32s result=%s caller=%s\n" %
                  (self.name, "ok  " if eax else "FAIL", modname(pc)))
            except Exception as e:
                w("fin-err %s\n" % e)
            return False
        def out_of_scope(self):
            pass

    class LpvBP(gdb.Breakpoint):
        def __init__(self, addr, wide):
            super().__init__("*0x%x" % addr, internal=True); self.wide = wide
        def stop(self):
            try:
                sp = int(gdb.parse_and_eval("$sp")) & 0xffffffff
                namep = struct.unpack("<I", bytes(gdb.selected_inferior().read_memory(sp + 8, 4)))[0]
                nm = readstr(namep, self.wide) if namep else "<null>"
                Fin(nm)
            except Exception as e:
                w("lpv-err %s\n" % e)
            return False

    LpvBP(LPVW, True); LpvBP(LPVA, False)
    w("ARMED\n")
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
