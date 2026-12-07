# capture_srvtrace.py -- CR3-labeled trace of early MSIServer operations during /qn.
# Markers identify processes: GetVersionExW tags the two 5.1-spoofed msiexec procs;
# NdrClientCall2 tags the CLIENT (the handoff caller). The server is the 5.1 msiexec
# whose CR3 is NOT the NdrClientCall2 caller. For that server CR3, the LAST logged
# operation before the ~234ms 1603 abort localizes the failure. Entry logging with
# the key argument (registry subkey, file/section name, target PID) -- names are
# read reliably at the API prologue (unlike NTSTATUS on bare syscall stubs).
import gdb, struct

def w(s): gdb.write(s); gdb.flush()
def cr3():
    try: return int(gdb.parse_and_eval("$cr3")) & 0xffffffff
    except Exception: return 0
def rd(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return None
def wstr(a):
    if not a: return ""
    b = rd(a, 200)
    if not b: return "?"
    s = b.decode("utf-16-le", "replace")
    z = s.find("\x00"); return s[:z if z >= 0 else len(s)]
def arg(sp, i):   # stdcall arg i (1-based): [esp + 4*i]
    b = rd(sp + 4 * i, 4); return struct.unpack("<I", b)[0] if b else 0

# addr -> (name, how-to-describe-the-key-arg)
FUNCS = {
    0x7c4ee8a7: ("GetVersionExW",   None),
    0x77d93998: ("NdrClientCall2",  None),
    0x7c4e91b9: ("OpenProcess",     ("pid", 3)),       # (access,inherit,pid)
    0x7c2d1c00: ("OpenProcessToken",("h", 1)),
    0x7c2d20ac: ("RegOpenKeyExW",   ("wkey", 2)),       # (hkey,subkey,..)
    0x7c2d2413: ("RegQueryValueExW",("wval", 2)),
    0x7c2d2983: ("RegCreateKeyExW", ("wkey", 2)),
    0x7c4ec351: ("CreateFileW",     ("wname", 1)),
    0x7c4f43e4: ("CreateFileMappingW",("wname", 6)),    # (hFile,attr,prot,hi,lo,name)
    0x7c4e6533: ("MapViewOfFile",   ("h", 1)),
    0x7c4fd962: ("GetTempFileNameW",("wpath", 1)),
    0x7c4e6476: ("GetTempPathW",    None),
}

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class GB(gdb.Breakpoint):
        def __init__(self, a, nm, spec):
            super().__init__("*0x%x" % a, internal=True); self.nm = nm; self.spec = spec
        def stop(self):
            try:
                sp = int(gdb.parse_and_eval("$sp")) & 0xffffffff
                extra = ""
                if self.spec:
                    kind, idx = self.spec; v = arg(sp, idx)
                    extra = (" %s=%s" % (kind, wstr(v))) if kind.startswith("w") else (" %s=0x%x" % (kind, v))
                w("OP cr3=0x%x %-18s%s\n" % (cr3(), self.nm, extra))
            except Exception as e:
                w("op-err %s\n" % e)
            return False
    for a, (nm, spec) in FUNCS.items():
        GB(a, nm, spec)
    w("ARMED %d\n" % len(FUNCS))
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
