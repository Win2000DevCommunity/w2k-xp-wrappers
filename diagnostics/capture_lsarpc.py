# capture_lsarpc.py -- focused, reliable trace of CreateFileW in the MSIServer (/V)
# during /qn, to learn why the server's repeated opens of \\.\PIPE\lsarpc fail.
# Only CreateFileW is hooked (minimal interleave => reliable FinishBreakpoint), and
# the return value + GetLastError (TEB+0x34) are logged per call. Server identified
# by PEB command line (/V), CR3-filtered.
import gdb, struct

def w(s): gdb.write(s); gdb.flush()
CREATEFILEW = 0x7c4ec351
def reg(n):
    try: return int(gdb.parse_and_eval("$%s" % n)) & 0xffffffff
    except Exception: return -1
def rd(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return None
def u32(b, o=0): return struct.unpack_from("<I", b, o)[0] if b else 0
def wstr(p):
    if not p: return ""
    b = rd(p, 160);  s = b.decode("utf-16-le", "replace") if b else "?"
    z = s.find("\x00"); return s[:z if z >= 0 else len(s)]
def lasterror():
    fb = reg("fs_base")
    if fb == -1: return -1
    b = rd(fb + 0x34, 4); return u32(b) if b else -1

role = {}
def cmdline():
    fb = reg("fs_base");  teb = rd(fb + 0x30, 4) if fb != -1 else None
    if not teb: return ""
    pp = rd(u32(teb) + 0x10, 4)
    if not pp: return ""
    cl = rd(u32(pp) + 0x40, 8)
    if not cl: return ""
    length = struct.unpack_from("<H", cl, 0)[0]
    raw = rd(u32(cl, 4), min(length, 240)); return raw.decode("utf-16-le", "replace") if raw else ""
def is_server(c):
    r = role.get(c)
    if r is None:
        low = cmdline().lower()
        r = "server" if ("msiexec" in low and ("/v" in low or "-v" in low)) else "other"
        role[c] = r
    return r == "server"

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class Fin(gdb.FinishBreakpoint):
        def __init__(self, nm): super().__init__(internal=True); self.nm = nm
        def stop(self):
            try:
                eax = reg("eax"); gle = lasterror()
                w("  -> %-40s ret=0x%x GLE=%d\n" % (self.nm, eax, gle))
            except Exception as e: w("fin-err %s\n" % e)
            return False
        def out_of_scope(self): pass
    class GB(gdb.Breakpoint):
        def __init__(self): super().__init__("*0x%x" % CREATEFILEW, internal=True)
        def stop(self):
            try:
                if is_server(reg("cr3")):
                    nm = wstr(u32(rd(reg("sp") + 4, 4)))
                    w("CreateFileW '%s'\n" % nm)
                    Fin(nm)
            except Exception as e: w("gb-err %s\n" % e)
            return False
    GB(); w("ARMED\n")
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
