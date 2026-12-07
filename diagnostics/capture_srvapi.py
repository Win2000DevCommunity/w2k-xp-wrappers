# capture_srvapi.py -- intelligent, process-isolated trace of the MSIServer's early
# manager operations during a /qn install, to localize the pre-logging 1603 abort.
#
# How it isolates the server (no hardcoded CR3 -- survives per-boot CR3 changes):
#   * $cr3 labels the current process; $fs_base -> TEB -> PEB -> ProcessParameters
#     -> CommandLine gives each process's command line.
#   * The first time a CR3 is seen, its command line is read once and cached as
#     role "server" (an msiexec whose command line carries the /V server switch) or
#     "other". Only the server's calls are logged -- the client and the ~dozen busy
#     system processes are filtered out entirely.
# For each server call: a monotonic sequence number, the API name, the key argument
# (registry subkey / file or object name / PID / token class), and -- via a
# FinishBreakpoint, which is reliable on real API functions (unlike bare syscall
# stubs) -- the return value. The first server call that returns a failure, in
# sequence, is the cause of the abort.
import gdb, struct

def w(s): gdb.write(s); gdb.flush()
def reg(n):
    try: return int(gdb.parse_and_eval("$%s" % n)) & 0xffffffff
    except Exception: return -1
def rd(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return None
def u32(b, o=0): return struct.unpack_from("<I", b, o)[0] if b else 0
def wstr(p):
    if not p: return ""
    b = rd(p, 160)
    if not b: return "?"
    s = b.decode("utf-16-le", "replace"); z = s.find("\x00"); return s[:z if z >= 0 else len(s)]
def astr(p):
    if not p: return ""
    b = rd(p, 160)
    if not b: return "?"
    z = b.find(b"\x00"); return b[:z if z >= 0 else len(b)].decode("latin1", "replace")

# addr -> (name, argkind, argindex)  argkind: 'w' wide str, 'a' ascii str, 'd' dword, None
FUNCS = {
    0x7c4ee6a9:("GetProcAddress","a",2), 0x7c4e91b9:("OpenProcess","d",3),
    0x7c4f43e4:("CreateFileMappingW","w",6), 0x7c4e6533:("MapViewOfFile","d",1),
    0x7c4ec351:("CreateFileW","w",1), 0x7c4ee960:("DuplicateHandle",None,0),
    0x7c4e6476:("GetTempPathW",None,0), 0x7c4fd962:("GetTempFileNameW","w",1),
    0x7c4f52c5:("LoadLibraryW","w",1), 0x7c4fb259:("CreateEventW","w",4),
    0x7c4fd584:("CreateMutexW","w",3), 0x7c4faff7:("OpenMutexW","w",3),
    0x7c4eb252:("CreateProcessW","w",2), 0x7c4f1b0c:("WaitForSingleObject","d",1),
    0x7c4f0fb7:("GetModuleFileNameW","d",1), 0x7c4fccb6:("WritePrivateProfileStringW",None,0),
    0x7c4e6da1:("FormatMessageW",None,0), 0x7c4faba9:("SetErrorMode","d",1),
    0x7c2d20ac:("RegOpenKeyExW","w",2), 0x7c2d2413:("RegQueryValueExW","w",2),
    0x7c2d2983:("RegCreateKeyExW","w",2), 0x7c2d2bda:("RegSetValueExW","w",2),
    0x7c2d3e17:("RegEnumKeyExW","d",2), 0x7c2d46ba:("RegQueryInfoKeyW",None,0),
    0x7c2d1e76:("RegCloseKey",None,0), 0x7c2d538b:("RegDeleteValueW","w",2),
    0x7c2d1c00:("OpenProcessToken","d",2), 0x7c2d1bd3:("GetTokenInformation","d",2),
    0x7c2d5826:("DuplicateTokenEx",None,0), 0x7c2eb6cc:("SetTokenInformation","d",2),
    0x7c2d8f4c:("GetUserNameW",None,0), 0x7c2d49f4:("AccessCheck",None,0),
    0x7c2d2fda:("AllocateAndInitializeSid",None,0), 0x77d3c667:("RpcImpersonateClient",None,0),
}

role = {}      # cr3 -> "server" | "other"
seqbox = [0]
def cmdline():
    fb = reg("fs_base")
    if fb == -1: return ""
    teb = rd(fb + 0x30, 4)
    if not teb: return ""
    pp = rd(u32(teb) + 0x10, 4)
    if not pp: return ""
    cl = rd(u32(pp) + 0x40, 8)
    if not cl: return ""
    length = struct.unpack_from("<H", cl, 0)[0]
    raw = rd(u32(cl, 4), min(length, 240))
    return raw.decode("utf-16-le", "replace") if raw else ""
def is_server(c):
    r = role.get(c)
    if r is None:
        cl = cmdline(); low = cl.lower()
        r = "server" if ("msiexec" in low and (" /v" in low or " -v" in low or low.endswith("/v"))) else "other"
        role[c] = r
        if r == "server": w("SERVER-ID cr3=0x%x cmdline=[%s]\n" % (c, cl))
    return r == "server"

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")

    class Fin(gdb.FinishBreakpoint):
        def __init__(self, seq, nm): super().__init__(internal=True); self.seq = seq; self.nm = nm
        def stop(self):
            try:
                w("  RET #%d %-22s eax=0x%x\n" % (self.seq, self.nm, reg("eax")))
            except Exception as e: w("fin-err %s\n" % e)
            return False
        def out_of_scope(self): pass

    class GB(gdb.Breakpoint):
        def __init__(self, a, nm, kind, idx):
            super().__init__("*0x%x" % a, internal=True); self.nm = nm; self.kind = kind; self.idx = idx
        def stop(self):
            try:
                c = reg("cr3")
                if is_server(c):
                    sp = reg("sp"); extra = ""
                    if self.kind:
                        b = rd(sp + 4 * self.idx, 4); v = u32(b) if b else 0
                        if self.kind == "w": extra = " '%s'" % wstr(v)
                        elif self.kind == "a": extra = " '%s'" % astr(v)
                        else: extra = " 0x%x" % v
                    seqbox[0] += 1; s = seqbox[0]
                    w("OP #%d %-22s%s\n" % (s, self.nm, extra))
                    Fin(s, self.nm)
            except Exception as e: w("gb-err %s\n" % e)
            return False

    for a, (nm, kind, idx) in FUNCS.items():
        GB(a, nm, kind, idx)
    w("ARMED %d funcs\n" % len(FUNCS))
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
