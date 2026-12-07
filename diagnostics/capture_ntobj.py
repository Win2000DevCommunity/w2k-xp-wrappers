# capture_ntobj.py -- gdb Python against the VM2 gdbstub. Breaks on the ntdll
# named-object / file / registry CREATE+OPEN syscall stubs, captures the object
# name from OBJECT_ATTRIBUTES (arg3 at [esp+0xc] for all of these), and logs only
# FAILED returns (NTSTATUS with the high bit set) with the name, status and caller.
# Purpose: the MSI 4.5 /qn LocalSystem server aborts in ~234ms before it starts
# logging; the prior investigation narrowed this to early engine init (object /
# session setup). The first failing Nt* op in the server -- often a named object in
# the "Global\" / session namespace, or an MSI temp path -- names the real cause.
import gdb, struct

def w(s): gdb.write(s); gdb.flush()

NTBASE = 0x77f80000
ROUTINES = {
    0x77f8f9ba: "NtCreateFile",   0x77f87e16: "NtCreateMutant", 0x77f89ffd: "NtCreateEvent",
    0x77f935bf: "NtCreateSection",0x77f87e08: "NtCreateKey",    0x77f8b153: "NtCreateSemaphore",
    0x77f9651c: "NtCreateNamedPipeFile",
    0x77f94aa4: "NtOpenMutant",   0x77f9149e: "NtOpenEvent",    0x77f88aec: "NtOpenSection",
}
MODS = [("MSI", 0x3fde0000, 0x40300000), ("MSIEXEC", 0x00400000, 0x00460000),
        ("ADVAPI", 0x7c2d0000, 0x7c334000), ("KERNEL32", 0x7c4e0000, 0x7c59c000),
        ("NTDLL", 0x77f80000, 0x78000000), ("OLE32", 0x77a50000, 0x77b47000),
        ("RPCRT4", 0x77d30000, 0x77e00000)]
def modname(v):
    for n, lo, hi in MODS:
        if lo <= v < hi: return "%s+0x%x" % (n, v - lo)
    return "0x%x" % v
def rdU(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return None
def objname(oa):
    # OBJECT_ATTRIBUTES: +4 RootDirectory, +8 ObjectName (PUNICODE_STRING)
    if not oa: return "(null-oa)"
    b = rdU(oa + 4, 8)
    if not b: return "(oa?)"
    root, usp = struct.unpack("<II", b)
    if not usp: return "(anon)" + ("[rel]" if root else "")
    u = rdU(usp, 8)
    if not u: return "(us?)"
    length, maxlen, buf = struct.unpack("<HHI", u)
    if not buf or length == 0: return "(empty)"
    raw = rdU(buf, min(length, 512))
    if not raw: return "(buf?)"
    name = raw.decode("utf-16-le", "replace")
    return ("[rel]" if root else "") + name

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")

    class Fin(gdb.FinishBreakpoint):
        def __init__(self, rtn, name, caller):
            super().__init__(internal=True); self.rtn = rtn; self.name = name; self.caller = caller
        def stop(self):
            try:
                st = int(gdb.parse_and_eval("$eax")) & 0xffffffff
                if st & 0x80000000:                       # NTSTATUS failure/warning
                    w("NTFAIL %-20s status=0x%08x name=%s caller=%s\n"
                      % (self.rtn, st, self.name, self.caller))
            except Exception as e:
                w("fin-err %s\n" % e)
            return False
        def out_of_scope(self): pass

    class GB(gdb.Breakpoint):
        def __init__(self, addr, rtn):
            super().__init__("*0x%x" % addr, internal=True); self.rtn = rtn
        def stop(self):
            try:
                sp = int(gdb.parse_and_eval("$sp")) & 0xffffffff
                b = rdU(sp, 16)                           # ret, arg1, arg2, arg3(=OBJECT_ATTRIBUTES)
                ret, _a1, _a2, oa = struct.unpack("<IIII", b)
                Fin(self.rtn, objname(oa), modname(ret))
            except Exception as e:
                w("gb-err %s\n" % e)
            return False

    for addr, rtn in ROUTINES.items():
        GB(addr, rtn)
    w("ARMED %d routines\n" % len(ROUTINES))
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
