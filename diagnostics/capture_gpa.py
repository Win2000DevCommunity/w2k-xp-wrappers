# capture_gpa.py -- gdb Python against the VM2 gdbstub. Traces kernel32!GetProcAddress
# calls made by msi.dll / msiexec.exe and logs every FAILED (NULL) resolution with
# the requested procedure name and the caller. Purpose: find an XP-only API that
# Windows Installer 4.5 resolves by name and that Windows 2000 does not export, so
# GetProcAddress returns NULL and the /qn LocalSystem server aborts before it starts
# logging. A NULL return from an msi.dll/msiexec caller names the missing export to
# add as an advapi32/kernel32/ntdll forwarder (the project's standard mechanism).
import gdb, struct

def w(s): gdb.write(s); gdb.flush()

GPA = 0x7c4ee6a9   # kernel32!GetProcAddress (base 0x7c4e0000, RVA 0xe6a9)
# Only trace resolutions requested by these caller modules (keeps TCG overhead low).
CALLER_FILTER = [("MSI", 0x3fde0000, 0x40300000), ("MSIEXEC", 0x00400000, 0x00460000)]
MODS = CALLER_FILTER + [
    ("ADVAPI", 0x7c2d0000, 0x7c334000), ("KERNEL32", 0x7c4e0000, 0x7c59c000),
    ("NTDLL", 0x77f80000, 0x78000000), ("OLE32", 0x77a50000, 0x77b47000),
    ("RPCRT4", 0x77d30000, 0x77e00000), ("USER32", 0x77e10000, 0x77f00000),
    ("EXADVAPI", 0x12000000, 0x12040000)]
def modname(v):
    for n, lo, hi in MODS:
        if lo <= v < hi: return "%s+0x%x" % (n, v - lo)
    return "0x%x" % v
def in_filter(v):
    for _, lo, hi in CALLER_FILTER:
        if lo <= v < hi: return True
    return False
def rdstr(addr):
    try:
        b = bytes(gdb.selected_inferior().read_memory(addr, 128))
        i = b.find(b'\x00'); return b[:i if i >= 0 else 128].decode('latin1', 'replace')
    except Exception:
        return "?"

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")

    class Fin(gdb.FinishBreakpoint):
        def __init__(self, name, caller):
            super().__init__(internal=True); self.nm = name; self.caller = caller
        def stop(self):
            try:
                eax = int(gdb.parse_and_eval("$eax")) & 0xffffffff
                if eax == 0:                       # resolution FAILED (NULL)
                    w("GPA-NULL %-34s caller=%s\n" % (self.nm, self.caller))
            except Exception as e:
                w("fin-err %s\n" % e)
            return False
        def out_of_scope(self): pass

    class GB(gdb.Breakpoint):
        def __init__(self): super().__init__("*0x%x" % GPA, internal=True)
        def stop(self):
            try:
                sp = int(gdb.parse_and_eval("$sp")) & 0xffffffff
                ret = struct.unpack("<I", bytes(gdb.selected_inferior().read_memory(sp, 4)))[0]
                proc = struct.unpack("<I", bytes(gdb.selected_inferior().read_memory(sp + 8, 4)))[0]
                # Skip by-ordinal lookups (no name to report) to cut overhead; log
                # every by-NAME resolution's failure, with the caller module, so a
                # missing XP-only export shows up regardless of which DLL asked.
                if proc >= 0x10000:
                    Fin(rdstr(proc), modname(ret))
            except Exception as e:
                w("gb-err %s\n" % e)
            return False

    GB(); w("ARMED\n")
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
