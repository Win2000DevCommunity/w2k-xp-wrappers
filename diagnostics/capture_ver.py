# capture_ver.py -- gdb Python against the VM2 gdbstub. Traces the OS-version APIs
# (GetVersion / GetVersionExW / GetVersionExA) with CR3 labeling and logs the
# major.minor each caller sees. Hypothesis: MSI 4.5 requires Windows XP+ and aborts
# instantly if it detects Windows 2000 (5.0) -- which matches the MSIServer's
# ~234ms pre-logging abort exactly. The ExCompat version spoof reaches the client;
# this checks whether the LocalSystem MSIServer process also gets 5.1 (spoofed) or
# still sees 5.0 (W2K). A server CR3 reading 5.0 is the bug.
import gdb, struct

def w(s): gdb.write(s); gdb.flush()
GETVERSION   = 0x7c4feb3a
GETVEREXW    = 0x7c4ee8a7
GETVEREXA    = 0x7c4f3c2d
def cr3():
    try: return int(gdb.parse_and_eval("$cr3")) & 0xffffffff
    except Exception: return 0
def rd(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return None

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")

    class FinVer(gdb.FinishBreakpoint):   # GetVersion: version packed in eax
        def __init__(self, c): super().__init__(internal=True); self.c = c
        def stop(self):
            try:
                eax = int(gdb.parse_and_eval("$eax")) & 0xffffffff
                w("GetVersion    cr3=0x%x -> %d.%d (eax=0x%x)\n" % (self.c, eax & 0xff, (eax >> 8) & 0xff, eax))
            except Exception as e: w("fv-err %s\n" % e)
            return False
        def out_of_scope(self): pass

    class FinEx(gdb.FinishBreakpoint):    # GetVersionEx*: read struct at lpVI
        def __init__(self, c, lpvi, tag): super().__init__(internal=True); self.c=c; self.lpvi=lpvi; self.tag=tag
        def stop(self):
            try:
                b = rd(self.lpvi + 4, 8)
                if b:
                    maj, mino = struct.unpack("<II", b)
                    w("%s cr3=0x%x -> %d.%d\n" % (self.tag, self.c, maj, mino))
            except Exception as e: w("fe-err %s\n" % e)
            return False
        def out_of_scope(self): pass

    class BV(gdb.Breakpoint):
        def __init__(self): super().__init__("*0x%x" % GETVERSION, internal=True)
        def stop(self):
            try: FinVer(cr3())
            except Exception as e: w("bv-err %s\n" % e)
            return False
    class BEx(gdb.Breakpoint):
        def __init__(self, a, tag): super().__init__("*0x%x" % a, internal=True); self.tag=tag
        def stop(self):
            try:
                sp = int(gdb.parse_and_eval("$sp")) & 0xffffffff
                lpvi = struct.unpack("<I", rd(sp + 4, 4))[0]
                FinEx(cr3(), lpvi, self.tag)
            except Exception as e: w("bex-err %s\n" % e)
            return False

    BV(); BEx(GETVEREXW, "GetVersionExW"); BEx(GETVEREXA, "GetVersionExA")
    w("ARMED\n")
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
