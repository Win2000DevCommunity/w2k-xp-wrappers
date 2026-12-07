# capture_pebid.py -- identify each process by CR3 + PEB command line.
# Breaks on GetVersionExW (both msiexec processes call it early) and reads the
# process command line from the PEB (TEB@fs_base -> +0x30 PEB -> +0x10
# ProcessParameters -> +0x40 CommandLine UNICODE_STRING). Dedups by CR3. Goal:
# map the two spoofed msiexec CR3s to "/i" (client) vs "/V" (the LocalSystem
# MSIServer), so a follow-up can trace ONLY the server. Also confirms whether the
# qemu gdbstub exposes $fs_base (needed for PEB reads).
import gdb, struct

def w(s): gdb.write(s); gdb.flush()
GETVEREXW = 0x7c4ee8a7
def reg(n):
    try: return int(gdb.parse_and_eval("$%s" % n)) & 0xffffffff
    except Exception: return -1
def rd(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return None
def u32(b, o): return struct.unpack_from("<I", b, o)[0] if b else 0

seen = {}
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234")
    fb = reg("fs_base")
    w("CONNECTED fs_base-readable=%s (0x%x)\n" % (fb != -1, fb & 0xffffffff))

    def cmdline():
        fb = reg("fs_base")
        if fb == -1: return "(no fs_base)"
        teb = rd(fb + 0x30, 4)
        if not teb: return "(no teb)"
        peb = u32(teb, 0)
        pp = rd(peb + 0x10, 4)
        if not pp: return "(no pp)"
        ppa = u32(pp, 0)
        cl = rd(ppa + 0x40, 8)   # UNICODE_STRING: Length(H), Max(H), Buffer(I)
        if not cl: return "(no cl)"
        length = struct.unpack_from("<H", cl, 0)[0]; buf = u32(cl, 4)
        raw = rd(buf, min(length, 240))
        return raw.decode("utf-16-le", "replace") if raw else "(no buf)"

    class GB(gdb.Breakpoint):
        def __init__(self): super().__init__("*0x%x" % GETVEREXW, internal=True)
        def stop(self):
            try:
                c = reg("cr3")
                if c not in seen:
                    seen[c] = cmdline()
                    w("PROC cr3=0x%x cmdline=[%s]\n" % (c, seen[c]))
            except Exception as e:
                w("gb-err %s\n" % e)
            return False
    GB(); w("ARMED\n")
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
