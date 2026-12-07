# capture_handoff.py -- break at msi.dll's "MainEngineThread is returning %d" log
# call (the point where the client flattens the server's result to 1603) and dump
# the handoff function's registers + stack frame, flagging HRESULT / NTSTATUS /
# 1603-shaped values -- so the UPSTREAM server error is visible before it becomes
# the generic 1603. msi.dll loads at its preferred base 0x3fde0000 on this image
# (confirmed live), so this file address is the runtime address.
import gdb, struct

def w(s):
    gdb.write(s); gdb.flush()

RETURNING = 0x3fe19242   # push of the "MainEngineThread is returning %d" format string

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")

    class HB(gdb.Breakpoint):
        def __init__(self):
            super().__init__("*0x%x" % RETURNING, internal=True); self.n = 0
        def stop(self):
            self.n += 1
            try:
                reg = {}
                for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"):
                    reg[r] = int(gdb.parse_and_eval("$" + r)) & 0xffffffff
                w("HANDOFF #%d eax=0x%x ebx=0x%x ecx=0x%x edx=0x%x esi=0x%x edi=0x%x ebp=0x%x esp=0x%x\n"
                  % (self.n, reg["eax"], reg["ebx"], reg["ecx"], reg["edx"],
                     reg["esi"], reg["edi"], reg["ebp"], reg["esp"]))
                # Dump the frame: from a little below esp up through the locals.
                base = reg["esp"]
                raw = bytes(gdb.selected_inferior().read_memory(base, 4 * 96))
                for i, v in enumerate(struct.unpack("<96I", raw)):
                    tag = ""
                    if v == 1603:                    tag = " <-- 1603 (ERROR_INSTALL_FAILURE)"
                    elif 0x80000000 <= v <= 0x8010ffff: tag = " <-- HRESULT?"
                    elif 0xc0000000 <= v <= 0xc0001000: tag = " <-- NTSTATUS?"
                    elif 1600 <= v <= 1699:          tag = " <-- Win32 install err?"
                    if tag:
                        w("   [esp+0x%03x] = 0x%08x%s\n" % (i * 4, v, tag))
            except Exception as e:
                w("hb-err %s\n" % e)
            return False   # keep running so the install completes and the batch finishes
    HB()
    w("ARMED\n")
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
