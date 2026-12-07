# capture_srvret.py -- break at msi.dll's "MainEngineThread is returning %d" site
# (0x3fe19242) and log the value each time it is hit. For a /qn install MainEngine-
# Thread runs in BOTH processes: the CLIENT returns 1603 (0x643) after flattening
# the server result, while the SERVER (MSIServer /V) returns the RAW error it hit.
# A hit whose value is NOT 0x643 is the server's real error code -- the concrete
# clue to the pre-logging abort. Also dumps the top stack dwords (the logged value
# is passed as an argument there) in case eax is not the returned value.
import gdb, struct

def w(s): gdb.write(s); gdb.flush()
RET = 0x3fe19242
def rd(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return b'\x00' * n
def cr3():
    try: return int(gdb.parse_and_eval("$cr3")) & 0xffffffff
    except Exception: return 0

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class B(gdb.Breakpoint):
        def __init__(self): super().__init__("*0x%x" % RET, internal=True)
        def stop(self):
            try:
                eax = int(gdb.parse_and_eval("$eax")) & 0xffffffff
                sp  = int(gdb.parse_and_eval("$sp")) & 0xffffffff
                a = struct.unpack("<4I", rd(sp, 16))
                w("SRVRET cr3=0x%x eax=0x%x stack=[0x%x 0x%x 0x%x 0x%x]\n"
                  % (cr3(), eax, a[0], a[1], a[2], a[3]))
            except Exception as e:
                w("berr %s\n" % e)
            return False
    B(); w("ARMED\n"); gdb.execute("continue")
except Exception as e:
    w("ERR %s\n" % e)
