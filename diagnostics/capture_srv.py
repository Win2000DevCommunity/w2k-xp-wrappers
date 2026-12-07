# capture_srv.py -- gdb Python against the VM2 gdbstub. Probes the RPC-server
# impersonation path (only the MSIServer, not the client, impersonates), logging
# each call's RPC_STATUS return, and also reads CR3 at every hit so (a) we learn
# whether the qemu gdbstub exposes CR3 and (b) can identify the MSIServer process's
# CR3 for a follow-up process-isolated trace. A nonzero RpcImpersonateClient status
# would be the server's early-abort cause (impersonation-level mismatch hypothesis).
import gdb

def w(s): gdb.write(s); gdb.flush()
BPS = {0x77d3c667: "RpcImpersonateClient",
       0x77d47586: "RpcBindingServerFromClient",
       0x77d3c71e: "RpcRevertToSelf"}
def cr3():
    try: return int(gdb.parse_and_eval("$cr3")) & 0xffffffff
    except Exception: return -1

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234")
    w("CONNECTED cr3-readable=%s (0x%x)\n" % (cr3() != -1, cr3() & 0xffffffff))

    class Fin(gdb.FinishBreakpoint):
        def __init__(self, nm, c): super().__init__(internal=True); self.nm = nm; self.c = c
        def stop(self):
            try:
                eax = int(gdb.parse_and_eval("$eax")) & 0xffffffff
                w("RET %-28s status=0x%x cr3=0x%x\n" % (self.nm, eax, self.c))
            except Exception as e:
                w("fin-err %s\n" % e)
            return False
        def out_of_scope(self): pass

    class GB(gdb.Breakpoint):
        def __init__(self, a, nm): super().__init__("*0x%x" % a, internal=True); self.nm = nm
        def stop(self):
            try: Fin(self.nm, cr3())
            except Exception as e: w("gb-err %s\n" % e)
            return False

    for a, nm in BPS.items(): GB(a, nm)
    w("ARMED\n")
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
