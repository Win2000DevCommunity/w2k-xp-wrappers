# capture_ndr.py -- gdb Python script driven against the VM2 qemu gdbstub.
# It breaks on rpcrt4!NdrClientCall2 (the client-side RPC dispatcher msi.dll uses
# to invoke the MSIServer's Install), and for each call records the RETURN value
# in EAX -- i.e. the exact error the server returned for that remote call, which
# the MSI client log never surfaces. Neither breakpoint stops the VM (stop()
# returns False), so the guest runs at full speed and we just log every return.
import gdb

def w(s):
    gdb.write(s); gdb.flush()

NDR = 0x77d93998   # rpcrt4!NdrClientCall2 (base 0x77d30000 + RVA 0x63998), W2K, no ASLR

try:
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("target remote :1234")
    w("CONNECTED\n")
    try:
        mem = gdb.selected_inferior().read_memory(NDR, 6)
        w("NDRBYTES %s\n" % ' '.join('%02x' % b for b in bytes(mem)))
    except Exception as e:
        w("readfail %s\n" % e)

    import struct
    # Loaded-module ranges in the guest (W2K, no ASLR). NOTE: the 4.5 msi.dll
    # loads at its PREFERRED base 0x3fde0000 on this image (confirmed live), not
    # 0x745e0000 -- so attribute MSI there.
    MODS = [
        ("MSI",     0x3fde0000, 0x40300000),
        ("MSIEXEC", 0x00400000, 0x00460000),
        ("ADVAPI",  0x7c2d0000, 0x7c334000),
        ("RPCRT4",  0x77d30000, 0x77da3000),
        ("KERNEL32",0x7c4e0000, 0x7c59c000),
        ("OLE32",   0x77a50000, 0x77b47000),
    ]
    def modname(v):
        for n, lo, hi in MODS:
            if lo <= v < hi:
                return "%s+0x%x" % (n, v - lo)
        return None

    # A temporary breakpoint at the return of the NdrClientCall2 frame; its stop()
    # reads EAX (the call's return). For any non-trivial return (not 0/1) it also
    # scans the stack to attribute the call to msi.dll / advapi32 and show the chain.
    class Fin(gdb.FinishBreakpoint):
        def __init__(self):
            super().__init__(internal=True)
        def stop(self):
            try:
                eax = int(gdb.parse_and_eval("$eax")) & 0xffffffff
                pc = int(gdb.parse_and_eval("$pc")) & 0xffffffff
                cm = modname(pc)
                # Log EVERY RPC call msi.dll itself makes (the Install is one of
                # them) with its return -- this pins down the Install call's result.
                if cm and cm.startswith("MSI+"):
                    w("MSI-NDR eax=0x%x caller=%s\n" % (eax, cm))
                # Also log any non-trivial return from elsewhere, with a stack chain.
                elif eax not in (0, 1):
                    sp = int(gdb.parse_and_eval("$sp")) & 0xffffffff
                    chain = []
                    try:
                        raw = bytes(gdb.selected_inferior().read_memory(sp, 4 * 48))
                        for v in struct.unpack("<48I", raw):
                            m = modname(v)
                            if m:
                                chain.append(m)
                    except Exception:
                        pass
                    seen, comp = None, []
                    for c in chain:
                        b = c.split("+")[0]
                        if b != seen:
                            comp.append(c); seen = b
                    w("OTHER-ERR eax=0x%x caller=%s chain=%s\n" %
                      (eax, cm or ("0x%x" % pc), " <- ".join(comp[:12])))
            except Exception as e:
                w("finstop-err %s\n" % e)
            return False
        def out_of_scope(self):
            pass

    # Entry breakpoint on NdrClientCall2: arm a finish-breakpoint, do not stop.
    class NdrBP(gdb.Breakpoint):
        def __init__(self):
            super().__init__("*0x%x" % NDR, internal=True)
        def stop(self):
            try:
                Fin()
            except Exception as e:
                w("fin-create-err %s\n" % e)
            return False

    NdrBP()
    w("ARMED\n")
    gdb.execute("continue")   # blocks; bp callbacks print NDR-RET as calls return
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
