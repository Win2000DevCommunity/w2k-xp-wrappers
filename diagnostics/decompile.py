# Ghidra postScript: decompile functions at the given VAs and print pseudo-C.
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

args = getScriptArgs()
dec = DecompInterface()
dec.openProgram(currentProgram)
fm = currentProgram.getFunctionManager()
af = currentProgram.getAddressFactory()
mon = ConsoleTaskMonitor()
for a in args:
    addr = af.getAddress(a)
    fn = fm.getFunctionContaining(addr)
    if fn is None:
        try: fn = createFunction(addr, None)
        except: fn = None
    if fn is None:
        print("### NO FUNCTION at %s" % a); continue
    print("\n######## %s @ %s ########" % (fn.getName(), fn.getEntryPoint()))
    r = dec.decompileFunction(fn, 90, mon)
    if r and r.decompileCompleted():
        print(r.getDecompiledFunction().getC())
    else:
        print("### DECOMPILE FAILED: %s" % (r.getErrorMessage() if r else "null"))
