# capture_apitrace.py -- GDB script (run via: gdb -q -batch -x this)
#
# PURPOSE
#   Find whether a Windows-2000-divergent text/string API call makes OSPPSVC.EXE build an
#   EMPTY product-config collection (Office 2010 setup error 25004 / 0xC004F050).
#
# BACKGROUND (see DEFERRED_LOWLEVEL.md, section on 25004)
#   * The collection is built by parsing the 535 KB UTF-8 XML embedded in the signed pkeyconfig
#     license (<tm:infoBin name="pkeyConfigData">: 207 Configuration, 1258 KeyRange,
#     16 PublicKey elements).
#   * OSPPOBJS uses its OWN XML parser (no MSXML/XmlLite reference anywhere), inside the
#     Microsoft Warbird-encrypted region, so it is unreadable statically.
#   * The text APIs it imports resolve to NATIVE W2K kernel32 (not forwarders, no Ex* shim),
#     so an XP-only flag (e.g. LCMAP_LINGUISTIC_CASING) would be rejected on W2K.
#
# RESULT OF THE 2026-12-07 RUN: zero failures (LCMapStringW 1, MultiByteToWideChar 88,
#   WideCharToMultiByte 8392) -- the parser and canonicalizer work on W2K. Kept as a
#   reusable tool; the follow-up lead is capture_antidebug.py.
#
# METHOD
#   1. Wait for OSPPSVC to load OSPPOBJS (DllMain, before any parse) and take its CR3.
#   2. Break on the six native text APIs, filtered to that CR3 by GDB itself.
#   3. Log arguments + caller region, run to the return address, log result + LastError.
#   4. Stop at the proof-of-purchase validator and print a per-API summary.

import sys
sys.path.insert(0, "/home/claude/vm")
from gdbtrace_common import *

# Native W2K text APIs in the deployed (augmented) KERNEL32.DLL, ImageBase 0x7c570000.
TEXT_API_ADDRESS = {
    0x7c5b5823: "LCMapStringW",
    0x7c5b87e2: "MultiByteToWideChar",
    0x7c5b906f: "WideCharToMultiByte",
    0x7c579802: "CompareStringW",
    0x7c5b5690: "FoldStringW",
    0x7c5af9f8: "GetStringTypeW",
}
MAX_SUCCESS_LINES = 400          # cap successful-call lines; failures are always logged

def describe_call(api_name, stack_pointer):
    """Decode stdcall arguments at function entry ([esp]=ret, [esp+4]=arg1, ...)."""
    arg = lambda n: read_u32(stack_pointer + 4 * n)
    if api_name == "LCMapStringW":
        return "Locale=0x%x Flags=0x%08x cchSrc=%d src=%s cchDest=%d" % (
            arg(1), arg(2), signed(arg(4)), wide_preview(arg(3), signed(arg(4))), signed(arg(6)))
    if api_name == "MultiByteToWideChar":
        return "CodePage=%d Flags=0x%08x cbSrc=%d src=%s cchDest=%d" % (
            arg(1), arg(2), signed(arg(4)), narrow_preview(arg(3), signed(arg(4))), signed(arg(6)))
    if api_name == "WideCharToMultiByte":
        return "CodePage=%d Flags=0x%08x cchSrc=%d src=%s cbDest=%d" % (
            arg(1), arg(2), signed(arg(4)), wide_preview(arg(3), signed(arg(4))), signed(arg(6)))
    if api_name == "CompareStringW":
        return "Locale=0x%x Flags=0x%08x s1=%s s2=%s" % (
            arg(1), arg(2), wide_preview(arg(3), signed(arg(4))), wide_preview(arg(5), signed(arg(6))))
    if api_name == "FoldStringW":
        return "Flags=0x%08x cchSrc=%d src=%s" % (arg(1), signed(arg(3)), wide_preview(arg(2), signed(arg(3))))
    if api_name == "GetStringTypeW":
        return "InfoType=0x%x cchSrc=%d src=%s" % (arg(1), signed(arg(3)), wide_preview(arg(2), signed(arg(3))))
    return ""

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :1234")
emit("CONNECTED\n")

osppsvc_cr3 = wait_for_osppsvc_to_load_osppobjs()
if not osppsvc_cr3:
    emit("osppsvc never loaded OSPPOBJS in the window; ending\n")
    gdb.execute("detach"); gdb.execute("quit")
emit("osppsvc identified: cr3=0x%x -- arming text-API breakpoints\n" % osppsvc_cr3)

api_breakpoints = []
for address in TEXT_API_ADDRESS:
    breakpoint = gdb.Breakpoint("*0x%x" % address, internal=True)
    breakpoint.condition = "$cr3 == 0x%x" % osppsvc_cr3     # other processes: GDB resumes
    api_breakpoints.append(breakpoint)
gdb.Breakpoint("*0x%x" % POP_VALIDATOR, type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)

calls_per_api    = {name: 0 for name in TEXT_API_ADDRESS.values()}
failures_per_api = {name: 0 for name in TEXT_API_ADDRESS.values()}
success_lines    = 0

for _ in range(200000):
    gdb.execute("continue")
    pc = register("pc")
    if pc == POP_VALIDATOR and register("cr3") == osppsvc_cr3:
        this = register("ecx")
        emit("\n>>> PoP VALIDATOR reached: [this+0x48]=0x%x count[this+0x58]=0x%x\n" % (
            read_u32(this + 0x48), read_u32(this + 0x58)))
        break
    api_name = TEXT_API_ADDRESS.get(pc)
    if api_name is None or register("cr3") != osppsvc_cr3:
        continue

    stack_pointer  = register("esp")
    return_address = read_u32(stack_pointer)
    arguments      = describe_call(api_name, stack_pointer)
    run_to_return(return_address, osppsvc_cr3, api_breakpoints)

    result = register("eax")
    calls_per_api[api_name] += 1
    failed = (result == 0)
    if failed:
        failures_per_api[api_name] += 1
    if failed or success_lines < MAX_SUCCESS_LINES:
        if not failed:
            success_lines += 1
        emit("%s %-20s ret=%-6d lastErr=%-5d caller=0x%08x[%s] %s\n" % (
            "FAIL" if failed else " ok ", api_name, signed(result), current_last_error(),
            return_address, caller_region(return_address), arguments))

emit("\n=== text-API summary inside OSPPSVC (calls / failures) ===\n")
for name in TEXT_API_ADDRESS.values():
    emit("  %-20s %6d / %d\n" % (name, calls_per_api[name], failures_per_api[name]))
try:
    gdb.execute("delete")
    gdb.execute("detach")
except Exception:
    pass
gdb.execute("quit")
