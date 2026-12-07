# capture_antidebug.py -- GDB script (run via: gdb -q -batch -x this)
#
# PURPOSE
#   Test whether Microsoft Warbird's anti-debug / anti-tamper probes inside OSPPSVC.EXE get
#   answers from the Windows 2000 kernel that they interpret as "debugged / tampered", which
#   would make the SPP engine silently refuse to load the product-key configuration and leave
#   the proof-of-purchase collection empty (Office 2010 error 25004 / 0xC004F050).
#
# WHY THIS IS THE LEAD
#   The GPA trace shows that, apart from the four SPP-plugin entry points, EVERY dynamic API
#   resolution by the SPP engine is an anti-debug probe: ZwQueryInformationProcess (103x) and
#   IsDebuggerPresent (31x). ZwQueryInformationProcess resolves to the native W2K syscall stub
#   (0x77f888cc) with no shim in front of it, so XP-introduced information classes
#   (ProcessImageFileName 0x1B, ProcessDebugObjectHandle 0x1E, ProcessDebugFlags 0x1F,
#   ProcessExecuteFlags 0x22, ...) reach a kernel that answers STATUS_INVALID_INFO_CLASS.
#   Every text API the parser uses was already traced and none failed (capture_apitrace.py).
#
# OUTPUT
#   One line per probe (class, NTSTATUS, output value, caller region), one line per document
#   size-query (to see which license/config documents are parsed), and a per-class summary.

import sys
sys.path.insert(0, "/home/claude/vm")
from gdbtrace_common import *

# ---- native entry points (deployed augmented images; W2K has no ASLR) ---------------------
NT_QUERY_INFORMATION_PROCESS = 0x77f888cc   # ntdll, == ZwQueryInformationProcess
NT_QUERY_SYSTEM_INFORMATION  = 0x77f889dc   # ntdll, == ZwQuerySystemInformation
NT_SET_INFORMATION_THREAD    = 0x77f88cdc   # ntdll, == ZwSetInformationThread
IS_DEBUGGER_PRESENT          = 0x7c57f5a1   # kernel32 (address as resolved by the engine)
MULTI_BYTE_TO_WIDE_CHAR      = 0x7c5b87e2   # kernel32 (document UTF-8 -> UTF-16 conversion)

PROCESS_INFO_CLASS_NAME = {
    0x00: "ProcessBasicInformation",   0x07: "ProcessDebugPort",
    0x1A: "ProcessWow64Information",   0x1B: "ProcessImageFileName(XP+)",
    0x1D: "ProcessBreakOnTermination(XP+)", 0x1E: "ProcessDebugObjectHandle(XP+)",
    0x1F: "ProcessDebugFlags(XP+)",    0x22: "ProcessExecuteFlags(XPSP2+)",
    0x24: "ProcessCookie(XP+)",        0x25: "ProcessImageInformation(Vista+)",
}
SYSTEM_INFO_CLASS_NAME = {0x23: "SystemKernelDebuggerInformation"}
THREAD_INFO_CLASS_NAME = {0x11: "ThreadHideFromDebugger"}
NTSTATUS_NAME = {
    0x00000000: "STATUS_SUCCESS",            0xC0000003: "STATUS_INVALID_INFO_CLASS",
    0xC0000004: "STATUS_INFO_LENGTH_MISMATCH", 0xC0000008: "STATUS_INVALID_HANDLE",
    0xC0000022: "STATUS_ACCESS_DENIED",      0xC0000023: "STATUS_BUFFER_TOO_SMALL",
    0xC0000353: "STATUS_PORT_NOT_SET",       0x80000005: "STATUS_BUFFER_OVERFLOW",
}
status_name = lambda s: NTSTATUS_NAME.get(s, "0x%08x" % s)

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :1234")
emit("CONNECTED\n")

osppsvc_cr3 = wait_for_osppsvc_to_load_osppobjs()
if not osppsvc_cr3:
    emit("osppsvc never loaded OSPPOBJS in the window; ending\n")
    gdb.execute("detach"); gdb.execute("quit")
emit("osppsvc identified: cr3=0x%x -- arming anti-debug probe breakpoints\n" % osppsvc_cr3)

traced_functions = {
    NT_QUERY_INFORMATION_PROCESS: "NtQueryInformationProcess",
    NT_QUERY_SYSTEM_INFORMATION:  "NtQuerySystemInformation",
    NT_SET_INFORMATION_THREAD:    "NtSetInformationThread",
    IS_DEBUGGER_PRESENT:          "IsDebuggerPresent",
    MULTI_BYTE_TO_WIDE_CHAR:      "MultiByteToWideChar",
}
traced_breakpoints = []
for address in traced_functions:
    breakpoint = gdb.Breakpoint("*0x%x" % address, internal=True)
    breakpoint.condition = "$cr3 == 0x%x" % osppsvc_cr3     # osppsvc only, filtered in GDB
    traced_breakpoints.append(breakpoint)
gdb.Breakpoint("*0x%x" % POP_VALIDATOR, type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)

# per (function, class) -> {"calls": n, "statuses": {status: count}, "outputs": set()}
probe_summary = {}
documents_parsed = []

def record(function_name, info_class, status, output_hex):
    key = (function_name, info_class)
    entry = probe_summary.setdefault(key, {"calls": 0, "statuses": {}, "outputs": set()})
    entry["calls"] += 1
    entry["statuses"][status] = entry["statuses"].get(status, 0) + 1
    if len(entry["outputs"]) < 4:
        entry["outputs"].add(output_hex)

for _ in range(200000):
    gdb.execute("continue")
    pc = register("pc")
    if pc == POP_VALIDATOR and register("cr3") == osppsvc_cr3:
        this = register("ecx")
        emit("\n>>> PoP VALIDATOR reached: [this+0x48]=0x%x count[this+0x58]=0x%x\n" % (
            read_u32(this + 0x48), read_u32(this + 0x58)))
        break
    function_name = traced_functions.get(pc)
    if function_name is None or register("cr3") != osppsvc_cr3:
        continue

    stack_pointer  = register("esp")
    return_address = read_u32(stack_pointer)
    arg = lambda n: read_u32(stack_pointer + 4 * n)

    if function_name == "MultiByteToWideChar":
        # Only the size query (cchDest == 0) names each document once; skip the conversion.
        if arg(6) == 0:
            byte_count = signed(arg(4))
            head = narrow_preview(arg(3), byte_count, limit=60)
            documents_parsed.append(byte_count)
            emit("DOC  cp=%d bytes=%-8d caller=0x%08x[%s] %s\n" % (
                arg(1), byte_count, return_address, caller_region(return_address), head))
        continue

    if function_name == "NtQueryInformationProcess":
        process_handle, info_class = arg(1), arg(2)
        output_buffer, output_length = arg(3), arg(4)
    elif function_name == "NtQuerySystemInformation":
        process_handle, info_class = 0, arg(1)
        output_buffer, output_length = arg(2), arg(3)
    elif function_name == "NtSetInformationThread":
        process_handle, info_class = arg(1), arg(2)          # (thread handle, class)
        output_buffer, output_length = arg(3), arg(4)
    else:                                                   # IsDebuggerPresent()
        process_handle, info_class, output_buffer, output_length = 0, -1, 0, 0

    run_to_return(return_address, osppsvc_cr3, traced_breakpoints)
    status = register("eax")
    output_bytes = read_bytes(output_buffer, min(max(output_length, 0), 8)) if output_buffer else b""
    output_hex = output_bytes.hex() if output_bytes else "-"
    record(function_name, info_class, status, output_hex)

    if function_name == "NtQueryInformationProcess":
        class_name = PROCESS_INFO_CLASS_NAME.get(info_class, "class 0x%x" % info_class)
    elif function_name == "NtQuerySystemInformation":
        class_name = SYSTEM_INFO_CLASS_NAME.get(info_class, "class 0x%x" % info_class)
    elif function_name == "NtSetInformationThread":
        class_name = THREAD_INFO_CLASS_NAME.get(info_class, "class 0x%x" % info_class)
    else:
        class_name = "-"
    result_text = ("ret=%d" % status) if function_name == "IsDebuggerPresent" else status_name(status)
    emit("PROBE %-26s %-34s handle=0x%08x len=%-3d -> %-26s out=%s caller=0x%08x[%s]\n" % (
        function_name, class_name, process_handle, output_length, result_text, output_hex,
        return_address, caller_region(return_address)))

emit("\n=== anti-debug probe summary inside OSPPSVC ===\n")
for (function_name, info_class), entry in sorted(probe_summary.items(), key=lambda kv: (kv[0][0], kv[0][1])):
    statuses = ", ".join("%s x%d" % (status_name(s) if function_name != "IsDebuggerPresent" else "ret=%d" % s, n)
                         for s, n in entry["statuses"].items())
    emit("  %-26s class=0x%-3x calls=%-4d %s  outputs=%s\n" % (
        function_name, info_class & 0xffffffff if info_class >= 0 else 0, entry["calls"],
        statuses, sorted(entry["outputs"])))
emit("documents size-queried (bytes): %s\n" % documents_parsed)
emit("  pkeyconfig license (715834 B) parsed: %s;  pkeyConfigData payload (~535134 B) parsed: %s\n" % (
    any(abs(n - 715834) < 4096 for n in documents_parsed),
    any(abs(n - 535134) < 4096 for n in documents_parsed)))
try:
    gdb.execute("delete")
    gdb.execute("detach")
except Exception:
    pass
gdb.execute("quit")
