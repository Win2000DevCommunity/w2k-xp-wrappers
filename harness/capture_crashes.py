# capture_crashes.py -- GDB script (run via: gdb -q -batch -x this)
#
# PURPOSE
#   Find WHICH process crashes, and where, when a crash report appears that the
#   per-process tracer (capture_licensetrace.py, one image) does not explain --
#   e.g. "Microsoft OneNote has encountered a problem" while ONENOTE.EXE itself
#   exits normally. Office's crash report is shown by DW20.EXE, started by the
#   crashing process's own exception filter, so the dialog's process is not the
#   culprit.
#
# METHOD (system-wide, every process, through the QEMU gdb stub)
#   * kernel32!UnhandledExceptionFilter -- every exception that nothing handled
#     (Office's top-level filter, which starts DW20.EXE, runs from inside it):
#     the process image, the code, the faulting address as module+offset, the
#     parameters and the call chain at the fault;
#   * ntdll!KiUserExceptionDispatcher, only for the codes that end a process when
#     unhandled (access violation, illegal instruction, stack overflow, integer
#     divide by zero, privileged instruction, in-page error, heap corruption):
#     the same details, first-chance -- the exception may still be handled;
#   * kernel32!CreateProcessW / CreateProcessA -- which process starts which
#     command line (DW20.EXE's names the crashing process).
#   Runs until stopped (kill the gdb process, then detach QEMU's stub with
#   "gdb -q -batch -ex 'target remote :1234' -ex detach").
#
# All addresses are those of the Windows 2000 SP4 + Rollup 1 system DLLs as
# ExWrapper's augmented set maps them (Windows 2000 has no ASLR); see
# capture_licensetrace.py for the same constants.

import sys, time, os, struct
# gdbtrace_common.py sits beside this script (harness/); the test lab keeps a
# copy in /home/claude/vm as well.
sys.path.insert(0, "/home/claude/vm")
if "__file__" in globals():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gdbtrace_common import *

KERNEL32_UNHANDLEDEXCEPTIONFILTER = 0x7c59bd28
KERNEL32_CREATEPROCESSW = 0x7c596935
KERNEL32_CREATEPROCESSA = 0x7c594ff4
NTDLL_KIUSEREXCEPTIONDISPATCHER = 0x77f91bb8
# x86 CONTEXT: where the general registers are.
CONTEXT_REGISTERS = (("eax", 0xB0), ("ebx", 0xA4), ("ecx", 0xAC), ("edx", 0xA8), ("esi", 0xA0),
                     ("edi", 0x9C), ("ebp", 0xB4))
# Exceptions that end a process when nothing handles them.
FATAL_CODES = (0xC0000005, 0xC000001D, 0xC00000FD, 0xC0000094, 0xC0000096, 0xC0000006,
               0xC0000374, 0xC0000409, 0xC0000420)

STARTED = time.time()
def stamp():
    return "%7.2f" % (time.time() - STARTED)

def wide_string(address, limit=600):
    if not address:
        return ""
    raw = read_bytes(address, limit) or b""
    end = 0
    while end + 1 < len(raw) and (raw[end] or raw[end + 1]):
        end += 2
    return raw[:end].decode("utf-16-le", errors="replace")

def ansi_string(address, limit=600):
    if not address:
        return ""
    raw = read_bytes(address, limit) or b""
    return raw.split(b"\0", 1)[0].decode("latin1", errors="replace")

def describe_exception(record, context, title):
    code, address = read_u32(record), read_u32(record + 0x0C)
    count = min(read_u32(record + 0x10), 15)
    parameters = [read_u32(record + 0x14 + 4 * index) for index in range(count)]
    modules = loaded_modules()
    emit("%s %s process=%s code=0x%08x at %s parameters=%s\n" % (
        stamp(), title, current_process_image_path(), code, module_offset_text(address, modules),
        " ".join("%08x" % p for p in parameters)))
    fault_esp = read_u32(context + CONTEXT_ESP) if context else 0
    if fault_esp:
        emit("      at the fault: %s\n" % " ".join(call_return_addresses(fault_esp, modules, limit=24)))
    if context:
        # The registers at the fault, each with what it points to: a module
        # offset, or the first dwords of readable memory (e.g. the C++ object
        # in esi whose member pointer faulted).
        for name, offset in CONTEXT_REGISTERS:
            value = read_u32(context + offset)
            words = read_bytes(value, 16) if value >= 0x10000 else None
            where = module_offset_text(value, modules)
            detail = " ".join("%08x" % struct.unpack_from("<I", words, i)[0] for i in range(0, 16, 4)) \
                if words and len(words) == 16 else "(not readable)"
            emit("      %s=%08x %s %s\n" % (name, value, where if where != "%08x" % value else "", detail))

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :1234")
emit("%s CONNECTED; catching crashes in every process\n" % stamp())

labels = {}
def arm(address, label, condition=None):
    breakpoint = gdb.Breakpoint("*0x%x" % address, internal=True)
    if condition:
        breakpoint.condition = condition
    labels[address] = label

arm(KERNEL32_UNHANDLEDEXCEPTIONFILTER, "UnhandledExceptionFilter")
arm(KERNEL32_CREATEPROCESSW, "CreateProcessW")
arm(KERNEL32_CREATEPROCESSA, "CreateProcessA")
arm(NTDLL_KIUSEREXCEPTIONDISPATCHER, "KiUserExceptionDispatcher",
    " || ".join("*(unsigned int *)*(unsigned int *)$esp == 0x%x" % code for code in FATAL_CODES))

while True:
    try:
        gdb.execute("continue", to_string=True)
    except gdb.error as error:
        emit("%s stopped: %s\n" % (stamp(), error))
        break
    pc = register("pc")
    label = labels.get(pc)
    sp = register("sp")
    if label == "UnhandledExceptionFilter":
        pointers = read_u32(sp + 4)
        describe_exception(read_u32(pointers), read_u32(pointers + 4), "UNHANDLED")
    elif label == "KiUserExceptionDispatcher":
        describe_exception(read_u32(sp), read_u32(sp + 4), "FIRST-CHANCE")
    elif label in ("CreateProcessW", "CreateProcessA"):
        text = wide_string if label.endswith("W") else ansi_string
        emit("%s CREATE process=%s -> application=%r command=%r\n" % (
            stamp(), current_process_image_path(), text(read_u32(sp + 4)), text(read_u32(sp + 8))))
