#!/usr/bin/env python3
"""
exntos_trace_hosttest.py -- ExNtos.sys's event tracing
(modules/exntos/exntos_trace.c) run in the CPU emulator beside a Windows 2000
kernel: the driver finds the kernel's trace logger in the kernel's own code and
writes messages and classic events through the kernel's own
WmipReserveTraceBuffer.

The driver's source is built with its production compiler flags and placed next
to each kernel image, whose code runs as it is. Around it stand a WMI device
with one trace session (logger id 2, buffers of 4096 bytes, one processor), and
Python stand-ins for the few system routines the code calls.

What is checked for each kernel:
  * ExnLearnTraceLogger finds the logger: the device object's variable, the
    reference counts, the reservation and the buffer switch lie in the image,
    and the routine it took for the reservation reserves;
  * a message's bytes, for every combination of parts, against Windows XP's
    layout (MESSAGE_TRACE_HEADER, sequence, GUID or component, time, thread and
    process, the arguments without a gap), the next event at the alignment;
  * the buffer's and the logger's reference counts are as before afterwards;
  * what is refused: the kernel logger's id, a session that does not run or is
    being set up, more arguments than a message or the buffer has room for (an
    event lost), an argument that cannot be read;
  * a full buffer: the kernel's switch is asked for another one, and without
    one the answer is STATUS_NO_MEMORY;
  * classic events, against the kernel's own IoWMIWriteEvent: the same event
    given to both -- of many sizes, with fields, with the address of its GUID,
    over both clocks, and all that is refused -- must give the same status and
    the same bytes, but for the two things Windows XP added, the process in the
    header and an event with a time of its own;
  * NtTraceEvent's and the request's own checks;
  * the search's care: with any one of the instructions it relies on changed in
    the kernel, no logger is found and every message is refused.

Usage: exntos_trace_hosttest.py [KERNEL...]
  KERNEL  ntoskrnl.exe / ntkrnlmp.exe / ... of Windows 2000 SP4 or its Update
          Rollup 1; default: every image in $EXW_W2K_KERNELS
          (/tmp/claude-0/ioctl/kern). Lab files, never committed.
Needs clang and the unicorn and pefile modules.
"""
import glob
import os
import struct
import sys
import tempfile

import pefile
import unicorn
from unicorn import x86_const as X86

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import exntos_fastcall_hosttest as coff           # its COFF loader (class Object) and compiler flags

REPO = coff.REPO
COMBINED_SOURCE = "".join('#include "%s"\n' % os.path.join(REPO, "modules", "exntos", name)
                          for name in ("exntos_codecheck.c", "exntos_trace.c"))

STAND_IN_BASE = coff.EXTERNAL_BASE + 0x8000     # one cell of 16 bytes for each stand-in
KERNEL_IMPORT_BASE = STAND_IN_BASE + 0x1000     # the same for what the kernel imports from HAL.dll
RETURN_ADDRESS = 0x80700000                     # where a called routine returns to
STACK_LOW, STACK_HIGH = 0x80720000, 0x80740000
PCR = 0xFFDFF000
USER_MEMORY = 0x00100000
OBJECTS = 0x81000000                            # the device, its extension, the session, the buffers
DEVICE, EXTENSION, SESSION, PROCESSOR_BUFFERS = OBJECTS, OBJECTS + 0x100, OBJECTS + 0x400, OBJECTS + 0x800
MODULE_LIST = OBJECTS + 0xC00
BUFFERS = OBJECTS + 0x1000
BUFFER_BYTES = 0x1000
LOGGER_ID = 2
HANDLE = LOGGER_ID | (4 << 16) | (0x105 << 32)      # level 4, flags 0x105

STATUS_SUCCESS, STATUS_UNSUCCESSFUL = 0, 0xC0000001
STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER = 0xC0000008, 0xC000000D
STATUS_NO_MEMORY, STATUS_ACCESS_VIOLATION, STATUS_BUFFER_OVERFLOW = 0xC0000017, 0xC0000005, 0x80000005
STATUS_WMI_INSTANCE_NOT_FOUND = 0xC0000296

SEQUENCE, GUID, COMPONENT, TIMESTAMP, PERFORMANCE, SYSTEMINFO = 1, 2, 4, 8, 16, 32
TIME, COUNTER, THREAD_ID, PROCESS_ID = 0x01DC1234_5678ABCD, 0x0000000A_BCDEF012, 0x1A4, 0x2C8
THREAD, KERNEL_TICKS, USER_TICKS = OBJECTS + 0x8000, 0x1111, 0x2222
IOCTL_EXTRACE_MESSAGE, IOCTL_EXTRACE_EVENT = 0x002220C3, 0x002220CB
USE_TIME, TRACED_GUID, LOG_NODE, GUID_POINTER, FIELDS = 0x200, 0x20000, 0x40000, 0x80000, 0x100000

checks = failures = 0


def check(condition, what):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        print("FAIL", what)


class Machine:
    """One kernel image, the driver beside it, one session."""

    def __init__(self, kernel_path, obj, patch=None):
        self.pe = pefile.PE(kernel_path, fast_load=True)
        self.pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                                                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        image = bytearray(self.pe.get_memory_mapped_image())
        image += b"\0" * (-len(image) % 0x1000)
        self.exports = {entry.name.decode(): self.base + entry.address
                        for entry in self.pe.DIRECTORY_ENTRY_EXPORT.symbols if entry.name}
        if patch:
            address, value = patch
            image[address - self.base] = value
        self.image_size = len(image)
        uc = self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        uc.mem_map(self.base, len(image))
        uc.mem_write(self.base, bytes(image))
        for low, size in ((coff.TEXT_BASE, 0x40000), (RETURN_ADDRESS, 0x1000), (STACK_LOW, STACK_HIGH - STACK_LOW),
                          (OBJECTS, 0x10000), (PCR, 0x1000), (USER_MEMORY, 0x4000), (0, 0x1000)):
            uc.mem_map(low, size)
        self.names = obj.place(uc)
        self.externals = {}
        self._bind_imports(obj)
        self._bind_kernel_imports()
        uc.mem_write(PCR + 0x51, b"\0")                         # the processor's number
        self.write(0x124, THREAD)                               # fs:[124h], the current thread (fs begins at 0 here)
        self.write(THREAD + 0x138, KERNEL_TICKS)
        self.write(THREAD + 0x13C, USER_TICKS)
        self._make_session()
        self.switched = 0
        self.spare_buffer = 0
        self.released_semaphore = 0
        self.faulted = False
        uc.hook_add(unicorn.UC_HOOK_CODE, self._stand_in, begin=STAND_IN_BASE, end=KERNEL_IMPORT_BASE + 0x1FFF)
        # The writer's semaphore: counted, not carried out (the dispatcher is not here).
        for name in ("KeReleaseSemaphore", "KeReadStateSemaphore"):
            uc.hook_add(unicorn.UC_HOOK_CODE, self._semaphore, name, begin=self.exports[name], end=self.exports[name])
        # The kernel's own clock and thread, the driver's stand-ins for its routines.
        for name in ("KeQuerySystemTime", "PsGetCurrentThreadId"):
            uc.hook_add(unicorn.UC_HOOK_CODE, self._own_routine, name, begin=self.exports[name], end=self.exports[name])

    # --- the driver's surroundings -----------------------------------------
    def _bind_imports(self, obj):
        """Every undefined symbol of the object: an import's slot points at the
        kernel's own routine where one is wanted, else at a stand-in."""
        slot = 0
        for symbol in obj.symbol_list:
            if not symbol or symbol[2] != 0:
                continue
            name = symbol[0]
            if name in self.externals:
                continue
            self.externals[name] = slot
            slot += 1
        # place() gave the undefined symbols consecutive cells of 16 bytes, in
        # the order the relocations met them: find each one's cell again.
        cells = {}
        for section in obj.sections:
            for _, symbol_index, _ in section["relocations"]:
                symbol = obj.symbol_list[symbol_index]
                if symbol[2] == 0 and symbol[0] not in cells:
                    cells[symbol[0]] = coff.EXTERNAL_BASE + 16 * len(cells)
        self.stand_ins = {}
        for index, (name, cell) in enumerate(cells.items()):
            code = STAND_IN_BASE + 16 * index
            plain = name.replace("__imp_", "", 1)
            self.stand_ins[code] = plain
            target = code
            if plain == "_IoWMIWriteEvent@4":
                target = self.exports["IoWMIWriteEvent"]
            if plain == "_KeNumberProcessors":
                target = self.exports["KeNumberProcessors"]
                self.uc.mem_write(target, b"\x01")
            if plain == "_MmUserProbeAddress":
                target = self.exports["MmUserProbeAddress"]
                self.uc.mem_write(target, struct.pack("<I", 0x7FFF0000))
            if name.startswith("__imp_"):
                self.uc.mem_write(cell, struct.pack("<I", target))
            else:                                               # a routine of the driver's other parts
                self.uc.mem_write(cell, b"\xE9" + struct.pack("<i", target - cell - 5))
        self.uc.mem_write(STAND_IN_BASE, b"\xF4" * 0x1000)

    def _bind_kernel_imports(self):
        number = 0
        for library in self.pe.DIRECTORY_ENTRY_IMPORT:
            for entry in library.imports:
                code = KERNEL_IMPORT_BASE + 16 * number
                number += 1
                self.stand_ins[code] = "HAL:" + (entry.name or b"?").decode()
                self.uc.mem_write(entry.address, struct.pack("<I", code))
        self.uc.mem_write(KERNEL_IMPORT_BASE, b"\xF4" * 0x2000)

    def _semaphore(self, uc, address, size, name):
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        self.released_semaphore += name == "KeReleaseSemaphore"
        uc.reg_write(X86.UC_X86_REG_EAX, 0)
        uc.reg_write(X86.UC_X86_REG_ESP, esp + 4 + (16 if name == "KeReleaseSemaphore" else 4))
        uc.reg_write(X86.UC_X86_REG_EIP, self.read(esp))

    def _own_routine(self, uc, address, size, name):
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        popped = 0
        if name == "KeQuerySystemTime":
            uc.mem_write(self.read(esp + 4), struct.pack("<Q", TIME))
            popped = 4
        else:
            uc.reg_write(X86.UC_X86_REG_EAX, THREAD_ID)
        uc.reg_write(X86.UC_X86_REG_ESP, esp + 4 + popped)
        uc.reg_write(X86.UC_X86_REG_EIP, self.read(esp))

    def _make_session(self):
        uc = self.uc
        self.write(DEVICE + 0x28, EXTENSION)
        self.write(EXTENSION + 0x50 + 4 * LOGGER_ID, SESSION)
        self.write(SESSION + 0x40, LOGGER_ID)
        self.write(SESSION + 0x50, SESSION + 0x50)              # the flush list, empty
        self.write(SESSION + 0x54, SESSION + 0x50)
        self.write(SESSION + 0x5C, PROCESSOR_BUFFERS)
        self.write(SESSION + 0x74, 1)                           # it collects
        self.write(SESSION + 0xB0, BUFFER_BYTES)
        self.write(SESSION + 0xB4, 2)                           # the most buffers it may have
        self.write(SESSION + 0xB8, 2)                           # and has
        self.write(SESSION + 0x44, 1)                           # one of them free
        self.write(PROCESSOR_BUFFERS, BUFFERS)
        self.new_buffer(BUFFERS)
        uc.mem_write(USER_MEMORY, bytes(range(256)) * 0x40)

    def new_buffer(self, address):
        self.uc.mem_write(address, b"\xCC" * BUFFER_BYTES)
        self.uc.mem_write(address, b"\0" * 0x48)
        self.write(address + 8, 0x48)                           # CurrentOffset
        self.uc.mem_write(address + 0x29, b"\x08")              # the alignment
        self.write(address + 0x2C, 1)                           # in use

    # --- memory ------------------------------------------------------------
    def read(self, address):
        return struct.unpack("<I", self.uc.mem_read(address, 4))[0]

    def write(self, address, value):
        self.uc.mem_write(address, struct.pack("<I", value & 0xFFFFFFFF))

    # --- running -----------------------------------------------------------
    def _stand_in(self, uc, address, size, user):
        name = self.stand_ins[address & ~0xF]
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        arguments = struct.unpack("<8I", uc.mem_read(esp + 4, 32))
        result, popped = 0, 0
        if "@" in name.lstrip("@"):
            popped = int(name.rsplit("@", 1)[1])
            if name.startswith("@"):
                popped = max(0, popped - 8)                     # fastcall: two arguments in registers
        if name == "_ExnTakeSystemModules":
            result = self._module_list()
        elif name == "_KeQuerySystemTime@4":
            uc.mem_write(arguments[0], struct.pack("<Q", TIME))
        elif name == "_KeQueryPerformanceCounter@4":
            result = COUNTER & 0xFFFFFFFF
            uc.reg_write(X86.UC_X86_REG_EDX, COUNTER >> 32)
        elif name == "_PsGetCurrentThreadId@0":
            result = THREAD_ID
        elif name == "_PsGetCurrentProcessId@0":
            result = PROCESS_ID
        elif name == "HAL:KeGetCurrentIrql":
            result = 0
        elif name == "HAL:KeQueryPerformanceCounter":
            result, popped = COUNTER & 0xFFFFFFFF, 4
            uc.reg_write(X86.UC_X86_REG_EDX, COUNTER >> 32)
        elif name == "_KeGetCurrentThread@0":
            result = THREAD
        elif name == "_ExGetPreviousMode@0":
            result = 1
        elif name == "_ExRaiseAccessViolation@0":
            self.faulted = True
            uc.emu_stop()
            return
        elif name == "_memcpy":
            uc.mem_write(arguments[0], bytes(uc.mem_read(arguments[1], arguments[2])))
            result = arguments[0]
        elif name == "_memset":
            uc.mem_write(arguments[0], bytes([arguments[1] & 0xFF]) * arguments[2])
            result = arguments[0]
        elif name not in ("_ExFreePool@4", "_ZwClose@4"):
            self.unexpected = name
        uc.reg_write(X86.UC_X86_REG_EAX, result)
        uc.reg_write(X86.UC_X86_REG_ESP, esp + 4 + popped)
        uc.reg_write(X86.UC_X86_REG_EIP, self.read(esp))

    def _module_list(self):
        """EXN_SYSTEM_MODULES with the kernel as its one entry."""
        module = struct.pack("<IIIIIHHHH", 0, 0, self.base, self.image_size, 0, 0, 0, 1, 0) + b"ntoskrnl.exe".ljust(256, b"\0")
        self.uc.mem_write(MODULE_LIST, struct.pack("<I", 1) + module)
        return MODULE_LIST

    def call(self, routine, *arguments, limit=200000):
        """A routine by address or by the driver's symbol, its arguments
        pushed; returns EAX."""
        uc = self.uc
        address = self.names[routine] if isinstance(routine, str) else routine
        esp = STACK_HIGH - 0x1000 - 4 * (len(arguments) + 1)
        uc.mem_write(esp, struct.pack("<%dI" % (len(arguments) + 1), RETURN_ADDRESS,
                                      *[value & 0xFFFFFFFF for value in arguments]))
        uc.reg_write(X86.UC_X86_REG_ESP, esp)
        uc.reg_write(X86.UC_X86_REG_EBP, STACK_HIGH - 0x100)
        self.faulted = False
        self.unexpected = None
        uc.emu_start(address, RETURN_ADDRESS, count=limit)
        if self.unexpected:
            raise RuntimeError("the code called %s" % self.unexpected)
        return uc.reg_read(X86.UC_X86_REG_EAX)

    def learn(self):
        self.call("_ExnLearnTraceLogger")
        self.found = [self.read(self.names["_g_trace"] + 4 * index) for index in range(4)]
        if self.found[2]:
            self.write(self.found[0], DEVICE)
            self.uc.hook_add(unicorn.UC_HOOK_CODE, self._switch, begin=self.found[3], end=self.found[3])
        return self.found[2] != 0

    def _switch(self, uc, address, size, user):
        """WmipSwitchBuffer(logger, &buffer or buffer, processor): another
        buffer for the processor, if there is one."""
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        self.switched += 1
        buffer = self.spare_buffer
        self.spare_buffer = 0
        if buffer:
            self.new_buffer(buffer)
            self.write(PROCESSOR_BUFFERS, buffer)
        uc.reg_write(X86.UC_X86_REG_EAX, buffer)
        uc.reg_write(X86.UC_X86_REG_ESP, esp + 4 + 12)
        uc.reg_write(X86.UC_X86_REG_EIP, self.read(esp))

    def message(self, handle, flags, name, number, *arguments):
        """ExnWmiTraceMessage(handle, flags, name, number, (address, length)..., NULL)."""
        pushed = [handle & 0xFFFFFFFF, handle >> 32, flags, name, number]
        for address, length in arguments:
            pushed += [address, length]
        return self.call("_ExnWmiTraceMessage", *pushed, 0, 0)


GUID_AT, COMPONENT_AT, TEXT_AT = USER_MEMORY + 0x100, USER_MEMORY + 0x140, USER_MEMORY + 0x200


def expected_message(flags, number, arguments, sequence=0):
    body = b""
    if flags & SEQUENCE:
        body += struct.pack("<I", sequence)
    if flags & COMPONENT:
        body += bytes(range(0x40, 0x44))
    elif flags & GUID:
        body += bytes(range(0x00, 0x10))
    if flags & TIMESTAMP:
        body += struct.pack("<Q", COUNTER if flags & PERFORMANCE else TIME)
    if flags & SYSTEMINFO:
        body += struct.pack("<II", THREAD_ID, PROCESS_ID)
    body += b"".join(arguments)
    # Windows XP's sum counts two parts it does not write.
    if flags & GUID and flags & COMPONENT:
        body += b"\0" * 16
    if flags & PERFORMANCE and not flags & TIMESTAMP:
        body += b"\0" * 8
    return struct.pack("<HHHH", len(body) + 8, 0x9000, number, flags & 0x3F) + body


def message_checks(kernel, obj, label):
    machine = Machine(kernel, obj)
    check(machine.learn(), label + ": the logger was not found")
    if not machine.found[2]:
        return
    inside = [machine.base <= value < machine.base + machine.image_size for value in machine.found]
    check(all(inside), label + ": something found outside the image: %s" % [hex(v) for v in machine.found])
    references = machine.found[1] + 4 * LOGGER_ID

    offset = 0x48
    texts = [bytes(machine.uc.mem_read(TEXT_AT, 5)), bytes(machine.uc.mem_read(TEXT_AT + 7, 13))]
    for flags in range(64):
        if offset > BUFFER_BYTES - 0x100:                       # room for all of them: a new buffer
            machine.new_buffer(BUFFERS)
            offset = 0x48
        name = COMPONENT_AT if flags & COMPONENT else GUID_AT
        arguments = [(TEXT_AT, 5), (TEXT_AT + 7, 13)] if flags % 3 else [(TEXT_AT, 5)]
        expected = expected_message(flags, 300 + flags, texts[:len(arguments)])
        status = machine.message(HANDLE, flags, name, 300 + flags, *arguments)
        written = bytes(machine.uc.mem_read(BUFFERS + offset, len(expected)))
        check(status == STATUS_SUCCESS and written == expected, "%s: flags %02x: status %08x, %s" %
              (label, flags, status, written.hex()))
        offset += (len(expected) + 7) & ~7
        check(machine.read(BUFFERS + 8) == offset, "%s: flags %02x: the next event at %x, not %x" %
              (label, flags, machine.read(BUFFERS + 8), offset))
    check(machine.read(BUFFERS) == 0, label + ": the buffer's reference count is %d" % machine.read(BUFFERS))
    check(machine.read(references) == 0, label + ": the logger's reference count is %d" % machine.read(references))

    # numbered messages: over all sessions, or for each one
    for mode, name in ((0x4000, "global"), (0x8000, "local")):
        machine.write(SESSION + 0x88, mode)
        for expected_number in (1, 2):
            machine.message(HANDLE, SEQUENCE, 0, 1)
            found = machine.read(BUFFERS + offset + 8)
            check(found == expected_number, "%s: %s sequence %d, not %d" % (label, name, found, expected_number))
            offset += 16
    machine.write(SESSION + 0x88, 0)

    # refused
    for handle, what in ((0, "id 0"), (0xFFFF, "the kernel logger's handle"), (32, "id 32"), (3, "a session that does not run")):
        check(machine.message(handle, 0, 0, 1) == STATUS_INVALID_HANDLE, "%s: %s was not refused" % (label, what))
    machine.write(EXTENSION + 0x50 + 12, EXTENSION)             # id 3 is being set up
    check(machine.message(3, 0, 0, 1) == STATUS_INVALID_HANDLE, label + ": a session being set up was not refused")
    machine.write(SESSION + 0x74, 0)
    check(machine.message(HANDLE, 0, 0, 1) == STATUS_INVALID_HANDLE, label + ": a stopped session was not refused")
    machine.write(SESSION + 0x74, 1)
    check(machine.read(machine.found[1] + 12) == 0 and machine.read(references) == 0, label + ": a refusal keeps a reference")

    lost = machine.read(SESSION + 0xC0)
    check(machine.message(HANDLE, 0, 0, 1, (TEXT_AT, BUFFER_BYTES - 0x48)) == STATUS_BUFFER_OVERFLOW,
          label + ": a message larger than the buffer was not refused")
    check(machine.message(HANDLE, 0, 0, 1, (TEXT_AT, 0x2001)) == STATUS_BUFFER_OVERFLOW,
          label + ": more than 8192 bytes were not refused")
    check(machine.read(SESSION + 0xC0) == lost + 2, label + ": the lost events are not counted")

    # a buffer that is full: another one, then none
    machine.write(BUFFERS + 8, BUFFER_BYTES - 0x20)
    machine.spare_buffer = BUFFERS + BUFFER_BYTES
    status = machine.message(HANDLE, GUID, GUID_AT, 9, (TEXT_AT, 40))
    written = bytes(machine.uc.mem_read(BUFFERS + BUFFER_BYTES + 0x48, 64))
    check(status == STATUS_SUCCESS and machine.switched == 1 and
          machine.released_semaphore == 1 and written == expected_message(GUID, 9, [bytes(machine.uc.mem_read(TEXT_AT, 40))]),
          "%s: the message after a full buffer: %08x, %d switches" % (label, status, machine.switched))
    machine.write(BUFFERS + BUFFER_BYTES + 8, BUFFER_BYTES - 0x20)
    status = machine.message(HANDLE, GUID, GUID_AT, 9, (TEXT_AT, 40))
    check(status == STATUS_NO_MEMORY, "%s: no buffer left: %08x" % (label, status))
    check(machine.read(references) == 0, label + ": no buffer left keeps a reference")

    # the request and the system service
    machine = Machine(kernel, obj)
    machine.learn()
    message = struct.pack("<IHHIIQ16sI", 0x90000000, 77, 0, GUID, 0, HANDLE, bytes(range(16)), 6) + b"SIX666"
    at = USER_MEMORY + 0x1000
    machine.uc.mem_write(at, message + b"\0" * 8)
    send = lambda length: machine.call("_ExnTraceProgramEvent", IOCTL_EXTRACE_MESSAGE, at, length)
    check(send(len(message)) == STATUS_SUCCESS, label + ": the request was refused")
    check(bytes(machine.uc.mem_read(BUFFERS + 0x48, 30)) == expected_message(GUID, 77, [b"SIX666"]),
          label + ": the request's message is wrong")
    check(send(0x2F) == STATUS_UNSUCCESSFUL, label + ": a short request was not refused")
    check(send(len(message) - 1) == STATUS_INVALID_PARAMETER, label + ": a request with less data than it says was not refused")
    machine.call("_ExnTraceProgramEvent", IOCTL_EXTRACE_MESSAGE, 0x7FFEFFF0, len(message))
    check(machine.faulted, label + ": a request outside of a program's memory was taken")
    # the service takes the session from its first argument
    machine.new_buffer(BUFFERS)
    machine.uc.mem_write(at + 16, b"\xFF" * 8)
    status = machine.call("_ExnNtTraceEvent@16", HANDLE, 2, len(message), at)
    check(status == STATUS_SUCCESS and bytes(machine.uc.mem_read(BUFFERS + 0x48, 30)) == expected_message(GUID, 77, [b"SIX666"]),
          "%s: NtTraceEvent's message: %08x" % (label, status))
    check(machine.call("_ExnNtTraceEvent@16", HANDLE, 4, len(message), at) == STATUS_INVALID_PARAMETER,
          label + ": NtTraceEvent took an event of no kind")
    check(machine.call("_ExnFlushUserTrace", at, 3) == STATUS_INVALID_PARAMETER, label + ": a flush of 3 bytes was not refused")
    machine.write(at, 5)
    status = machine.call("_ExnFlushUserTrace", at, 4)
    check(status == STATUS_WMI_INSTANCE_NOT_FOUND, "%s: a flush of no session: %08x" % (label, status))


def node(size, flags, handle=HANDLE, time=0x0102030405060708, guid=bytes(range(0x30, 0x40)), data=b""):
    """A WNODE_HEADER for a trace session, its data behind it."""
    return struct.pack("<IIQQ16sII", size, 0x00070302, handle, time, guid, 0x99, flags) + data


def event_checks(kernel, obj, label):
    """The kernel's own routine and the driver's, given the same event."""
    machine = Machine(kernel, obj)
    if not machine.learn():
        return
    node_at, guid_at, data_at = USER_MEMORY + 0x2000, USER_MEMORY + 0x300, USER_MEMORY + 0x400
    references = machine.found[1] + 4 * LOGGER_ID

    def written_by(routine, content, uses_counter):
        machine.new_buffer(BUFFERS)
        machine.write(BUFFERS + 0x0C, uses_counter)
        machine.write(SESSION + 0xC0, 0)
        machine.uc.mem_write(node_at, content)
        status = machine.call(routine, node_at)
        end = machine.read(BUFFERS + 8)
        after = bytes(machine.uc.mem_read(node_at, 0x30))
        return (status, bytes(machine.uc.mem_read(BUFFERS + 0x48, end - 0x48)), machine.read(SESSION + 0xC0), after,
                machine.read(BUFFERS), machine.read(references))

    def field(address, length):
        return struct.pack("<QII", address, length, 0)

    def compare(what, content, fields=None, uses_counter=0):
        windows = written_by(machine.exports["IoWMIWriteEvent"], content, uses_counter)
        own = written_by("_ExnTraceDriverEvent", content, uses_counter)
        event = bytearray(own[1])
        if len(event) >= 0x30:
            check(event[8:16] == struct.pack("<II", THREAD_ID, PROCESS_ID), "%s: %s: thread and process %s" %
                  (label, what, event[8:16].hex()))
            event[12:16] = b"\0" * 4                            # Windows 2000: the thread alone
            if struct.unpack_from("<I", content, 0x2C)[0] & USE_TIME:   # new in Windows XP: the event's own time
                check(event[16:24] == content[16:24], "%s: %s: not its own time: %s" % (label, what, event[16:24].hex()))
                event[16:24] = windows[1][16:24]
        compared = len(event) if fields is None else 0x30 + sum(length for address, length in fields if address)
        same = windows[0] == own[0] and windows[1][:compared] == bytes(event[:compared]) and len(windows[1]) == len(event)
        check(same, "%s: %s: status %08x and %08x\n  %s\n  %s" %
              (label, what, windows[0], own[0], windows[1][:96].hex(), bytes(event[:96]).hex()))
        check(windows[2:] == own[2:], "%s: %s: events lost %d and %d, node, references" % (label, what, windows[2], own[2]))
        return own[0]

    for size in (0x30, 0x31, 0x34, 0x47, 0x48, 0x100, 0x3F0):
        data = bytes((index * 7) & 0xFF for index in range(size - 0x30))
        for flags in (0, USE_TIME, GUID_POINTER, GUID_POINTER | USE_TIME):
            guid = struct.pack("<Q", guid_at).ljust(16, b"\x5A") if flags & GUID_POINTER else bytes(range(0x30, 0x40))
            for uses_counter in (0, 1):
                check(compare("size %x, flags %x, clock %d" % (size, flags, uses_counter),
                              node(size, TRACED_GUID | flags, guid=guid, data=data), uses_counter=uses_counter) == STATUS_SUCCESS,
                      label + ": an event was refused")
    # fields: none, one, the most, with ones that name nothing
    for fields in ([], [(data_at, 5)], [(data_at, 5), (data_at + 9, 40)], [(data_at + index, index + 1) for index in range(16)],
                   [(0, 5), (data_at, 7)], [(data_at, 0), (data_at + 1, 9)], [(data_at, 0xE00)]):
        content = node(0x30 + 16 * len(fields), TRACED_GUID | FIELDS, data=b"".join(field(*one) for one in fields))
        check(compare("%d fields" % len(fields), content, fields) == STATUS_SUCCESS, label + ": fields were refused")
    # refused, by both in the same way
    for what, content in (
            ("a short node", node(0x2F, TRACED_GUID)), ("a node of 64 KB", node(0x10000, TRACED_GUID)),
            ("a node larger than a buffer", node(BUFFER_BYTES, TRACED_GUID)),
            ("a session that does not run", node(0x30, TRACED_GUID, handle=3)), ("id 0", node(0x30, TRACED_GUID, handle=0)),
            ("the kernel logger's handle", node(0x30, TRACED_GUID, handle=0xFFFF)), ("id 32", node(0x30, TRACED_GUID, handle=32)),
            ("17 fields", node(0x30 + 17 * 16, TRACED_GUID | FIELDS, data=field(data_at, 1) * 17)),
            ("fields larger than a buffer", node(0x50, TRACED_GUID | FIELDS, data=field(data_at, 0x800) * 2)),
            ("a field of 4 GB", node(0x40, TRACED_GUID | FIELDS, data=field(data_at, 0xFFFFFFFF)))):
        check(compare(what, content) & 0x80000000, label + ": " + what + " was not refused")
    check(machine.read(references) == 0, label + ": a reference is left")

    # an instance's event, eight bytes longer in its header, from a program
    def send(first_word, content, address=node_at):
        machine.new_buffer(BUFFERS)
        machine.uc.mem_write(node_at, struct.pack("<I", first_word) + content[4:])
        return machine.call("_ExnTraceProgramEvent", IOCTL_EXTRACE_EVENT, address, 0x30)
    instance = node(0x38 + 16, TRACED_GUID | FIELDS, data=b"PARENTID" + field(data_at, 11))
    status = send(0xC00B0000 | (0x38 + 16), instance)
    written = bytes(machine.uc.mem_read(BUFFERS + 0x48, 0x38 + 11))
    expected = (struct.pack("<IIIIQ", 0xC00B0000 | (0x38 + 11), 0x00070302, THREAD_ID, PROCESS_ID, TIME) + bytes(range(0x30, 0x40)) +
                struct.pack("<II", KERNEL_TICKS, USER_TICKS) + b"PARENTID" + bytes(machine.uc.mem_read(data_at, 11)))
    check(status == STATUS_SUCCESS and written == expected, "%s: an instance's event: %08x %s" % (label, status, written.hex()))
    check(send(0x30, node(0x30, LOG_NODE)) == STATUS_SUCCESS and
          bytes(machine.uc.mem_read(BUFFERS + 0x48, 0x30)) == node(0x30, LOG_NODE), label + ": a node logged as it is")
    check(send(0x30, node(0x30, 0)) == STATUS_UNSUCCESSFUL, label + ": an event without a kind was not refused")
    check(machine.call("_ExnTraceProgramEvent", IOCTL_EXTRACE_EVENT, 0, 0x30) == 2, label + ": no event at all")
    for what, content in (("a GUID outside of a program's memory", node(0x30, TRACED_GUID | GUID_POINTER, guid=struct.pack("<QQ", 0x7FFEFFF8, 0))),
                          ("a field outside of it", node(0x40, TRACED_GUID | FIELDS, data=field(0x7FFEFFFF, 2)))):
        send(0xC00A0000 | content[0], content)
        check(machine.faulted, label + ": " + what + " was read")
    send(0, node(0x30, TRACED_GUID), address=0x7FFEFFE0)
    check(machine.faulted, label + ": an event outside of a program's memory was read")


def care_checks(kernel, obj, label):
    """Every instruction the search relies on, changed in the kernel in turn."""
    machine = Machine(kernel, obj)
    if not machine.learn():
        return
    write_event = machine.exports["IoWMIWriteEvent"]
    reserve = machine.found[2]
    code = bytes(machine.uc.mem_read(reserve, 0x1C0))
    beginning = bytes(machine.uc.mem_read(write_event, 0x80))
    places = [write_event + beginning.find(b"\xA1"), write_event + beginning.find(b"\x8B\x48\x28"),
              write_event + beginning.find(b"\x83\x7C\x91\x50\x00"), write_event + beginning.find(b"\x8B\xD7\xE8")]
    for pattern in (bytes([0x83, 0xF9, 0x20]), bytes([0x8B, 0x7C, 0x88, 0x50]), bytes([0x83, 0x7F, 0x74, 0x00]),
                    bytes([0x8B, 0x4F, 0x5C]), bytes([0x3B, 0x87, 0xB0, 0, 0, 0]), bytes([0xC7, 0x46, 0x2C, 2, 0, 0, 0]),
                    bytes([0x8D, 0x77, 0x14]), bytes([0x88, 0x5A, 0x28]), bytes([0xFF, 0x87, 0xC0, 0, 0, 0])):
        found = code.find(pattern)
        check(found >= 0 and code.find(pattern, found + 1) < 0, "%s: %s stands %s in the reservation" %
              (label, pattern.hex(), "not" if found < 0 else "more than once"))
        if found >= 0:
            places.append(reserve + found)
    for place in places:
        original = machine.uc.mem_read(place, 1)[0]
        changed = Machine(kernel, obj, patch=(place, original ^ 0x55))
        try:
            learned = changed.learn()
        except (unicorn.UcError, RuntimeError):
            learned = True
        check(not learned, "%s: the logger was found with %08x changed" % (label, place))
        if not learned:
            check(changed.message(HANDLE, 0, 0, 1) == STATUS_INVALID_HANDLE, label + ": a message without a logger")


def main():
    kernels = sys.argv[1:] or sorted(glob.glob(os.path.join(os.environ.get("EXW_W2K_KERNELS", "/tmp/claude-0/ioctl/kern"), "*.exe")))
    if not kernels:
        print("no Windows 2000 kernel to test with (EXW_W2K_KERNELS)")
        return 2
    obj = coff.Object(COMBINED_SOURCE)
    for kernel in kernels:
        label = os.path.basename(kernel)
        message_checks(kernel, obj, label)
        event_checks(kernel, obj, label)
        care_checks(kernel, obj, label)
    print("exntos_trace_hosttest: %d checks with %d kernels, %d failures" % (checks, len(kernels), failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
