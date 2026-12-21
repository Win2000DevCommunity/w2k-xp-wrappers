#!/usr/bin/env python3
"""
sysdll_routines_hosttest.py -- hold the machine-code routines ExWrapper places
inside augmented system DLLs (tools/sysdll_routines.py) to their listings and
their contracts.

For every routine of the catalogue:

  * the listing is the source: its assembly column, assembled with llvm-mc,
    gives exactly the routine's bytes (each call field aside, which the
    placement resolves);
  * it starts with the entry header (a jmp rel32 to the body, INT3s to 16
    bytes) and every call field follows a call opcode;
  * run in the Unicorn CPU emulator, placed at an address with its call
    resolved to a stand-in for the DLL's own function there -- a Windows 2000
    system-service stub whose int 2Eh an emulated kernel answers, recording
    its arguments and returning a chosen status:
      - the token-opening routines (NtOpenProcessTokenEx, NtOpenThreadTokenEx):
        every HandleAttributes value Windows XP's kernel accepts (0 and
        OBJ_KERNEL_HANDLE) reaches the old service with the other arguments in
        their order, and its status comes back unchanged; every other
        attribute bit (OBJ_INHERIT included) returns STATUS_INVALID_PARAMETER
        without calling it;
      - the wait routine (NtWaitForMultipleObjects): every call reaches
        ntdll's own service with all five arguments in their order; for a
        WaitAll wait STATUS_WAIT_0..63 come back as STATUS_WAIT_0 and
        STATUS_ABANDONED_WAIT_0..63 as STATUS_ABANDONED_WAIT_0 (Windows XP's
        answers), every other status -- and every status of a WaitAny wait or
        of any other wait type -- unchanged; it enters the kernel exactly as
        ntdll's stub does (EAX the stub's own service number, EDX at the
        caller's arguments) with nothing of its own below the caller's return
        address, so a late write into that dead stack while the thread waits
        (the I/O status block of an asynchronous request whose frame has
        returned, seen with Windows 2000's lmhsvc.dll) cannot touch it --
        checked by making that write in every wait, and shown to matter by a
        control: the earlier shape of the routine, which called the stub,
        does not survive it;
      - the system information routine (NtQuerySystemInformation): every
        class but 5, 55, 57, 60 and 64 reaches ntdll's own service with all
        four arguments and its status comes back; classes 5, 55, 57, 60 and
        64 open \\Device\\ExNtos exactly as the driver expects it
        (SYNCHRONIZE, synchronous I/O, the name in the routine's bytes, every
        structure aligned as Windows 2000's probes require), send the
        caller's four arguments as the request, close the handle and return
        the request's status -- whatever the buffer and ReturnLength --,
        except the driver's "not served here" (STATUS_INVALID_INFO_CLASS),
        after which ntdll's own service answers with the caller's four
        arguments; when the device cannot be opened, ntdll's own service
        answers all five;
      - the loader routine (LdrInitializeThunk), called the way
        KiUserApcDispatcher calls it (its return address, three arguments,
        the thread's CONTEXT 16 bytes up, EDI pointing at it): ntdll's own
        LdrInitializeThunk is reached once with that very layout -- the
        arguments in place, the CONTEXT 16 bytes above its return address --
        and control comes back to the dispatcher with ESP at the CONTEXT and
        EDI unchanged; on a process's first thread (PEB->Ldr NULL on entry)
        of a Windows GUI or console image, and only then, kernel32.dll is
        loaded (LdrLoadDll: default path, no characteristics, a
        UNICODE_STRING of 24 bytes, WCHAR-aligned, holding "kernel32.dll");
        native images, other subsystems, images without NT headers and later
        threads load nothing; a failed load ends the process as Windows XP's
        loader does (the hard error STATUS_APP_INIT_FAILURE with the status,
        then NtTerminateProcess of the current process with it);
      - it pops exactly its arguments (stdcall) and leaves EBX, ESI, EDI, EBP
        as they were (the loader routine: EDI, the one register the
        dispatcher reads afterwards);
  * FastSystemCall (Windows XP's fast system call entries) is Windows XP's
    24-byte block byte for byte (as read from Windows XP SP3's ntdll,
    5.1.2600.5512, at 7C90E4F0), its exports at XP's offsets; called the way
    Windows XP's own system-service stub calls it -- mov eax, number;
    mov edx, <SharedUserData->SystemCall>; call [edx]; ret N -- through
    KiFastSystemCall the SYSENTER sees EAX the service number and EDX the
    stack with the return into the stub on top, the caller's return above and
    the arguments past both, and returning to KiFastSystemCallRet (the
    instruction after SYSENTER, ESP = EDX) brings the caller back with its
    arguments popped and the kernel's status; through KiIntSystemCall the
    int 2Eh sees EDX at the arguments, and the same comes back; the block
    works the same copied elsewhere (it holds no address);
  * intercepted the way Chromium's sandbox intercepts a function that is not a
    system-service stub (sandbox/win/src/service_resolver_32.cc, relaxed
    interceptions): the 16 bytes at the entry copied into a thunk with the
    leading jump relocated, a jump to an interceptor written over the entry's
    5 bytes, the interceptor calling the original through the thunk -- the
    results are the same as without the interception.

Requires: the "unicorn" Python package; llvm-mc and llvm-objcopy (the listing
check is skipped, and said so, without them).

Usage:  python3 test/host/sysdll_routines_hosttest.py     (exit status 0 = all pass)
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, check, report      # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "tools"))
import sysdll_routines                                 # noqa: E402
from sysdll_routines import Call, ServiceNumber        # noqa: E402

import unicorn                                         # noqa: E402
from unicorn import x86_const as X86                   # noqa: E402

# The emulated address space.
IMAGE_BASE = 0x10000000          # a pretend DLL: routines and the stand-in service
IMAGE_SIZE = 0x00010000
ROUTINE_RVA = 0x00008000         # where the routine is placed
SERVICE_RVA = 0x00001000         # the stand-in for the DLL's own NtOpen*Token
THUNK_ADDRESS = 0x20000000       # the interceptor's copy of the entry (as Chromium's)
INTERCEPTOR_ADDRESS = 0x20000100
STACK_BASE = 0x30000000
STACK_SIZE = 0x00010000
RETURN_SENTINEL = 0x40000000     # a call returns here; the emulation stops there

STATUS_INVALID_PARAMETER = sysdll_routines.STATUS_INVALID_PARAMETER
OBJ_KERNEL_HANDLE = sysdll_routines.OBJ_KERNEL_HANDLE

# The emulated kernel: the stand-in stubs enter it with int 2Eh, each loading
# its service's number (any numbers; distinct, so a routine that loaded the
# wrong one is seen).
SYSTEM_SERVICE_INTERRUPT = 0x2E
STAND_IN_SERVICE_NUMBERS = {"NtOpenProcessToken": 0x006F, "NtOpenThreadToken": 0x0070,
                            "NtWaitForMultipleObjects": 0x00E9}

# A late write into the dead stack below the caller's return address while
# the thread is in the kernel: what the I/O manager does when an asynchronous
# request completes whose I/O status block lay in a frame that has returned
# (Windows 2000's lmhsvc.dll: 0x18..0x1C bytes below its waiter's return
# address). The wait checks make it in every wait, over this many bytes.
DEAD_STACK_WRITE_BYTES = 0x80

# What each routine's old service takes: the argument count it pops (stdcall)
# and, for building the call, the routine's own argument list; "kind" names
# the contract it is held to (token_contract_checks / wait_contract_checks).
CONTRACTS = {
    "OpenProcessTokenEx": {"kind": "token", "service": "NtOpenProcessToken",
                           "arguments": ("ProcessHandle", "DesiredAccess", "HandleAttributes", "TokenHandle"),
                           "service_arguments": ("ProcessHandle", "DesiredAccess", "TokenHandle")},
    "OpenThreadTokenEx": {"kind": "token", "service": "NtOpenThreadToken",
                          "arguments": ("ThreadHandle", "DesiredAccess", "OpenAsSelf", "HandleAttributes",
                                        "TokenHandle"),
                          "service_arguments": ("ThreadHandle", "DesiredAccess", "OpenAsSelf", "TokenHandle")},
    "WaitForMultipleObjects": {"kind": "wait", "service": "NtWaitForMultipleObjects",
                               "arguments": ("Count", "Handles", "WaitType", "Alertable", "Timeout"),
                               "service_arguments": ("Count", "Handles", "WaitType", "Alertable", "Timeout")},
    "QuerySystemInformation": {"kind": "query", "service": "NtQuerySystemInformation",
                               "arguments": ("SystemInformationClass", "SystemInformation", "Length",
                                             "ReturnLength"),
                               "service_arguments": ("SystemInformationClass", "SystemInformation", "Length",
                                                     "ReturnLength"),
                               "class_argument": "SystemInformationClass",
                               "driver_classes": sysdll_routines.DRIVER_INFORMATION_CLASSES,
                               "other_classes": (0, 4, 6, 16, 56, 58, 63, 65, 5 + 0x100, 57 + 0x100, 64 + 0x100,
                                                 0xFFFFFFFF),
                               "ioctl": sysdll_routines.IOCTL_EXNTOS_QUERY_SYSTEM_INFORMATION,
                               "request_bytes": sysdll_routines.EXNTOS_QUERY_REQUEST_BYTES,
                               "sample": {"SystemInformation": 0x00340000, "Length": 0x00010000,
                                          "ReturnLength": 0x0012FF40}},
    "InitializeThunk": {"kind": "loader_thunk"},
    "FastSystemCall": {"kind": "fast_system_call"},
    "RemoteBreakin": {"kind": "remote_breakin"},
    "ConServerDllInitialization": {"kind": "console_server"},
    "QueryInformationProcess": {"kind": "query", "service": "NtQueryInformationProcess",
                                "arguments": ("ProcessHandle", "ProcessInformationClass", "ProcessInformation",
                                              "Length", "ReturnLength"),
                                "service_arguments": ("ProcessHandle", "ProcessInformationClass",
                                                      "ProcessInformation", "Length", "ReturnLength"),
                                "class_argument": "ProcessInformationClass",
                                "driver_classes": sysdll_routines.DRIVER_PROCESS_INFORMATION_CLASSES,
                                "other_classes": (0, 1, 7, 22, 26, 28, 29, 34, 27 + 0x100, 0xFFFFFFFF),
                                "ioctl": sysdll_routines.IOCTL_EXNTOS_QUERY_INFORMATION_PROCESS,
                                "request_bytes": sysdll_routines.EXNTOS_PROCESS_QUERY_REQUEST_BYTES,
                                "sample": {"ProcessHandle": 0xFFFFFFFF, "ProcessInformation": 0x00340000,
                                           "Length": 0x00000208, "ReturnLength": 0x0012FF40}},
}

# The wait routine's statuses: every satisfied-wait value (each index of both
# ranges' ends and middles), the values next to the ranges, the other wait
# results and a spread of errors.
WAIT_STATUSES = (0x00000000, 0x00000001, 0x00000002, 0x0000001F, 0x0000003E, 0x0000003F,   # STATUS_WAIT_n
                 0x00000040, 0x0000007F,                                                   # outside both ranges
                 0x00000080, 0x00000081, 0x0000009F, 0x000000BE, 0x000000BF,               # STATUS_ABANDONED_WAIT_n
                 0x000000C0,                                                               # STATUS_USER_APC
                 0x00000101, 0x00000102, 0x00000103,                # STATUS_ALERTED, STATUS_TIMEOUT, STATUS_PENDING
                 0x80000000, 0xC0000005, 0xC0000008, 0xC000000D,    # errors: access violation, invalid handle, ...
                 0xC00000F1, 0xC00000F2, 0xFFFFFFFF)                # ... STATUS_INVALID_PARAMETER_3 / _4, -1
# WaitType values: WaitAll (0), WaitAny (1) and invalid ones the kernel refuses
# (only 0, the whole DWORD, is a WaitAll wait -- as the kernel reads it).
WAIT_TYPES = (sysdll_routines.WAIT_TYPE_WAIT_ALL, 1, 2, 0x00000100, 0xFFFFFF00, 0xFFFFFFFF)

# Attribute values Windows XP's kernel accepts, and a spread it refuses.
ACCEPTED_ATTRIBUTES = (0, OBJ_KERNEL_HANDLE)
REFUSED_ATTRIBUTES = (0x00000002,                     # OBJ_INHERIT
                      0x00000010, 0x00000020,          # OBJ_PERMANENT, OBJ_EXCLUSIVE
                      0x00000040,                      # OBJ_CASE_INSENSITIVE
                      0x00000080, 0x00000100,          # OBJ_OPENIF, OBJ_OPENLINK
                      0x00000400, 0x00000800,          # OBJ_FORCE_ACCESS_CHECK, beyond
                      OBJ_KERNEL_HANDLE | 0x00000002,
                      0x80000000, 0xFFFFFFFF, 0xFFFFFDFF)

# Callee-saved registers the routine must leave alone, with marker values.
PRESERVED = {X86.UC_X86_REG_EBX: 0x0B0B0B0B, X86.UC_X86_REG_ESI: 0x05050505,
             X86.UC_X86_REG_EDI: 0x0D0D0D0D, X86.UC_X86_REG_EBP: 0x0E0E0E0E}


# ---------------------------------------------------------------------------
# The listing assembles to the bytes
# ---------------------------------------------------------------------------
def assemble_listing(routine, work):
    """The bytes llvm-mc assembles from the listing's assembly column, or None
    without llvm-mc. Each called export is defined as a label after the
    routine, so the object has no relocation; the call fields are compared
    masked."""
    lines = [".intel_syntax noprefix", ".code32", ".text"]
    for label, _, assembly, _ in routine.listing:
        if label:
            lines.append("%s:" % label)
        lines.append("    " + assembly)
    for export in sorted({export for _, export in routine.calls}):
        lines.append("%s:" % export)
    source = os.path.join(work, routine.name + ".s")
    obj = os.path.join(work, routine.name + ".o")
    binary = os.path.join(work, routine.name + ".bin")
    with open(source, "w") as handle:
        handle.write("\n".join(lines) + "\n")
    subprocess.run(["llvm-mc", "-triple=i686", "-x86-asm-syntax=intel", "-filetype=obj", source, "-o", obj],
                   check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", "--only-section=.text", obj, binary], check=True)
    return open(binary, "rb").read()


def masked(code, fields):
    """The code with each 4-byte field (call rel32s, service numbers) zeroed."""
    data = bytearray(code)
    for offset, _ in fields:
        data[offset:offset + 4] = b"\0\0\0\0"
    return bytes(data)


def listing_checks(routine, work):
    if not (shutil.which("llvm-mc") and shutil.which("llvm-objcopy")):
        print("(no llvm-mc / llvm-objcopy -- the listing of %s is not assembled)" % routine.name)
        return
    assembled = assemble_listing(routine, work)
    check(len(assembled) == len(routine.code)
          and masked(assembled, routine.calls + routine.services) == routine.code,
          "%s: the listing assembles to the routine's bytes" % routine.name,
          "%s vs %s" % (assembled.hex(), routine.code.hex()))
    # each call of the assembled listing reaches its label after the routine
    for offset, _ in routine.calls:
        displacement = struct.unpack_from("<i", assembled, offset)[0]
        check(offset + 4 + displacement == len(routine.code),
              "%s: the call at %d targets the called function" % (routine.name, offset))


def shape_checks(routine):
    if routine.entry_header:
        header = routine.code[:sysdll_routines.ENTRY_HEADER_BYTES]
        body = 5 + struct.unpack_from("<i", header, 1)[0]
        check(header[0] == 0xE9 and body == sysdll_routines.ENTRY_HEADER_BYTES
              and header[5:] == b"\xCC" * (sysdll_routines.ENTRY_HEADER_BYTES - 5),
              "%s: the entry header is a jmp rel32 to the body after 11 INT3s" % routine.name)
    else:
        check(routine.code[0] != 0xE9 and not routine.calls and not routine.services,
              "%s: header-less -- an interface's exact bytes, no jmp first, no fields" % routine.name)
    check(all(routine.code[offset - 1] == sysdll_routines.CALL_REL32_OPCODE
              and routine.code[offset:offset + 4] == b"\0\0\0\0" for offset, _ in routine.calls),
          "%s: every call field follows a call opcode and is zero in the template" % routine.name)
    check(all(routine.code[offset - 1] == sysdll_routines.MOV_EAX_IMM32_OPCODE
              and routine.code[offset:offset + 4] == b"\0\0\0\0" for offset, _ in routine.services),
          "%s: every service-number field is the imm32 of a mov eax and zero in the template" % routine.name)
    fields = sorted(routine.calls + routine.services)
    check(all(later[0] >= earlier[0] + 4 for earlier, later in zip(fields, fields[1:])),
          "%s: no two fields overlap" % routine.name)
    check(routine.recipe_line().split()[2] == routine.code.hex().upper(),
          "%s: the recipe line carries the template" % routine.name)
    for export in routine.exports:
        check(sysdll_routines.CATALOGUE[routine.name] is routine and
              (export.endswith(routine.name) or export in routine.entries),
              "%s: exported as %s (entry +%d)" % (routine.name, export, routine.entry_offset(export)))


# ---------------------------------------------------------------------------
# The routine in the emulator
# ---------------------------------------------------------------------------
def system_service_stub(number, argument_bytes):
    """Windows 2000's system-service stub for a service: mov eax, number;
    lea edx, [esp+4]; int 2Eh; ret argument_bytes."""
    return (b"\xB8" + struct.pack("<I", number) + sysdll_routines.SYSTEM_SERVICE_ARGUMENTS +
            sysdll_routines.SYSTEM_SERVICE_TRAP + b"\xC2" + struct.pack("<H", argument_bytes))


class Emulation:
    """A pretend DLL holding the routine at ROUTINE_RVA and, at SERVICE_RVA, a
    stand-in for the DLL's own service: a Windows 2000 system-service stub
    (`mov eax, NUMBER; lea edx, [esp+4]; int 2Eh; ret POP`). The emulated
    kernel answers its int 2Eh -- and a routine's own -- recording the
    arguments EDX points at and returning the chosen status; with
    write_dead_stack it also writes over the DEAD_STACK_WRITE_BYTES below the
    caller's return address first, as a late I/O completion does."""

    def __init__(self, routine, service_status, service_pops, write_dead_stack=False):
        self.routine = routine
        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        self.uc.mem_map(IMAGE_BASE, IMAGE_SIZE)
        self.uc.mem_map(THUNK_ADDRESS, 0x1000)
        self.uc.mem_map(STACK_BASE, STACK_SIZE)
        self.uc.mem_map(RETURN_SENTINEL, 0x1000)
        service = CONTRACTS.get(routine.name, {}).get("service", "NtWaitForMultipleObjects")
        self.service_number = STAND_IN_SERVICE_NUMBERS[service]
        stand_in = system_service_stub(self.service_number, 4 * service_pops)
        self.uc.mem_write(IMAGE_BASE + SERVICE_RVA, stand_in)
        # Placed as the installer places it: calls to the stand-in, service
        # numbers read from the stand-in stub itself.
        placed = routine.resolved(ROUTINE_RVA, lambda name: SERVICE_RVA,
                                  lambda name: sysdll_routines.system_service_number(stand_in))
        self.uc.mem_write(IMAGE_BASE + ROUTINE_RVA, placed)
        self.service_status = service_status
        self.service_calls = []
        self.traps = []                   # (EAX, EDX, ESP) at each int 2Eh
        self.service_pops = service_pops
        self.write_dead_stack = write_dead_stack
        self.entry_esp = None
        self.uc.hook_add(unicorn.UC_HOOK_INTR, self._on_trap)

    def _on_trap(self, uc, interrupt, user_data):
        if interrupt != SYSTEM_SERVICE_INTERRUPT:
            raise AssertionError("interrupt %#x" % interrupt)
        eax, edx = uc.reg_read(X86.UC_X86_REG_EAX), uc.reg_read(X86.UC_X86_REG_EDX)
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        self.traps.append((eax, edx, esp))
        raw = uc.mem_read(edx, 4 * self.service_pops)
        self.service_calls.append(struct.unpack("<%dI" % self.service_pops, bytes(raw)))
        if self.write_dead_stack and self.entry_esp is not None:
            uc.mem_write(self.entry_esp - DEAD_STACK_WRITE_BYTES, b"\0" * DEAD_STACK_WRITE_BYTES)
        uc.reg_write(X86.UC_X86_REG_EAX, self.service_status)

    def call(self, address, arguments):
        """Call `address` with stdcall `arguments`; (EAX, ESP before the call,
        ESP after it returned, preserved registers as they ended)."""
        esp = STACK_BASE + STACK_SIZE - 0x100
        frame = struct.pack("<I", RETURN_SENTINEL) + b"".join(struct.pack("<I", value) for value in arguments)
        esp -= len(frame)
        self.uc.mem_write(esp, frame)
        self.entry_esp = esp              # ESP at the caller's return address
        self.uc.reg_write(X86.UC_X86_REG_ESP, esp)
        self.uc.reg_write(X86.UC_X86_REG_EAX, 0x12345678)
        for register, value in PRESERVED.items():
            self.uc.reg_write(register, value)
        self.uc.emu_start(address, RETURN_SENTINEL, count=1000)
        after = self.uc.reg_read(X86.UC_X86_REG_ESP)
        preserved = {register: self.uc.reg_read(register) for register in PRESERVED}
        return self.uc.reg_read(X86.UC_X86_REG_EAX), esp, after, preserved

    def intercept_like_chromium(self):
        """Chromium's relaxed service-call interception of a non-stub entry:
        the 16 entry bytes copied to a thunk, a leading jmp rel32 relocated
        there; the entry's first 5 bytes replaced by a jump to an interceptor;
        the interceptor here just continues into the thunk (the original).
        Returns the address to call (the entry, now intercepted)."""
        entry = IMAGE_BASE + ROUTINE_RVA
        original = bytearray(self.uc.mem_read(entry, 16))
        if original[0] != 0xE9:
            raise AssertionError("not the shape Chromium relocates")
        relative = struct.unpack_from("<i", original, 1)[0] + entry - THUNK_ADDRESS
        struct.pack_into("<i", original, 1, relative)
        self.uc.mem_write(THUNK_ADDRESS, bytes(original))
        jump_to_thunk = b"\xE9" + struct.pack("<i", THUNK_ADDRESS - (INTERCEPTOR_ADDRESS + 5))
        self.uc.mem_write(INTERCEPTOR_ADDRESS, jump_to_thunk)
        patch = b"\xE9" + struct.pack("<i", INTERCEPTOR_ADDRESS - (entry + 5))
        self.uc.mem_write(entry, patch)
        return entry


def token_contract_checks(routine, intercepted):
    contract = CONTRACTS[routine.name]
    names = contract["arguments"]
    service_names = contract["service_arguments"]
    how = "intercepted like Chromium" if intercepted else "called"
    sample = {"ProcessHandle": 0xFFFFFFFF, "ThreadHandle": 0xFFFFFFFE, "DesiredAccess": 0x000F01FF,
              "OpenAsSelf": 0xABCDEF01,       # a BOOLEAN with garbage above: passed on as the caller pushed it
              "TokenHandle": 0x0012FF40}
    for status in (0x00000000, 0xC0000022, 0xC000007C):     # success, access denied, no token
        for attributes in ACCEPTED_ATTRIBUTES:
            emulation = Emulation(routine, status, len(service_names))
            address = emulation.intercept_like_chromium() if intercepted else IMAGE_BASE + ROUTINE_RVA
            values = dict(sample, HandleAttributes=attributes)
            eax, before, after, preserved = emulation.call(address, [values[name] for name in names])
            expected = tuple(values[name] for name in service_names)
            check(emulation.service_calls == [expected],
                  "%s %s, attributes %#x: %s gets %s" % (routine.name, how, attributes, contract["service"],
                                                         ", ".join(service_names)),
                  "%r" % emulation.service_calls)
            check(eax == status, "%s %s, attributes %#x: its status %#x comes back" % (
                routine.name, how, attributes, status), "%#x" % eax)
            check(after == before + 4 + 4 * len(names), "%s %s: pops its %d arguments" % (
                routine.name, how, len(names)))
            check(preserved == PRESERVED, "%s %s: EBX ESI EDI EBP preserved" % (routine.name, how))
    for attributes in REFUSED_ATTRIBUTES:
        emulation = Emulation(routine, 0, len(service_names))
        address = emulation.intercept_like_chromium() if intercepted else IMAGE_BASE + ROUTINE_RVA
        values = dict(sample, HandleAttributes=attributes)
        eax, before, after, preserved = emulation.call(address, [values[name] for name in names])
        check(eax == STATUS_INVALID_PARAMETER and not emulation.service_calls,
              "%s %s, attributes %#x: STATUS_INVALID_PARAMETER, %s not called" % (
                  routine.name, how, attributes, contract["service"]), "%#x %r" % (eax, emulation.service_calls))
        check(after == before + 4 + 4 * len(names) and preserved == PRESERVED,
              "%s %s, attributes %#x: pops its arguments, registers preserved" % (routine.name, how, attributes))


def windows_xp_wait_status(status, wait_type):
    """What Windows XP's NtWaitForMultipleObjects answers where Windows 2000's
    answered `status`: a satisfied WaitAll wait carries no object index."""
    if wait_type == sysdll_routines.WAIT_TYPE_WAIT_ALL:
        if sysdll_routines.STATUS_WAIT_0 <= status < sysdll_routines.MAXIMUM_WAIT_OBJECTS:
            return sysdll_routines.STATUS_WAIT_0
        abandoned = sysdll_routines.STATUS_ABANDONED_WAIT_0
        if abandoned <= status < abandoned + sysdll_routines.MAXIMUM_WAIT_OBJECTS:
            return abandoned
    return status


WAIT_SAMPLE = {"Count": 4, "Handles": 0x0012FE00,
               "Alertable": 0xABCDEF01,       # a BOOLEAN with garbage above: passed on as the caller pushed it
               "Timeout": 0x0012FF40}


def wait_contract_checks(routine, intercepted):
    contract = CONTRACTS[routine.name]
    names = contract["arguments"]
    how = "intercepted like Chromium" if intercepted else "called"
    for wait_type in WAIT_TYPES:
        wrong = []
        footprint = []
        for status in WAIT_STATUSES:
            # Every wait also has the dead stack below the caller's return
            # address written while the thread is in the kernel.
            emulation = Emulation(routine, status, len(names), write_dead_stack=True)
            address = emulation.intercept_like_chromium() if intercepted else IMAGE_BASE + ROUTINE_RVA
            values = dict(WAIT_SAMPLE, WaitType=wait_type)
            try:
                eax, before, after, preserved = emulation.call(address, [values[name] for name in names])
            except unicorn.UcError as error:
                wrong.append("status %#x: the routine did not come back to its caller (%s)" % (status, error))
                continue
            if emulation.service_calls != [tuple(values[name] for name in names)]:
                wrong.append("status %#x: the service got %r" % (status, emulation.service_calls))
            if eax != windows_xp_wait_status(status, wait_type):
                wrong.append("status %#x came back as %#x" % (status, eax))
            if after != before + 4 + 4 * len(names) or preserved != PRESERVED:
                wrong.append("status %#x: the stack or EBX ESI EDI EBP not as the caller left them" % status)
            # One trap, taken as ntdll's stub takes it: its own service number,
            # EDX at the caller's arguments, ESP at the caller's return address.
            expected_trap = (emulation.service_number, emulation.entry_esp + 4, emulation.entry_esp)
            if emulation.traps != [expected_trap]:
                footprint.append("status %#x: traps %s, expected %s" % (
                    status, ["(%#x, %#x, %#x)" % trap for trap in emulation.traps], "(%#x, %#x, %#x)" % expected_trap))
        check(not wrong, "%s %s, WaitType %#x: the service gets all five arguments; %d statuses answered "
                         "as Windows XP answers them%s, the dead stack below the caller written during "
                         "every wait" % (
                             routine.name, how, wait_type, len(WAIT_STATUSES),
                             " (indices of a satisfied wait taken out)"
                             if wait_type == sysdll_routines.WAIT_TYPE_WAIT_ALL else " (all unchanged)"),
              "; ".join(wrong[:4]))
        check(not footprint, "%s %s, WaitType %#x: the kernel is entered as ntdll's stub enters it -- the stub's "
                             "service number, EDX at the caller's arguments, nothing below the caller's return "
                             "address" % (routine.name, how, wait_type), "; ".join(footprint[:3]))


# The routine's earlier shape, which called ntdll's stub with a copy of the
# five arguments (and so had its return address and that copy below the
# caller's return address while the thread waited). Kept here as a control:
# the dead-stack write of the wait checks must defeat it, or those checks
# would prove nothing.
STUB_CALLING_WAIT_ROUTINE = sysdll_routines.Routine(
    "WaitForMultipleObjectsCallingTheStub", ("NtWaitForMultipleObjectsCallingTheStub",),
    "the wait routine as it was before it entered the kernel itself",
    (
        ("",     "E9 0B 00 00 00", "{disp32} jmp body", ""),
        ("",     "CC CC CC CC CC CC CC CC CC CC CC", ".fill 11, 1, 0xCC", ""),
        ("body", "FF 74 24 14", "push dword ptr [esp+0x14]", "Timeout"),
        ("",     "FF 74 24 14", "push dword ptr [esp+0x14]", "Alertable"),
        ("",     "FF 74 24 14", "push dword ptr [esp+0x14]", "WaitType"),
        ("",     "FF 74 24 14", "push dword ptr [esp+0x14]", "Handles"),
        ("",     "FF 74 24 14", "push dword ptr [esp+0x14]", "Count"),
        ("",     Call("NtWaitForMultipleObjects"), "call NtWaitForMultipleObjects", "the stub"),
        ("",     "C2 14 00", "ret 0x14", ""),
    ))


def service_number_reading_checks():
    """system_service_number reads exactly Windows 2000's stub and refuses
    everything else (the installer refuses the DLL then, never guesses)."""
    read = sysdll_routines.system_service_number
    check(read(system_service_stub(0xE9, 0x14)) == 0xE9, "service number: ret imm16 stub read")
    check(read(system_service_stub(0x1234, 0)[:11] + b"\xC3") == 0x1234, "service number: ret stub read")
    refused = {
        "a forwarder-like jmp": b"\xE9" + b"\0" * 13,
        "Windows XP's sysenter stub": bytes.fromhex("B8E9000000BA0003FE7FFF12C21400"),
        "a different argument register": bytes.fromhex("B8E90000008D4C2404CD2EC21400"),
        "another interrupt": bytes.fromhex("B8E90000008D542404CD2DC21400"),
        "a truncated ret imm16": system_service_stub(0xE9, 0x14)[:12],
        "no ret": bytes.fromhex("B8E90000008D542404CD2E90"),
        "too short": b"\xB8\xE9\0\0\0",
        "nothing": None,
    }
    for description, stub in refused.items():
        check(read(stub) is None, "service number: %s refused" % description)
    routine = sysdll_routines.WAIT_FOR_MULTIPLE_OBJECTS
    try:
        routine.resolved(ROUTINE_RVA, lambda name: SERVICE_RVA, lambda name: None)
        refused_placement = False
    except sysdll_routines.RoutineError:
        refused_placement = True
    check(refused_placement, "a routine is not placed when its service export is not a stub")


def wait_dead_stack_control_checks():
    """The dead-stack write is a real test: the stub-calling shape loses its
    return address to it (as it did in services.exe), the routine does not."""
    names = CONTRACTS["WaitForMultipleObjects"]["arguments"]
    values = dict(WAIT_SAMPLE, WaitType=1)
    emulation = Emulation(STUB_CALLING_WAIT_ROUTINE, 0x00000001, len(names), write_dead_stack=True)
    try:
        eax, before, after, _ = emulation.call(IMAGE_BASE + ROUTINE_RVA, [values[name] for name in names])
        survived = eax == 0x00000001 and after == before + 4 + 4 * len(names)
    except unicorn.UcError:
        survived = False
    check(not survived, "control: a routine that waits inside ntdll's stub, below its caller, does not survive "
                        "the dead-stack write (the services.exe failure the wait routine avoids)")
    emulation = Emulation(STUB_CALLING_WAIT_ROUTINE, 0x00000001, len(names), write_dead_stack=False)
    eax, before, after, _ = emulation.call(IMAGE_BASE + ROUTINE_RVA, [values[name] for name in names])
    check(eax == 0x00000001 and after == before + 4 + 4 * len(names),
          "control: without the write the same routine works (the write, not the harness, defeats it)")


# ---------------------------------------------------------------------------
# The query routines (system information, process information): several
# services, each a stand-in at its own address
# ---------------------------------------------------------------------------
# ntdll's services the routines call: stand-in RVA and the arguments each pops.
QUERY_SERVICES = {"NtQuerySystemInformation": (0x1000, 4), "NtOpenFile": (0x1100, 6),
                  "NtDeviceIoControlFile": (0x1200, 10), "NtClose": (0x1300, 1),
                  "NtQueryInformationProcess": (0x1400, 5)}
OPENED_HANDLE = 0x00001234            # what the stand-in NtOpenFile opens
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034


class ServicesEmulation(Emulation):
    """The routine at ROUTINE_RVA with each service it calls at its own
    stand-in -- `mov eax, STATUS; ret POP` -- whose arguments a hook records
    (with what they point to: NtOpenFile's object name and attributes,
    NtDeviceIoControlFile's input) and where NtOpenFile stores the handle it
    opened."""

    def __init__(self, routine, statuses):
        self.routine = routine
        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        self.uc.mem_map(IMAGE_BASE, IMAGE_SIZE)
        self.uc.mem_map(THUNK_ADDRESS, 0x1000)
        self.uc.mem_map(STACK_BASE, STACK_SIZE)
        self.uc.mem_map(RETURN_SENTINEL, 0x1000)
        self.uc.mem_write(IMAGE_BASE + ROUTINE_RVA,
                          routine.resolved(ROUTINE_RVA, lambda name: QUERY_SERVICES[name][0]))
        self.calls = []
        for name, (rva, pops) in QUERY_SERVICES.items():
            stand_in = b"\xB8" + struct.pack("<I", statuses.get(name, 0)) + b"\xC2" + struct.pack("<H", 4 * pops)
            self.uc.mem_write(IMAGE_BASE + rva, stand_in)
            self.uc.hook_add(unicorn.UC_HOOK_CODE, self._on_service, user_data=name,
                             begin=IMAGE_BASE + rva, end=IMAGE_BASE + rva)

    def _read(self, address, size):
        return bytes(self.uc.mem_read(address, size))

    def _on_service(self, uc, address, size, name):
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        pops = QUERY_SERVICES[name][1]
        arguments = struct.unpack("<%dI" % pops, self._read(esp + 4, 4 * pops))
        seen = {}
        if name == "NtOpenFile":
            attributes = struct.unpack("<6I", self._read(arguments[2], 24))
            length, maximum, buffer = struct.unpack("<HHI", self._read(attributes[2], 8))
            # Windows 2000's own probes (IoCreateFile, ObCaptureObjectAttributes):
            # the handle, the attributes, the I/O status block and the name's
            # UNICODE_STRING 4-byte aligned, its buffer WCHAR-aligned -- the
            # service refuses anything else (STATUS_DATATYPE_MISALIGNMENT).
            aligned = (arguments[0] % 4 == 0 and arguments[2] % 4 == 0 and arguments[3] % 4 == 0 and
                       attributes[2] % 4 == 0 and buffer % 2 == 0)
            seen = {"attributes": attributes, "name_lengths": (length, maximum), "aligned": aligned,
                    "name": self._read(buffer, length).decode("utf-16-le")}
            self.uc.mem_write(arguments[0], struct.pack("<I", OPENED_HANDLE))
        elif name == "NtDeviceIoControlFile":
            request_bytes = arguments[7]                            # InputBufferLength
            seen = {"input": struct.unpack("<%dI" % (request_bytes // 4), self._read(arguments[6], request_bytes))
                    if request_bytes in (16, 20) else None,
                    "aligned": arguments[4] % 4 == 0}               # the I/O status block
        self.calls.append((name, arguments, seen))


def query_contract_checks(routine, intercepted):
    """A query routine (NtQuerySystemInformation's, NtQueryInformationProcess's):
    its driver classes to \\Device\\ExNtos, every other class to ntdll's own
    service, the driver's "not served here" and a missing device to ntdll's
    own service too."""
    contract = CONTRACTS[routine.name]
    names = contract["arguments"]
    service = contract["service"]
    class_argument = contract["class_argument"]
    how = "intercepted like Chromium" if intercepted else "called"
    mismatch = sysdll_routines.STATUS_INFO_LENGTH_MISMATCH
    not_served = sysdll_routines.STATUS_INVALID_INFO_CLASS
    driver_calls = ["NtOpenFile", "NtDeviceIoControlFile", "NtClose"]

    def run(statuses, information_class, **overrides):
        emulation = ServicesEmulation(routine, statuses)
        address = emulation.intercept_like_chromium() if intercepted else IMAGE_BASE + ROUTINE_RVA
        values = dict(contract["sample"], **overrides)
        values[class_argument] = information_class
        eax, before, after, preserved = emulation.call(address, [values[name] for name in names])
        balanced = after == before + 4 + 4 * len(names) and preserved == PRESERVED
        return emulation.calls, eax, balanced, tuple(values[name] for name in names)

    def driver_checks(calls, arguments, label):
        """The device opened as the driver expects it, the request the
        caller's arguments, the handle closed."""
        open_args, open_seen = calls[0][1], calls[0][2]
        control_args, control_seen = calls[1][1], calls[1][2]
        check(open_args[1] == sysdll_routines.SYNCHRONIZE and open_args[4] == sysdll_routines.FILE_SHARE_READ_WRITE
              and open_args[5] == sysdll_routines.FILE_SYNCHRONOUS_IO_NONALERT and open_args[3] != 0
              and open_seen["attributes"][0] == 24 and open_seen["attributes"][1] == 0
              and open_seen["attributes"][3] == sysdll_routines.OBJ_CASE_INSENSITIVE
              and open_seen["attributes"][4] == 0 and open_seen["attributes"][5] == 0
              and open_seen["name"] == sysdll_routines.EXNTOS_DEVICE_NAME
              and open_seen["name_lengths"] == (28, 28),
              "%s %s, %s: NtOpenFile(SYNCHRONIZE, %s, share read/write, synchronous I/O)" % (
                  routine.name, how, label, open_seen.get("name")), "%r %r" % (open_args, open_seen))
        check(open_seen["aligned"] and control_seen["aligned"],
              "%s %s, %s: every structure the services probe aligned as Windows 2000 requires "
              "(the name's buffer WCHAR-aligned)" % (routine.name, how, label), "%r %r" % (open_args, open_seen))
        check(control_args[0] == OPENED_HANDLE and control_args[1:4] == (0, 0, 0) and control_args[4] != 0
              and control_args[5] == contract["ioctl"]
              and control_args[7] == contract["request_bytes"] and control_args[8:10] == (0, 0)
              and control_seen["input"] == arguments,
              "%s %s, %s: the request is the caller's arguments" % (routine.name, how, label),
              "%r %r" % (control_args, control_seen))
        check(calls[2][1] == (OPENED_HANDLE,),
              "%s %s, %s: the device's handle closed" % (routine.name, how, label), "%r" % (calls[2],))

    # Every other class (and values that only look like a driver class):
    # Windows 2000's own service, its status unchanged.
    wrong = []
    for information_class in contract["other_classes"]:
        for status in (0x00000000, mismatch, not_served, 0x80000005, 0xC0000005):
            calls, eax, balanced, arguments = run({service: status}, information_class)
            if [(name, args) for name, args, _ in calls] != [(service, arguments)]:
                wrong.append("class %d: calls %r" % (information_class, calls))
            if eax != status or not balanced:
                wrong.append("class %d status %#x: answered %#x, stack/registers %s" % (
                    information_class, status, eax, "kept" if balanced else "changed"))
    check(not wrong, "%s %s: every class but %s goes to ntdll's own service, its status unchanged" % (
        routine.name, how, contract["driver_classes"]), "; ".join(wrong[:3]))

    # The driver classes with the device there: open, the request, close;
    # the request's status -- for any buffer, with or without a ReturnLength.
    for information_class in contract["driver_classes"]:
        for status in (0x00000000, mismatch, 0xC0000005, 0xC0000002, 0xC000009A, 0xC0000022):
            for overrides in ({}, {"ReturnLength": 0}, {names[-3]: 0, "Length": 0}):
                calls, eax, balanced, arguments = run({"NtDeviceIoControlFile": status, service: 0xDEAD0001},
                                                      information_class, **overrides)
                names_called = [name for name, _, _ in calls]
                label = "class %d (request status %#x%s)" % (
                    information_class, status, ", " + ", ".join(sorted(overrides)) + " 0" if overrides else "")
                check(names_called == driver_calls,
                      "%s %s, %s: opens the device, sends the request, closes it" % (routine.name, how, label),
                      "%r" % names_called)
                if names_called != driver_calls:
                    continue
                driver_checks(calls, arguments, label)
                check(eax == status and balanced,
                      "%s %s, %s: the request's status returned, stack and registers as left" % (
                          routine.name, how, label), "%#x" % eax)

    # The driver's "not served here": then Windows 2000's own service, with
    # the caller's arguments, its status returned.
    for information_class in contract["driver_classes"]:
        for status in (0x00000000, mismatch, not_served):
            calls, eax, balanced, arguments = run({"NtDeviceIoControlFile": not_served, service: status},
                                                  information_class)
            names_called = [name for name, _, _ in calls]
            label = "class %d not served by the driver (ntdll's status %#x)" % (information_class, status)
            check(names_called == driver_calls + [service] and calls[3][1] == arguments,
                  "%s %s, %s: the device asked, then ntdll's own service with the caller's arguments" % (
                      routine.name, how, label), "%r" % (calls,))
            if names_called != driver_calls + [service]:
                continue
            driver_checks(calls, arguments, label)
            check(eax == status and balanced,
                  "%s %s, %s: ntdll's status returned, stack and registers as left" % (routine.name, how, label),
                  "%#x" % eax)

    # The driver classes without the device: Windows 2000's own service answers them.
    for information_class in contract["driver_classes"]:
        for status in (0x00000000, not_served, mismatch):
            calls, eax, balanced, arguments = run({"NtOpenFile": STATUS_OBJECT_NAME_NOT_FOUND, service: status},
                                                  information_class)
            check([name for name, _, _ in calls] == ["NtOpenFile", service] and
                  calls[1][1] == arguments and eax == status and balanced,
                  "%s %s, class %d without the device: ntdll's own service answers it (%#x)" % (
                      routine.name, how, information_class, status), "%r %#x" % (calls, eax))


# ---------------------------------------------------------------------------
# The loader routine (LdrInitializeThunk)
# ---------------------------------------------------------------------------
GDT_BASE = 0x0C000000
TEB_BASE = 0x0D000000
PEB_BASE = 0x0D001000
IMAGE_HEADERS = 0x0E000000           # the "program": its IMAGE_NT_HEADERS live here
DISPATCHER_CONTINUATION = 0x41000000 # KiUserApcDispatcher's instruction after its call
CONTEXT_MARKER = bytes(range(0x40))  # the CONTEXT record's first bytes, as a marker
LOADER_DATA = 0x0D002000             # what LdrpInitializeProcess puts in PEB->Ldr
KERNEL32_HANDLE = 0x7C570000
STATUS_DLL_NOT_FOUND = 0xC0000135
STATUS_IMAGE_NOT_AT_BASE = 0x40000003
# Each ntdll export the routine calls gets its own stand-in in the pretend DLL.
LOADER_STAND_INS = {"LdrInitializeThunk": 0x1000, "RtlImageNtHeader": 0x1100, "LdrLoadDll": 0x1200,
                    "NtRaiseHardError": 0x1300, "NtTerminateProcess": 0x1400}


class LoaderThunkEmulation:
    """The routine in a pretend ntdll with a stand-in for each export it calls
    and a thread to start: a TEB/PEB (FS through a GDT, as Windows gives it),
    a program image whose NT headers carry a chosen subsystem, and the stack
    KiUserApcDispatcher builds -- its return address, three arguments and the
    thread's CONTEXT record above them."""

    def __init__(self, routine, first_thread, subsystem, has_nt_headers=True, load_status=0):
        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        uc = self.uc
        for base, size in ((IMAGE_BASE, IMAGE_SIZE), (THUNK_ADDRESS, 0x1000), (STACK_BASE, STACK_SIZE),
                           (DISPATCHER_CONTINUATION, 0x1000), (TEB_BASE, 0x3000), (IMAGE_HEADERS, 0x1000)):
            uc.mem_map(base, size)
        self._point_fs_at(TEB_BASE)
        uc.mem_write(TEB_BASE + 0x18, struct.pack("<I", TEB_BASE))            # NT_TIB.Self
        uc.mem_write(TEB_BASE + 0x30, struct.pack("<I", PEB_BASE))            # TEB.ProcessEnvironmentBlock
        uc.mem_write(PEB_BASE + 0x08, struct.pack("<I", IMAGE_HEADERS - 0x80))  # PEB.ImageBaseAddress
        uc.mem_write(PEB_BASE + 0x0C, struct.pack("<I", 0 if first_thread else LOADER_DATA))  # PEB.Ldr
        uc.mem_write(IMAGE_HEADERS + 0x5C, struct.pack("<H", subsystem))       # OptionalHeader.Subsystem
        placed = routine.resolved(ROUTINE_RVA, LOADER_STAND_INS.__getitem__)
        uc.mem_write(IMAGE_BASE + ROUTINE_RVA, placed)
        # Stand-ins: the original thunk returns as LdrpInitialize does (ret 0Ch);
        # RtlImageNtHeader answers the headers (or NULL); LdrLoadDll answers
        # load_status; NtRaiseHardError answers 0; NtTerminateProcess ends the
        # emulation (it does not return for the current process).
        nt_headers = IMAGE_HEADERS if has_nt_headers else 0
        code = {"LdrInitializeThunk": b"\xC2\x0C\x00",
                "RtlImageNtHeader": b"\xB8" + struct.pack("<I", nt_headers) + b"\xC2\x04\x00",
                "LdrLoadDll": b"\xB8" + struct.pack("<I", load_status) + b"\xC2\x10\x00",
                "NtRaiseHardError": b"\x31\xC0\xC2\x18\x00",
                "NtTerminateProcess": b"\x31\xC0\xC2\x08\x00"}
        for name, rva in LOADER_STAND_INS.items():
            uc.mem_write(IMAGE_BASE + rva, code[name])
            uc.hook_add(unicorn.UC_HOOK_CODE, self._on_stand_in, user_data=name,
                        begin=IMAGE_BASE + rva, end=IMAGE_BASE + rva)
        self.calls = []                  # (export name, details)
        self.first_thread = first_thread
        self.terminated = False

    _point_fs_at = None                  # bound below to the shared GDT helper

    def _on_stand_in(self, uc, address, size, name):
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        def dword(at):
            return struct.unpack("<I", bytes(uc.mem_read(at, 4)))[0]
        if name == "LdrInitializeThunk":
            context_at = esp + 0x10
            details = {"arguments": (dword(esp + 4), dword(esp + 8), dword(esp + 12)),
                       "context_in_place": bytes(uc.mem_read(context_at, len(CONTEXT_MARKER))) == CONTEXT_MARKER,
                       "context_address": context_at}
            if self.first_thread:                                      # LdrpInitializeProcess sets PEB->Ldr
                uc.mem_write(PEB_BASE + 0x0C, struct.pack("<I", LOADER_DATA))
        elif name == "RtlImageNtHeader":
            details = {"base": dword(esp + 4)}
        elif name == "LdrLoadDll":
            path, characteristics, unicode_string, handle_out = (dword(esp + 4 * i) for i in range(1, 5))
            length, maximum = struct.unpack("<HH", bytes(uc.mem_read(unicode_string, 4)))
            buffer = dword(unicode_string + 4)
            text = bytes(uc.mem_read(buffer, length)).decode("utf-16-le", errors="replace")
            uc.mem_write(handle_out, struct.pack("<I", KERNEL32_HANDLE))
            details = {"path": path, "characteristics": characteristics, "length": length, "maximum": maximum,
                       "aligned": buffer % 2 == 0 and buffer % 4 == 0, "name": text}
        elif name == "NtRaiseHardError":
            status, count, mask, parameters, options, response = (dword(esp + 4 * i) for i in range(1, 7))
            details = {"status": status, "count": count, "mask": mask, "parameter": dword(parameters),
                       "options": options, "response_writable": response != 0}
        else:                                                          # NtTerminateProcess
            details = {"process": dword(esp + 4), "exit_status": dword(esp + 8)}
            self.terminated = True
            uc.emu_stop()
        self.calls.append((name, details))

    def start_thread(self, entry):
        """Call the routine as KiUserApcDispatcher does; returns (reached the
        dispatcher's continuation, ESP there, the CONTEXT's address, EDI there)."""
        esp = STACK_BASE + STACK_SIZE - 0x1000
        context_at = esp + 0x10
        frame = struct.pack("<IIII", DISPATCHER_CONTINUATION, 0x00000000, 0x77F80000, 0x00000000)
        self.uc.mem_write(esp, frame + CONTEXT_MARKER)
        self.uc.reg_write(X86.UC_X86_REG_ESP, esp)
        self.uc.reg_write(X86.UC_X86_REG_EDI, context_at)            # the dispatcher's own EDI
        self.uc.reg_write(X86.UC_X86_REG_EBP, 0x0E0E0E0E)
        self.uc.emu_start(entry, DISPATCHER_CONTINUATION, count=2000)
        eip = self.uc.reg_read(X86.UC_X86_REG_EIP)
        return (eip == DISPATCHER_CONTINUATION and not self.terminated, self.uc.reg_read(X86.UC_X86_REG_ESP),
                context_at, self.uc.reg_read(X86.UC_X86_REG_EDI))

    def intercept_like_chromium(self):
        return Emulation.intercept_like_chromium(self)


def _bind_gdt_helper():
    """Reuse the PE emulator's GDT set-up (FS based at the TEB) for the
    loader routine's emulation."""
    import pe_emulator
    LoaderThunkEmulation._point_fs_at = pe_emulator.PeEmulator._point_fs_at


def loader_thunk_contract_checks(routine, intercepted):
    _bind_gdt_helper()
    how = "intercepted like Chromium" if intercepted else "called"
    cases = []
    for subsystem, name in ((2, "GUI"), (3, "console")):
        cases.append(("first thread, %s image" % name, dict(first_thread=True, subsystem=subsystem), True))
    for subsystem in (0, 1, 5, 7, 9, 10, 0xFFFF):
        cases.append(("first thread, subsystem %d" % subsystem, dict(first_thread=True, subsystem=subsystem), False))
    cases.append(("first thread, no NT headers", dict(first_thread=True, subsystem=2, has_nt_headers=False), False))
    for subsystem in (1, 2, 3):
        cases.append(("later thread, subsystem %d" % subsystem, dict(first_thread=False, subsystem=subsystem), False))
    cases.append(("first thread, GUI image, a status above 0",
                  dict(first_thread=True, subsystem=2, load_status=STATUS_IMAGE_NOT_AT_BASE), True))
    for description, settings, loads in cases:
        emulation = LoaderThunkEmulation(routine, **settings)
        entry = emulation.intercept_like_chromium() if intercepted else IMAGE_BASE + ROUTINE_RVA
        returned, esp, context_at, edi = emulation.start_thread(entry)
        names = [name for name, _ in emulation.calls]
        thunk = [details for name, details in emulation.calls if name == "LdrInitializeThunk"]
        check(len(thunk) == 1 and thunk[0]["context_in_place"] and thunk[0]["context_address"] == context_at and
              thunk[0]["arguments"] == (0x00000000, 0x77F80000, 0x00000000),
              "%s (%s): ntdll's own LdrInitializeThunk once, on the dispatcher's very stack (%s)" % (
                  routine.name, how, description), str(thunk))
        check(returned and esp == context_at and edi == context_at,
              "%s (%s): back into the dispatcher with ESP at the CONTEXT and EDI unchanged (%s)" % (
                  routine.name, how, description), "returned=%s esp=%08X context=%08X edi=%08X" % (
                  returned, esp, context_at, edi))
        loads_seen = [details for name, details in emulation.calls if name == "LdrLoadDll"]
        if loads:
            check(len(loads_seen) == 1 and loads_seen[0] == {"path": 0, "characteristics": 0, "length": 24,
                                                             "maximum": 24, "aligned": True,
                                                             "name": sysdll_routines.KERNEL32_NAME},
                  "%s (%s): kernel32.dll loaded as Windows XP's loader loads it (%s)" % (routine.name, how,
                                                                                         description),
                  str(loads_seen))
            check(names[:3] == ["LdrInitializeThunk", "RtlImageNtHeader", "LdrLoadDll"] and len(names) == 3,
                  "%s (%s): the loader first, then the image's headers, then kernel32 (%s)" % (
                      routine.name, how, description), str(names))
        else:
            check(not loads_seen and "NtRaiseHardError" not in names and "NtTerminateProcess" not in names,
                  "%s (%s): nothing loaded (%s)" % (routine.name, how, description), str(names))
    # A failed load ends the process as Windows XP ends it.
    for status in (STATUS_DLL_NOT_FOUND, 0xC0000017, 0x80000000, 0xFFFFFFFF):
        emulation = LoaderThunkEmulation(routine, first_thread=True, subsystem=2, load_status=status)
        entry = emulation.intercept_like_chromium() if intercepted else IMAGE_BASE + ROUTINE_RVA
        returned, _, _, _ = emulation.start_thread(entry)
        names = [name for name, _ in emulation.calls]
        details = dict(emulation.calls)
        check(not returned and names == ["LdrInitializeThunk", "RtlImageNtHeader", "LdrLoadDll",
                                         "NtRaiseHardError", "NtTerminateProcess"] and
              details["NtRaiseHardError"] == {"status": sysdll_routines.STATUS_APP_INIT_FAILURE, "count": 1,
                                              "mask": 0, "parameter": status, "options": 1,
                                              "response_writable": True} and
              details["NtTerminateProcess"] == {"process": 0xFFFFFFFF, "exit_status": status},
              "%s (%s): kernel32 failing to load (0x%08X) ends the process as Windows XP does" % (
                  routine.name, how, status), str(emulation.calls))


# ---------------------------------------------------------------------------
# The console server's initialisation (ExConServerDllInitialization)
# ---------------------------------------------------------------------------
SERVER_DLL_RECORD = 0x0D000000        # csrss's CSR_SERVER_DLL record for the console server
WINSRV_HANDLE = 0x7CC30000            # LoadedServerDll->ModuleHandle: the augmented winsrv
EXCONSRV_HANDLE = 0x5C800000          # what LdrLoadDll answers for ExConsrv.dll
INITIALIZATIONS = 0x0F000000          # the two initialisations' stand-ins live here
EXCONSRV_INITIALIZATION = INITIALIZATIONS + 0x000
WINSRV_INITIALIZATION = INITIALIZATIONS + 0x100
STATUS_PROCEDURE_NOT_FOUND = 0xC000007A
STATUS_ORDINAL_NOT_FOUND = 0xC0000138
CONSOLE_STAND_INS = {"LdrLoadDll": 0x1200, "LdrGetProcedureAddress": 0x1300}


class ConsoleServerEmulation:
    """The routine in a pretend ntdll with stand-ins for LdrLoadDll and
    LdrGetProcedureAddress (each records its arguments and answers as the
    case says), the CSR_SERVER_DLL record csrss passes, and stand-ins for
    ExConsrv's and winsrv's initialisations (each records the record it got
    and returns the case's status)."""

    def __init__(self, routine, load_status, exconsrv_has_export, ordinal_found, exconsrv_status, winsrv_status):
        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        uc = self.uc
        for base, size in ((IMAGE_BASE, IMAGE_SIZE), (THUNK_ADDRESS, 0x1000), (STACK_BASE, STACK_SIZE),
                           (RETURN_SENTINEL, 0x1000), (SERVER_DLL_RECORD, 0x1000), (INITIALIZATIONS, 0x1000)):
            uc.mem_map(base, size)
        uc.mem_write(SERVER_DLL_RECORD + sysdll_routines.CSR_SERVER_DLL_MODULE_HANDLE, struct.pack("<I", WINSRV_HANDLE))
        uc.mem_write(IMAGE_BASE + ROUTINE_RVA, routine.resolved(ROUTINE_RVA, CONSOLE_STAND_INS.__getitem__))
        uc.mem_write(IMAGE_BASE + CONSOLE_STAND_INS["LdrLoadDll"], b"\xC2\x10\x00")              # ret 10h
        uc.mem_write(IMAGE_BASE + CONSOLE_STAND_INS["LdrGetProcedureAddress"], b"\xC2\x10\x00")  # ret 10h
        uc.mem_write(EXCONSRV_INITIALIZATION, b"\xC2\x04\x00")                                  # ret 4
        uc.mem_write(WINSRV_INITIALIZATION, b"\xC2\x04\x00")
        for name, rva in CONSOLE_STAND_INS.items():
            uc.hook_add(unicorn.UC_HOOK_CODE, self._on_stand_in, user_data=name,
                        begin=IMAGE_BASE + rva, end=IMAGE_BASE + rva)
        for name, address in (("ExConsrv", EXCONSRV_INITIALIZATION), ("winsrv", WINSRV_INITIALIZATION)):
            uc.hook_add(unicorn.UC_HOOK_CODE, self._on_initialization, user_data=name, begin=address, end=address)
        self.load_status = load_status
        self.exconsrv_has_export = exconsrv_has_export
        self.ordinal_found = ordinal_found
        self.statuses = {"ExConsrv": exconsrv_status, "winsrv": winsrv_status}
        self.calls = []

    def _dword(self, at):
        return struct.unpack("<I", bytes(self.uc.mem_read(at, 4)))[0]

    def _on_stand_in(self, uc, address, size, name):
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        arguments = [self._dword(esp + 4 * index) for index in range(1, 5)]
        if name == "LdrLoadDll":
            path, characteristics, unicode_string, handle_out = arguments
            length, maximum = struct.unpack("<HH", bytes(uc.mem_read(unicode_string, 4)))
            text = bytes(uc.mem_read(self._dword(unicode_string + 4), length)).decode("utf-16-le", "replace")
            if self.load_status < 0x80000000:
                uc.mem_write(handle_out, struct.pack("<I", EXCONSRV_HANDLE))
            uc.reg_write(X86.UC_X86_REG_EAX, self.load_status)
            self.calls.append((name, {"path": path, "characteristics": characteristics, "name": text,
                                      "length": length, "maximum": maximum}))
            return
        handle, name_pointer, number, procedure_out = arguments
        procedure_name = None
        if name_pointer:
            length, maximum = struct.unpack("<HH", bytes(uc.mem_read(name_pointer, 4)))
            procedure_name = bytes(uc.mem_read(self._dword(name_pointer + 4), maximum)).decode("ascii", "replace")
            procedure_name = (procedure_name[:length], procedure_name[length:])   # the name, what follows it
        status = 0xC000000D
        if handle == EXCONSRV_HANDLE and procedure_name and number == 0:
            if self.exconsrv_has_export and procedure_name[0] == sysdll_routines.CONSOLE_SERVER_INIT_EXPORT:
                uc.mem_write(procedure_out, struct.pack("<I", EXCONSRV_INITIALIZATION))
                status = 0
            else:
                status = STATUS_PROCEDURE_NOT_FOUND
        elif handle == WINSRV_HANDLE and procedure_name is None and \
                number == sysdll_routines.WINSRV_ORIGINAL_INIT_ORDINAL:
            if self.ordinal_found:
                uc.mem_write(procedure_out, struct.pack("<I", WINSRV_INITIALIZATION))
                status = 0
            else:
                status = STATUS_ORDINAL_NOT_FOUND
        uc.reg_write(X86.UC_X86_REG_EAX, status)
        self.calls.append((name, {"handle": handle, "name": procedure_name, "number": number}))

    def _on_initialization(self, uc, address, size, name):
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        uc.reg_write(X86.UC_X86_REG_EAX, self.statuses[name])
        self.calls.append((name, {"record": self._dword(esp + 4)}))

    def call(self, entry):
        return Emulation.call(self, entry, [SERVER_DLL_RECORD])

    def intercept_like_chromium(self):
        return Emulation.intercept_like_chromium(self)


def console_server_contract_checks(routine, intercepted):
    how = "intercepted like Chromium" if intercepted else "called"
    expected_load = ("LdrLoadDll", {"path": 0, "characteristics": 0, "name": sysdll_routines.CONSOLE_SERVER_MODULE_NAME,
                                    "length": 24, "maximum": 24})
    by_name = ("LdrGetProcedureAddress", {"handle": EXCONSRV_HANDLE, "number": 0,
                                          "name": (sysdll_routines.CONSOLE_SERVER_INIT_EXPORT, "\0")})
    by_ordinal = ("LdrGetProcedureAddress", {"handle": WINSRV_HANDLE, "name": None,
                                             "number": sysdll_routines.WINSRV_ORIGINAL_INIT_ORDINAL})
    cases = []
    # ExConsrv.dll loads and exports its initialisation: it runs, its status is the answer.
    for load_status in (0x00000000, 0x40000003):          # STATUS_SUCCESS, STATUS_IMAGE_NOT_AT_BASE
        for status in (0x00000000, 0xC0000017, 0x00000103):
            cases.append(("ExConsrv loads (0x%08X), its initialisation returns 0x%08X" % (load_status, status),
                          dict(load_status=load_status, exconsrv_has_export=True, ordinal_found=True,
                               exconsrv_status=status, winsrv_status=0x0BADBAD0),
                          [expected_load, by_name, ("ExConsrv", {"record": SERVER_DLL_RECORD})], status))
    # ExConsrv.dll cannot be loaded: winsrv's own initialisation, at its ordinal.
    for load_status in (0xC0000135, 0xC0000142, 0xC000007B, 0x80000000, 0xFFFFFFFF):
        for status in (0x00000000, 0xC0000017):
            cases.append(("ExConsrv missing (0x%08X), winsrv's returns 0x%08X" % (load_status, status),
                          dict(load_status=load_status, exconsrv_has_export=True, ordinal_found=True,
                               exconsrv_status=0x0BADBAD0, winsrv_status=status),
                          [expected_load, by_ordinal, ("winsrv", {"record": SERVER_DLL_RECORD})], status))
    # ExConsrv.dll loads without the export: winsrv's own initialisation.
    cases.append(("ExConsrv without the export",
                  dict(load_status=0, exconsrv_has_export=False, ordinal_found=True,
                       exconsrv_status=0x0BADBAD0, winsrv_status=0),
                  [expected_load, by_name, by_ordinal, ("winsrv", {"record": SERVER_DLL_RECORD})], 0))
    # Neither (a winsrv without the ordinal): the lookup's status, nothing called.
    cases.append(("neither ExConsrv nor winsrv's ordinal",
                  dict(load_status=0xC0000135, exconsrv_has_export=True, ordinal_found=False,
                       exconsrv_status=0x0BADBAD0, winsrv_status=0x0BADBAD0),
                  [expected_load, by_ordinal], STATUS_ORDINAL_NOT_FOUND))
    for description, settings, expected_calls, expected_status in cases:
        emulation = ConsoleServerEmulation(routine, **settings)
        entry = emulation.intercept_like_chromium() if intercepted else IMAGE_BASE + ROUTINE_RVA
        status, esp_before, esp_after, preserved = emulation.call(entry)
        check(emulation.calls == expected_calls,
              "%s (%s): %s -- the calls" % (routine.name, how, description), str(emulation.calls))
        check(status == expected_status,
              "%s (%s): %s -- the status" % (routine.name, how, description), "0x%08X" % status)
        check(esp_after == esp_before + 8 and preserved == PRESERVED,
              "%s (%s): %s -- ret 4, EBX ESI EDI EBP preserved" % (routine.name, how, description),
              "esp %08X -> %08X, %r" % (esp_before, esp_after, preserved))


# ---------------------------------------------------------------------------
# FastSystemCall: Windows XP's fast system call entries
# ---------------------------------------------------------------------------
# Windows XP SP3's ntdll (5.1.2600.5512), 24 bytes at 7C90E4F0: KiFastSystemCall,
# KiFastSystemCallRet at 7C90E4F4, KiIntSystemCall at 7C90E500.
XP_FAST_SYSTEM_CALL_BLOCK = bytes.fromhex("8BD40F34C38DA424000000008D6424008D542408CD2EC390")
XP_FAST_SYSTEM_CALL_ENTRIES = {"KiFastSystemCall": 0x00, "KiFastSystemCallRet": 0x04, "KiIntSystemCall": 0x10}
# The pretend SharedUserData (7FFE0000h in every process) and an XP-style
# system-service stub calling through its SystemCall word (+300h).
SHARED_USER_DATA = 0x7FFE0000
SHARED_DATA_SYSTEM_CALL = SHARED_USER_DATA + 0x300
SHARED_DATA_SYSTEM_CALL_RETURN = SHARED_USER_DATA + 0x304
XP_STUB_RVA = 0x00002000
FAST_CALL_SERVICE_NUMBER = 0x00AB
FAST_CALL_STATUS = 0xC0000008                    # what the emulated kernel answers


def xp_system_service_stub(number, argument_bytes):
    """Windows XP's system-service stub: mov eax, number; mov edx, 7FFE0300h;
    call [edx]; ret argument_bytes; nop."""
    return (b"\xB8" + struct.pack("<I", number) + b"\xBA" + struct.pack("<I", SHARED_DATA_SYSTEM_CALL) +
            b"\xFF\x12" + b"\xC2" + struct.pack("<H", argument_bytes) + b"\x90")


def fast_system_call_run(block_address, entry, arguments):
    """Place the block at block_address, point SharedUserData->SystemCall at
    its `entry` (and SystemCallReturn at KiFastSystemCallRet), call an XP-style
    stub with `arguments` and answer the kernel entry the block makes.
    Returns what the kernel saw and what the caller got back."""
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    for base, size in ((IMAGE_BASE, IMAGE_SIZE), (THUNK_ADDRESS, 0x1000), (STACK_BASE, STACK_SIZE),
                       (RETURN_SENTINEL, 0x1000), (SHARED_USER_DATA, 0x1000)):
        uc.mem_map(base, size)
    block = sysdll_routines.FAST_SYSTEM_CALL.code
    uc.mem_write(block_address, block)
    offsets = sysdll_routines.FAST_SYSTEM_CALL.entries
    uc.mem_write(SHARED_DATA_SYSTEM_CALL, struct.pack("<I", block_address + offsets[entry]))
    uc.mem_write(SHARED_DATA_SYSTEM_CALL_RETURN, struct.pack("<I", block_address + offsets["KiFastSystemCallRet"]))
    stub = IMAGE_BASE + XP_STUB_RVA
    uc.mem_write(stub, xp_system_service_stub(FAST_CALL_SERVICE_NUMBER, 4 * len(arguments)))
    esp = STACK_BASE + STACK_SIZE - 0x100
    frame = struct.pack("<I", RETURN_SENTINEL) + b"".join(struct.pack("<I", value) for value in arguments)
    esp -= len(frame)
    uc.mem_write(esp, frame)
    caller_esp = esp
    seen = []

    def on_trap(uc_, interrupt, _user):
        # the int 2Eh of KiIntSystemCall: EDX at the arguments
        edx = uc_.reg_read(X86.UC_X86_REG_EDX)
        seen.append(("int 0x%02X" % interrupt, uc_.reg_read(X86.UC_X86_REG_EAX), edx,
                     struct.unpack("<%dI" % len(arguments), bytes(uc_.mem_read(edx, 4 * len(arguments)))), None))
        uc_.reg_write(X86.UC_X86_REG_EAX, FAST_CALL_STATUS)

    def on_sysenter(uc_, _user):
        # SYSENTER of KiFastSystemCall: EDX = ESP, the return into the stub on
        # top, the caller's return above it, the arguments past both. The
        # kernel returns to SystemCallReturn with ESP = EDX -- the instruction
        # after SYSENTER here, where the emulation goes on.
        edx, esp_now = uc_.reg_read(X86.UC_X86_REG_EDX), uc_.reg_read(X86.UC_X86_REG_ESP)
        top = struct.unpack("<II", bytes(uc_.mem_read(edx, 8)))
        seen.append(("sysenter", uc_.reg_read(X86.UC_X86_REG_EAX), edx,
                     struct.unpack("<%dI" % len(arguments), bytes(uc_.mem_read(edx + 8, 4 * len(arguments)))),
                     (esp_now, top)))
        uc_.reg_write(X86.UC_X86_REG_EAX, FAST_CALL_STATUS)

    uc.hook_add(unicorn.UC_HOOK_INTR, on_trap)
    uc.hook_add(unicorn.UC_HOOK_INSN, on_sysenter, None, 1, 0, X86.UC_X86_INS_SYSENTER)
    uc.reg_write(X86.UC_X86_REG_ESP, esp)
    for register, value in PRESERVED.items():
        uc.reg_write(register, value)
    fault = None
    try:
        uc.emu_start(stub, RETURN_SENTINEL, count=200)
    except unicorn.UcError as error:          # a wrong block: reported as a failed check, not a crash
        fault = "%s at %#x" % (error, uc.reg_read(X86.UC_X86_REG_EIP))
    return {"seen": seen, "status": uc.reg_read(X86.UC_X86_REG_EAX), "caller_esp": caller_esp,
            "esp_after": uc.reg_read(X86.UC_X86_REG_ESP), "stub": stub, "fault": fault,
            "preserved": {register: uc.reg_read(register) for register in PRESERVED}}


def fast_system_call_contract_checks(routine, intercepted):
    """Windows XP's block, byte for byte, and both of its ways into the kernel
    as Windows XP's stubs use them. `intercepted`: the block copied to another
    address and run there (it holds no address, so it works anywhere)."""
    block_address = THUNK_ADDRESS if intercepted else IMAGE_BASE + ROUTINE_RVA
    how = "copied elsewhere" if intercepted else "in place"
    if not intercepted:
        check(routine.code == XP_FAST_SYSTEM_CALL_BLOCK,
              "%s: Windows XP SP3's 24 bytes at 7C90E4F0, byte for byte" % routine.name, routine.code.hex())
        check(routine.entries == XP_FAST_SYSTEM_CALL_ENTRIES and set(routine.exports) == set(routine.entries),
              "%s: KiFastSystemCall +0, KiFastSystemCallRet +4, KiIntSystemCall +10h, as in Windows XP's ntdll"
              % routine.name)
        check(routine.entries["KiIntSystemCall"] % sysdll_routines.ROUTINE_ALIGNMENT == 0,
              "%s: KiIntSystemCall at a 16-byte boundary of the routine (placed at one)" % routine.name)
    for arguments in ((), (0x11111111,), (0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555),
                      tuple(0x01010101 * (index + 1) for index in range(17))):
        for entry, trap in (("KiFastSystemCall", "sysenter"), ("KiIntSystemCall", "int 0x2E")):
            run = fast_system_call_run(block_address, entry, arguments)
            description = "%s (%s): an XP stub through %s, %d argument(s)" % (routine.name, how, entry,
                                                                            len(arguments))
            check(run["fault"] is None, "%s -- runs without a fault" % description, str(run["fault"]))
            check(len(run["seen"]) == 1 and run["seen"][0][0] == trap,
                  "%s -- one %s" % (description, trap), str(run["seen"]))
            if len(run["seen"]) != 1:
                continue
            _, eax, edx, seen_arguments, stack = run["seen"][0]
            check(eax == FAST_CALL_SERVICE_NUMBER and seen_arguments == arguments,
                  "%s -- the kernel sees the service number and the caller's arguments" % description,
                  "eax %#x, %r" % (eax, seen_arguments))
            if trap == "sysenter":
                esp_now, (into_stub, callers_return) = stack
                check(edx == esp_now and into_stub == run["stub"] + 12 and callers_return == RETURN_SENTINEL,
                      "%s -- EDX = ESP at SYSENTER: the return into the stub, then the caller's" % description,
                      "edx %#x esp %#x top %#x %#x" % (edx, esp_now, into_stub, callers_return))
            else:
                check(edx == run["caller_esp"] + 4,
                      "%s -- EDX at the caller's arguments, past both return addresses" % description)
            check(run["status"] == FAST_CALL_STATUS and run["esp_after"] == run["caller_esp"] + 4 + 4 * len(arguments)
                  and run["preserved"] == PRESERVED,
                  "%s -- back to the caller: the kernel's status, its arguments popped, EBX ESI EDI EBP kept"
                  % description, "eax %#x esp %#x -> %#x" % (run["status"], run["caller_esp"], run["esp_after"]))


# ---------------------------------------------------------------------------
# The break-in thread (DbgUiRemoteBreakin)
# ---------------------------------------------------------------------------
SHARED_USER_DATA = 0x7FFE0000            # KUSER_SHARED_DATA, as user mode sees it
BREAKIN_STACK_BASE = 0x00300000          # the thread's stack reservation: TEB.DeallocationStack
BREAKIN_STACK_SIZE = 0x00010000
BREAKIN_CHAIN_HEAD = 0xFFFFFFFF          # the thread's exception chain before the routine (its end)
DISPATCHER_RETURN = 0x42000000           # where a handler that returns goes back to (the dispatcher)
NESTED_RECORD_HANDLER = 0x42000100       # the dispatcher's own exception record's handler
STATUS_BREAKPOINT = 0x80000003
EXCEPTION_UNWINDING = 0x2
EXCEPTION_EXIT_UNWIND = 0x4
BREAKIN_STAND_INS = {"DbgBreakPoint": 0x1000, "RtlUnwind": 0x1100, "LdrShutdownThread": 0x1200,
                     "NtFreeVirtualMemory": 0x1300, "NtTerminateThread": 0x1400}


class RemoteBreakinEmulation:
    """The routine in a pretend ntdll, started as the thread
    DbgUiIssueRemoteBreakin creates: a TEB (FS through a GDT, as Windows gives
    it) with its exception chain, its stack reservation in DeallocationStack and
    a PEB, KUSER_SHARED_DATA, and a stack holding the Context argument (NULL)
    under a zero return address, as RtlCreateUserThread builds it. Each export
    the routine calls is a stand-in that records the call: DbgBreakPoint either
    returns (a debugger took the breakpoint and continued) or raises -- the
    exception dispatcher's call of the routine's handler, its own record heading
    the chain as RtlpExecuteHandler2 puts it there; RtlUnwind unlinks every
    record above its target frame and comes back as Windows 2000's does,
    through NtContinue on the context RtlpCaptureContext took (ntdll 77FBB314):
    ESP past its arguments, EBP the caller's, EAX = ReturnValue and EBX, ECX,
    EDX, ESI and EDI zero; NtFreeVirtualMemory takes the
    stack away (unmapped: the routine must not touch it afterwards);
    NtTerminateThread ends the emulation."""

    def __init__(self, routine, being_debugged, kd_debugger_enabled, breakpoint_raises=False):
        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        uc = self.uc
        for base, size in ((IMAGE_BASE, IMAGE_SIZE), (THUNK_ADDRESS, 0x1000),
                           (BREAKIN_STACK_BASE, BREAKIN_STACK_SIZE), (TEB_BASE, 0x3000),
                           (SHARED_USER_DATA, 0x1000), (DISPATCHER_RETURN, 0x1000)):
            uc.mem_map(base, size)
        self._point_fs_at(TEB_BASE)
        uc.mem_write(TEB_BASE + 0x00, struct.pack("<I", BREAKIN_CHAIN_HEAD))     # NT_TIB.ExceptionList
        uc.mem_write(TEB_BASE + 0x18, struct.pack("<I", TEB_BASE))               # NT_TIB.Self
        uc.mem_write(TEB_BASE + 0x30, struct.pack("<I", PEB_BASE))               # TEB.ProcessEnvironmentBlock
        uc.mem_write(TEB_BASE + sysdll_routines.TEB_DEALLOCATION_STACK, struct.pack("<I", BREAKIN_STACK_BASE))
        uc.mem_write(PEB_BASE + 0x02, bytes([1 if being_debugged else 0]))       # PEB.BeingDebugged
        uc.mem_write(sysdll_routines.KUSER_SHARED_DATA_KD_DEBUGGER_ENABLED, bytes([kd_debugger_enabled]))
        placed = routine.resolved(ROUTINE_RVA, BREAKIN_STAND_INS.__getitem__)
        uc.mem_write(IMAGE_BASE + ROUTINE_RVA, placed)
        code = {"DbgBreakPoint": b"\xC3", "RtlUnwind": b"\xC2\x10\x00", "LdrShutdownThread": b"\xC3",
                "NtFreeVirtualMemory": b"\x31\xC0\xC2\x10\x00", "NtTerminateThread": b"\x31\xC0\xC2\x08\x00"}
        for name, rva in BREAKIN_STAND_INS.items():
            uc.mem_write(IMAGE_BASE + rva, code[name])
            uc.hook_add(unicorn.UC_HOOK_CODE, self._on_stand_in, user_data=name,
                        begin=IMAGE_BASE + rva, end=IMAGE_BASE + rva)
        uc.hook_add(unicorn.UC_HOOK_CODE, self._on_dispatcher_return,
                    begin=DISPATCHER_RETURN, end=DISPATCHER_RETURN)
        self.breakpoint_raises = breakpoint_raises
        self.calls = []                  # (export name, details)
        self.handler_returned = None     # EAX when a handler went back to the dispatcher
        self.terminated = False
        self.stack_freed = False

    _point_fs_at = None                  # bound to the shared GDT helper (_bind_gdt_helper)

    def _dword(self, at):
        return struct.unpack("<I", bytes(self.uc.mem_read(at, 4)))[0]

    def _chain_head(self):
        return self._dword(TEB_BASE)

    def _on_stand_in(self, uc, address, size, name):
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        details = {"esp": esp, "chain": self._chain_head()}
        if name == "DbgBreakPoint":                                     # the record's link, while it exists
            details["next"] = self._dword(details["chain"]) if details["chain"] != BREAKIN_CHAIN_HEAD else None
        if name == "DbgBreakPoint" and self.breakpoint_raises:
            self.calls.append((name, details))
            self._dispatch_breakpoint(esp)
            return
        if name == "RtlUnwind":
            target, target_ip, record, value = (self._dword(esp + 4 * i) for i in range(1, 5))
            details.update(target=target, record=record, value=value)
            head = self._chain_head()
            while head != target and head != BREAKIN_CHAIN_HEAD:        # unlink every record above the target
                head = self._dword(head)
            uc.mem_write(TEB_BASE, struct.pack("<I", head))
            # back through NtContinue with RtlpCaptureContext's context: the
            # stand-in's `ret 10h` restores EIP and ESP, EBP is the caller's,
            # EAX = ReturnValue, every other general register zero
            uc.reg_write(X86.UC_X86_REG_EAX, value)
            for register in (X86.UC_X86_REG_EBX, X86.UC_X86_REG_ECX, X86.UC_X86_REG_EDX,
                             X86.UC_X86_REG_ESI, X86.UC_X86_REG_EDI):
                uc.reg_write(register, 0)
        elif name == "NtFreeVirtualMemory":
            process, base_at, size_at, free_type = (self._dword(esp + 4 * i) for i in range(1, 5))
            details.update(process=process, base=self._dword(base_at), size=self._dword(size_at),
                           free_type=free_type, base_at=base_at, size_at=size_at)
            uc.mem_unmap(BREAKIN_STACK_BASE, BREAKIN_STACK_SIZE)        # the stack is gone
            self.stack_freed = True
        elif name == "NtTerminateThread":
            details.update(thread=self._dword(esp + 4), exit_status=self._dword(esp + 8))
            self.terminated = True
            uc.emu_stop()
        self.calls.append((name, details))

    def _dispatch_breakpoint(self, esp):
        """The exception dispatcher's call of the handler of the record heading
        the chain: an EXCEPTION_RECORD for the breakpoint and a CONTEXT below
        the stack, the dispatcher's own record pushed at the head of the chain
        (RtlpExecuteHandler2), then handler(ExceptionRecord, EstablisherFrame,
        ContextRecord, DispatcherContext) returning to the dispatcher."""
        uc = self.uc
        established = self._chain_head()
        handler = self._dword(established + 4)
        exception_record = esp - 0x300
        uc.mem_write(exception_record, struct.pack("<IIIII", STATUS_BREAKPOINT, 0, 0, self._dword(esp), 0))
        context = esp - 0x600
        uc.mem_write(context, b"\0" * 0x2CC)
        nested = esp - 0x700
        uc.mem_write(nested, struct.pack("<II", established, NESTED_RECORD_HANDLER))
        uc.mem_write(TEB_BASE, struct.pack("<I", nested))
        frame = nested - 0x20
        uc.mem_write(frame, struct.pack("<IIIII", DISPATCHER_RETURN, exception_record, established, context, 0))
        uc.reg_write(X86.UC_X86_REG_ESP, frame)
        uc.reg_write(X86.UC_X86_REG_EIP, handler)

    def _on_dispatcher_return(self, uc, address, size, user_data):
        self.handler_returned = uc.reg_read(X86.UC_X86_REG_EAX)
        uc.emu_stop()

    def start_thread(self, entry):
        """Start the thread at `entry`; returns the fault (None when the run
        ended in NtTerminateThread without one)."""
        esp = BREAKIN_STACK_BASE + BREAKIN_STACK_SIZE - 0x100
        self.entry_esp = esp
        self.uc.mem_write(esp, struct.pack("<II", 0, 0))                  # return address 0, Context NULL
        self.uc.reg_write(X86.UC_X86_REG_ESP, esp)
        self.uc.reg_write(X86.UC_X86_REG_EBX, 0x0B0B0B0B)
        self.uc.reg_write(X86.UC_X86_REG_EBP, 0)
        try:
            self.uc.emu_start(entry, 0, count=1000)
        except unicorn.UcError as error:
            return str(error)
        return None

    def call_handler(self, handler, exception_flags):
        """Call the routine's handler as the dispatcher calls it during an
        unwind (ExceptionFlags as given); returns (EAX, calls made)."""
        uc = self.uc
        esp = BREAKIN_STACK_BASE + BREAKIN_STACK_SIZE - 0x400
        record = esp + 0x100
        uc.mem_write(record, struct.pack("<II", 0xC0000027, exception_flags))   # STATUS_UNWIND
        uc.mem_write(esp, struct.pack("<IIIII", DISPATCHER_RETURN, record, esp + 0x200, esp + 0x300, 0))
        uc.reg_write(X86.UC_X86_REG_ESP, esp)
        uc.emu_start(handler, 0, count=200)
        return self.handler_returned, list(self.calls)

    def intercept_like_chromium(self):
        return Emulation.intercept_like_chromium(self)


def remote_breakin_contract_checks(routine, intercepted):
    """Windows XP's break-in thread: DbgBreakPoint exactly when the process is
    being debugged or a kernel debugger is connected, an exception there
    swallowed through the global unwind, then the thread's end -- the loader
    told, the exception chain as it was, the stack's whole reservation released
    from a stack in the TEB, NtTerminateThread(NtCurrentThread(), 0)."""
    _bind_gdt_helper()
    RemoteBreakinEmulation._point_fs_at = LoaderThunkEmulation._point_fs_at
    how = "intercepted like Chromium" if intercepted else "started"
    exit_stack_low = TEB_BASE + 0x44                                     # TEB.User32Reserved
    exit_stack_top = TEB_BASE + sysdll_routines.TEB_EXIT_STACK_TOP
    for being_debugged in (False, True):
        for kd in (0x00, 0x01, 0x02, 0x03, 0xFD, 0xFF):
            for raises in ((False, True) if being_debugged or kd & 2 else (False,)):
                emulation = RemoteBreakinEmulation(routine, being_debugged, kd, breakpoint_raises=raises)
                entry = emulation.intercept_like_chromium() if intercepted else IMAGE_BASE + ROUTINE_RVA
                fault = emulation.start_thread(entry)
                description = "%s (%s): BeingDebugged %d, KdDebuggerEnabled %02X%s" % (
                    routine.name, how, being_debugged, kd, ", the breakpoint raised" if raises else "")
                names = [name for name, _ in emulation.calls]
                details = {name: info for name, info in emulation.calls}
                breaks = being_debugged or bool(kd & sysdll_routines.KD_DEBUGGER_CONNECTED)
                expected = (["DbgBreakPoint"] if breaks else []) + (["RtlUnwind"] if raises else []) + [
                    "LdrShutdownThread", "NtFreeVirtualMemory", "NtTerminateThread"]
                check(fault is None and emulation.terminated and emulation.handler_returned is None,
                      "%s -- runs to NtTerminateThread without a fault" % description, str(fault))
                check(names == expected, "%s -- the calls: %s" % (description, ", ".join(expected)), str(names))
                if names != expected:
                    continue
                if breaks:
                    installed = details["DbgBreakPoint"]["chain"]
                    check(installed != BREAKIN_CHAIN_HEAD and BREAKIN_STACK_BASE <= installed < BREAKIN_STACK_BASE +
                          BREAKIN_STACK_SIZE and details["DbgBreakPoint"]["next"] == BREAKIN_CHAIN_HEAD,
                          "%s -- DbgBreakPoint inside the routine's exception record (on the stack, chained to "
                          "the thread's)" % description, "%#x" % installed)
                if raises:
                    unwind = details["RtlUnwind"]
                    check(unwind["target"] == details["DbgBreakPoint"]["chain"] and unwind["record"] == 0 and
                          unwind["value"] == 0,
                          "%s -- the global unwind to the routine's own record" % description, str(unwind))
                shutdown = details["LdrShutdownThread"]
                check(shutdown["chain"] == BREAKIN_CHAIN_HEAD and shutdown["esp"] == emulation.entry_esp - 4,
                      "%s -- LdrShutdownThread with the thread's stack as it started (the record popped), the "
                      "exception chain as the thread had it" % description, str(shutdown))
                free = details["NtFreeVirtualMemory"]
                check(free["process"] == 0xFFFFFFFF and free["base"] == BREAKIN_STACK_BASE and free["size"] == 0 and
                      free["free_type"] == sysdll_routines.MEM_RELEASE and
                      exit_stack_low <= free["esp"] < exit_stack_top and
                      exit_stack_low <= free["base_at"] < exit_stack_top and
                      exit_stack_low <= free["size_at"] < exit_stack_top,
                      "%s -- the stack's whole reservation (TEB.DeallocationStack) released, from the stack "
                      "in the TEB" % description, str(free))
                terminate = details["NtTerminateThread"]
                check(terminate["thread"] == 0xFFFFFFFE and terminate["exit_status"] == 0 and
                      terminate["chain"] == BREAKIN_CHAIN_HEAD and exit_stack_low <= terminate["esp"] < exit_stack_top
                      and emulation.stack_freed,
                      "%s -- NtTerminateThread(NtCurrentThread(), STATUS_SUCCESS) after it, nothing on the freed "
                      "stack" % description, str(terminate))
    # An unwind passing through the routine's record: ExceptionContinueSearch,
    # nothing else done.
    handler = IMAGE_BASE + ROUTINE_RVA + sysdll_routines.ENTRY_HEADER_BYTES + 5
    for flags in (EXCEPTION_UNWINDING, EXCEPTION_EXIT_UNWIND, EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND,
                  EXCEPTION_UNWINDING | 0x1):
        emulation = RemoteBreakinEmulation(routine, False, 0)
        returned, calls = emulation.call_handler(handler, flags)
        check(returned == sysdll_routines.EXCEPTION_CONTINUE_SEARCH and not calls,
              "%s (%s): its handler lets an unwind pass (flags %#x): ExceptionContinueSearch, nothing called"
              % (routine.name, how, flags), "%r %r" % (returned, calls))


CONTRACT_CHECKS = {"token": token_contract_checks, "wait": wait_contract_checks, "query": query_contract_checks,
                   "loader_thunk": loader_thunk_contract_checks, "console_server": console_server_contract_checks,
                   "fast_system_call": fast_system_call_contract_checks,
                   "remote_breakin": remote_breakin_contract_checks}


def main():
    work = tempfile.mkdtemp(prefix="sysdll_routines_", dir=os.environ.get("TMPDIR"))
    check(set(CONTRACTS) == set(sysdll_routines.CATALOGUE), "every routine of the catalogue has a contract here")
    for routine in sysdll_routines.CATALOGUE.values():
        if routine.name not in CONTRACTS:
            continue
        shape_checks(routine)
        listing_checks(routine, work)
        check(all(isinstance(entry[1], (str, Call, ServiceNumber)) for entry in routine.listing),
              "%s: every listing entry is bytes, a call or a service number" % routine.name)
        contract_checks = CONTRACT_CHECKS[CONTRACTS[routine.name]["kind"]]
        contract_checks(routine, intercepted=False)
        contract_checks(routine, intercepted=True)
    wait_dead_stack_control_checks()
    service_number_reading_checks()
    shutil.rmtree(work, ignore_errors=True)
    return report()


if __name__ == "__main__":
    sys.exit(main())
