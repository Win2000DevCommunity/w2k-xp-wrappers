#!/usr/bin/env python3
"""
sysdll_routines.py -- the machine-code routines ExWrapper places INSIDE an
augmented Windows 2000 system DLL: the one catalogue the build
(tools/extend_pe_exports.py, driven by tools/augment_sysrepl_office.py), the
recipe writer (tools/sysdll_recipe.py) and the tests share.

Why a routine and not a forwarder
---------------------------------
Almost every function ExWrapper adds to a Windows 2000 system DLL is a
FORWARDER export ("ExNtdll.RtlCaptureContext"): the loader and GetProcAddress
follow it into the ExWrapper module that implements the function. That is all
a program needs when it only CALLS the function.

A few programs do more: they patch the function's first bytes in memory to
intercept it, and for that the export must be code in the DLL's own image.
Chromium's sandbox -- Google Chrome 49 (the last Chrome for Windows XP) and
every Chromium Embedded program of that time -- intercepts ntdll's
NtOpenProcessTokenEx and NtOpenThreadTokenEx in each sandboxed process when it
runs on Windows XP (sandbox/win/src/policy_broker.cc, SetupBasicInterceptions):
it finds each function with its own PE reader (base::win::PEImage), which
answers (FARPROC)-1 for a forwarder, then reads 16 bytes there. With a
forwarder the read fails, SetupAllInterceptions fails, the broker's AddTarget
fails and it terminates the process it has just created -- no renderer, no GPU
process, no utility process ever runs (observed on Windows 2000 with
Chrome 49: TerminateProcess from SpawnTarget, the child ended "before the
loader breakpoint"). On Windows XP both names are system-service stubs inside
ntdll, i.e. real code at an RVA of ntdll.

The second case is an export the DLL ALREADY HAS whose answer Windows XP's
kernel gives differently -- ntdll's NtWaitForMultipleObjects (see its routine
below). A redirect to an ExWrapper module would make every process that
imports the name load that module; ntdll's imports reach every process, the
native ones (smss, csrss, autochk) among them, which must load nothing but
ntdll. A routine REROUTES the existing export instead: the export points at
the routine, the routine reaches the DLL's original service, and nothing else
is loaded anywhere.

A routine is that code: a short, self-contained x86 function placed in the
DLL's appended section (".exfwd", which is then marked executable), exported
at an RVA of the DLL like any of its own functions. It may call the DLL's OWN
exported functions -- each rel32 call is resolved against the very DLL being
augmented, so it reaches the machine's own copy of them, in the machine's
language and at its update level -- and nothing else: no imports, no data
outside its own bytes, no absolute addresses. It therefore needs no base relocation and runs at whatever
address the DLL is loaded. A routine that wraps a system service which may
BLOCK (a wait) enters the kernel itself, as the service's stub does, instead
of calling the stub: its stack below the caller's return address must stay
empty while the thread waits (WAIT_FOR_MULTIPLE_OBJECTS says why).

The entry shape
---------------
Every routine starts with a 16-byte header: a 5-byte `jmp rel32` to its body
and 11 bytes of INT3. That is the shape in-place interceptors handle for a
function that is not a system-service stub:
  * Chromium's sandbox (its default "relaxed" interceptions) reads 16 bytes,
    recognises the leading jump ("plain old entry point patch"), keeps a
    relocated copy of it as the original function and overwrites those
    5 bytes with a jump to its own thunk;
  * Detours / MinHook relocate a leading jump the same way.
An interceptor that reads or writes up to 16 bytes at the entry never reaches
the body; the INT3s are never executed.

The record
----------
Each Routine is an annotated listing: per instruction its bytes, its assembly
text (llvm-mc's Intel syntax) and a comment. The listing IS the source of the
routine: test/host/sysdll_routines_hosttest.py assembles the assembly column
with llvm-mc and checks it gives exactly these bytes, then runs every routine
in the CPU emulator (Unicorn) against its contract. A Call(...) instruction is
a rel32 call to one of the DLL's own exports, by name; its four displacement
bytes are zero in the template and resolved where the routine is placed. A
ServiceNumber(...) instruction is `mov eax, imm32` loading the system-service
number of one of the DLL's own exports, by name -- an export that must be a
Windows 2000 system-service stub, whose number is read from the machine's own
copy where the routine is placed (zero in the template).

Exporting a routine: as a NEW export ("entry" in the recipe: the names
Windows XP added, NtOpenProcessTokenEx & co.), or by REROUTING existing
exports ("reroute": the export's name and ordinal stay, its address becomes the
routine's; the original code stays where it is, and the routine's own calls
reach it).

The third case is a process that must start even when an ExWrapper module is
missing: csrss. The augmented winsrv's ConServerDllInitialization forwards to
a routine in ntdll that loads ExConsrv.dll and falls back to winsrv's own code
when it cannot (CONSOLE_SERVER_INITIALIZATION below) -- a forwarder straight
to ExConsrv would stop the machine at boot if the file were ever missing.

The fourth case is code whose very bytes are an interface: Windows XP's
fast system call entries, KiFastSystemCall, KiFastSystemCallRet and
KiIntSystemCall (FAST_SYSTEM_CALL below). The kernel publishes their addresses
in SharedUserData and enters user mode at one of them, and programs written for
XP call [7FFE0300h] or read the code itself; such a routine is HEADER-LESS --
exactly XP's bytes -- and exports several entries inside it, each at its offset
(the recipe's "entry ... ROUTINE+OFFSET").

Adding a routine: only for a function that must be code inside the system DLL
(an in-place interceptor patches it, the export already exists in a DLL every
process loads, a process that may not depend on an ExWrapper module calls it,
or its bytes are Windows XP's interface). Everything else stays a forwarder
into an ExWrapper module, where it can be written in C.
"""
import struct

# Length of the entry header every routine starts with (see "The entry shape").
ENTRY_HEADER_BYTES = 16

# Routines are placed at this alignment in the new section, as compilers align
# functions; the header's 16 bytes then never straddle a 16-byte boundary.
ROUTINE_ALIGNMENT = 16

# x86 opcode of `call rel32`: the byte before each call field.
CALL_REL32_OPCODE = 0xE8

# Windows' value for an invalid argument (ntstatus.h).
STATUS_INVALID_PARAMETER = 0xC000000D

# The one object attribute Windows XP's token-opening services accept
# (OBJ_KERNEL_HANDLE, winternl.h); every other bit is refused.
OBJ_KERNEL_HANDLE = 0x00000200


class Call:
    """A `call rel32` to one of the augmented DLL's own exports (by name)."""

    def __init__(self, export):
        self.export = export


# x86 opcode of `mov eax, imm32`: the byte before each service-number field.
MOV_EAX_IMM32_OPCODE = 0xB8

# Windows 2000's system-service stub, as ntdll (and every user-mode DLL that
# enters the kernel) has one per service:
#     B8 nn nn nn nn    mov eax, <service number>
#     8D 54 24 04       lea edx, [esp+4]      ; the caller's arguments
#     CD 2E             int 2Eh               ; KiSystemService
#     C2 xx xx | C3     ret <argument bytes> | ret
# Windows XP enters through SharedUserData's SystemCall pointer instead
# (sysenter); the augmented DLLs are Windows 2000's, so only this shape is
# read -- and anything else is refused, never guessed at.
SYSTEM_SERVICE_ARGUMENTS = bytes.fromhex("8D 54 24 04")     # lea edx, [esp+4]
SYSTEM_SERVICE_TRAP = bytes.fromhex("CD 2E")                # int 2Eh
SYSTEM_SERVICE_STUB_BYTES = 14                              # the longest form, ret imm16 included


class ServiceNumber:
    """`mov eax, imm32` loading the system-service number of one of the
    augmented DLL's own exports (by name). That export must be a Windows 2000
    system-service stub (see system_service_number); its number is read from
    the machine's own copy where the routine is placed, so the routine enters
    the kernel exactly as that stub does, on whatever service pack the
    machine runs."""

    def __init__(self, export):
        self.export = export


def system_service_number(stub):
    """The service number a Windows 2000 system-service stub loads, or None
    when `stub` (the bytes at the export, at least SYSTEM_SERVICE_STUB_BYTES
    when it ends in ret imm16) is not exactly that stub."""
    if stub is None or len(stub) < 12 or stub[0] != MOV_EAX_IMM32_OPCODE:
        return None
    if stub[5:9] != SYSTEM_SERVICE_ARGUMENTS or stub[9:11] != SYSTEM_SERVICE_TRAP:
        return None
    if stub[11] == 0xC3:                                    # ret (a service without arguments)
        return struct.unpack_from("<I", stub, 1)[0]
    if stub[11] == 0xC2 and len(stub) >= SYSTEM_SERVICE_STUB_BYTES:
        return struct.unpack_from("<I", stub, 1)[0]
    return None


class RoutineError(Exception):
    pass


class Routine:
    """A routine of the catalogue.

    name        the routine's name in the recipe ("routine NAME ...") and here
    exports     the export names that point at it (Nt and Zw names share code,
                as in Windows XP's ntdll), each at its entry offset (see
                entries)
    summary     what it does, for the reader of the recipe and the tests
    listing     [(label, encoding, assembly, comment)]: encoding is a hex
                string of the instruction's bytes, a Call or a ServiceNumber;
                label names the instruction for branches ("" for none)
    entry_header  True (every routine but an interface's): the code starts
                with the 16-byte entry header (see "The entry shape"); False:
                the code is exactly the given bytes (FAST_SYSTEM_CALL)
    entries     {export name: offset of its entry in the code}; an export not
                listed enters at offset 0
    """

    def __init__(self, name, exports, summary, listing, entry_header=True, entries=None):
        self.name = name
        self.exports = tuple(exports)
        self.summary = summary
        self.listing = tuple(listing)
        self.entry_header = entry_header
        self.entries = dict(entries or {})
        code = bytearray()
        calls = []
        services = []
        for _label, encoding, _assembly, _comment in self.listing:
            if isinstance(encoding, Call):
                code.append(CALL_REL32_OPCODE)
                calls.append((len(code), encoding.export))     # offset of the rel32 field
                code += b"\0\0\0\0"
            elif isinstance(encoding, ServiceNumber):
                code.append(MOV_EAX_IMM32_OPCODE)
                services.append((len(code), encoding.export))  # offset of the imm32 field
                code += b"\0\0\0\0"
            else:
                code += bytes.fromhex(encoding)
        self.code = bytes(code)
        self.calls = tuple(calls)
        self.services = tuple(services)
        if entry_header and (len(self.code) < ENTRY_HEADER_BYTES or self.code[0] != 0xE9):
            raise RoutineError("%s: a routine starts with the 16-byte entry header" % name)
        if any(not 0 <= offset < len(self.code) for offset in self.entries.values()):
            raise RoutineError("%s: an entry lies outside the routine" % name)

    def entry_offset(self, export):
        """Where the export `export` enters the routine (0 unless listed)."""
        return self.entries.get(export, 0)

    def resolved(self, routine_rva, export_code_rva, export_service_number=None):
        """The routine's bytes as placed at `routine_rva` of a DLL: each call
        resolved with export_code_rva(name) -> the RVA of that export's code,
        each service-number field filled with export_service_number(name) ->
        the number that export's system-service stub loads."""
        code = bytearray(self.code)
        for offset, export in self.calls:
            target = export_code_rva(export)
            struct.pack_into("<i", code, offset, target - (routine_rva + offset + 4))
        for offset, export in self.services:
            number = export_service_number(export) if export_service_number else None
            if number is None:
                raise RoutineError("%s: %s is not a Windows 2000 system-service stub here" % (self.name, export))
            struct.pack_into("<I", code, offset, number)
        return bytes(code)

    def recipe_calls(self):
        """The fields as the recipe writes them, in the order they occur:
        "call@36=NtOpenProcessToken,service@17=NtWaitForMultipleObjects,..."
        or "-" for none."""
        fields = sorted([(offset, "call", export) for offset, export in self.calls] +
                        [(offset, "service", export) for offset, export in self.services])
        if not fields:
            return "-"
        return ",".join("%s@%d=%s" % (kind, offset, export) for offset, kind, export in fields)

    def recipe_line(self):
        """The recipe's definition line of this routine."""
        return "routine %s %s %s" % (self.name, self.code.hex().upper(), self.recipe_calls())

    def recipe_entry(self, offset):
        """How the recipe names the entry at `offset`: "NAME" or "NAME+OFFSET"."""
        return self.name if offset == 0 else "%s+%d" % (self.name, offset)


class RoutineEntry:
    """An export at an entry INSIDE a routine (the build's additions:
    KiFastSystemCallRet is FAST_SYSTEM_CALL at offset 4)."""

    def __init__(self, routine, offset):
        if not 0 <= offset < len(routine.code):
            raise RoutineError("%s: entry %d lies outside the routine" % (routine.name, offset))
        self.routine = routine
        self.offset = offset


# ---------------------------------------------------------------------------
# ntdll: Windows XP's token-opening services (NtOpenProcessTokenEx,
# NtOpenThreadTokenEx and their Zw names).
#
# What Windows XP's kernel does (ntoskrnl 5.1.2600.5512, read with its
# symbols): the Ex form is the service and the old one calls it with
# HandleAttributes 0.
#   - HandleAttributes may hold OBJ_KERNEL_HANDLE and nothing else; any other
#     bit -- OBJ_INHERIT included -- gives STATUS_INVALID_PARAMETER, before
#     anything else is looked at;
#   - for a caller in user mode the attribute is then dropped (a kernel handle
#     is for kernel-mode callers) and TokenHandle is probed for writing;
#   - the token is opened as the old service opens it.
# So from user mode the Ex service is exactly the old one once its attributes
# have passed that check -- and the routine is that: the check, then Windows
# 2000's own NtOpenProcessToken / NtOpenThreadToken (the machine's ntdll
# exports them), which probe TokenHandle and open the token the same way.
# ---------------------------------------------------------------------------

OPEN_PROCESS_TOKEN_EX = Routine(
    "OpenProcessTokenEx",
    ("NtOpenProcessTokenEx", "ZwOpenProcessTokenEx"),
    "NTSTATUS NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, HandleAttributes, "
    "TokenHandle): Windows XP's attribute check, then ntdll's own NtOpenProcessToken",
    (
        # entry header
        ("",          "E9 0B 00 00 00", "{disp32} jmp body",
         "entry: to the body (the shape in-place interceptors relocate)"),
        ("",          "CC CC CC CC CC CC CC CC CC CC CC", ".fill 11, 1, 0xCC",
         "11 x INT3, never executed: the rest of the 16 bytes interceptors read"),
        # body -- stdcall, on entry: [esp+4] ProcessHandle, [esp+8] DesiredAccess,
        # [esp+0Ch] HandleAttributes, [esp+10h] TokenHandle
        ("body",      "F7 44 24 0C FF FD FF FF", "test dword ptr [esp+0x0C], 0xFFFFFDFF",
         "HandleAttributes: any bit but OBJ_KERNEL_HANDLE?"),
        ("",          "75 14", "jnz invalid_parameter",
         "-> STATUS_INVALID_PARAMETER, before anything else"),
        ("",          "FF 74 24 10", "push dword ptr [esp+0x10]",
         "TokenHandle (ESP-relative operands use ESP before the push)"),
        ("",          "FF 74 24 0C", "push dword ptr [esp+0x0C]",
         "DesiredAccess (one push down: [esp+8] is now [esp+0Ch])"),
        ("",          "FF 74 24 0C", "push dword ptr [esp+0x0C]",
         "ProcessHandle (two pushes down: [esp+4] is now [esp+0Ch])"),
        ("",          Call("NtOpenProcessToken"), "call NtOpenProcessToken",
         "Windows 2000's own service: probes TokenHandle, opens the token"),
        ("",          "C2 10 00", "ret 0x10",
         "its status in EAX; pop the 4 arguments (stdcall)"),
        ("invalid_parameter", "B8 0D 00 00 C0", "mov eax, 0xC000000D",
         "STATUS_INVALID_PARAMETER"),
        ("",          "C2 10 00", "ret 0x10", "pop the 4 arguments"),
    ))

OPEN_THREAD_TOKEN_EX = Routine(
    "OpenThreadTokenEx",
    ("NtOpenThreadTokenEx", "ZwOpenThreadTokenEx"),
    "NTSTATUS NtOpenThreadTokenEx(ThreadHandle, DesiredAccess, OpenAsSelf, HandleAttributes, "
    "TokenHandle): Windows XP's attribute check, then ntdll's own NtOpenThreadToken",
    (
        # entry header
        ("",          "E9 0B 00 00 00", "{disp32} jmp body",
         "entry: to the body (the shape in-place interceptors relocate)"),
        ("",          "CC CC CC CC CC CC CC CC CC CC CC", ".fill 11, 1, 0xCC",
         "11 x INT3, never executed: the rest of the 16 bytes interceptors read"),
        # body -- stdcall, on entry: [esp+4] ThreadHandle, [esp+8] DesiredAccess,
        # [esp+0Ch] OpenAsSelf, [esp+10h] HandleAttributes, [esp+14h] TokenHandle
        ("body",      "F7 44 24 10 FF FD FF FF", "test dword ptr [esp+0x10], 0xFFFFFDFF",
         "HandleAttributes: any bit but OBJ_KERNEL_HANDLE?"),
        ("",          "75 18", "jnz invalid_parameter",
         "-> STATUS_INVALID_PARAMETER, before anything else"),
        ("",          "FF 74 24 14", "push dword ptr [esp+0x14]",
         "TokenHandle (ESP-relative operands use ESP before the push)"),
        ("",          "FF 74 24 10", "push dword ptr [esp+0x10]",
         "OpenAsSelf (one push down: [esp+0Ch] is now [esp+10h])"),
        ("",          "FF 74 24 10", "push dword ptr [esp+0x10]",
         "DesiredAccess (two pushes down: [esp+8] is now [esp+10h])"),
        ("",          "FF 74 24 10", "push dword ptr [esp+0x10]",
         "ThreadHandle (three pushes down: [esp+4] is now [esp+10h])"),
        ("",          Call("NtOpenThreadToken"), "call NtOpenThreadToken",
         "Windows 2000's own service: probes TokenHandle, opens the token"),
        ("",          "C2 14 00", "ret 0x14",
         "its status in EAX; pop the 5 arguments (stdcall)"),
        ("invalid_parameter", "B8 0D 00 00 C0", "mov eax, 0xC000000D",
         "STATUS_INVALID_PARAMETER"),
        ("",          "C2 14 00", "ret 0x14", "pop the 5 arguments"),
    ))

# ---------------------------------------------------------------------------
# ntdll: NtWaitForMultipleObjects (and ZwWaitForMultipleObjects) answering a
# satisfied WaitAll wait as Windows XP's kernel answers it.
#
# Both kernels satisfy a WaitAll wait the same way -- every object signalled
# at once, each acquired -- but they report it differently once the waiting
# thread had to block (ntoskrnl 5.0.2195.7045 and 5.1.2600.5512,
# reverse-engineered; XP's with its symbols):
#   - Windows 2000's KiWaitTest, run by the thread whose signal completes the
#     wait, satisfies it there (KiWaitSatisfyAll) and wakes the waiter with
#     that object's WaitKey ORed into its WaitStatus (KiUnwaitThread):
#     STATUS_WAIT_0 + n, or STATUS_ABANDONED_WAIT_0 + n when a mutant was
#     abandoned, where n is the index of the object signalled last;
#   - Windows XP's KiWaitTest wakes a WaitAll waiter with STATUS_KERNEL_APC
#     only; the waiter's own KeWaitForMultipleObjects loop finds every object
#     signalled, satisfies the wait and returns its WaitStatus: STATUS_WAIT_0,
#     or STATUS_ABANDONED_WAIT_0 (KiWaitSatisfyAll sets it for an abandoned
#     mutant) -- never an index.
# A wait satisfied at once, without blocking, gives STATUS_WAIT_0 /
# STATUS_ABANDONED_WAIT_0 on both. So a program written for Windows XP that
# tests WaitForMultipleObjects(..., TRUE, ...) == WAIT_OBJECT_0 works on XP
# every time and on Windows 2000 only when the last object signalled was the
# first of the array (observed: WAIT_OBJECT_0 + 3 for four threads waited
# for, the last one ending last).
#
# The routine is XP's answer at the system-service boundary: Windows 2000's
# own service, then, for a WaitAll wait (WaitType 0, WaitAll in WAIT_TYPE)
# that it reports satisfied, the index taken out -- STATUS_WAIT_1..63 become
# STATUS_WAIT_0, STATUS_ABANDONED_WAIT_1..63 become STATUS_ABANDONED_WAIT_0.
# Every other answer (a WaitAny wait's index, STATUS_TIMEOUT, STATUS_ALERTED,
# STATUS_USER_APC, every error) is passed on unchanged. kernel32's
# WaitForMultipleObjects(Ex) -- and so user32's MsgWaitForMultipleObjects(Ex)
# and ole32's CoWaitForMultipleHandles -- reach it through ntdll's export.
#
# The routine enters the kernel ITSELF, exactly as ntdll's stub does (the
# service number read from the machine's own stub, EDX at the caller's
# arguments, int 2Eh), instead of calling that stub: while the thread waits --
# seconds, minutes, forever -- nothing of the routine may lie on the stack
# below the caller's return address, because Windows 2000's own components
# write there. Observed on Windows 2000 SP4 + Rollup 1 on a network:
# lmhsvc.dll (the TCP/IP NetBIOS Helper, inside services.exe) sends NetBT an
# asynchronous IOCTL whose I/O status block lies in a function's frame that
# has returned by the time the request completes; it then waits in
# NtWaitForMultipleObjects. When a name query arrives, the I/O manager writes
# the status block 0x18..0x1C bytes below the waiter's return address. With
# the stub there the bytes are dead; a routine that had pushed five arguments
# and a return address had its return address replaced by
# IoStatus.Information (0): the wait returned to address 0, services.exe's
# exception filter broke into a debugger that was not there until the stack
# ran out, csrss ended services.exe (STATUS_ABANDONED) and winlogon restarted
# the machine every few minutes. With the trap taken here the stack during
# the wait is the stub's own -- the caller's return address and nothing below
# it -- on every machine.
# ---------------------------------------------------------------------------

# The wait results the routine normalises (ntstatus.h): a satisfied wait's
# object index lies in 0..MAXIMUM_WAIT_OBJECTS-1 above each base.
STATUS_WAIT_0 = 0x00000000
STATUS_ABANDONED_WAIT_0 = 0x00000080
MAXIMUM_WAIT_OBJECTS = 64
WAIT_TYPE_WAIT_ALL = 0             # WAIT_TYPE: WaitAll = 0, WaitAny = 1

WAIT_FOR_MULTIPLE_OBJECTS = Routine(
    "WaitForMultipleObjects",
    ("NtWaitForMultipleObjects", "ZwWaitForMultipleObjects"),
    "NTSTATUS NtWaitForMultipleObjects(Count, Handles, WaitType, Alertable, Timeout): "
    "ntdll's own service, entered as its stub enters it, then a satisfied WaitAll wait answered as "
    "Windows XP's kernel answers it (STATUS_WAIT_0 / STATUS_ABANDONED_WAIT_0, no object index)",
    (
        # entry header
        ("",          "E9 0B 00 00 00", "{disp32} jmp body",
         "entry: to the body (the shape in-place interceptors relocate)"),
        ("",          "CC CC CC CC CC CC CC CC CC CC CC", ".fill 11, 1, 0xCC",
         "11 x INT3, never executed: the rest of the 16 bytes interceptors read"),
        # body -- stdcall, on entry: [esp+4] Count, [esp+8] Handles,
        # [esp+0Ch] WaitType, [esp+10h] Alertable, [esp+14h] Timeout
        ("body",      ServiceNumber("NtWaitForMultipleObjects"), "mov eax, 0",
         "EAX = the service number ntdll's own stub loads (filled where the routine is placed)"),
        ("",          "8D 54 24 04", "lea edx, [esp+0x4]",
         "EDX = the caller's five arguments, where the stub points the kernel"),
        ("",          "CD 2E", "int 0x2E",
         "Windows 2000's own service; ESP still at the caller's return address (see above)"),
        ("",          "83 7C 24 0C 00", "cmp dword ptr [esp+0x0C], 0",
         "the caller's WaitType: WaitAll (0)?"),
        ("",          "75 17", "jne done",
         "a WaitAny wait (or an invalid type, refused already): its status as it is"),
        ("",          "83 F8 3F", "cmp eax, 0x3F",
         "STATUS_WAIT_0 + n, n an object index (0..63)?"),
        ("",          "77 05", "ja not_wait_index",
         "-> the abandoned range, or any other status"),
        ("",          "31 C0", "xor eax, eax",
         "STATUS_WAIT_0: all objects signalled, no index (Windows XP's answer)"),
        ("",          "C2 14 00", "ret 0x14",
         "pop the 5 arguments (stdcall)"),
        ("not_wait_index", "8D 48 80", "lea ecx, [eax-0x80]",
         "ECX = status - STATUS_ABANDONED_WAIT_0 (ECX is the caller's scratch register)"),
        ("",          "83 F9 3F", "cmp ecx, 0x3F",
         "STATUS_ABANDONED_WAIT_0 + n, n an object index (0..63)?"),
        ("",          "77 05", "ja done",
         "no: STATUS_TIMEOUT, STATUS_ALERTED, STATUS_USER_APC or an error, as it is"),
        ("",          "B8 80 00 00 00", "mov eax, 0x80",
         "STATUS_ABANDONED_WAIT_0: all signalled, a mutant abandoned, no index"),
        ("done",      "C2 14 00", "ret 0x14",
         "the status in EAX; pop the 5 arguments (stdcall)"),
    ))

# ---------------------------------------------------------------------------
# ntdll: NtQuerySystemInformation (and ZwQuerySystemInformation) giving
# Windows XP's answers that need the kernel (DEFERRED_LOWLEVEL.md, A8, A12,
# A13).
#
# Windows XP's kernel answers both process classes from one routine,
# ExpGetProcessInformation, which keeps counting when an entry does not fit
# and names every process after its whole image file name. Windows 2000's
# kernel differs:
#   * SystemProcessInformation (class 5) given a buffer too small reports 0 in
#     ReturnLength -- a caller that sizes its buffer from it never gets the
#     answer. Chrome 49's crash handler (Crashpad's ProcessReaderWin: 16 KB
#     first, then the size reported plus 4 KB, twenty tries) stays at 4 KB,
#     never finds the crashed process's threads and writes no dump;
#   * class 5's image names are the first 15 characters of the image file
#     name, each cut to its low byte ("steamwebhelper.exe" is
#     "steamwebhelper.", and names in Cyrillic, Greek, Chinese... come out
#     unreadable) -- in every task list and in Toolhelp's szExeFile;
#   * SystemExtendedProcessInformation (class 57) -- class 5 with each
#     thread's kernel stack and Win32 start address and each process's page
#     directory -- does not exist;
#   * SystemExtendedHandleInformation (class 64) -- every handle with
#     full-width process ids and handle values -- does not exist either (class
#     16 keeps 16 bits of each). Crashpad reads the crashed process's handles
#     with it for the dump's handle list;
#   * SystemNumaProcessorMap (55) and SystemNumaAvailableMemory (60) -- each
#     node's processors and free memory, which Windows XP's kernel32 NUMA
#     functions read -- do not exist either.
# All of it needs kernel mode: ExWrapper's driver ExNtos.sys answers the five
# classes through its device \Device\ExNtos (modules/exntos/exntos_procinfo.c,
# exntos_imagename.c, exntos_handleinfo.c, exntos_numa.c), from Windows 2000's
# own process list, sections, handle tables, processors and free pages.
#
# The routine is the way there:
#   * classes 5, 55, 57, 60 and 64 are sent to the device; every other class
#     goes to Windows 2000's own service, untouched;
#   * the request (IOCTL_EXNTOS_QUERY_SYSTEM_INFORMATION) is the caller's four
#     arguments as they lie on the stack; the device is opened for the call
#     (SYNCHRONIZE, synchronous I/O) and closed again, and the request's status
#     is the answer;
#   * a request the driver answers STATUS_INVALID_INFO_CLASS -- its "not
#     served here", for a kernel it did not verify or without memory for its
#     snapshot -- goes to Windows 2000's own service, and so does every one
#     when the device cannot be opened (no driver): the caller then gets
#     Windows 2000's own answer (class 5 as it always gave it; classes 57 and
#     64 unknown).
# The device's name is in the routine's own bytes (a call over it pushes its
# address), so the routine stays free of data and absolute addresses. It lies
# at a 4-byte boundary of the routine (routines are placed 16-byte aligned):
# NtOpenFile probes a UNICODE_STRING's buffer for WCHAR alignment and refuses
# an odd one with STATUS_DATATYPE_MISALIGNMENT.
# ---------------------------------------------------------------------------

SYSTEM_PROCESS_INFORMATION = 5
SYSTEM_NUMA_PROCESSOR_MAP = 55
SYSTEM_EXTENDED_PROCESS_INFORMATION = 57
SYSTEM_NUMA_AVAILABLE_MEMORY = 60
SYSTEM_EXTENDED_HANDLE_INFORMATION = 64
# The classes the routine sends to the driver.
DRIVER_INFORMATION_CLASSES = (SYSTEM_PROCESS_INFORMATION, SYSTEM_NUMA_PROCESSOR_MAP,
                              SYSTEM_EXTENDED_PROCESS_INFORMATION, SYSTEM_NUMA_AVAILABLE_MEMORY,
                              SYSTEM_EXTENDED_HANDLE_INFORMATION)
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
# The driver's "not served here" (modules/exntos/exntos_procinfo.c,
# EXNTOS_NOT_SERVED_HERE): Windows 2000's own service answers instead.
STATUS_INVALID_INFO_CLASS = 0xC0000003
EXNTOS_DEVICE_NAME = "\\Device\\ExNtos"
# CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
IOCTL_EXNTOS_QUERY_SYSTEM_INFORMATION = 0x00222000
# The request: the caller's four arguments (class, buffer, length, ReturnLength).
EXNTOS_QUERY_REQUEST_BYTES = 16
# The values the routine passes to NtOpenFile.
SYNCHRONIZE = 0x00100000
FILE_SHARE_READ_WRITE = 0x00000003
FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
OBJ_CASE_INSENSITIVE = 0x00000040


def _utf16_words(text):
    """The `.short` operands of a UTF-16 string, for the listing."""
    return ", ".join("0x%02X" % ord(character) for character in text)


def _utf16_bytes(text):
    return " ".join("%02X 00" % ord(character) for character in text)


QUERY_SYSTEM_INFORMATION = Routine(
    "QuerySystemInformation",
    ("NtQuerySystemInformation", "ZwQuerySystemInformation"),
    "NTSTATUS NtQuerySystemInformation(SystemInformationClass, SystemInformation, Length, ReturnLength): "
    "classes 5, 55, 57, 60 and 64 (Windows XP's SystemProcessInformation, SystemNumaProcessorMap, "
    "SystemExtendedProcessInformation, SystemNumaAvailableMemory and SystemExtendedHandleInformation) answered "
    "by ExNtos.sys through \\Device\\ExNtos; every other class -- and these five when the device is not there "
    "or does not serve them -- by ntdll's own service",
    (
        # entry header
        ("",          "E9 0B 00 00 00", "{disp32} jmp body",
         "entry: to the body (the shape in-place interceptors relocate)"),
        ("",          "CC CC CC CC CC CC CC CC CC CC CC", ".fill 11, 1, 0xCC",
         "11 x INT3, never executed: the rest of the 16 bytes interceptors read"),
        # body -- stdcall, on entry: [esp+4] SystemInformationClass,
        # [esp+8] SystemInformation, [esp+0Ch] Length, [esp+10h] ReturnLength
        ("body",      "8B 44 24 04", "mov eax, dword ptr [esp+0x04]", "EAX = SystemInformationClass"),
        ("",          "83 F8 05", "cmp eax, 5", "SystemProcessInformation?"),
        ("",          "74 2C", "je ask_driver", "-> the driver answers it"),
        ("",          "83 F8 37", "cmp eax, 55", "SystemNumaProcessorMap?"),
        ("",          "74 27", "je ask_driver", "-> the driver answers it"),
        ("",          "83 F8 39", "cmp eax, 57", "SystemExtendedProcessInformation?"),
        ("",          "74 22", "je ask_driver", "-> the driver answers it"),
        ("",          "83 F8 3C", "cmp eax, 60", "SystemNumaAvailableMemory?"),
        ("",          "74 1D", "je ask_driver", "-> the driver answers it"),
        ("",          "83 F8 40", "cmp eax, 64", "SystemExtendedHandleInformation?"),
        ("",          "74 18", "je ask_driver", "-> the driver answers it"),
        ("native",    "FF 74 24 10", "push dword ptr [esp+0x10]",
         "ReturnLength (ESP-relative operands use ESP before the push)"),
        ("",          "FF 74 24 10", "push dword ptr [esp+0x10]",
         "Length (one push down: [esp+0Ch] is now [esp+10h])"),
        ("",          "FF 74 24 10", "push dword ptr [esp+0x10]",
         "SystemInformation (two pushes down)"),
        ("",          "FF 74 24 10", "push dword ptr [esp+0x10]",
         "SystemInformationClass (three pushes down)"),
        ("",          Call("NtQuerySystemInformation"), "call NtQuerySystemInformation",
         "Windows 2000's own service (the stub ntdll had at this name); pops its 4 arguments"),
        ("",          "C2 10 00", "ret 0x10", "its status in EAX; pop the 4 arguments (stdcall)"),
        # the driver: a frame -- [ebp+8] the caller's four arguments, which
        # are the request; locals pushed in turn: [ebp-4] the device handle,
        # [ebp-0Ch] IO_STATUS_BLOCK, [ebp-14h] UNICODE_STRING (the name),
        # [ebp-2Ch] OBJECT_ATTRIBUTES
        ("ask_driver", "55", "push ebp", "a frame for the locals"),
        ("",          "89 E5", "mov ebp, esp", ""),
        ("",          "31 C0", "xor eax, eax", "EAX = 0 for the fields below"),
        ("",          "50", "push eax", "[ebp-4]: the device handle, 0 until opened"),
        ("",          "50", "push eax", "[ebp-8]: IO_STATUS_BLOCK.Information"),
        ("",          "50", "push eax",
         "[ebp-0Ch]: IO_STATUS_BLOCK.Status (these sizes put the name at a 4-byte boundary: the kernel "
         "refuses a UNICODE_STRING whose buffer is not WCHAR-aligned)"),
        ("",          "E8 1C 00 00 00", "call after_name",
         "pushes the device name's address -- [ebp-10h], UNICODE_STRING.Buffer -- and goes on past it"),
        ("device_name", _utf16_bytes(EXNTOS_DEVICE_NAME[0:7]), ".short " + _utf16_words(EXNTOS_DEVICE_NAME[0:7]),
         "L\"\\Device\"  (UTF-16, never executed)"),
        ("",          _utf16_bytes(EXNTOS_DEVICE_NAME[7:]), ".short " + _utf16_words(EXNTOS_DEVICE_NAME[7:]),
         "L\"\\ExNtos\"  (28 bytes in all, no terminating NUL)"),
        ("after_name", "68 1C 00 1C 00", "push 0x001C001C",
         "[ebp-14h]: UNICODE_STRING.Length and .MaximumLength, 28 bytes each"),
        ("",          "89 E1", "mov ecx, esp", "ECX = the UNICODE_STRING"),
        ("",          "50", "push eax", "OBJECT_ATTRIBUTES.SecurityQualityOfService: none"),
        ("",          "50", "push eax", "SecurityDescriptor: none"),
        ("",          "6A 40", "push 0x40", "Attributes: OBJ_CASE_INSENSITIVE"),
        ("",          "51", "push ecx", "ObjectName: the UNICODE_STRING"),
        ("",          "50", "push eax", "RootDirectory: none"),
        ("",          "6A 18", "push 24", "[ebp-2Ch]: OBJECT_ATTRIBUTES.Length"),
        ("",          "89 E2", "mov edx, esp", "EDX = the OBJECT_ATTRIBUTES"),
        ("",          "6A 20", "push 0x20", "OpenOptions: FILE_SYNCHRONOUS_IO_NONALERT"),
        ("",          "6A 03", "push 3", "ShareAccess: FILE_SHARE_READ | FILE_SHARE_WRITE"),
        ("",          "8D 4D F4", "lea ecx, [ebp-0x0C]", ""),
        ("",          "51", "push ecx", "IoStatusBlock"),
        ("",          "52", "push edx", "ObjectAttributes"),
        ("",          "68 00 00 10 00", "push 0x00100000", "DesiredAccess: SYNCHRONIZE"),
        ("",          "8D 4D FC", "lea ecx, [ebp-0x04]", ""),
        ("",          "51", "push ecx", "FileHandle"),
        ("",          Call("NtOpenFile"), "call NtOpenFile", "open \\Device\\ExNtos"),
        ("",          "85 C0", "test eax, eax", ""),
        ("",          "7C 33", "jl not_served", "not there: Windows 2000's own service answers"),
        ("",          "31 C0", "xor eax, eax", ""),
        ("",          "50", "push eax", "OutputBufferLength: 0"),
        ("",          "50", "push eax", "OutputBuffer: none (the driver writes the caller's buffer)"),
        ("",          "6A 10", "push 16", "InputBufferLength: the request, the caller's four arguments"),
        ("",          "8D 4D 08", "lea ecx, [ebp+0x08]", ""),
        ("",          "51", "push ecx", "InputBuffer: the request -- the arguments where the caller pushed them"),
        ("",          "68 00 20 22 00", "push 0x00222000",
         "IoControlCode: IOCTL_EXNTOS_QUERY_SYSTEM_INFORMATION"),
        ("",          "8D 4D F4", "lea ecx, [ebp-0x0C]", ""),
        ("",          "51", "push ecx", "IoStatusBlock"),
        ("",          "50", "push eax", "ApcContext: none"),
        ("",          "50", "push eax", "ApcRoutine: none"),
        ("",          "50", "push eax", "Event: none (synchronous I/O)"),
        ("",          "FF 75 FC", "push dword ptr [ebp-0x04]", "FileHandle"),
        ("",          Call("NtDeviceIoControlFile"), "call NtDeviceIoControlFile",
         "the driver answers; its status is the query's"),
        ("",          "50", "push eax", "keep it"),
        ("",          "FF 75 FC", "push dword ptr [ebp-0x04]", ""),
        ("",          Call("NtClose"), "call NtClose", "close the device"),
        ("",          "58", "pop eax", "the query's status"),
        ("",          "3D 03 00 00 C0", "cmp eax, 0xC0000003",
         "STATUS_INVALID_INFO_CLASS: the driver's \"not served here\"?"),
        ("",          "74 04", "je not_served", "yes: Windows 2000's own service answers"),
        ("",          "C9", "leave", ""),
        ("",          "C2 10 00", "ret 0x10", "the driver's answer; pop the 4 arguments (stdcall)"),
        ("not_served", "C9", "leave", "the frame gone: ESP at the caller's return address again"),
        ("",          "E9 5A FF FF FF", "jmp native", "the caller's own arguments to ntdll's own service"),
    ))

# ---------------------------------------------------------------------------
# ntdll: NtQueryInformationProcess (and ZwQueryInformationProcess) giving
# Windows XP's ProcessImageFileName (class 27, DEFERRED_LOWLEVEL.md A14).
#
# Windows XP's kernel answers class 27 with the process's whole image file
# name as the file system names it ("\Device\HarddiskVolume1\WINNT\
# explorer.exe": SeLocateProcessImageName); XP's psapi builds
# GetProcessImageFileNameW / GetProcessImageFileNameA on it. Windows 2000's
# kernel has no class 27 (STATUS_INVALID_INFO_CLASS). ExWrapper's driver
# ExNtos.sys answers it through \Device\ExNtos (exntos_procinfo.c,
# exntos_imagename.c).
#
# The routine: class 27 is sent to the device -- the request
# (IOCTL_EXNTOS_QUERY_INFORMATION_PROCESS) the caller's five arguments as
# they lie on the stack, the device opened for the call and closed again, the
# request's status the answer; the driver's "not served here"
# (STATUS_INVALID_INFO_CLASS) and every query without the device go to
# Windows 2000's own service, as does every other class, untouched. The same
# shape as QUERY_SYSTEM_INFORMATION's, the device's name likewise at a 4-byte
# boundary.
# ---------------------------------------------------------------------------

PROCESS_IMAGE_FILE_NAME = 27
# The classes the routine sends to the driver.
DRIVER_PROCESS_INFORMATION_CLASSES = (PROCESS_IMAGE_FILE_NAME,)
# CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
IOCTL_EXNTOS_QUERY_INFORMATION_PROCESS = 0x00222004
# The request: the caller's five arguments (handle, class, buffer, length, ReturnLength).
EXNTOS_PROCESS_QUERY_REQUEST_BYTES = 20

QUERY_INFORMATION_PROCESS = Routine(
    "QueryInformationProcess",
    ("NtQueryInformationProcess", "ZwQueryInformationProcess"),
    "NTSTATUS NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, Length, "
    "ReturnLength): class 27 (Windows XP's ProcessImageFileName) answered by ExNtos.sys through "
    "\\Device\\ExNtos; every other class -- and class 27 when the device is not there or does not serve it "
    "-- by ntdll's own service",
    (
        # entry header
        ("",          "E9 0B 00 00 00", "{disp32} jmp body",
         "entry: to the body (the shape in-place interceptors relocate)"),
        ("",          "CC CC CC CC CC CC CC CC CC CC CC", ".fill 11, 1, 0xCC",
         "11 x INT3, never executed: the rest of the 16 bytes interceptors read"),
        # body -- stdcall, on entry: [esp+4] ProcessHandle, [esp+8]
        # ProcessInformationClass, [esp+0Ch] ProcessInformation, [esp+10h]
        # Length, [esp+14h] ReturnLength
        ("body",      "83 7C 24 08 1B", "cmp dword ptr [esp+0x08], 27", "ProcessImageFileName?"),
        ("",          "74 1C", "je ask_driver", "-> the driver answers it"),
        ("native",    "FF 74 24 14", "push dword ptr [esp+0x14]",
         "ReturnLength (ESP-relative operands use ESP before the push)"),
        ("",          "FF 74 24 14", "push dword ptr [esp+0x14]", "Length (one push down)"),
        ("",          "FF 74 24 14", "push dword ptr [esp+0x14]", "ProcessInformation (two pushes down)"),
        ("",          "FF 74 24 14", "push dword ptr [esp+0x14]", "ProcessInformationClass (three pushes down)"),
        ("",          "FF 74 24 14", "push dword ptr [esp+0x14]", "ProcessHandle (four pushes down)"),
        ("",          Call("NtQueryInformationProcess"), "call NtQueryInformationProcess",
         "Windows 2000's own service (the stub ntdll had at this name); pops its 5 arguments"),
        ("",          "C2 14 00", "ret 0x14", "its status in EAX; pop the 5 arguments (stdcall)"),
        # the driver: a frame -- [ebp+8] the caller's five arguments, which
        # are the request; locals as QUERY_SYSTEM_INFORMATION's
        ("ask_driver", "55", "push ebp", "a frame for the locals"),
        ("",          "89 E5", "mov ebp, esp", ""),
        ("",          "31 C0", "xor eax, eax", "EAX = 0 for the fields below"),
        ("",          "50", "push eax", "[ebp-4]: the device handle, 0 until opened"),
        ("",          "50", "push eax", "[ebp-8]: IO_STATUS_BLOCK.Information"),
        ("",          "50", "push eax",
         "[ebp-0Ch]: IO_STATUS_BLOCK.Status (these sizes put the name at a 4-byte boundary)"),
        ("",          "E8 1C 00 00 00", "call after_name",
         "pushes the device name's address -- [ebp-10h], UNICODE_STRING.Buffer -- and goes on past it"),
        ("device_name", _utf16_bytes(EXNTOS_DEVICE_NAME[0:7]), ".short " + _utf16_words(EXNTOS_DEVICE_NAME[0:7]),
         "L\"\\Device\"  (UTF-16, never executed)"),
        ("",          _utf16_bytes(EXNTOS_DEVICE_NAME[7:]), ".short " + _utf16_words(EXNTOS_DEVICE_NAME[7:]),
         "L\"\\ExNtos\"  (28 bytes in all, no terminating NUL)"),
        ("after_name", "68 1C 00 1C 00", "push 0x001C001C",
         "[ebp-14h]: UNICODE_STRING.Length and .MaximumLength, 28 bytes each"),
        ("",          "89 E1", "mov ecx, esp", "ECX = the UNICODE_STRING"),
        ("",          "50", "push eax", "OBJECT_ATTRIBUTES.SecurityQualityOfService: none"),
        ("",          "50", "push eax", "SecurityDescriptor: none"),
        ("",          "6A 40", "push 0x40", "Attributes: OBJ_CASE_INSENSITIVE"),
        ("",          "51", "push ecx", "ObjectName: the UNICODE_STRING"),
        ("",          "50", "push eax", "RootDirectory: none"),
        ("",          "6A 18", "push 24", "[ebp-2Ch]: OBJECT_ATTRIBUTES.Length"),
        ("",          "89 E2", "mov edx, esp", "EDX = the OBJECT_ATTRIBUTES"),
        ("",          "6A 20", "push 0x20", "OpenOptions: FILE_SYNCHRONOUS_IO_NONALERT"),
        ("",          "6A 03", "push 3", "ShareAccess: FILE_SHARE_READ | FILE_SHARE_WRITE"),
        ("",          "8D 4D F4", "lea ecx, [ebp-0x0C]", ""),
        ("",          "51", "push ecx", "IoStatusBlock"),
        ("",          "52", "push edx", "ObjectAttributes"),
        ("",          "68 00 00 10 00", "push 0x00100000", "DesiredAccess: SYNCHRONIZE"),
        ("",          "8D 4D FC", "lea ecx, [ebp-0x04]", ""),
        ("",          "51", "push ecx", "FileHandle"),
        ("",          Call("NtOpenFile"), "call NtOpenFile", "open \\Device\\ExNtos"),
        ("",          "85 C0", "test eax, eax", ""),
        ("",          "7C 33", "jl not_served", "not there: Windows 2000's own service answers"),
        ("",          "31 C0", "xor eax, eax", ""),
        ("",          "50", "push eax", "OutputBufferLength: 0"),
        ("",          "50", "push eax", "OutputBuffer: none (the driver writes the caller's buffer)"),
        ("",          "6A 14", "push 20", "InputBufferLength: the request, the caller's five arguments"),
        ("",          "8D 4D 08", "lea ecx, [ebp+0x08]", ""),
        ("",          "51", "push ecx", "InputBuffer: the request -- the arguments where the caller pushed them"),
        ("",          "68 04 20 22 00", "push 0x00222004",
         "IoControlCode: IOCTL_EXNTOS_QUERY_INFORMATION_PROCESS"),
        ("",          "8D 4D F4", "lea ecx, [ebp-0x0C]", ""),
        ("",          "51", "push ecx", "IoStatusBlock"),
        ("",          "50", "push eax", "ApcContext: none"),
        ("",          "50", "push eax", "ApcRoutine: none"),
        ("",          "50", "push eax", "Event: none (synchronous I/O)"),
        ("",          "FF 75 FC", "push dword ptr [ebp-0x04]", "FileHandle"),
        ("",          Call("NtDeviceIoControlFile"), "call NtDeviceIoControlFile",
         "the driver answers; its status is the query's"),
        ("",          "50", "push eax", "keep it"),
        ("",          "FF 75 FC", "push dword ptr [ebp-0x04]", ""),
        ("",          Call("NtClose"), "call NtClose", "close the device"),
        ("",          "58", "pop eax", "the query's status"),
        ("",          "3D 03 00 00 C0", "cmp eax, 0xC0000003",
         "STATUS_INVALID_INFO_CLASS: the driver's \"not served here\"?"),
        ("",          "74 04", "je not_served", "yes: Windows 2000's own service answers"),
        ("",          "C9", "leave", ""),
        ("",          "C2 14 00", "ret 0x14", "the driver's answer; pop the 5 arguments (stdcall)"),
        ("not_served", "C9", "leave", "the frame gone: ESP at the caller's return address again"),
        ("",          "E9 56 FF FF FF", "jmp native", "the caller's own arguments to ntdll's own service"),
    ))

# ---------------------------------------------------------------------------
# ntdll: LdrInitializeThunk -- every Windows program gets kernel32, as Windows
# XP's loader gives it.
#
# How a thread starts (the same on both systems): the kernel delivers each new
# thread's loader initialisation as a user APC through KiUserApcDispatcher,
# which calls LdrInitializeThunk with the thread's CONTEXT record 16 bytes
# above its return address (and in EDI), then NtContinue(CONTEXT). For a
# process's first thread that CONTEXT starts at kernel32!BaseProcessStartThunk
# -- an address CreateProcess took from the PARENT's kernel32 -- with the
# image's entry point in EAX.
#
# What Windows XP does (ntdll 5.1.2600.5512, LdrpInitializeProcess, read with
# its symbols): for an image of the Windows GUI or console subsystem
# (OptionalHeader.Subsystem 2 or 3) it loads kernel32.dll itself, before it
# walks the image's imports (LdrpLoadDll; a failure fails the process's
# initialisation: STATUS_APP_INIT_FAILURE, then the process ends). Windows
# 2000's LdrpInitializeProcess has no such step: kernel32 is loaded only when
# the image's imports reach it. An image without imports -- a packer's stub
# that finds everything at run time, as AnyDesk's does -- then starts at an
# address where nothing is mapped and dies at its first instruction (observed:
# AnyDesk 9.8.5 on Windows 2000, an access violation executing
# kernel32!BaseProcessStartThunk, 0x7C57B70C, with the entry point in EAX).
#
# The routine reroutes ntdll's LdrInitializeThunk (the kernel finds the loader
# entry by this export's name when it maps ntdll at boot):
#   * it notes whether this is the process's first thread -- PEB->Ldr is NULL
#     until LdrpInitializeProcess has set it -- in EBX;
#   * it runs Windows 2000's own LdrInitializeThunk on exactly the stack that
#     code expects: KiUserApcDispatcher's return address is kept in ESI and
#     replaced by the routine's own continuation, so the three arguments and
#     the CONTEXT 16 bytes above stay where they were; LdrpInitialize returns
#     there with ESP at the CONTEXT;
#   * on the first thread of a GUI or console image it loads kernel32.dll
#     (LdrLoadDll with the default search path; for every image that imports
#     kernel32 -- nearly all -- that only finds the copy already loaded). A
#     failure ends the process as Windows XP ends it: the hard error
#     STATUS_APP_INIT_FAILURE with the status, then NtTerminateProcess;
#   * it jumps back into KiUserApcDispatcher with ESP at the CONTEXT and EDI
#     unchanged, which then calls NtContinue exactly as before.
# Native images (smss, csrss, autochk: subsystem 1) and every later thread
# pass through untouched. The one difference from XP is the moment: XP loads
# kernel32 before the image's imports, the routine after the process's
# initialisation -- for an image whose imports do not reach kernel32 there
# are no other DLLs whose order could differ.
# ---------------------------------------------------------------------------

IMAGE_SUBSYSTEM_WINDOWS_GUI = 2
IMAGE_SUBSYSTEM_WINDOWS_CUI = 3
# ntstatus.h: what Windows XP's loader reports when a process cannot be
# initialised (its hard error, with the failing status as the one parameter).
STATUS_APP_INIT_FAILURE = 0xC0000145
# The DLL every Windows program gets, as the routine builds its name on the
# stack (UTF-16, 24 bytes, no terminating NUL: a UNICODE_STRING needs none).
KERNEL32_NAME = "kernel32.dll"

LOADER_INITIALIZE_THUNK = Routine(
    "InitializeThunk",
    ("LdrInitializeThunk",),
    "VOID LdrInitializeThunk(NormalContext, SystemArgument1, SystemArgument2), called by KiUserApcDispatcher "
    "with the thread's CONTEXT 16 bytes up: ntdll's own loader initialisation, then -- on the first thread of a "
    "Windows GUI or console image -- kernel32.dll loaded as Windows XP's loader loads it for every such image",
    (
        # entry header
        ("",          "E9 0B 00 00 00", "{disp32} jmp body",
         "entry: to the body (the shape in-place interceptors relocate)"),
        ("",          "CC CC CC CC CC CC CC CC CC CC CC", ".fill 11, 1, 0xCC",
         "11 x INT3, never executed: the rest of the 16 bytes interceptors read"),
        # body -- on entry from KiUserApcDispatcher: [esp] its return address,
        # [esp+4] NormalContext, [esp+8] SystemArgument1, [esp+0Ch]
        # SystemArgument2, [esp+10h] the thread's CONTEXT record (EDI = its
        # address; KiUserApcDispatcher needs EDI back unchanged)
        ("body",      "64 A1 30 00 00 00", "mov eax, dword ptr fs:[0x30]", "EAX = the PEB"),
        ("",          "31 DB", "xor ebx, ebx", ""),
        ("",          "83 78 0C 00", "cmp dword ptr [eax+0x0C], 0",
         "PEB->Ldr still NULL: the process's first thread, its loader not initialised yet"),
        ("",          "0F 94 C3", "sete bl",
         "EBX = 1 on the first thread (EBX survives the call below: stdcall callee-saved)"),
        ("",          "5E", "pop esi",
         "ESI = KiUserApcDispatcher's return address (callee-saved as well)"),
        ("",          Call("LdrInitializeThunk"), "call LdrInitializeThunk",
         "Windows 2000's own code on the very stack it expects -- our continuation in place of the return "
         "address, the arguments and the CONTEXT where they were; its LdrpInitialize returns here with "
         "\"ret 0Ch\", ESP at the CONTEXT"),
        ("",          "85 DB", "test ebx, ebx", ""),
        ("",          "74 5E", "je done", "a later thread: nothing more to do"),
        ("",          "64 A1 30 00 00 00", "mov eax, dword ptr fs:[0x30]", "EAX = the PEB"),
        ("",          "FF 70 08", "push dword ptr [eax+0x08]", "PEB->ImageBaseAddress"),
        ("",          Call("RtlImageNtHeader"), "call RtlImageNtHeader", "EAX = the image's IMAGE_NT_HEADERS"),
        ("",          "85 C0", "test eax, eax", ""),
        ("",          "74 4C", "je done", "no NT headers: leave the process as Windows 2000 has it"),
        ("",          "0F B7 40 5C", "movzx eax, word ptr [eax+0x5C]", "OptionalHeader.Subsystem"),
        ("",          "83 F8 02", "cmp eax, 2", "IMAGE_SUBSYSTEM_WINDOWS_GUI?"),
        ("",          "74 05", "je load_kernel32", ""),
        ("",          "83 F8 03", "cmp eax, 3", "IMAGE_SUBSYSTEM_WINDOWS_CUI?"),
        ("",          "75 3E", "jne done", "native (smss, csrss, autochk) or another subsystem: no kernel32"),
        # LdrLoadDll(DllPath NULL, DllCharacteristics NULL, &L"kernel32.dll",
        # &DllHandle): the name pushed as data, two UTF-16 characters a push
        ("load_kernel32", "68 6C 00 6C 00", "push 0x006C006C", "L\"ll\" (the name's last two characters)"),
        ("",          "68 2E 00 64 00", "push 0x0064002E", "L\".d\""),
        ("",          "68 33 00 32 00", "push 0x00320033", "L\"32\""),
        ("",          "68 65 00 6C 00", "push 0x006C0065", "L\"el\""),
        ("",          "68 72 00 6E 00", "push 0x006E0072", "L\"rn\""),
        ("",          "68 6B 00 65 00", "push 0x0065006B", "L\"ke\": ESP now points at L\"kernel32.dll\""),
        ("",          "89 E1", "mov ecx, esp", "ECX = the name's 24 bytes (4-byte aligned, as the stack is)"),
        ("",          "51", "push ecx", "UNICODE_STRING.Buffer"),
        ("",          "68 18 00 18 00", "push 0x00180018", "UNICODE_STRING.Length and .MaximumLength: 24 bytes"),
        ("",          "89 E1", "mov ecx, esp", "ECX = the UNICODE_STRING"),
        ("",          "6A 00", "push 0", "the DLL handle LdrLoadDll writes"),
        ("",          "89 E2", "mov edx, esp", "EDX = its address"),
        ("",          "52", "push edx", "DllHandle"),
        ("",          "51", "push ecx", "DllName"),
        ("",          "6A 00", "push 0", "DllCharacteristics: none"),
        ("",          "6A 00", "push 0", "DllPath: NULL, the process's default search path"),
        ("",          Call("LdrLoadDll"), "call LdrLoadDll",
         "load kernel32 (or find the copy the image's imports loaded); pops its 4 arguments"),
        ("",          "83 C4 24", "add esp, 0x24", "drop the handle (4), the UNICODE_STRING (8) and the name (24)"),
        ("",          "85 C0", "test eax, eax", ""),
        ("",          "7C 02", "jl load_failed", "Windows XP fails the process's initialisation then"),
        ("done",      "FF E6", "jmp esi",
         "back into KiUserApcDispatcher, ESP at the CONTEXT and EDI as it was: it calls NtContinue(CONTEXT)"),
        # NtRaiseHardError(STATUS_APP_INIT_FAILURE, 1, 0, &status, OptionOk,
        # &response), then NtTerminateProcess(NtCurrentProcess(), status)
        ("load_failed", "89 C3", "mov ebx, eax", "EBX = LdrLoadDll's status"),
        ("",          "53", "push ebx", "the hard error's one parameter: the status"),
        ("",          "89 E1", "mov ecx, esp", "ECX = the parameter array"),
        ("",          "6A 00", "push 0", "the response NtRaiseHardError writes"),
        ("",          "89 E2", "mov edx, esp", "EDX = its address"),
        ("",          "52", "push edx", "Response"),
        ("",          "6A 01", "push 1", "ValidResponseOptions: OptionOk"),
        ("",          "51", "push ecx", "Parameters"),
        ("",          "6A 00", "push 0", "UnicodeStringParameterMask: none"),
        ("",          "6A 01", "push 1", "NumberOfParameters"),
        ("",          "68 45 01 00 C0", "push 0xC0000145", "ErrorStatus: STATUS_APP_INIT_FAILURE"),
        ("",          Call("NtRaiseHardError"), "call NtRaiseHardError",
         "\"The application failed to initialize properly\", as Windows XP reports it"),
        ("",          "53", "push ebx", "ExitStatus: the status"),
        ("",          "6A FF", "push -1", "ProcessHandle: NtCurrentProcess()"),
        ("",          Call("NtTerminateProcess"), "call NtTerminateProcess", "end the process (does not return)"),
        ("",          "83 C4 08", "add esp, 8", "(not reached) drop the parameter and the response"),
        ("",          "FF E6", "jmp esi", "(not reached) the stack as KiUserApcDispatcher expects it"),
    ))

# ---------------------------------------------------------------------------
# ntdll: the console server's initialisation in csrss, through ExConsrv.dll
# when it is there (include/exconsole.h).
#
# csrss loads the console server -- winsrv.dll's ConServerDllInitialization,
# CSR server DLL 2 -- while it starts, and stops the machine when that fails.
# ExWrapper's ExConsrv.dll extends the console server (Windows XP's
# AttachConsole, modules/exconsrv/), so the augmented winsrv forwards
# ConServerDllInitialization here, to code in ntdll -- the one DLL csrss is
# sure to have: the routine loads ExConsrv.dll and calls its
# ConServerDllInitialization, which runs winsrv's own initialisation and then
# extends the console server; and when ExConsrv.dll cannot be loaded or lacks
# that export (a damaged or partial installation, a file an antivirus took
# away), the routine calls winsrv's own initialisation itself -- kept at
# ordinal EXCONSOLE_WINSRV_ORIGINAL_INIT_ORDINAL (1100) of the augmented
# winsrv, whose module handle csrss has put in the CSR_SERVER_DLL record
# before calling (CsrLoadServerDll: ModuleHandle at offset 0x10). Either way
# csrss starts, and the status it sees is the console server's.
# ---------------------------------------------------------------------------
CONSOLE_SERVER_MODULE_NAME = "ExConsrv.dll"
CONSOLE_SERVER_INIT_EXPORT = "ConServerDllInitialization"
WINSRV_ORIGINAL_INIT_ORDINAL = 1100
CSR_SERVER_DLL_MODULE_HANDLE = 0x10

CONSOLE_SERVER_INITIALIZATION = Routine(
    "ConServerDllInitialization",
    ("ExConServerDllInitialization",),
    "NTSTATUS ExConServerDllInitialization(PCSR_SERVER_DLL LoadedServerDll), what winsrv's "
    "ConServerDllInitialization forwards to: ExConsrv.dll's ConServerDllInitialization when ExConsrv.dll loads "
    "and has it, otherwise winsrv's own (its ordinal 1100); the status is that initialisation's",
    (
        # entry header
        ("",          "E9 0B 00 00 00", "{disp32} jmp body",
         "entry: to the body (the shape in-place interceptors relocate)"),
        ("",          "CC CC CC CC CC CC CC CC CC CC CC", ".fill 11, 1, 0xCC",
         "11 x INT3, never executed: the rest of the 16 bytes interceptors read"),
        # body -- [ebp+8] LoadedServerDll; locals [ebp-4] the DLL handle,
        # [ebp-8] the procedure found
        ("body",      "55", "push ebp", ""),
        ("",          "89 E5", "mov ebp, esp", ""),
        ("",          "6A 00", "push 0", "[ebp-4]: the module handle LdrLoadDll writes"),
        ("",          "6A 00", "push 0", "[ebp-8]: the procedure LdrGetProcedureAddress writes"),
        # LdrLoadDll(DllPath NULL, DllCharacteristics NULL, &L"ExConsrv.dll",
        # &DllHandle): the name pushed as data, two UTF-16 characters a push
        ("",          "68 6C 00 6C 00", "push 0x006C006C", "L\"ll\" (the name's last two characters)"),
        ("",          "68 2E 00 64 00", "push 0x0064002E", "L\".d\""),
        ("",          "68 72 00 76 00", "push 0x00760072", "L\"rv\""),
        ("",          "68 6E 00 73 00", "push 0x0073006E", "L\"ns\""),
        ("",          "68 43 00 6F 00", "push 0x006F0043", "L\"Co\""),
        ("",          "68 45 00 78 00", "push 0x00780045", "L\"Ex\": ESP now points at L\"ExConsrv.dll\""),
        ("",          "89 E1", "mov ecx, esp", "ECX = the name's 24 bytes"),
        ("",          "51", "push ecx", "UNICODE_STRING.Buffer"),
        ("",          "68 18 00 18 00", "push 0x00180018", "UNICODE_STRING.Length and .MaximumLength: 24 bytes"),
        ("",          "89 E1", "mov ecx, esp", "ECX = the UNICODE_STRING"),
        ("",          "8D 55 FC", "lea edx, [ebp-4]", "EDX = where the module handle goes"),
        ("",          "52", "push edx", "DllHandle"),
        ("",          "51", "push ecx", "DllName"),
        ("",          "6A 00", "push 0", "DllCharacteristics: none"),
        ("",          "6A 00", "push 0", "DllPath: NULL, the process's default search path (system32)"),
        ("",          Call("LdrLoadDll"), "call LdrLoadDll", "load ExConsrv.dll; pops its 4 arguments"),
        ("",          "83 C4 20", "add esp, 0x20", "drop the UNICODE_STRING (8) and the name (24)"),
        ("",          "85 C0", "test eax, eax", ""),
        ("",          "7C 43", "jl windows2000", "ExConsrv.dll not loaded: winsrv's own initialisation"),
        # LdrGetProcedureAddress(DllHandle, &"ConServerDllInitialization", 0,
        # &Procedure): the ANSI name pushed as data, four characters a push
        ("",          "68 6F 6E 00 00", "push 0x00006E6F", "\"on\" and two NULs (the name's end)"),
        ("",          "68 7A 61 74 69", "push 0x6974617A", "\"zati\""),
        ("",          "68 69 61 6C 69", "push 0x696C6169", "\"iali\""),
        ("",          "68 49 6E 69 74", "push 0x74696E49", "\"Init\""),
        ("",          "68 72 44 6C 6C", "push 0x6C6C4472", "\"rDll\""),
        ("",          "68 65 72 76 65", "push 0x65767265", "\"erve\""),
        ("",          "68 43 6F 6E 53", "push 0x536E6F43",
         "\"ConS\": ESP now points at \"ConServerDllInitialization\""),
        ("",          "89 E1", "mov ecx, esp", "ECX = the name's 28 bytes"),
        ("",          "51", "push ecx", "ANSI_STRING.Buffer"),
        ("",          "68 1A 00 1B 00", "push 0x001B001A", "ANSI_STRING.Length 26, .MaximumLength 27"),
        ("",          "89 E1", "mov ecx, esp", "ECX = the ANSI_STRING"),
        ("",          "8D 55 F8", "lea edx, [ebp-8]", "EDX = where the procedure goes"),
        ("",          "52", "push edx", "ProcedureAddress"),
        ("",          "6A 00", "push 0", "ProcedureNumber: none (by name)"),
        ("",          "51", "push ecx", "ProcedureName"),
        ("",          "FF 75 FC", "push dword ptr [ebp-4]", "DllHandle: ExConsrv.dll"),
        ("",          Call("LdrGetProcedureAddress"), "call LdrGetProcedureAddress",
         "find ExConsrv's ConServerDllInitialization; pops its 4 arguments"),
        ("",          "83 C4 24", "add esp, 0x24", "drop the ANSI_STRING (8) and the name (28)"),
        ("",          "85 C0", "test eax, eax", ""),
        ("",          "7D 1A", "jge initialize", "found: ExConsrv's initialisation (it runs winsrv's first)"),
        # winsrv's own ConServerDllInitialization: ordinal 1100 of the module
        # csrss loaded the console server from
        ("windows2000", "8B 45 08", "mov eax, dword ptr [ebp+8]", "EAX = LoadedServerDll"),
        ("",          "8D 55 F8", "lea edx, [ebp-8]", "EDX = where the procedure goes"),
        ("",          "52", "push edx", "ProcedureAddress"),
        ("",          "68 4C 04 00 00", "push 0x44C", "ProcedureNumber: 1100, winsrv's own initialisation"),
        ("",          "6A 00", "push 0", "ProcedureName: none (by ordinal)"),
        ("",          "FF 70 10", "push dword ptr [eax+0x10]", "DllHandle: LoadedServerDll->ModuleHandle (winsrv)"),
        ("",          Call("LdrGetProcedureAddress"), "call LdrGetProcedureAddress", "pops its 4 arguments"),
        ("",          "85 C0", "test eax, eax", ""),
        ("",          "7C 06", "jl done", "(not with the augmented winsrv) csrss gets the status"),
        ("initialize", "FF 75 08", "push dword ptr [ebp+8]", "LoadedServerDll"),
        ("",          "FF 55 F8", "call dword ptr [ebp-8]", "the initialisation (stdcall, pops its argument); "
         "EAX = its status"),
        ("done",      "89 EC", "mov esp, ebp", ""),
        ("",          "5D", "pop ebp", ""),
        ("",          "C2 04 00", "ret 4", "csrss's call returns with the initialisation's status"),
    ))

# ---------------------------------------------------------------------------
# ntdll: Windows XP's fast system call entries (DEFERRED_LOWLEVEL.md, A10).
#
# What Windows XP has (ntdll and ntoskrnl 5.1.2600.5512, read with their
# symbols): every system-service stub is
#     mov eax, <service>; mov edx, 7FFE0300h; call [edx]; ret <arguments>
# and SharedUserData->SystemCall (7FFE0300h) holds one of two entries of a
# 24-byte block of ntdll, which the kernel looks up by name when it maps
# ntdll (PspLookupKernelUserEntryPoints):
#     KiFastSystemCall      mov edx, esp; sysenter   (every processor has SYSENTER)
#     KiFastSystemCallRet   ret                      (SharedUserData->SystemCallReturn:
#                                                     where the kernel returns to)
#     KiIntSystemCall       lea edx, [esp+8]; int 2Eh; ret   (no SYSENTER)
# The kernel's SYSENTER entry finds the caller's arguments 8 bytes above EDX,
# past the two return addresses (into the stub, into its caller), and returns
# to KiFastSystemCallRet with ESP = EDX.
#
# The routine is that block, byte for byte -- the address XP gives each entry
# relative to the others included (KiFastSystemCallRet at +4, KiIntSystemCall
# at +10h, both 16-byte boundaries as the routine is placed at one) -- and its
# three exports are XP's names. ExWrapper's driver ExNtos.sys
# (modules/exntos/exntos_fastcall.c) is Windows XP's kernel part: it checks
# these bytes at the exports, loads the processors' SYSENTER registers with an
# entry that builds the frame Windows 2000's own KiSystemService starts from,
# and points SharedUserData->SystemCallReturn at KiFastSystemCallRet and
# SystemCall at KiFastSystemCall (KiIntSystemCall on a machine without
# SYSENTER). Every program written for Windows XP that enters the kernel
# through SharedUserData -- or calls, reads or intercepts these entries --
# then finds exactly XP's.
#
# Windows 2000's own system-service stubs keep entering with `int 2Eh`: its
# components were written against them, and with them nothing of ntdll lies
# on the stack below the caller's return address while the thread is in the
# kernel (WAIT_FOR_MULTIPLE_OBJECTS says why that matters on Windows 2000:
# a late I/O completion writing into that dead stack). Rerouting every stub
# to XP's shape would put a return address there for every call -- and
# Windows 2000's ntdll and user32 / gdi32 enter the kernel from their own code
# besides, which no export edit reaches.
# ---------------------------------------------------------------------------
FAST_SYSTEM_CALL_ENTRY = 0x00          # KiFastSystemCall
FAST_SYSTEM_CALL_RETURN_ENTRY = 0x04   # KiFastSystemCallRet (SharedUserData->SystemCallReturn)
INTERRUPT_SYSTEM_CALL_ENTRY = 0x10     # KiIntSystemCall

FAST_SYSTEM_CALL = Routine(
    "FastSystemCall",
    ("KiFastSystemCall", "KiFastSystemCallRet", "KiIntSystemCall"),
    "Windows XP's fast system call entries, byte for byte: KiFastSystemCall (mov edx, esp; sysenter), "
    "KiFastSystemCallRet (ret) and KiIntSystemCall (lea edx, [esp+8]; int 2Eh; ret), what "
    "SharedUserData->SystemCall and SystemCallReturn point at once ExNtos.sys has set them",
    (
        # no entry header: the block is an interface, exactly XP's bytes
        ("KiFastSystemCall", "8B D4", ".byte 0x8B, 0xD4",
         "KiFastSystemCall: mov edx, esp in Windows XP's encoding (8B /r; an assembler picks 89 E2) -- EDX = "
         "the stack, the return into the stub on top, its caller's return and the arguments above"),
        ("",          "0F 34", "sysenter",
         "the processor's SYSENTER registers: ExNtos.sys's entry, Windows 2000's KiSystemService"),
        ("KiFastSystemCallRet", "C3", "ret",
         "KiFastSystemCallRet: the kernel returns here with ESP = EDX -- back into the stub"),
        ("",          "8D A4 24 00 00 00 00", "{disp32} lea esp, [esp]",
         "Windows XP's filler (a 7-byte no-op), never executed"),
        ("",          "8D 64 24 00", "{disp8} lea esp, [esp]",
         "Windows XP's filler (a 4-byte no-op), never executed: KiIntSystemCall at +10h"),
        ("KiIntSystemCall", "8D 54 24 08", "lea edx, [esp + 0x8]",
         "KiIntSystemCall: EDX = the arguments, past the return into the stub and its caller's"),
        ("",          "CD 2E", "int 0x2E", "Windows 2000's KiSystemService, as every Windows 2000 stub enters it"),
        ("",          "C3", "ret", "back into the stub"),
        ("",          "90", "nop", "Windows XP's last byte of the block, never executed"),
    ),
    entry_header=False,
    entries={"KiFastSystemCall": FAST_SYSTEM_CALL_ENTRY, "KiFastSystemCallRet": FAST_SYSTEM_CALL_RETURN_ENTRY,
             "KiIntSystemCall": INTERRUPT_SYSTEM_CALL_ENTRY})

# ---------------------------------------------------------------------------
# ntdll: DbgUiRemoteBreakin, the thread Windows XP's DebugBreakProcess starts
# in another process to break into its debugger.
#
# What Windows XP does (ntdll and kernel32 5.1.2600.5512, read with their
# symbols): kernel32!DebugBreakProcess(Process) is ntdll!DbgUiIssueRemoteBreakin
# (7C950041), which creates a thread in that process with RtlCreateUserThread
# -- default stack sizes, no parameter -- starting at ntdll!DbgUiRemoteBreakin
# (7C94FFE3), and closes the thread's handle. The thread:
#   * calls DbgBreakPoint when the process is being debugged
#     (PEB.BeingDebugged) or a kernel debugger is connected (bit 1 of
#     KUSER_SHARED_DATA.KdDebuggerEnabled, 7FFE02D4h), inside a
#     __try / __except (EXCEPTION_EXECUTE_HANDLER): the breakpoint goes to the
#     debugger, and when none takes it after all (a debugger that detached in
#     between) the exception is swallowed instead of ending the process;
#   * then ends itself with RtlExitUserThread(STATUS_SUCCESS) (7C96149B):
#     LdrShutdownThread (DLL_THREAD_DETACH to every DLL), TEB.
#     FreeStackOnTermination = TRUE, NtTerminateThread(NtCurrentThread(), 0)
#     -- Windows XP's kernel frees the thread's stack when that byte is set
#     (PspExitThread, ntoskrnl 004A4836).
#
# Why a routine: the thread runs in ANOTHER process, which may have no
# ExWrapper module loaded at all; ntdll is the one DLL every process has, at
# the same address in every process, so the start address the caller computes
# in its own process is valid in the target. The routine calls only the
# machine's own ntdll: DbgBreakPoint, RtlUnwind, LdrShutdownThread,
# NtFreeVirtualMemory and NtTerminateThread (Windows 2000's ntdll exports
# them all; it has neither _except_handler3 nor RtlExitUserThread).
#
# What is Windows 2000's here:
#   * KdDebuggerEnabled has the same meaning on Windows 2000: its kernel
#     (ntoskrnl 5.0.2195.7045) writes 1 when a kernel debugger is enabled and
#     sets / clears bit 1 as one connects and goes away (00530214, 005305EC,
#     005309A9);
#   * the __except is the frame Windows XP's compiler builds around
#     DbgBreakPoint, without _except_handler3 (Windows 2000's ntdll does not
#     export it): an exception record whose handler, for an exception, does
#     what _except_handler3 does for EXCEPTION_EXECUTE_HANDLER -- the global
#     unwind (RtlUnwind to this frame, every record above it told and
#     unlinked) -- and goes on after the try with ESP at the frame; an unwind
#     merely passing through gets ExceptionContinueSearch. Its address is
#     taken from the stack, not written into the routine (the call over the
#     handler pushes it). RtlUnwind does not return like a function: it ends
#     with NtContinue on the context RtlpCaptureContext took at its start
#     (Windows 2000's ntdll, 77FACD21 and 77FBB314), which restores ESP
#     (past its four arguments) and EBP, sets EAX to ReturnValue and leaves
#     EBX, ECX, EDX, ESI and EDI ZERO -- Windows XP's __global_unwind2 saves
#     EBX, ESI, EDI and EBP around the call for that reason. So no register
#     carries the frame across the call: the handler reads EstablisherFrame
#     again from its own arguments, which are still on the stack above it;
#   * the thread's end: Windows 2000's kernel does not free a thread's stack
#     for it (ntoskrnl 5.0.2195.7045 never reads TEB.FreeStackOnTermination,
#     TEB+0F75h); Windows 2000's own ExitThread frees the stack itself after
#     LdrShutdownThread, from a stack inside the TEB (kernel32 5.0.2195.7006,
#     BaseSwitchStackThenTerminate at 7C57B718: ESP = TEB+0ACh, in
#     User32Reserved, then NtFreeVirtualMemory of the stack and
#     NtTerminateThread). The routine ends the same way: LdrShutdownThread,
#     its exception record unlinked (it lies on the stack about to go),
#     ESP = TEB+0ACh, NtFreeVirtualMemory(NtCurrentProcess(),
#     &TEB.DeallocationStack -- the stack's whole reservation, what XP's kernel
#     frees -- , &0, MEM_RELEASE), NtTerminateThread(NtCurrentThread(),
#     STATUS_SUCCESS).
# ntdll's DbgUiIssueRemoteBreakin (the thread's creation) is Windows XP's
# code in ExNtdll (modules/exntdll/exntdll_debugbreak.c).
# ---------------------------------------------------------------------------
KUSER_SHARED_DATA_KD_DEBUGGER_ENABLED = 0x7FFE02D4   # BOOLEAN KdDebuggerEnabled
KD_DEBUGGER_CONNECTED = 0x02                         # its bit 1: a kernel debugger is there
EXCEPTION_UNWIND_FLAGS = 0x06                        # EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND
EXCEPTION_CONTINUE_SEARCH = 1                        # EXCEPTION_DISPOSITION ExceptionContinueSearch
TEB_DEALLOCATION_STACK = 0xE0C                       # PVOID DeallocationStack (Windows 2000 and XP)
TEB_EXIT_STACK_TOP = 0xAC                            # Windows 2000 kernel32's exit stack: TEB+0ACh
MEM_RELEASE = 0x8000

REMOTE_BREAKIN = Routine(
    "RemoteBreakin",
    ("DbgUiRemoteBreakin",),
    "VOID DbgUiRemoteBreakin(Context): Windows XP's break-in thread -- DbgBreakPoint when the process is being "
    "debugged or a kernel debugger is connected, an exception there swallowed, then the thread's end as "
    "RtlExitUserThread(STATUS_SUCCESS): LdrShutdownThread, the stack freed as Windows 2000's ExitThread frees "
    "it, NtTerminateThread",
    (
        # entry header
        ("",          "E9 0B 00 00 00", "{disp32} jmp body",
         "entry: to the body (the shape in-place interceptors relocate)"),
        ("",          "CC CC CC CC CC CC CC CC CC CC CC", ".fill 11, 1, 0xCC",
         "11 x INT3, never executed: the rest of the 16 bytes interceptors read"),
        # body -- the thread's first instruction after the loader's thread
        # initialisation; [esp+4] Context (NULL), never returns
        ("body",      "E8 26 00 00 00", "call install",
         "pushes the handler's address -- EXCEPTION_REGISTRATION_RECORD.Handler -- and goes on past it"),
        # the exception handler: EXCEPTION_DISPOSITION handler(ExceptionRecord,
        # EstablisherFrame, ContextRecord, DispatcherContext), called by the
        # exception dispatcher (which restores ESP itself afterwards)
        ("handler",   "8B 44 24 04", "mov eax, dword ptr [esp+0x4]", "EAX = ExceptionRecord"),
        ("",          "F6 40 04 06", "test byte ptr [eax+0x4], 0x6",
         "ExceptionFlags: EXCEPTION_UNWINDING or EXCEPTION_EXIT_UNWIND?"),
        ("",          "74 06", "je execute_handler", "no: an exception in the try -- handle it"),
        ("",          "B8 01 00 00 00", "mov eax, 1", "an unwind passing through: ExceptionContinueSearch"),
        ("",          "C3", "ret", ""),
        ("execute_handler", "8B 44 24 08", "mov eax, dword ptr [esp+0x8]",
         "EAX = EstablisherFrame: this routine's exception record"),
        ("",          "6A 00", "push 0", "ReturnValue"),
        ("",          "6A 00", "push 0", "ExceptionRecord: NULL (RtlUnwind makes its STATUS_UNWIND record)"),
        ("",          "6A 00", "push 0", "TargetIp (not used by the x86 unwind)"),
        ("",          "50", "push eax", "TargetFrame: this routine's record"),
        ("",          Call("RtlUnwind"), "call RtlUnwind",
         "the global unwind, as _except_handler3 does for EXCEPTION_EXECUTE_HANDLER: every record above this "
         "one told and unlinked; back here through NtContinue -- ESP past the arguments, EBX ECX EDX ESI EDI zero"),
        ("",          "8B 64 24 08", "mov esp, dword ptr [esp+0x8]",
         "ESP = EstablisherFrame, read again from the handler's arguments: the record, as after the try's "
         "normal end"),
        ("",          "EB 2B", "jmp after_try", "on after the __except"),
        # install the record and break in when a debugger will see it
        ("install",   "64 FF 35 00 00 00 00", "push dword ptr fs:[0]",
         "EXCEPTION_REGISTRATION_RECORD.Next: the thread's chain as it is"),
        ("",          "64 89 25 00 00 00 00", "mov dword ptr fs:[0], esp", "the record heads the chain"),
        ("",          "64 A1 18 00 00 00", "mov eax, dword ptr fs:[0x18]", "EAX = the TEB"),
        ("",          "8B 40 30", "mov eax, dword ptr [eax+0x30]", "EAX = the PEB"),
        ("",          "80 78 02 00", "cmp byte ptr [eax+0x2], 0", "PEB.BeingDebugged?"),
        ("",          "75 09", "jne break_in", "yes: break in"),
        ("",          "F6 05 D4 02 FE 7F 02", "test byte ptr [0x7FFE02D4], 0x2",
         "KUSER_SHARED_DATA.KdDebuggerEnabled, bit 1: a kernel debugger connected?"),
        ("",          "74 05", "je after_try", "no debugger at all: no breakpoint"),
        ("break_in",  Call("DbgBreakPoint"), "call DbgBreakPoint",
         "int 3: the debugger stops the process here (an exception no one takes: to the handler above)"),
        # the end of the __try / __except; ESP at the exception record
        ("after_try", "64 8F 05 00 00 00 00", "pop dword ptr fs:[0]",
         "unlink the record: the chain as the thread had it (the record lies on the stack about to go)"),
        ("",          "58", "pop eax", "drop the handler's address"),
        # Windows XP's RtlExitUserThread(STATUS_SUCCESS), the stack freed as
        # Windows 2000's ExitThread frees it
        ("",          Call("LdrShutdownThread"), "call LdrShutdownThread", "DLL_THREAD_DETACH to every DLL"),
        ("",          "64 A1 18 00 00 00", "mov eax, dword ptr fs:[0x18]", "EAX = the TEB"),
        ("",          "8B 88 0C 0E 00 00", "mov ecx, dword ptr [eax+0xE0C]",
         "ECX = TEB.DeallocationStack: the base of the thread's whole stack reservation"),
        ("",          "8D A0 AC 00 00 00", "lea esp, [eax+0xAC]",
         "ESP = TEB+0ACh, Windows 2000 kernel32's exit stack (BaseSwitchStackThenTerminate): off the stack "
         "about to be freed"),
        ("",          "6A 00", "push 0", "RegionSize = 0: the whole reservation"),
        ("",          "51", "push ecx", "BaseAddress = the stack's base"),
        ("",          "89 E1", "mov ecx, esp", "ECX = &BaseAddress"),
        ("",          "8D 51 04", "lea edx, [ecx+0x4]", "EDX = &RegionSize"),
        ("",          "68 00 80 00 00", "push 0x8000", "FreeType: MEM_RELEASE"),
        ("",          "52", "push edx", "RegionSize"),
        ("",          "51", "push ecx", "BaseAddress"),
        ("",          "6A FF", "push -1", "ProcessHandle: NtCurrentProcess()"),
        ("",          Call("NtFreeVirtualMemory"), "call NtFreeVirtualMemory", "free the thread's stack"),
        ("",          "6A 00", "push 0", "ExitStatus: STATUS_SUCCESS (RtlExitUserThread(0))"),
        ("",          "6A FE", "push -2", "ThreadHandle: NtCurrentThread()"),
        ("",          Call("NtTerminateThread"), "call NtTerminateThread", "the thread ends (does not return)"),
        ("",          "CC", "int3", "(not reached)"),
    ))

# Every routine, by name.
CATALOGUE = {routine.name: routine for routine in (OPEN_PROCESS_TOKEN_EX, OPEN_THREAD_TOKEN_EX,
                                                   WAIT_FOR_MULTIPLE_OBJECTS, QUERY_SYSTEM_INFORMATION,
                                                   QUERY_INFORMATION_PROCESS, LOADER_INITIALIZE_THUNK,
                                                   CONSOLE_SERVER_INITIALIZATION, FAST_SYSTEM_CALL,
                                                   REMOTE_BREAKIN)}


def export_service_number(image_bytes_at, export_code_rva, export):
    """The system-service number of an image's own export: the number its
    Windows 2000 system-service stub loads, or None when the export has no
    code or its code is not exactly that stub."""
    code_rva = export_code_rva(export)
    if code_rva is None:
        return None
    return system_service_number(image_bytes_at(code_rva, SYSTEM_SERVICE_STUB_BYTES)
                                 or image_bytes_at(code_rva, SYSTEM_SERVICE_STUB_BYTES - 2))


def routine_at(image_bytes_at, rva, export_code_rva):
    """The catalogue routine placed at `rva` of an image, or None.

    image_bytes_at(rva, length) -> the image's bytes there (None when not
    readable); export_code_rva(name) -> that export's code RVA in the same
    image (None when it has none). A routine matches when the bytes are its
    template with every call resolved to the image's own export and every
    service number the one the image's own stub loads."""
    for routine in CATALOGUE.values():
        placed = image_bytes_at(rva, len(routine.code))
        if placed is None:
            continue
        targets = {}
        for _, export in routine.calls:
            targets[export] = export_code_rva(export)
        numbers = {}
        for _, export in routine.services:
            numbers[export] = export_service_number(image_bytes_at, export_code_rva, export)
        if any(value is None for value in list(targets.values()) + list(numbers.values())):
            continue
        if placed == routine.resolved(rva, targets.__getitem__, numbers.__getitem__):
            return routine
    return None


def routine_entry_at(image_bytes_at, rva, export_code_rva, export=None):
    """(routine, entry offset) for the catalogue routine an export at `rva`
    enters, or (None, None): the routine placed at `rva` itself (entry 0), or
    -- for `export`, one of the names a routine lists with an entry inside it
    -- the routine placed at rva - that offset."""
    routine = routine_at(image_bytes_at, rva, export_code_rva)
    if routine is not None:
        return routine, 0
    for candidate in CATALOGUE.values():
        offset = candidate.entries.get(export) if export else None
        if not offset or rva < offset:
            continue
        if routine_at(image_bytes_at, rva - offset, export_code_rva) is candidate:
            return candidate, offset
    return None, None


def listing_text(routine):
    """The routine's listing as text (offset, bytes, assembly, comment)."""
    lines = ["%s -- %s" % (routine.name, routine.summary)]
    offset = 0
    for label, encoding, assembly, comment in routine.listing:
        size = 5 if isinstance(encoding, (Call, ServiceNumber)) else len(bytes.fromhex(encoding))
        shown = routine.code[offset:offset + size].hex(" ").upper()
        if label:
            lines.append("%s:" % label)
        lines.append("  %04X  %-35s %-42s ; %s" % (offset, shown[:35], assembly, comment))
        offset += size
    return "\n".join(lines)


if __name__ == "__main__":
    for each in CATALOGUE.values():
        print(listing_text(each))
        print(each.recipe_line())
        print()
