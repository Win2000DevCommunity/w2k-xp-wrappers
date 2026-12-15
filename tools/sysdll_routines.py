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

A routine is that code: a short, self-contained x86 function placed in the
DLL's appended section (".exfwd", which is then marked executable), exported
at an RVA of the DLL like any of its own functions. It may call the DLL's OWN
exported functions -- each rel32 call is resolved against the very DLL being
augmented, so it reaches the machine's own copy of them, in the machine's
language and at its update level -- and nothing else: no imports, no data, no
absolute addresses. It therefore needs no base relocation and runs at whatever
address the DLL is loaded.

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
bytes are zero in the template and resolved where the routine is placed.

Adding a routine: only for a function that must be code inside the system DLL
(an in-place interceptor patches it). Everything else stays a forwarder into
an ExWrapper module, where it can be written in C.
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


class RoutineError(Exception):
    pass


class Routine:
    """A routine of the catalogue.

    name        the routine's name in the recipe ("routine NAME ...") and here
    exports     the export names that point at it (Nt and Zw names share code,
                as in Windows XP's ntdll)
    summary     what it does, for the reader of the recipe and the tests
    listing     [(label, encoding, assembly, comment)]: encoding is a hex
                string of the instruction's bytes, or a Call; label names the
                instruction for branches ("" for none)
    """

    def __init__(self, name, exports, summary, listing):
        self.name = name
        self.exports = tuple(exports)
        self.summary = summary
        self.listing = tuple(listing)
        code = bytearray()
        calls = []
        for _label, encoding, _assembly, _comment in self.listing:
            if isinstance(encoding, Call):
                code.append(CALL_REL32_OPCODE)
                calls.append((len(code), encoding.export))     # offset of the rel32 field
                code += b"\0\0\0\0"
            else:
                code += bytes.fromhex(encoding)
        self.code = bytes(code)
        self.calls = tuple(calls)
        if len(self.code) < ENTRY_HEADER_BYTES or self.code[0] != 0xE9:
            raise RoutineError("%s: a routine starts with the 16-byte entry header" % name)

    def resolved(self, routine_rva, export_code_rva):
        """The routine's bytes as placed at `routine_rva` of a DLL, each call
        resolved with export_code_rva(name) -> the RVA of that export's code."""
        code = bytearray(self.code)
        for offset, export in self.calls:
            target = export_code_rva(export)
            struct.pack_into("<i", code, offset, target - (routine_rva + offset + 4))
        return bytes(code)

    def recipe_calls(self):
        """The calls as the recipe writes them: "call@36=NtOpenProcessToken,..." or "-"."""
        if not self.calls:
            return "-"
        return ",".join("call@%d=%s" % (offset, export) for offset, export in self.calls)

    def recipe_line(self):
        """The recipe's definition line of this routine."""
        return "routine %s %s %s" % (self.name, self.code.hex().upper(), self.recipe_calls())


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

# Every routine, by name.
CATALOGUE = {routine.name: routine for routine in (OPEN_PROCESS_TOKEN_EX, OPEN_THREAD_TOKEN_EX)}


def routine_at(image_bytes_at, rva, export_code_rva):
    """The catalogue routine placed at `rva` of an image, or None.

    image_bytes_at(rva, length) -> the image's bytes there (None when not
    readable); export_code_rva(name) -> that export's code RVA in the same
    image (None when it has none). A routine matches when the bytes are its
    template with every call resolved to the image's own export."""
    for routine in CATALOGUE.values():
        placed = image_bytes_at(rva, len(routine.code))
        if placed is None:
            continue
        targets = {}
        for _, export in routine.calls:
            targets[export] = export_code_rva(export)
        if any(target is None for target in targets.values()):
            continue
        if placed == routine.resolved(rva, targets.__getitem__):
            return routine
    return None


def listing_text(routine):
    """The routine's listing as text (offset, bytes, assembly, comment)."""
    lines = ["%s -- %s" % (routine.name, routine.summary)]
    offset = 0
    for label, encoding, assembly, comment in routine.listing:
        size = 5 if isinstance(encoding, Call) else len(bytes.fromhex(encoding))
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
