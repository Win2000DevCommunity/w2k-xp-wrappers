"""
exgdi_ddentry_hosttest.py -- ExGdi's DdEntry1..56, held to Windows XP's gdi32
in one emulator.

Windows XP's gdi32.dll exports DdEntry1..56: each is a system-call stub into
win32k.sys for one DirectDraw / Direct3D kernel service, and Windows XP's
d3d8thk.dll -- through which d3d9.dll and d3d8.dll reach the display driver --
imports them by name. ExGdi provides them on Windows 2000 by entering Windows
2000 gdi32's own system-call stub of the same service
(modules/exgdi/exgdi_ddentry.c), after checking that the gdi32 it finds numbers
the services as the table in that file says.

This suite loads, in one emulated address space,
  * Windows XP SP3's gdi32.dll (relocated: its range overlaps Windows 2000's),
  * the augmented Windows 2000 gdi32.dll the build makes (the machine's own
    gdi32 5.0.2195.7011 plus the recipe's forwarders),
  * ExGdi.dll as built,
and plays the kernel: Windows XP's stubs reach it through
SharedUserData->SystemCall (KiFastSystemCall, arguments at ESP+8), Windows
2000's through int 2Eh (arguments at EDX). For every DdEntryN it calls XP's and
ExGdi's with the same arguments and checks that
  * each makes exactly one system call, of the SAME service by name (Windows
    XP's numbers named by XP's win32k symbols, Windows 2000's by the names
    Windows 2000 SP4's gdi32 symbols give its own stubs -- both tables below);
  * the kernel receives the same arguments;
  * the system call ExGdi's path makes is the int 2Eh of Windows 2000 gdi32's
    own stub (not one of ExGdi's);
  * the caller gets the kernel's answer back, its arguments popped (ESP as
    after any stdcall), EBX / ESI / EDI / EBP untouched;
  * the first call -- which checks gdi32 -- and every later call behave alike,
    and gdi32 is checked once per process.
A thread that loses the claim to publish ExGdi's table (another thread is
writing it) must check gdi32 itself and answer at once, never wait, and leave
the debugger line of a refused gdi32 to the publisher.
Then, each in a fresh process, gdi32 builds the check must refuse -- a service
stub missing, one with another argument size, an export reaching another
service inside the block or on either side of it, an anchor export missing:
every DdEntryN must then answer 0 with its arguments popped, make no system
call at all, and say why on the debugger once.

The Microsoft DLLs are the lab's copies (never committed):
  EXW_XP_GDI32   Windows XP SP3's gdi32.dll (default /tmp/claude-0/xp-system32/GDI32.DLL)
  EXW_W2K_GDI32  the augmented Windows 2000 gdi32.dll (default build/sysrepl_rollup1/GDI32.DLL)
"""
import os
import re
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pefile  # noqa: E402
import unicorn  # noqa: E402
from unicorn import x86_const as X86  # noqa: E402
from pe_emulator import (EmulationError, PeEmulator, STACK_BASE, STACK_SIZE,  # noqa: E402
                         relocated_copy)
from hosttest_common import ROOT, check, report, temporary_path  # noqa: E402

XP_GDI32 = os.environ.get("EXW_XP_GDI32", "/tmp/claude-0/xp-system32/GDI32.DLL")
W2K_GDI32 = os.environ.get("EXW_W2K_GDI32", os.path.join(ROOT, "build", "sysrepl_rollup1", "GDI32.DLL"))
EXGDI = os.environ.get("EXW_EXGDI", os.path.join(ROOT, "build", "ExGdi.dll"))   # another build to test

XP_GDI32_TEST_BASE = 0x50000000         # clear of Windows 2000's gdi32 (0x77F40000) and the emulator's areas
SHARED_USER_DATA = 0x7FFE0000           # Windows XP's stubs call through [7FFE0300h]
SYSTEM_CALL_POINTER = SHARED_USER_DATA + 0x300
STACK_AFTER_STDCALL = STACK_BASE + STACK_SIZE - 0x100   # PeEmulator.call's frame top: ESP after "ret n"

# Windows XP SP3: DdEntryN -> (win32k service number, argument bytes, service).
# The numbers are what XP's gdi32 stubs load into EAX; the names are XP's
# win32k.sys symbols for those numbers.
XP_DD_ENTRY_SERVICES = {
    1: (0x102D, 16, "NtGdiD3dContextCreate"),       2: (0x102E, 4, "NtGdiD3dContextDestroy"),
    3: (0x102F, 4, "NtGdiD3dContextDestroyAll"),     4: (0x1030, 4, "NtGdiD3dValidateTextureStageState"),
    5: (0x1031, 28, "NtGdiD3dDrawPrimitives2"),      6: (0x1032, 4, "NtGdiDdGetDriverState"),
    7: (0x1033, 12, "NtGdiDdAddAttachedSurface"),    8: (0x1034, 12, "NtGdiDdAlphaBlt"),
    9: (0x1035, 8, "NtGdiDdAttachSurface"),          10: (0x1036, 8, "NtGdiDdBeginMoCompFrame"),
    11: (0x1037, 12, "NtGdiDdBlt"),                  12: (0x1038, 8, "NtGdiDdCanCreateSurface"),
    13: (0x1039, 8, "NtGdiDdCanCreateD3DBuffer"),    14: (0x103A, 8, "NtGdiDdColorControl"),
    15: (0x103B, 4, "NtGdiDdCreateDirectDrawObject"), 16: (0x103C, 32, "NtGdiDdCreateSurface"),
    17: (0x103D, 32, "NtGdiDdCreateD3DBuffer"),      18: (0x103E, 8, "NtGdiDdCreateMoComp"),
    19: (0x103F, 24, "NtGdiDdCreateSurfaceObject"),  20: (0x1040, 4, "NtGdiDdDeleteDirectDrawObject"),
    21: (0x1041, 4, "NtGdiDdDeleteSurfaceObject"),   22: (0x1042, 8, "NtGdiDdDestroyMoComp"),
    23: (0x1043, 8, "NtGdiDdDestroySurface"),        24: (0x1044, 4, "NtGdiDdDestroyD3DBuffer"),
    25: (0x1045, 8, "NtGdiDdEndMoCompFrame"),        26: (0x1046, 20, "NtGdiDdFlip"),
    27: (0x1047, 8, "NtGdiDdFlipToGDISurface"),      28: (0x1048, 8, "NtGdiDdGetAvailDriverMemory"),
    29: (0x1049, 8, "NtGdiDdGetBltStatus"),          30: (0x104A, 8, "NtGdiDdGetDC"),
    31: (0x104B, 8, "NtGdiDdGetDriverInfo"),         32: (0x104C, 12, "NtGdiDdGetDxHandle"),
    33: (0x104D, 8, "NtGdiDdGetFlipStatus"),         34: (0x104E, 8, "NtGdiDdGetInternalMoCompInfo"),
    35: (0x104F, 8, "NtGdiDdGetMoCompBuffInfo"),     36: (0x1050, 8, "NtGdiDdGetMoCompGuids"),
    37: (0x1051, 8, "NtGdiDdGetMoCompFormats"),      38: (0x1052, 8, "NtGdiDdGetScanLine"),
    39: (0x1053, 12, "NtGdiDdLock"),                 40: (0x1054, 8, "NtGdiDdLockD3D"),
    41: (0x1055, 44, "NtGdiDdQueryDirectDrawObject"), 42: (0x1056, 8, "NtGdiDdQueryMoCompStatus"),
    43: (0x1057, 8, "NtGdiDdReenableDirectDrawObject"), 44: (0x1058, 4, "NtGdiDdReleaseDC"),
    45: (0x1059, 8, "NtGdiDdRenderMoComp"),          46: (0x105A, 8, "NtGdiDdResetVisrgn"),
    47: (0x105B, 8, "NtGdiDdSetColorKey"),           48: (0x105C, 8, "NtGdiDdSetExclusiveMode"),
    49: (0x105D, 12, "NtGdiDdSetGammaRamp"),         50: (0x105E, 12, "NtGdiDdCreateSurfaceEx"),
    51: (0x105F, 12, "NtGdiDdSetOverlayPosition"),   52: (0x1060, 8, "NtGdiDdUnattachSurface"),
    53: (0x1061, 8, "NtGdiDdUnlock"),                54: (0x1062, 8, "NtGdiDdUnlockD3D"),
    55: (0x1063, 12, "NtGdiDdUpdateOverlay"),        56: (0x1064, 8, "NtGdiDdWaitForVerticalBlank"),
}

# Windows 2000: service number -> the name Windows 2000 SP4's gdi32.pdb gives
# the gdi32 stub that loads it (_NtGdiDdBlt@12 at the stub with 0x1035, ...).
# Update Rollup 1's gdi32 (5.0.2195.7011) has the same stubs.
W2K_SERVICE_NAMES = {
    0x102B: "NtGdiD3dContextCreate", 0x102C: "NtGdiD3dContextDestroy", 0x102D: "NtGdiD3dContextDestroyAll",
    0x102E: "NtGdiD3dValidateTextureStageState", 0x102F: "NtGdiD3dDrawPrimitives2",
    0x1030: "NtGdiDdGetDriverState", 0x1031: "NtGdiDdAddAttachedSurface", 0x1032: "NtGdiDdAlphaBlt",
    0x1033: "NtGdiDdAttachSurface", 0x1034: "NtGdiDdBeginMoCompFrame", 0x1035: "NtGdiDdBlt",
    0x1036: "NtGdiDdCanCreateSurface", 0x1037: "NtGdiDdCanCreateD3DBuffer", 0x1038: "NtGdiDdColorControl",
    0x1039: "NtGdiDdCreateDirectDrawObject", 0x103A: "NtGdiDdCreateSurface", 0x103B: "NtGdiDdCreateD3DBuffer",
    0x103C: "NtGdiDdCreateMoComp", 0x103D: "NtGdiDdCreateSurfaceObject", 0x103E: "NtGdiDdDeleteDirectDrawObject",
    0x103F: "NtGdiDdDeleteSurfaceObject", 0x1040: "NtGdiDdDestroyMoComp", 0x1041: "NtGdiDdDestroySurface",
    0x1042: "NtGdiDdDestroyD3DBuffer", 0x1043: "NtGdiDdEndMoCompFrame", 0x1044: "NtGdiDdFlip",
    0x1045: "NtGdiDdFlipToGDISurface", 0x1046: "NtGdiDdGetAvailDriverMemory", 0x1047: "NtGdiDdGetBltStatus",
    0x1048: "NtGdiDdGetDC", 0x1049: "NtGdiDdGetDriverInfo", 0x104A: "NtGdiDdGetDxHandle",
    0x104B: "NtGdiDdGetFlipStatus", 0x104C: "NtGdiDdGetInternalMoCompInfo", 0x104D: "NtGdiDdGetMoCompBuffInfo",
    0x104E: "NtGdiDdGetMoCompGuids", 0x104F: "NtGdiDdGetMoCompFormats", 0x1050: "NtGdiDdGetScanLine",
    0x1051: "NtGdiDdLock", 0x1052: "NtGdiDdLockD3D", 0x1053: "NtGdiDdQueryDirectDrawObject",
    0x1054: "NtGdiDdQueryMoCompStatus", 0x1055: "NtGdiDdReenableDirectDrawObject", 0x1056: "NtGdiDdReleaseDC",
    0x1057: "NtGdiDdRenderMoComp", 0x1058: "NtGdiDdResetVisrgn", 0x1059: "NtGdiDdSetColorKey",
    0x105A: "NtGdiDdSetExclusiveMode", 0x105B: "NtGdiDdSetGammaRamp", 0x105C: "NtGdiDdCreateSurfaceEx",
    0x105D: "NtGdiDdSetOverlayPosition", 0x105E: "NtGdiDdUnattachSurface", 0x105F: "NtGdiDdUnlock",
    0x1060: "NtGdiDdUnlockD3D", 0x1061: "NtGdiDdUpdateOverlay", 0x1062: "NtGdiDdWaitForVerticalBlank",
}

# Windows 2000's system-call stub: mov eax, n / lea edx, [esp+4] / int 2Eh / ret n.
W2K_STUB_PATTERN = re.compile(rb"\xB8(....)\x8D\x54\x24\x04\xCD\x2E\xC2(..)", re.S)


def kernel_answer(service_name, arguments):
    """What the played kernel returns: a value that depends on the service
    and every argument, so a wrong service or a wrong argument shows."""
    return zlib.crc32(service_name.encode() + struct.pack("<%dI" % len(arguments), *arguments)) | 0x80000000


def call_arguments(entry_number, count):
    """Distinct, recognizable argument values for one call."""
    return [0x11000000 | (entry_number << 12) | (index << 4) | 0xA for index in range(count)]


class W2kGdi32Image:
    """Where things are in the augmented Windows 2000 gdi32 (read from the file)."""

    def __init__(self, path):
        self.pe = pefile.PE(path)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.size = self.pe.OPTIONAL_HEADER.SizeOfImage
        image = self.pe.get_memory_mapped_image()
        self.image = image
        self.stub_at = {}                        # service number -> stub address (the first one)
        for match in W2K_STUB_PATTERN.finditer(image):
            number = struct.unpack("<I", match.group(1))[0]
            self.stub_at.setdefault(number, self.base + match.start())
        self.exports = {symbol.name.decode(): symbol for symbol in self.pe.DIRECTORY_ENTRY_EXPORT.symbols
                        if symbol.name}

    def first_stub_call(self, export_name):
        """(offset of the rel32 field, stub address) of the first E8/E9 in the
        export's first 128 bytes that reaches a system-call stub."""
        rva = self.exports[export_name].address
        stubs = set(self.stub_at.values())
        for offset in range(0, 128 - 4):
            if self.image[rva + offset] in (0xE8, 0xE9):
                target = self.base + rva + offset + 5 + struct.unpack_from("<i", self.image, rva + offset + 1)[0]
                if target in stubs:
                    return self.base + rva + offset + 1, target
        raise EmulationError("%s calls no system-call stub" % export_name)


class Process:
    """One emulated process: the three DLLs, the played kernel, kernel32."""

    def __init__(self, w2k_gdi32, xp_copy, get_proc_address_refuses=(), claims_lost=0):
        """claims_lost: how many times ExGdi's claim to publish its table is
        answered as if another thread had claimed it first (that thread never
        publishes here: the losing thread must not depend on it)."""
        self.em = PeEmulator()
        self.w2k = w2k_gdi32
        self.system_calls = []                  # (path, service name, arguments, address of the int / None)
        self.debugger_lines = []
        self.module_lookups = 0
        self.sleeps = 0
        self.claims_lost_left = claims_lost
        self.claims_made = 0
        self.refused_names = set(get_proc_address_refuses)
        self.xp_base = self.em.load(xp_copy)
        self.w2k_base = self.em.load(W2K_GDI32)
        self.ex_base = self.em.load(EXGDI)
        self.xp_path, self.ex_path = xp_copy, EXGDI
        self.em.uc.mem_map(SHARED_USER_DATA, 0x1000)
        self.em.write_u32(SYSTEM_CALL_POINTER, self.em.named_stub("NTDLL.DLL!KiFastSystemCall"))
        self.em.uc.hook_add(unicorn.UC_HOOK_INTR, self.on_interrupt)
        self.serve()
        self.em.call(self.em.entry_point(EXGDI), self.ex_base, 1, 0)        # ExGdi's DllEntry

    # -- the played kernel --------------------------------------------------
    def on_interrupt(self, uc, interrupt_number, user_data):
        """Windows 2000's int 2Eh: EAX the service, EDX the caller's arguments."""
        if interrupt_number != 0x2E:
            self.system_calls.append(("W2K", "interrupt %#x" % interrupt_number, [], None))
            uc.emu_stop()
            return
        number = uc.reg_read(X86.UC_X86_REG_EAX)
        name = W2K_SERVICE_NAMES.get(number, "W2K service %#x" % number)
        argument_count = next((entry[1] // 4 for entry in XP_DD_ENTRY_SERVICES.values() if entry[2] == name), 0)
        arguments_at = uc.reg_read(X86.UC_X86_REG_EDX)
        arguments = [self.em.read_u32(arguments_at + 4 * index) for index in range(argument_count)]
        interrupt_address = uc.reg_read(X86.UC_X86_REG_EIP) - 2          # EIP is past "int 2Eh"
        self.system_calls.append(("W2K", name, arguments, interrupt_address))
        uc.reg_write(X86.UC_X86_REG_EAX, kernel_answer(name, arguments))

    def serve(self):
        em = self.em
        process = self

        @em.handle("NTDLL.DLL!KiFastSystemCall", 0)
        def ki_fast_system_call(em):
            """Windows XP's: EAX the service; [ESP] returns into the stub,
            [ESP+4] to the stub's caller, the arguments follow."""
            number = em.uc.reg_read(X86.UC_X86_REG_EAX)
            esp = em.uc.reg_read(X86.UC_X86_REG_ESP)
            entry = next((e for e in XP_DD_ENTRY_SERVICES.values() if e[0] == number), None)
            name = entry[2] if entry else "XP service %#x" % number
            arguments = [em.read_u32(esp + 8 + 4 * index) for index in range((entry[1] // 4) if entry else 0)]
            process.system_calls.append(("XP", name, arguments, None))
            return kernel_answer(name, arguments)

        @em.handle("KERNEL32.DLL!GetModuleHandleW", 1)
        def get_module_handle_w(em, name_pointer):
            process.module_lookups += 1
            name = em.read_wide_string(name_pointer).lower() if name_pointer else ""
            return process.w2k_base if name == "gdi32.dll" else 0

        @em.handle("KERNEL32.DLL!GetProcAddress", 2)
        def get_proc_address(em, module, name_pointer):
            if module != process.w2k_base or name_pointer < 0x10000:
                return 0
            name = em.read_c_string(name_pointer).decode()
            symbol = process.w2k.exports.get(name)
            if symbol is None or symbol.forwarder or name in process.refused_names:
                em.last_error = 127                                 # ERROR_PROC_NOT_FOUND
                return 0
            return process.w2k_base + symbol.address

        @em.handle("KERNEL32.DLL!InterlockedCompareExchange", 3)
        def interlocked_compare_exchange(em, target, exchange, comparand):
            value = em.read_u32(target)
            if value == comparand and comparand == 0 and exchange == 1:     # the claim to publish
                process.claims_made += 1
                if process.claims_lost_left > 0:
                    process.claims_lost_left -= 1
                    return 1                                                # "another thread is publishing"
            if value == comparand:
                em.write_u32(target, exchange)
            return value

        @em.handle("KERNEL32.DLL!InterlockedExchange", 2)
        def interlocked_exchange(em, target, value):
            previous = em.read_u32(target)
            em.write_u32(target, value)
            return previous

        @em.handle("KERNEL32.DLL!Sleep", 1)
        def sleep(em, milliseconds):
            process.sleeps += 1

        @em.handle("KERNEL32.DLL!OutputDebugStringA", 1)
        def output_debug_string_a(em, text_pointer):
            process.debugger_lines.append(em.read_c_string(text_pointer).decode("latin-1"))

    # -- calls ----------------------------------------------------------------
    def call_entry(self, path, base, entry_number, arguments):
        """Call DdEntry<entry_number> of the image at `path`; returns
        (EAX, ESP after, callee-saved registers unchanged, system calls made)."""
        self.system_calls = []
        function = self.em.export(path, "DdEntry%d" % entry_number)
        result = self.em.call(function, *arguments)
        uc = self.em.uc
        esp_after = uc.reg_read(X86.UC_X86_REG_ESP)
        preserved = (uc.reg_read(X86.UC_X86_REG_EBX) == 0x5A5A5A5A and uc.reg_read(X86.UC_X86_REG_ESI) == 0x5A5A5A5A
                     and uc.reg_read(X86.UC_X86_REG_EDI) == 0x5A5A5A5A and uc.reg_read(X86.UC_X86_REG_EBP) == 0)
        return result, esp_after, preserved, list(self.system_calls)


def check_export_tables(w2k):
    """ExGdi exports DdEntry1..56 and no DdEntry0; the augmented gdi32
    forwards each DdEntryN to ExGdi's of the same name, keeps every original
    export where it was, and has no DdEntry0."""
    ex = pefile.PE(EXGDI)
    ex_names = {symbol.name.decode() for symbol in ex.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name}
    for number in range(1, 57):
        check("DdEntry%d" % number in ex_names, "ExGdi exports DdEntry%d" % number)
        symbol = w2k.exports.get("DdEntry%d" % number)
        check(symbol is not None and symbol.forwarder == b"ExGdi.DdEntry%d" % number,
              "gdi32 forwards DdEntry%d to ExGdi" % number,
              repr(symbol.forwarder if symbol else None))
    check("DdEntry0" not in ex_names and "DdEntry0" not in w2k.exports,
          "DdEntry0 (Windows XP's NtGdiDxgGenericThunk) is not exported")
    xp = pefile.PE(XP_GDI32, fast_load=True)
    xp.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    xp_names = {symbol.name.decode() for symbol in xp.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name}
    for number in range(1, 57):
        check("DdEntry%d" % number in xp_names, "Windows XP's gdi32 exports DdEntry%d (the reference)" % number)


def check_every_entry_against_xp(process, rounds):
    """Each DdEntryN, called through XP's gdi32 and through ExGdi, `rounds`
    times (the first ExGdi call checks gdi32; later ones go straight)."""
    for round_number in range(rounds):
        for entry_number in range(1, 57):
            xp_number, argument_bytes, service = XP_DD_ENTRY_SERVICES[entry_number]
            arguments = call_arguments(entry_number, argument_bytes // 4)
            arguments[0] ^= round_number                       # each round different
            label = "DdEntry%d (%s), round %d" % (entry_number, service, round_number + 1)

            xp_result, xp_esp, xp_preserved, xp_calls = process.call_entry(process.xp_path, process.xp_base,
                                                                           entry_number, arguments)
            ex_result, ex_esp, ex_preserved, ex_calls = process.call_entry(process.ex_path, process.ex_base,
                                                                           entry_number, arguments)
            check(len(xp_calls) == 1 and xp_calls[0][1] == service,
                  label + ": Windows XP's gdi32 calls the service the table names", repr(xp_calls))
            check(len(ex_calls) == 1, label + ": ExGdi makes exactly one system call", repr(ex_calls))
            if len(xp_calls) != 1 or len(ex_calls) != 1:
                continue
            check(ex_calls[0][1] == xp_calls[0][1], label + ": the same kernel service",
                  "%s vs %s" % (ex_calls[0][1], xp_calls[0][1]))
            check(ex_calls[0][2] == xp_calls[0][2] == arguments, label + ": the kernel gets the same arguments",
                  "%r vs %r" % (ex_calls[0][2], xp_calls[0][2]))
            interrupt_address = ex_calls[0][3]
            check(interrupt_address is not None and
                  process.w2k_base <= interrupt_address < process.w2k_base + process.w2k.size,
                  label + ": the system call is Windows 2000 gdi32's own int 2Eh",
                  hex(interrupt_address or 0))
            check(ex_result == xp_result == kernel_answer(service, arguments),
                  label + ": the caller gets the kernel's answer", "%#x vs %#x" % (ex_result, xp_result))
            check(ex_esp == xp_esp == STACK_AFTER_STDCALL,
                  label + ": the arguments are popped (ret %d)" % argument_bytes, "%#x vs %#x" % (ex_esp, xp_esp))
            check(ex_preserved and xp_preserved, label + ": EBX, ESI, EDI and EBP are left alone")
    check(process.module_lookups == 1, "gdi32 is checked once per process", str(process.module_lookups))
    check(process.sleeps == 0, "one thread never waits for the check")
    check(process.debugger_lines == [], "a gdi32 that passes the check says nothing on the debugger",
          repr(process.debugger_lines))


def check_refusing_build(name, w2k, xp_copy, patch, expected_reason, refuse=()):
    """A gdi32 the check must refuse: every DdEntryN answers 0 with its
    arguments popped and makes no system call; the reason is written once."""
    process = Process(w2k, xp_copy, get_proc_address_refuses=refuse)
    for address, data in patch:
        process.em.uc.mem_write(address, data)
    for entry_number in range(1, 57):
        argument_bytes = XP_DD_ENTRY_SERVICES[entry_number][1]
        arguments = call_arguments(entry_number, argument_bytes // 4)
        result, esp, preserved, calls = process.call_entry(process.ex_path, process.ex_base, entry_number, arguments)
        label = "%s: DdEntry%d" % (name, entry_number)
        check(result == 0, label + " answers 0", hex(result))
        check(calls == [], label + " makes no system call", repr(calls))
        check(esp == STACK_AFTER_STDCALL, label + " pops its %d argument bytes" % argument_bytes, hex(esp))
        check(preserved, label + " leaves EBX, ESI, EDI and EBP alone")
    check(len(process.debugger_lines) == 1 and expected_reason in process.debugger_lines[0],
          "%s: the debugger is told why, once" % name, repr(process.debugger_lines))


def check_lost_claim(w2k, xp_copy):
    """A thread that finds the table unpublished and loses the claim to publish
    it -- another thread is writing it -- runs the check itself and uses its own
    answer at once: it never waits (a waiting thread of higher priority could
    starve the publisher) and never depends on the other thread finishing."""
    process = Process(w2k, xp_copy, claims_lost=1)
    for call_number, entry_number in enumerate((15, 41, 20, 15), start=1):
        xp_number, argument_bytes, service = XP_DD_ENTRY_SERVICES[entry_number]
        arguments = call_arguments(entry_number, argument_bytes // 4)
        result, esp, preserved, calls = process.call_entry(process.ex_path, process.ex_base, entry_number, arguments)
        label = "a lost claim, call %d (DdEntry%d, %s)" % (call_number, entry_number, service)
        check(len(calls) == 1 and calls[0][1] == service and calls[0][2] == arguments,
              label + ": the kernel service, with the caller's arguments", repr(calls))
        check(result == kernel_answer(service, arguments) and esp == STACK_AFTER_STDCALL and preserved,
              label + ": the kernel's answer, the arguments popped, the registers kept", hex(result))
        # call 1 loses the claim and checks gdi32 for itself; call 2 checks
        # again, wins the claim and publishes; later calls take the table
        expected_lookups = 1 if call_number == 1 else 2
        check(process.module_lookups == expected_lookups,
              label + ": gdi32 checked %d time(s) so far" % expected_lookups, str(process.module_lookups))
    check(process.claims_made == 2, "a lost claim: claimed twice, published once", str(process.claims_made))
    check(process.sleeps == 0, "a lost claim: no thread waits")
    check(process.debugger_lines == [], "a lost claim: nothing on the debugger for a gdi32 that passes",
          repr(process.debugger_lines))

    # A refused gdi32: the losing thread answers "failed" at once and leaves the
    # debugger line to the thread that publishes -- once per process.
    process = Process(w2k, xp_copy, claims_lost=1)
    process.em.uc.mem_write(w2k.stub_at[0x1062], b"\x90")      # NtGdiDdWaitForVerticalBlank's stub broken
    lines_after_call = []
    for call_number in range(1, 4):
        result, esp, preserved, calls = process.call_entry(process.ex_path, process.ex_base, 15, [0x1234])
        label = "a lost claim on a refused gdi32, call %d" % call_number
        check(result == 0 and calls == [] and esp == STACK_AFTER_STDCALL and preserved,
              label + ": the \"failed\" answer, no system call", "%#x %r" % (result, calls))
        lines_after_call.append(len(process.debugger_lines))
    check(lines_after_call == [0, 1, 1], "a lost claim on a refused gdi32: the publisher alone says why, once",
          repr(process.debugger_lines))


def main():
    for path in (XP_GDI32, W2K_GDI32, EXGDI):
        if not os.path.exists(path):
            print("SKIP: %s is not here (the lab's copies are never committed)" % path)
            return 0
    w2k = W2kGdi32Image(W2K_GDI32)
    xp_copy = relocated_copy(XP_GDI32, XP_GDI32_TEST_BASE, temporary_path("xp-gdi32-%d.dll" % os.getpid()))
    try:
        check_export_tables(w2k)
        check_every_entry_against_xp(Process(w2k, xp_copy), rounds=2)
        check_lost_claim(w2k, xp_copy)

        # Gdi32 builds the check must refuse -- each one fault in this machine's gdi32.
        missing_stub = w2k.stub_at[0x1062]                      # NtGdiDdWaitForVerticalBlank's stub
        check_refusing_build("a service stub missing", w2k, xp_copy, [(missing_stub, b"\x90")],
                             "no system call of the expected size for NtGdiDdWaitForVerticalBlank")
        other_size = w2k.stub_at[0x1059]                        # NtGdiDdSetColorKey: ret 8 -> ret 12
        check_refusing_build("a service stub of another size", w2k, xp_copy, [(other_size + 12, b"\x0C\x00")],
                             "no system call of the expected size for NtGdiDdSetColorKey")
        rel32_at, _ = w2k.first_stub_call("GdiEntry11")         # DdAttachSurface reaching 0x1034 instead of 0x1033
        moved = struct.pack("<i", w2k.stub_at[0x1034] - (rel32_at + 4))
        check_refusing_build("an anchor inside the block reaching another service", w2k, xp_copy,
                             [(rel32_at, moved)], "numbers its system calls differently, at GdiEntry11")
        _, delete_color_space_stub = w2k.first_stub_call("DeleteColorSpace")
        check_refusing_build("the service after the block renumbered", w2k, xp_copy,
                             [(delete_color_space_stub + 1, struct.pack("<I", 0x1074))],
                             "numbers its system calls differently, at DeleteColorSpace")
        _, round_rect_stub = w2k.first_stub_call("CreateRoundRectRgn")
        check_refusing_build("a service before the block renumbered", w2k, xp_copy,
                             [(round_rect_stub + 1, struct.pack("<I", 0x1027))],
                             "numbers its system calls differently, at CreateRoundRectRgn")
        check_refusing_build("an anchor export missing", w2k, xp_copy, [],
                             "numbers its system calls differently, at GdiEntry15", refuse=("GdiEntry15",))
    finally:
        os.unlink(xp_copy)
    return report()


if __name__ == "__main__":
    sys.exit(main())
