#!/usr/bin/env python3
"""
exntos_fastcall_hosttest.py -- ExNtos.sys's fast system call entries
(modules/exntos/exntos_fastcall.c) run in the CPU emulator, on an emulated
Windows 2000 processor: GDT, KPCR, TSS, thread, kernel and user stacks,
SharedUserData, the SYSENTER registers.

The driver's own object file is built with its production compiler flags; its
.text, .data and .bss are placed and relocated here, and the entries run as the
processor runs them: SYSENTER from a user-mode Windows XP stub, a debug trap or
a general-protection fault taken at ring 0. Windows 2000's handlers the entries
hand over to (KiSystemService, KiTrap01, KiTrap06, KiTrap0D) are stand-ins
where the emulation stops and the state is checked.

What is checked:
  * the round trip of Windows XP's stub through ntdll!KiFastSystemCall: the
    frame at TSS.Esp0 is the one `int 2Eh` from user mode leaves (SS 23h, the
    caller's ESP, its EFLAGS with IF set, CS 1Bh, EIP =
    SharedUserData->SystemCallReturn), EAX the service, EDX the caller's
    arguments, FS 3Bh, DS = ES = 23h, the kernel's flags clean; `iretd` from
    that frame returns through KiFastSystemCallRet and the stub to the caller
    with the stub's arguments popped and the service's status in EAX;
  * the single-step case: a debug trap at the entry's first instruction goes
    on without TF and the frame carries TF back to user mode; every other
    debug trap reaches KiTrap01 with the stack and registers untouched;
  * a virtual-8086 thread's SYSENTER: KiTrap06 with Windows XP's frame;
  * the general-protection filter: SYSENTER registers lost (SYSENTER_CS 0)
    are loaded again for the faulting processor's number and the instruction
    runs again with every register as it was; every other fault (V86 mode,
    kernel mode, an error code, not installed, registers present) reaches
    KiTrap0D untouched;
  * ExnLoadSysenterRegistersHere: the three registers, FS kept;
  * mutations of the entries' source (each must make a check fail).
Usage: exntos_fastcall_hosttest.py   (needs clang and the unicorn module)
"""
import os
import struct
import subprocess
import sys
import tempfile

import unicorn
from unicorn import x86_const as X86

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SOURCE = os.path.join(REPO, "modules", "exntos", "exntos_fastcall.c")
CLANG_FLAGS = ["--target=i686-windows-msvc", "-march=i586", "-mno-mmx", "-mno-sse", "-c", "-Os", "-ffreestanding",
               "-fno-stack-protector", "-fno-builtin", "-fms-extensions", "-fasync-exceptions", "-Wall",
               "-I" + os.path.join(REPO, "modules", "exntos"),
               "-I" + os.path.join(REPO, "include")]          # exntos.h includes exknowndlls.h, as build.sh's flags give

# ---------------------------------------------------------------------------
# The emulated machine's layout.
# ---------------------------------------------------------------------------
PAGE = 0x1000
GDT_BASE = 0x00001000
TEXT_BASE = 0x80600000          # the driver's sections
DATA_BASE = 0x80610000
BSS_BASE = 0x80620000
EXTERNAL_BASE = 0x80630000      # imports: never called by the entries
STAND_IN_BASE = 0x80500000      # Windows 2000's handlers
SYSTEM_SERVICE_STAND_IN = STAND_IN_BASE + 0x000
INVALID_OPCODE_STAND_IN = STAND_IN_BASE + 0x100
DEBUG_TRAP_STAND_IN = STAND_IN_BASE + 0x200
GENERAL_PROTECTION_STAND_IN = STAND_IN_BASE + 0x300
SHARED_USER_DATA_KERNEL = 0xFFDF0000
PCR = 0xFFDFF000
TSS = 0x80030000
THREAD = 0x80040000
KERNEL_STACK_LOW, KERNEL_STACK_HIGH = 0x80100000, 0x80110000
INITIAL_STACK = KERNEL_STACK_HIGH
PROTECTED_MODE_ESP0 = INITIAL_STACK - 0x220
VIRTUAL_8086_ESP0 = INITIAL_STACK - 0x210
SYSENTER_STACK_LOW, SYSENTER_STACK_HIGH = 0x80120000, 0x80123000
SHARED_USER_DATA_USER = 0x7FFE0000
NTDLL_BASE = 0x77F80000
KI_FAST_SYSTEM_CALL = NTDLL_BASE + 0x1000        # mov edx, esp; sysenter
KI_FAST_SYSTEM_CALL_RET = KI_FAST_SYSTEM_CALL + 4  # ret
USER_CODE = 0x00401000
USER_STACK_LOW, USER_STACK_HIGH = 0x00120000, 0x00130000
TEB = 0x7FFDE000

KGDT_R0_CODE, KGDT_R0_DATA, KGDT_R3_CODE, KGDT_R3_DATA, KGDT_R0_PCR, KGDT_R3_TEB = 0x08, 0x10, 0x1B, 0x23, 0x30, 0x3B
EFLAGS_CF, EFLAGS_TF, EFLAGS_IF, EFLAGS_DF, EFLAGS_NT, EFLAGS_RF, EFLAGS_VM, EFLAGS_AC = (
    0x1, 0x100, 0x200, 0x400, 0x4000, 0x10000, 0x20000, 0x40000)
MSR_SYSENTER_CS, MSR_SYSENTER_ESP, MSR_SYSENTER_EIP = 0x174, 0x175, 0x176

checks = 0
failures = 0


def check(condition, what):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        print("FAIL", what)


# ---------------------------------------------------------------------------
# The object file: sections, symbols, relocations (COFF, i386).
# ---------------------------------------------------------------------------
IMAGE_REL_I386_DIR32 = 0x0006
IMAGE_REL_I386_REL32 = 0x0014


class Object:
    """The driver source compiled to a COFF object, placed at fixed bases."""

    def __init__(self, source_text):
        with tempfile.TemporaryDirectory() as work:
            source_path = os.path.join(work, "exntos_fastcall.c")
            with open(source_path, "w") as handle:
                handle.write(source_text)
            object_path = os.path.join(work, "exntos_fastcall.obj")
            result = subprocess.run(["clang"] + CLANG_FLAGS + [source_path, "-o", object_path],
                                    capture_output=True, text=True)
            if result.returncode != 0:
                raise RuntimeError("clang: " + result.stderr[-2000:])
            with open(object_path, "rb") as handle:
                self.data = handle.read()
        self._parse()

    def _parse(self):
        data = self.data
        machine, sections, _, symbol_table, symbol_count, optional, _ = struct.unpack_from("<HHIIIHH", data, 0)
        string_table = symbol_table + 18 * symbol_count
        self.sections = []
        for i in range(sections):
            header = 20 + optional + 40 * i
            name = data[header:header + 8].rstrip(b"\0")
            if name.startswith(b"/"):
                offset = int(name[1:])
                name = data[string_table + offset:data.index(b"\0", string_table + offset)]
            virtual_size, _, raw_size, raw_pointer, relocations, _, relocation_count, _, characteristics = \
                struct.unpack_from("<IIIIIIHHI", data, header + 8)
            self.sections.append({"name": name.decode(), "raw": data[raw_pointer:raw_pointer + raw_size]
                                  if raw_pointer else b"\0" * raw_size, "size": raw_size,
                                  "relocations": [struct.unpack_from("<IIH", data, relocations + 10 * r)
                                                  for r in range(relocation_count)],
                                  "characteristics": characteristics})
        self.symbols = {}
        self.symbol_list = []
        index = 0
        while index < symbol_count:
            entry = symbol_table + 18 * index
            raw_name = data[entry:entry + 8]
            if raw_name[:4] == b"\0\0\0\0":
                offset = struct.unpack_from("<I", raw_name, 4)[0]
                name = data[string_table + offset:data.index(b"\0", string_table + offset)].decode()
            else:
                name = raw_name.rstrip(b"\0").decode()
            value, section_number, _, storage, auxiliary = struct.unpack_from("<IhHBB", data, entry + 8)
            self.symbol_list.append((name, value, section_number, storage))
            for _ in range(auxiliary):
                self.symbol_list.append(None)
            index += 1 + auxiliary
        for entry in self.symbol_list:
            if entry:
                self.symbols.setdefault(entry[0], entry)

    def place(self, uc):
        """Map the sections, apply the relocations; returns name -> address."""
        bases = {}
        cursor = {".text": TEXT_BASE, ".data": DATA_BASE, ".bss": BSS_BASE}
        for number, section in enumerate(self.sections, start=1):
            kind = ".text" if section["name"].startswith(".text") else (
                ".bss" if section["name"].startswith(".bss") else ".data")
            base = cursor[kind]
            cursor[kind] = (base + section["size"] + 15) & ~15
            bases[number] = base
        externals = {}

        def address_of(symbol):
            name, value, section_number, _ = symbol
            if section_number > 0:
                return bases[section_number] + value
            if name not in externals:
                externals[name] = EXTERNAL_BASE + 16 * len(externals)
            return externals[name]

        images = {}
        for number, section in enumerate(self.sections, start=1):
            image = bytearray(section["raw"])
            for offset, symbol_index, kind in section["relocations"]:
                target = address_of(self.symbol_list[symbol_index])
                if kind == IMAGE_REL_I386_DIR32:
                    addend = struct.unpack_from("<I", image, offset)[0]
                    struct.pack_into("<I", image, offset, (target + addend) & 0xFFFFFFFF)
                elif kind == IMAGE_REL_I386_REL32:
                    addend = struct.unpack_from("<i", image, offset)[0]
                    struct.pack_into("<i", image, offset, target + addend - (bases[number] + offset + 4))
            images[number] = image
        for number, image in images.items():
            if image:
                uc.mem_write(bases[number], bytes(image))
        names = {}
        for entry in self.symbol_list:
            if entry and entry[2] > 0:
                names[entry[0]] = bases[entry[2]] + entry[1]
        return names


# ---------------------------------------------------------------------------
# The emulated processor and Windows 2000's structures around it.
# ---------------------------------------------------------------------------
def descriptor(base, limit, access, flags):
    return struct.pack("<Q", (limit & 0xFFFF) | ((base & 0xFFFFFF) << 16) | (access << 40) |
                       (((limit >> 16) & 0xF) << 48) | (flags << 52) | (((base >> 24) & 0xFF) << 56))


class Machine:
    def __init__(self, obj, processor_number=0, virtual_8086_thread=False):
        uc = self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        for low, size in ((GDT_BASE, PAGE), (TEXT_BASE, 0x40000), (STAND_IN_BASE, PAGE),
                          (SHARED_USER_DATA_KERNEL, 0x10000), (TSS, PAGE), (THREAD, PAGE),
                          (KERNEL_STACK_LOW, KERNEL_STACK_HIGH - KERNEL_STACK_LOW),
                          (SYSENTER_STACK_LOW, SYSENTER_STACK_HIGH - SYSENTER_STACK_LOW),
                          (SHARED_USER_DATA_USER, PAGE), (NTDLL_BASE, 0x2000), (USER_CODE & ~0xFFFF, 0x10000),
                          (USER_STACK_LOW, USER_STACK_HIGH - USER_STACK_LOW), (TEB, PAGE)):
            uc.mem_map(low, size)
        present, system, writable, code, ring3 = 0x80, 0x10, 0x02, 0x08, 0x60
        flat, byte_granular = 0xC, 0x4
        uc.mem_write(GDT_BASE + KGDT_R0_CODE, descriptor(0, 0xFFFFF, present | system | code | writable, flat))
        uc.mem_write(GDT_BASE + KGDT_R0_DATA, descriptor(0, 0xFFFFF, present | system | writable, flat))
        uc.mem_write(GDT_BASE + (KGDT_R3_CODE & ~3), descriptor(0, 0xFFFFF, present | system | code | writable | ring3,
                                                                flat))
        uc.mem_write(GDT_BASE + (KGDT_R3_DATA & ~3), descriptor(0, 0xFFFFF, present | system | writable | ring3, flat))
        uc.mem_write(GDT_BASE + KGDT_R0_PCR, descriptor(PCR, 0xFFF, present | system | writable, byte_granular))
        uc.mem_write(GDT_BASE + (KGDT_R3_TEB & ~3), descriptor(TEB, 0xFFF, present | system | writable | ring3,
                                                               byte_granular))
        uc.reg_write(X86.UC_X86_REG_GDTR, (0, GDT_BASE, 0x100 - 1, 0))
        uc.reg_write(X86.UC_X86_REG_CR0, uc.reg_read(X86.UC_X86_REG_CR0) | 1)
        self.names = obj.place(uc)
        # KPCR, TSS and the current thread.
        uc.mem_write(PCR + 0x1C, struct.pack("<I", PCR))                # SelfPcr
        uc.mem_write(PCR + 0x40, struct.pack("<I", TSS))
        uc.mem_write(PCR + 0x51, bytes([processor_number]))
        uc.mem_write(PCR + 0x124, struct.pack("<I", THREAD))
        uc.mem_write(TSS + 4, struct.pack("<I", VIRTUAL_8086_ESP0 if virtual_8086_thread else PROTECTED_MODE_ESP0))
        uc.mem_write(THREAD + 0x18, struct.pack("<I", INITIAL_STACK))
        # SharedUserData, seen by the kernel and by user mode.
        for base in (SHARED_USER_DATA_KERNEL, SHARED_USER_DATA_USER):
            uc.mem_write(base + 0x300, struct.pack("<II", KI_FAST_SYSTEM_CALL, KI_FAST_SYSTEM_CALL_RET))
        # ntdll's XP code.
        uc.mem_write(KI_FAST_SYSTEM_CALL, bytes.fromhex("8B D4 0F 34 C3"))
        # Windows 2000's handlers: the driver's variables, and a stop there.
        self.write_global("_g_windowsSystemServiceHandler", SYSTEM_SERVICE_STAND_IN)
        self.write_global("_g_windowsInvalidOpcodeHandler", INVALID_OPCODE_STAND_IN)
        self.write_global("_g_windowsDebugTrapHandler", DEBUG_TRAP_STAND_IN)
        self.write_global("_g_windowsGeneralProtectionHandler", GENERAL_PROTECTION_STAND_IN)
        uc.mem_write(STAND_IN_BASE, b"\xF4" * PAGE)                      # hlt: never executed
        self.stopped_at = None
        uc.hook_add(unicorn.UC_HOOK_CODE, self._stop_at_stand_in, begin=STAND_IN_BASE, end=STAND_IN_BASE + PAGE - 1)
        uc.hook_add(unicorn.UC_HOOK_INSN, self._sysenter, aux1=X86.UC_X86_INS_SYSENTER)
        self.stop_addresses = set()
        uc.hook_add(unicorn.UC_HOOK_CODE, self._stop_at_address)
        uc.reg_write(X86.UC_X86_REG_SS, KGDT_R0_DATA)
        uc.reg_write(X86.UC_X86_REG_CS, KGDT_R0_CODE)
        self.ring0_context = uc.context_save()

    # --- helpers ---------------------------------------------------------
    def symbol(self, name):
        return self.names[name]

    def write_global(self, name, value, index=0):
        self.uc.mem_write(self.names[name] + 4 * index, struct.pack("<I", value))

    def read_global(self, name, index=0):
        return struct.unpack("<I", self.uc.mem_read(self.names[name] + 4 * index, 4))[0]

    def u32(self, address):
        return struct.unpack("<I", self.uc.mem_read(address, 4))[0]

    def reg(self, name):
        return self.uc.reg_read(getattr(X86, "UC_X86_REG_" + name))

    def set_regs(self, **values):
        # Segment registers first, CS last (it sets the privilege level).
        order = ["SS", "DS", "ES", "FS", "GS"]
        for name in order:
            if name in values:
                self.uc.reg_write(getattr(X86, "UC_X86_REG_" + name), values.pop(name))
        cs = values.pop("CS", None)
        for name, value in values.items():
            self.uc.reg_write(getattr(X86, "UC_X86_REG_" + name), value)
        if cs is not None:
            self.uc.reg_write(X86.UC_X86_REG_CS, cs)

    def _stop_at_stand_in(self, uc, address, size, user):
        self.stopped_at = address
        uc.emu_stop()

    def _stop_at_address(self, uc, address, size, user):
        if address in self.stop_addresses:
            self.stopped_at = address
            uc.emu_stop()

    def _sysenter(self, uc, user):
        """SYSENTER: the emulation stops here and run() carries the
        instruction out (a hook cannot redirect EIP)."""
        self.sysenter_pending = True
        uc.emu_stop()

    def _carry_out_sysenter(self):
        """SYSENTER as the processor executes it (Intel SDM): CS and SS from
        SYSENTER_CS, ESP and EIP from the registers, VM, IF and RF cleared,
        every other register as it was. Returns False for #GP(0):
        SYSENTER_CS is 0. (The emulator checks a segment write against the
        current privilege, so ring 0 is reached by restoring a ring-0
        context taken at start, then the caller's registers written back.)"""
        uc = self.uc
        selector = uc.msr_read(MSR_SYSENTER_CS)
        if selector & 0xFFFC == 0:
            return False
        kept = {name: self.reg(name) for name in ("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP",
                                                  "DS", "ES", "FS", "GS")}
        flags = self.reg("EFLAGS") & ~(EFLAGS_VM | EFLAGS_IF | EFLAGS_RF)
        self.flags_at_sysenter = self.reg("EFLAGS")
        registers = {msr: uc.msr_read(msr) for msr in (MSR_SYSENTER_CS, MSR_SYSENTER_ESP, MSR_SYSENTER_EIP)}
        uc.context_restore(self.ring0_context)
        for msr, value in registers.items():
            uc.msr_write(msr, value)
        uc.reg_write(X86.UC_X86_REG_SS, (selector + 8) & 0xFFFC)
        uc.reg_write(X86.UC_X86_REG_CS, selector & 0xFFFC)
        for name, value in kept.items():
            uc.reg_write(getattr(X86, "UC_X86_REG_" + name), value)
        uc.reg_write(X86.UC_X86_REG_ESP, registers[MSR_SYSENTER_ESP])
        uc.reg_write(X86.UC_X86_REG_EFLAGS, flags)
        uc.reg_write(X86.UC_X86_REG_EIP, registers[MSR_SYSENTER_EIP])
        return True

    def run(self, start, limit=2000):
        self.stopped_at = None
        self.sysenter_faulted = False
        address = start
        while True:
            self.sysenter_pending = False
            try:
                self.uc.emu_start(address, 0xFFFFFFFF, count=limit)
            except unicorn.UcError as error:
                return "error %s at %08x" % (error, self.reg("EIP"))
            if not self.sysenter_pending:
                return self.stopped_at
            if not self._carry_out_sysenter():
                self.sysenter_faulted = True
                return "SYSENTER #GP(0) at %08x" % self.reg("EIP")
            address = self.reg("EIP")

    def run_in_user_mode(self, eip, esp, eflags, limit=2000, **registers):
        """Drop to ring 3 the way the kernel does -- iretd from ring 0 -- and
        run from `eip` with the user selectors, `esp`, `eflags` and the given
        general registers."""
        trampoline = KERNEL_STACK_LOW + 0x100
        frame_esp = KERNEL_STACK_LOW + 0x800
        self.uc.mem_write(trampoline, b"\xCF")                            # iretd
        self.uc.mem_write(frame_esp, struct.pack("<5I", eip, KGDT_R3_CODE, eflags, esp, KGDT_R3_DATA))
        self.set_regs(SS=KGDT_R0_DATA, CS=KGDT_R0_CODE)
        self.set_regs(DS=KGDT_R3_DATA, ES=KGDT_R3_DATA, FS=KGDT_R3_TEB, GS=0, ESP=frame_esp, EFLAGS=0x2, **registers)
        return self.run(trampoline, limit)

    def load_registers_for_entry(self):
        """The SYSENTER registers as the driver loads them on this processor."""
        self.write_global("_g_sysenterStackTop", SYSENTER_STACK_HIGH, self.u8(PCR + 0x51))
        self.uc.msr_write(MSR_SYSENTER_ESP, SYSENTER_STACK_HIGH)
        self.uc.msr_write(MSR_SYSENTER_EIP, self.symbol("_ExnFastCallEntry"))
        self.uc.msr_write(MSR_SYSENTER_CS, KGDT_R0_CODE)

    def u8(self, address):
        return self.uc.mem_read(address, 1)[0]


# ---------------------------------------------------------------------------
# The user-mode side: a caller with four arguments calling Windows XP's stub,
# which calls through SharedUserData's SystemCall (KiFastSystemCall).
# ---------------------------------------------------------------------------
SERVICE_NUMBER = 0x25
ARGUMENTS = (0x11111111, 0x22222222, 0x33333333, 0x44444444)
STUB = USER_CODE + 0x100
CALLER = USER_CODE
CALLER_RETURN = CALLER + 4 * 5 + 5      # after the four pushes and the call
USER_ESP_AT_CALL = USER_STACK_HIGH - 0x100
SERVICE_STATUS = 0xC0000022


def install_user_code(machine):
    caller = b"".join(b"\x68" + struct.pack("<I", value) for value in reversed(ARGUMENTS))
    caller += b"\xE8" + struct.pack("<i", STUB - (CALLER + len(caller) + 5))
    caller += b"\xF4"                                                    # hlt: the caller's next instruction
    machine.uc.mem_write(CALLER, caller)
    stub = bytes([0xB8]) + struct.pack("<I", SERVICE_NUMBER) + bytes.fromhex("BA 00 03 FE 7F FF 12 C2 10 00")
    machine.uc.mem_write(STUB, stub)


def round_trip_checks():
    machine = Machine(OBJECT)
    install_user_code(machine)
    machine.load_registers_for_entry()
    user_flags = 0x2 | EFLAGS_IF | EFLAGS_CF | EFLAGS_AC | 0x40     # CF, ZF, AC set by the caller
    stop = machine.run_in_user_mode(CALLER, USER_ESP_AT_CALL, user_flags, EAX=0, ECX=0x5A5A5A5A, EDX=0,
                                    EBX=0xBBBBBBBB, ESI=0x5151515, EDI=0xD1D1D1D, EBP=0xEBEBEBEB)
    check(stop == SYSTEM_SERVICE_STAND_IN, "XP stub -> KiFastSystemCall -> SYSENTER reaches KiSystemService (%s)" % stop)
    if stop != SYSTEM_SERVICE_STAND_IN:
        return
    esp = machine.reg("ESP")
    frame = struct.unpack("<5I", machine.uc.mem_read(esp, 20))
    user_esp_at_sysenter = USER_ESP_AT_CALL - 16 - 4 - 4          # 4 arguments, the caller's call, the stub's call
    check(esp == PROTECTED_MODE_ESP0 - 20, "the frame lies at TSS.Esp0, as an interrupt's (%08x)" % esp)
    check(frame[0] == KI_FAST_SYSTEM_CALL_RET, "frame EIP = SharedUserData->SystemCallReturn (%08x)" % frame[0])
    check(frame[1] == KGDT_R3_CODE, "frame CS = 1Bh (%x)" % frame[1])
    check(frame[2] == user_flags, "frame EFLAGS = the caller's, IF set (%x, caller %x, at SYSENTER %x)" %
          (frame[2], user_flags, machine.flags_at_sysenter))
    check(frame[3] == user_esp_at_sysenter, "frame ESP = the caller's at SYSENTER (%08x)" % frame[3])
    check(frame[4] == KGDT_R3_DATA, "frame SS = 23h (%x)" % frame[4])
    check(machine.reg("EAX") == SERVICE_NUMBER, "EAX = the service number")
    check(machine.reg("EDX") == USER_ESP_AT_CALL - 16, "EDX = the caller's first argument (%08x)" % machine.reg("EDX"))
    check(machine.u32(machine.reg("EDX")) == ARGUMENTS[0] and machine.u32(machine.reg("EDX") + 12) == ARGUMENTS[3],
          "the arguments are where EDX points")
    check(machine.reg("FS") == KGDT_R3_TEB, "FS = 3Bh, as user mode had it (KiSystemService saves it)")
    check(machine.reg("DS") == KGDT_R3_DATA and machine.reg("ES") == KGDT_R3_DATA, "DS = ES = 23h")
    check(machine.reg("CS") == KGDT_R0_CODE and machine.reg("SS") == KGDT_R0_DATA, "kernel CS and SS")
    flags = machine.reg("EFLAGS")
    check(flags & (EFLAGS_IF | EFLAGS_TF | EFLAGS_DF | EFLAGS_AC | EFLAGS_NT) == 0,
          "the kernel runs with IF, TF, DF, AC, NT clear (%x)" % flags)
    check(all(machine.reg(r) == v for r, v in (("EBX", 0xBBBBBBBB), ("ESI", 0x5151515), ("EDI", 0xD1D1D1D),
                                                ("EBP", 0xEBEBEBEB))), "EBX, ESI, EDI, EBP untouched")
    # The kernel's answer: Windows 2000's exit restores the frame with iretd.
    exit_code = KERNEL_STACK_LOW + 0x200
    machine.uc.mem_write(exit_code, bytes.fromhex("B8") + struct.pack("<I", SERVICE_STATUS) + b"\xCF")
    machine.stop_addresses = {CALLER_RETURN}
    stop = machine.run(exit_code)
    check(stop == CALLER_RETURN, "iretd -> KiFastSystemCallRet -> the stub's ret 10h -> the caller (%s)" % stop)
    check(machine.reg("ESP") == USER_ESP_AT_CALL, "the caller's ESP with the four arguments popped (%08x)" %
          machine.reg("ESP"))
    check(machine.reg("EAX") == SERVICE_STATUS, "EAX = the service's status")
    check(machine.reg("CS") == KGDT_R3_CODE and machine.reg("SS") == KGDT_R3_DATA, "back in user mode")
    check(machine.reg("EFLAGS") & (EFLAGS_AC | EFLAGS_CF) == EFLAGS_AC | EFLAGS_CF,
          "the caller's EFLAGS (AC, CF) back after the call")


def single_step_checks():
    """A debugger single-stepped into SYSENTER: the debug trap comes at the
    entry's first instruction, on the SYSENTER stack."""
    machine = Machine(OBJECT)
    install_user_code(machine)
    machine.load_registers_for_entry()
    user_esp = USER_ESP_AT_CALL - 24
    entry = machine.symbol("_ExnFastCallEntry")
    trap_esp = SYSENTER_STACK_HIGH - 12
    machine.uc.mem_write(trap_esp, struct.pack("<III", entry, KGDT_R0_CODE, 0x2 | EFLAGS_TF))
    machine.set_regs(SS=KGDT_R0_DATA, DS=KGDT_R3_DATA, ES=KGDT_R3_DATA, FS=KGDT_R3_TEB, ESP=trap_esp,
                     EFLAGS=0x2, EAX=SERVICE_NUMBER, EDX=user_esp, CS=KGDT_R0_CODE)
    stop = machine.run(machine.symbol("_ExnDebugTrapFilter"))
    check(stop == SYSTEM_SERVICE_STAND_IN, "single step at the entry: the entry goes on to KiSystemService (%s)" % stop)
    if stop == SYSTEM_SERVICE_STAND_IN:
        frame = struct.unpack("<5I", machine.uc.mem_read(machine.reg("ESP"), 20))
        check(frame[2] & EFLAGS_TF and frame[2] & EFLAGS_IF, "the frame's EFLAGS carry TF (and IF) back (%x)" % frame[2])
        check(frame[3] == user_esp and frame[0] == KI_FAST_SYSTEM_CALL_RET, "the same frame otherwise")
        check(machine.reg("EFLAGS") & EFLAGS_TF == 0, "the entry itself ran without TF")
        check(machine.reg("EDX") == user_esp + 8, "EDX = the arguments")

    # Any other debug trap: Windows 2000's KiTrap01, nothing touched.
    machine = Machine(OBJECT)
    other_esp = KERNEL_STACK_HIGH - 0x400
    frame = struct.pack("<III", 0x80123456, KGDT_R0_CODE, 0x2 | EFLAGS_TF)
    machine.uc.mem_write(other_esp, frame)
    machine.set_regs(SS=KGDT_R0_DATA, DS=KGDT_R3_DATA, ES=KGDT_R3_DATA, FS=KGDT_R0_PCR, ESP=other_esp, EFLAGS=0x2,
                     EAX=0xA, ECX=0xC, EDX=0xD, CS=KGDT_R0_CODE)
    stop = machine.run(machine.symbol("_ExnDebugTrapFilter"))
    check(stop == DEBUG_TRAP_STAND_IN, "another debug trap reaches KiTrap01 (%s)" % stop)
    check(machine.reg("ESP") == other_esp and bytes(machine.uc.mem_read(other_esp, 12)) == frame,
          "with the processor's frame untouched")
    check((machine.reg("EAX"), machine.reg("ECX"), machine.reg("EDX")) == (0xA, 0xC, 0xD), "and the registers")
    # A user-mode debug trap too.
    machine = Machine(OBJECT)
    frame = struct.pack("<5I", USER_CODE + 7, KGDT_R3_CODE, 0x202 | EFLAGS_TF, USER_ESP_AT_CALL, KGDT_R3_DATA)
    machine.uc.mem_write(PROTECTED_MODE_ESP0 - 20, frame)
    machine.set_regs(SS=KGDT_R0_DATA, DS=KGDT_R3_DATA, ES=KGDT_R3_DATA, FS=KGDT_R3_TEB,
                     ESP=PROTECTED_MODE_ESP0 - 20, EFLAGS=0x2, CS=KGDT_R0_CODE)
    stop = machine.run(machine.symbol("_ExnDebugTrapFilter"))
    check(stop == DEBUG_TRAP_STAND_IN and bytes(machine.uc.mem_read(PROTECTED_MODE_ESP0 - 20, 20)) == frame,
          "a user-mode single step reaches KiTrap01 untouched (%s)" % stop)


def virtual_8086_checks():
    machine = Machine(OBJECT, virtual_8086_thread=True)
    machine.load_registers_for_entry()
    machine.set_regs(SS=KGDT_R0_DATA, DS=0, ES=0, FS=0, ESP=SYSENTER_STACK_HIGH, EFLAGS=0x2, EAX=7, EDX=0x1234,
                     CS=KGDT_R0_CODE)
    stop = machine.run(machine.symbol("_ExnFastCallEntry"))
    check(stop == INVALID_OPCODE_STAND_IN, "a virtual-8086 thread's SYSENTER reaches KiTrap06 (%s)" % stop)
    if stop == INVALID_OPCODE_STAND_IN:
        esp = machine.reg("ESP")
        frame = struct.unpack("<9I", machine.uc.mem_read(esp, 36))
        check(esp == VIRTUAL_8086_ESP0 - 36, "the V86 frame ends at the V86 thread's Esp0 (%08x)" % esp)
        check(frame == (0, KGDT_R3_CODE, 0x20202, 0, KGDT_R3_DATA, 0, 0, 0, 0),
              "Windows XP's frame: EIP 0, CS 1Bh, EFLAGS VM|IF, ESP 0, SS 23h, V86 segments 0 (%s)" %
              " ".join("%x" % v for v in frame))
    # A protected-mode thread's SYSENTER is not taken for one.
    machine = Machine(OBJECT)
    machine.load_registers_for_entry()
    machine.set_regs(SS=KGDT_R0_DATA, DS=KGDT_R3_DATA, ES=KGDT_R3_DATA, FS=KGDT_R3_TEB, ESP=SYSENTER_STACK_HIGH,
                     EFLAGS=0x2, EAX=7, EDX=USER_ESP_AT_CALL, CS=KGDT_R0_CODE)
    check(machine.run(machine.symbol("_ExnFastCallEntry")) == SYSTEM_SERVICE_STAND_IN,
          "a protected-mode thread's SYSENTER reaches KiSystemService")


def general_protection_checks():
    sentinels = {"EAX": 0xAAAA0001, "ECX": 0xCCCC0002, "EDX": 0xDDDD0003}

    def fault(machine, error, eip, cs, eflags, installed, sysenter_cs, processor_number=0):
        machine.write_global("_g_fastSystemCallsInstalled", installed)
        machine.uc.msr_write(MSR_SYSENTER_CS, sysenter_cs)
        machine.uc.msr_write(MSR_SYSENTER_ESP, 0)
        machine.uc.msr_write(MSR_SYSENTER_EIP, 0)
        machine.write_global("_g_sysenterStackTop", 0x80777000 + processor_number * 0x10000, processor_number)
        frame = struct.pack("<6I", error, eip, cs, eflags, USER_ESP_AT_CALL, KGDT_R3_DATA)
        esp = PROTECTED_MODE_ESP0 - 24
        machine.uc.mem_write(esp, frame)
        machine.set_regs(SS=KGDT_R0_DATA, DS=KGDT_R3_DATA, ES=KGDT_R3_DATA, FS=KGDT_R3_TEB, ESP=esp, EFLAGS=0x2,
                         CS=KGDT_R0_CODE, **sentinels)
        return esp, frame

    def untouched(machine, esp, frame, what):
        stop = machine.run(machine.symbol("_ExnGeneralProtectionFilter"))
        check(stop == GENERAL_PROTECTION_STAND_IN, "%s: reaches KiTrap0D (%s)" % (what, stop))
        check(machine.reg("ESP") == esp and bytes(machine.uc.mem_read(esp, 24)) == frame,
              "%s: the frame untouched" % what)
        check(all(machine.reg(r) == v for r, v in sentinels.items()) and machine.reg("FS") == KGDT_R3_TEB,
              "%s: the registers untouched" % what)

    user_sysenter = KI_FAST_SYSTEM_CALL + 2
    for processor_number in (0, 3):
        machine = Machine(OBJECT, processor_number=processor_number)
        machine.stop_addresses = {user_sysenter}
        fault(machine, 0, user_sysenter, KGDT_R3_CODE, 0x202, 1, 0, processor_number)
        stop = machine.run(machine.symbol("_ExnGeneralProtectionFilter"))
        check(stop == user_sysenter, "processor %d, registers lost: SYSENTER runs again (%s)" % (processor_number, stop))
        check((machine.uc.msr_read(MSR_SYSENTER_CS), machine.uc.msr_read(MSR_SYSENTER_EIP),
               machine.uc.msr_read(MSR_SYSENTER_ESP)) ==
              (KGDT_R0_CODE, machine.symbol("_ExnFastCallEntry"), 0x80777000 + processor_number * 0x10000),
              "processor %d: its SYSENTER registers loaded again (its own stack)" % processor_number)
        check(all(machine.reg(r) == v for r, v in sentinels.items()) and machine.reg("FS") == KGDT_R3_TEB,
              "processor %d: every register as it was" % processor_number)
        check(machine.reg("ESP") == USER_ESP_AT_CALL and machine.reg("CS") == KGDT_R3_CODE and
              machine.reg("SS") == KGDT_R3_DATA and machine.reg("EFLAGS") & EFLAGS_IF,
              "processor %d: back in user mode with its stack" % processor_number)
    cases = (("virtual-8086 mode", dict(error=0, eip=0x100, cs=0x1234 | 3, eflags=0x20202, installed=1, sysenter_cs=0)),
             ("kernel mode", dict(error=0, eip=0x80123456, cs=KGDT_R0_CODE, eflags=0x202, installed=1, sysenter_cs=0)),
             ("an error code", dict(error=0x58, eip=user_sysenter, cs=KGDT_R3_CODE, eflags=0x202, installed=1,
                                    sysenter_cs=0)),
             ("not installed", dict(error=0, eip=user_sysenter, cs=KGDT_R3_CODE, eflags=0x202, installed=0,
                                    sysenter_cs=0)),
             ("registers present", dict(error=0, eip=user_sysenter, cs=KGDT_R3_CODE, eflags=0x202, installed=1,
                                        sysenter_cs=KGDT_R0_CODE)))
    for what, arguments in cases:
        machine = Machine(OBJECT)
        esp, frame = fault(machine, **arguments)
        untouched(machine, esp, frame, what)
        if what == "registers present":
            check(machine.uc.msr_read(MSR_SYSENTER_EIP) == 0, "registers present: nothing loaded")


def loader_checks():
    machine = Machine(OBJECT, processor_number=5)
    machine.write_global("_g_sysenterStackTop", 0x80888000, 5)
    machine.uc.mem_write(KERNEL_STACK_HIGH - 0x200, bytes.fromhex("E8") + b"\0\0\0\0" + b"\xF4")
    call_site = KERNEL_STACK_HIGH - 0x200
    machine.uc.mem_write(call_site + 1, struct.pack("<i", machine.symbol("_ExnLoadSysenterRegistersHere") -
                                                    (call_site + 5)))
    machine.stop_addresses = {call_site + 5}
    machine.set_regs(SS=KGDT_R0_DATA, DS=KGDT_R3_DATA, ES=KGDT_R3_DATA, FS=KGDT_R0_PCR, ESP=KERNEL_STACK_HIGH - 0x400,
                     EFLAGS=0x2, CS=KGDT_R0_CODE)
    stop = machine.run(call_site)
    check(stop == call_site + 5, "ExnLoadSysenterRegistersHere returns (%s)" % stop)
    check((machine.uc.msr_read(MSR_SYSENTER_CS), machine.uc.msr_read(MSR_SYSENTER_EIP),
           machine.uc.msr_read(MSR_SYSENTER_ESP)) == (KGDT_R0_CODE, machine.symbol("_ExnFastCallEntry"), 0x80888000),
          "the three registers for processor 5")
    check(machine.reg("FS") == KGDT_R0_PCR, "FS kept")


def all_checks():
    round_trip_checks()
    single_step_checks()
    virtual_8086_checks()
    general_protection_checks()
    loader_checks()


# Mutations of the entries' source: each one must be caught.
MUTATIONS = (
    ('"    add     edx, 8\\n"', '"    add     edx, 4\\n"', "arguments past one return address only"),
    ('"    or      byte ptr [esp + 1], 2\\n"         /* frame\'s EFLAGS: IF', '"    nop\\n"         /* frame\'s EFLAGS: IF',
     "IF not set in the frame"),
    ('"    sub     ecx, 0x22C\\n"                    /* - floating', '"    sub     ecx, 0x21C\\n"                    /* - floating',
     "the V86 comparison off by the segment fields"),
    ('"    pushfd\\n"                                /* frame: EFLAGS, before', '"    cmp     esp, 0\\n"\n    "    pushfd\\n"                                /* frame: EFLAGS, before',
     "the caller's arithmetic flags clobbered before the frame takes them"),
    ('"    and     dword ptr ss:[esp + 8], 0xFFFFFEFF\\n"', '"    and     dword ptr ss:[esp + 8], 0xFFFFFFFF\\n"',
     "TF left on for the entry"),
    ('"    or      byte ptr [esp + 1], 1\\n"         /* frame\'s EFLAGS: TF */', '"    nop\\n"', "TF not carried back"),
    ('"    test    dword ptr ss:[esp + 0x0C], 0x20000\\n"', '"    test    dword ptr ss:[esp + 0x0C], 0\\n"',
     "V86 faults taken for SYSENTER"),
    ('"    mov     ecx, 0x3B\\n"                     /* KGDT_R3_TEB', '"    mov     ecx, 0x30\\n"                     /* KGDT_R3_TEB',
     "FS left at the KPCR"),
    ('"    push    dword ptr ds:[0xFFDF0304]\\n"', '"    push    dword ptr ds:[0xFFDF0300]\\n"',
     "the frame returns to SystemCall instead of SystemCallReturn"),
    ('"    add     esp, 4\\n"                               /* the error code */', '"    nop\\n"',
     "the error code left on the stack"),
    ('"    movzx   ecx, byte ptr fs:[0x51]\\n"', '"    xor     ecx, ecx\\n"', "every processor given processor 0's stack"),
)


def mutation_checks():
    global checks, failures, OBJECT
    original = open(SOURCE).read()
    for search, replace, what in MUTATIONS:
        if search not in original:
            check(False, "mutation not applicable: %s" % what)
            continue
        saved = (checks, failures)
        OBJECT = Object(original.replace(search, replace, 1))
        with open(os.devnull, "w") as quiet:
            stdout, sys.stdout = sys.stdout, quiet
            try:
                all_checks()
            finally:
                sys.stdout = stdout
        caught = failures > saved[1]
        checks, failures = saved
        check(caught, "mutation caught: %s" % what)
    OBJECT = Object(original)


OBJECT = Object(open(SOURCE).read())

if __name__ == "__main__":
    all_checks()
    mutation_checks()
    print("exntos_fastcall_hosttest: %d checks, %d failures" % (checks, failures))
    sys.exit(1 if failures else 0)
