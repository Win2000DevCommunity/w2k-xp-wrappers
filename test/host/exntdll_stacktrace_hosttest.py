#!/usr/bin/env python3
"""
exntdll_stacktrace_hosttest.py -- hold ExNtdll's RtlWalkFrameChain and
RtlCaptureStackBackTrace (modules/exntdll/exntdll_stacktrace.c) to Windows
XP's own code.

kernel32's RtlCaptureStackBackTrace (CaptureStackBackTrace) is what every
Chromium-based browser takes its stack traces with, constantly; ExWrapper's
kernel32 and ntdll send it to ExNtdll. This suite runs Windows XP SP3's
ntdll.dll (the user's own file, never part of this repository) and the
ExNtdll.dll the installer ships side by side in the CPU emulator
(pe_emulator.py), each in an emulated process of its own, and compares their
answers over generated stacks -- and both against a Python statement of XP's
algorithm, which also tells which way each walk ended, so the suite can show
it reached every one:

  * a chain of frame records laid out on the emulated thread's stack, the
    caller's frame pointer pointing at the first: frames chained normally and
    broken every way a chain breaks (a saved frame pointer not above its
    frame, at or past the stack's end, 0, 0xBAADF00D -- the fill of an
    uninitialised heap block, the value Supermium 150's walk met -- unaligned,
    a record cut by the stack's end); return addresses inside modules, in a
    module's megabyte past its image, outside every module, on the stack (and
    the boundaries of "on the stack" exactly), past 2 GB (XP's index wraps),
    0 and 0xFFFFFFFF; the stack's end (TEB StackBase) anywhere, Count anything;
  * RtlWalkFrameChain called directly (its start of stack is then the same in
    both: the frame below the caller's return address), and
    RtlCaptureStackBackTrace with every FramesToSkip / FramesToCapture around
    the 64-frame limit, unsigned wrap-around included, BackTraceHash NULL or
    not: the count, every slot of the output buffer (written or not) and the
    hash compared;
  * the module ranges: XP's loader marks them when it maps a module
    (RtlpStkMarkDllRange -- the suite calls XP's own for every module it
    "loads"); ExNtdll marks them from the loader's module list when an
    address is not yet marked. Worlds: the standard one; the stack inside a
    module's megabyte (so "on the stack" alone ends a walk); no module where
    the walk's first return address lies; modules loaded after the first
    walks; the loader lock held by another thread from the start (ExNtdll then
    asks NtQueryVirtualMemory about the megabyte's regions, served here from
    the module table as Windows answers: an image's regions, free memory up
    to the next allocation).

ExNtdll's two documented departures are checked on their own: a walk whose
own frame lies below the TEB's StackLimit answers 0 (XP reads no StackLimit;
its exception handler makes the answer 0 when such a walk faults, and
ExNtdll has no handler to catch the fault), and a nonzero Flags walks this
thread's stack (XP's user-mode walk then reads an uninitialised end).

Usage:  python3 test/host/exntdll_stacktrace_hosttest.py [--cases N] [--seed S]
Environment:
    EXW_XP_NTDLL   Windows XP SP3's ntdll.dll (default /tmp/claude-0/xpntdll/NTDLL.DLL)
    EXW_EXNTDLL    the ExNtdll.dll under test (default build/ExNtdll.dll)
    EXW_EXCORE     the ExCore.dll it links (default build/ExCore.dll)
"""
import argparse
import os
import random
import struct
import sys

import pefile
import unicorn
from unicorn import x86_const as X86

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import (EmulationError, PeEmulator, RETURN_SENTINEL, STACK_BASE,  # noqa: E402
                         STACK_SIZE, STUB_AREA, STUB_BASE, TEB_BASE)
from hosttest_common import ROOT  # noqa: E402

XP_NTDLL = os.environ.get("EXW_XP_NTDLL", "/tmp/claude-0/xpntdll/NTDLL.DLL")
EXNTDLL = os.environ.get("EXW_EXNTDLL", os.path.join(ROOT, "build", "ExNtdll.dll"))
EXCORE = os.environ.get("EXW_EXCORE", os.path.join(ROOT, "build", "ExCore.dll"))

XP_NTDLL_VERSION = "5.1.2600.5512"
XP_RTLP_STK_MARK_DLL_RANGE = 0x7C91C26E     # ntdll 5.1.2600.5512: RtlpStkMarkDllRange@4 (from its symbols)

# TEB / PEB / loader structures (x86, Windows 2000 and XP alike).
TEB_STACK_BASE = TEB_BASE + 0x04
TEB_STACK_LIMIT = TEB_BASE + 0x08
TEB_THREAD_ID = TEB_BASE + 0x24
TEB_PEB = TEB_BASE + 0x30
PEB_LDR = 0x0C
PEB_LOADER_LOCK = 0xA0
LDR_DATA_LOAD_ORDER_LIST = 0x0C
LDR_ENTRY_DLL_BASE = 0x18
LDR_ENTRY_SIZE_OF_IMAGE = 0x20
LDR_ENTRY_FULL_NAME = 0x24
LDR_ENTRY_BASE_NAME = 0x2C
LDR_ENTRY_NAME_TEXT = 0x80                  # where this suite keeps an entry's name characters
LDR_ENTRY_STRIDE = 0x100

PROCESS_AREA = 0x31F00000                   # the emulated process's PEB, loader lock and module list
PEB_ADDRESS = PROCESS_AREA
LOADER_LOCK_ADDRESS = PROCESS_AREA + 0x1000
LDR_DATA_ADDRESS = PROCESS_AREA + 0x2000
LDR_ENTRIES_ADDRESS = PROCESS_AREA + 0x3000
THIS_THREAD_ID = 0x2E8
OTHER_THREAD_ID = 0x7A4

# The stack every case is laid out on: the caller's return address at
# CALL_ESP, the frame records above it, the stack's end anywhere above.
CALL_ESP = STACK_BASE + 0x80000
RECORDS_START = CALL_ESP + 0x40
RECORDS_IMAGE_END = CALL_ESP + 0x4000       # what is cleared and modelled above CALL_ESP
STACK_END_HIGHEST = CALL_ESP + 0x3800
WALKER_FRAME = CALL_ESP - 4                 # the called function's own frame (saved EBP)

OUTPUT_SLOTS = 128
UNWRITTEN = 0xCCCCCCCC
HASH_UNWRITTEN = 0x5A5A5A5A
MEGABYTE = 0x100000

# NtQueryVirtualMemory's answers.
MEM_COMMIT, MEM_FREE = 0x1000, 0x10000
MEM_IMAGE, MEM_PRIVATE = 0x01000000, 0x00020000
STATUS_INVALID_PARAMETER = 0xC000000D

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 40:
            print("FAIL:", description)
    return condition


# --------------------------------------------------------------- module ranges
class Module:
    def __init__(self, name, base, size):
        self.name, self.base, self.size = name, base, size

    def megabytes(self):
        """XP's RtlpStkMarkDllRange: DllBase rounded down to a megabyte up to
        DllBase + SizeOfImage rounded up, one index per megabyte (& 0x7FF)."""
        first = self.base & ~(MEGABYTE - 1)
        end = (self.base + self.size + MEGABYTE - 1) & ~(MEGABYTE - 1) & 0xFFFFFFFF
        return {((address >> 20) & 0x7FF) for address in range(first, end, MEGABYTE)}

    def contains(self, address):
        return self.base <= address < self.base + self.size


SYNTHETIC_MODULES = [
    Module("test.exe", 0x00400000, 0x00006000),       # the "executable": first in the list
    Module("alpha.dll", 0x01000000, 0x00002345),
    Module("bravo.dll", 0x6FFF0000, 0x00020000),      # crosses a megabyte boundary
    Module("charlie.dll", 0x10000000, 0x00100000),    # exactly one megabyte
    Module("delta.dll", 0x10A00000, 0x00250000),      # three megabytes
    Module("echo.dll", 0x5FFFF000, 0x00001000),       # ends exactly on a megabyte boundary
    Module("foxtrot.dll", 0x7FF00000, 0x00010000),    # the last megabyte of 2 GB (index 0x7FF)
]
LATE_MODULES = [
    Module("golf.dll", 0x45000000, 0x00080000),
    Module("hotel.dll", 0x01080000, 0x00008000),      # in a megabyte already marked (alpha's)
    Module("india.dll", 0x5BF80000, 0x00100000),      # two megabytes
]
STACK_MODULE = Module("stackish.dll", STACK_BASE, STACK_SIZE)


# ----------------------------------------------------------------- the worlds
class Implementation:
    def __init__(self, name, em, walk, capture):
        self.name, self.em, self.walk, self.capture = name, em, walk, capture


class World:
    """One emulated process per implementation, with the same modules.
    caller_in_module: the stub area -- where the address every call returns
    to lies, the walk's first return address -- is a module of the process."""

    def __init__(self, label, modules, loader_lock_busy=False, caller_in_module=True):
        self.label = label
        self.loader_lock_busy = loader_lock_busy
        self.caller_in_module = caller_in_module
        self.xp = self._process("XP", modules)
        self.ex = self._process("ExNtdll", modules)

    @property
    def modules(self):
        return self.xp.em.world_modules

    def _process(self, name, initial_modules):
        em = PeEmulator()
        xp_base = em.load(XP_NTDLL)
        excore_base = em.load(EXCORE)
        exntdll_base = em.load(EXNTDLL)
        em.link(EXNTDLL, "EXCORE.DLL", EXCORE)
        xp_pe = em.modules[XP_NTDLL.lower()][1]
        exntdll_pe = em.modules[EXNTDLL.lower()][1]
        excore_pe = em.modules[EXCORE.lower()][1]
        em.world_modules = []

        # ExCore finds ntdll in the loader's list (the second entry): XP's.
        @em.handle("KERNEL32.DLL!GetModuleHandleA", 1)
        def get_module_handle(em_, module_name):
            return xp_base if em_.read_c_string(module_name).lower() in (b"ntdll.dll", b"ntdll") else 0

        # The process: PEB, a free loader lock (or one another thread holds),
        # the loader data with its load-order list.
        em.uc.mem_map(PROCESS_AREA, 0x20000)
        em.write_u32(TEB_PEB, PEB_ADDRESS)
        em.write_u32(TEB_THREAD_ID, THIS_THREAD_ID)
        em.write_u32(TEB_STACK_LIMIT, STACK_BASE)
        em.write_u32(PEB_ADDRESS + PEB_LDR, LDR_DATA_ADDRESS)
        em.write_u32(PEB_ADDRESS + PEB_LOADER_LOCK, LOADER_LOCK_ADDRESS)
        if self.loader_lock_busy:
            em.uc.mem_write(LOADER_LOCK_ADDRESS, struct.pack("<IiiIII", 0, 0, 1, OTHER_THREAD_ID, 0, 0))
        else:
            em.uc.mem_write(LOADER_LOCK_ADDRESS, struct.pack("<IiiIII", 0, -1, 0, 0, 0, 0))
        list_head = LDR_DATA_ADDRESS + LDR_DATA_LOAD_ORDER_LIST
        em.write_u32(LDR_DATA_ADDRESS, 0x28)
        em.write_u32(list_head, list_head)
        em.write_u32(list_head + 4, list_head)

        # NtQueryVirtualMemory (ExNtdll asks it while the loader lock is held
        # elsewhere): answered from the modules this process has loaded.
        query_address = xp_base + next(s.address for s in xp_pe.DIRECTORY_ENTRY_EXPORT.symbols
                                       if s.name == b"NtQueryVirtualMemory")

        def on_query_virtual_memory(uc, address, size, user_data):
            esp = em.uc.reg_read(X86.UC_X86_REG_ESP)
            arguments = [em.read_u32(esp + 4 + 4 * index) for index in range(6)]
            _, queried, information_class, information, length, return_length = arguments
            status = 0
            if queried >= 0x80000000 or information_class != 0 or length < 28:
                status = STATUS_INVALID_PARAMETER
            else:
                owner = next((m for m in em.world_modules if m.contains(queried)), None)
                if owner is not None:
                    # An image's regions: its header page, then the rest
                    # (sections of other protections, as far as the map shows).
                    image_bytes = (owner.size + 0xFFF) & ~0xFFF
                    if image_bytes > 0x1000 and queried >= owner.base + 0x1000:
                        region_base, region_bytes = owner.base + 0x1000, image_bytes - 0x1000
                    else:
                        region_base, region_bytes = owner.base, min(0x1000, image_bytes)
                    answer = (region_base, owner.base, 0x80, region_bytes, MEM_COMMIT, 0x20, MEM_IMAGE)
                elif STACK_BASE <= queried < STACK_BASE + STACK_SIZE:
                    answer = (queried & ~0xFFF, STACK_BASE, 0x04, 0x1000, MEM_COMMIT, 0x04, MEM_PRIVATE)
                else:
                    # Free memory, as Windows answers it: from the queried
                    # page up to the next allocation (a module or the stack).
                    page = queried & ~0xFFF
                    next_allocation = min([m.base & ~0xFFF for m in em.world_modules if (m.base & ~0xFFF) > page] +
                                          ([STACK_BASE] if STACK_BASE > page else []) + [0x80000000])
                    answer = (page, 0, 0, next_allocation - page, MEM_FREE, 0x01, 0)
                em.uc.mem_write(information, struct.pack("<7I", *answer))
                if return_length:
                    em.write_u32(return_length, 28)
            em.query_count += 1
            em.uc.reg_write(X86.UC_X86_REG_EAX, status)
            em.uc.reg_write(X86.UC_X86_REG_EIP, em.read_u32(esp))
            em.uc.reg_write(X86.UC_X86_REG_ESP, esp + 4 + 24)          # ret 18h
        em.query_count = 0
        em.uc.hook_add(unicorn.UC_HOOK_CODE, on_query_virtual_memory, begin=query_address, end=query_address)

        def export_address(pe, base, export_name):
            return base + next(s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols
                               if s.name and s.name.decode() == export_name)

        implementation = Implementation(
            name, em,
            export_address(xp_pe, xp_base, "RtlWalkFrameChain") if name == "XP"
            else export_address(exntdll_pe, exntdll_base, "RtlWalkFrameChain"),
            export_address(xp_pe, xp_base, "RtlCaptureStackBackTrace") if name == "XP"
            else export_address(exntdll_pe, exntdll_base, "RtlCaptureStackBackTrace"))
        implementation.list_head = list_head
        implementation.entry_count = 0
        # The emulated images are modules of the process too, ntdll second in
        # the list (where ExCore and the loader expect it); the stub area holds
        # the address every call returns to, the walk's first return address.
        images = [Module("ntdll.dll", xp_base, xp_pe.OPTIONAL_HEADER.SizeOfImage),
                  Module("ExCore.dll", excore_base, excore_pe.OPTIONAL_HEADER.SizeOfImage),
                  Module("ExNtdll.dll", exntdll_base, exntdll_pe.OPTIONAL_HEADER.SizeOfImage)]
        if self.caller_in_module:
            images.append(Module("stubs.dll", STUB_BASE, STUB_AREA))
        executable, rest = initial_modules[0], initial_modules[1:]
        for module in [executable] + images + rest:
            self.load_module(implementation, module)
        implementation.buffer = em.scratch(4 * OUTPUT_SLOTS)
        implementation.hash_slot = em.scratch(4)
        return implementation

    def load_module(self, implementation, module):
        """What the loader does when it maps a module: the load-order list
        gets its entry at the tail, and XP's loader marks its megabytes."""
        em = implementation.em
        entry = LDR_ENTRIES_ADDRESS + LDR_ENTRY_STRIDE * implementation.entry_count
        implementation.entry_count += 1
        name = module.name.encode("utf-16-le")
        em.uc.mem_write(entry, b"\0" * LDR_ENTRY_STRIDE)
        em.uc.mem_write(entry + LDR_ENTRY_NAME_TEXT, name + b"\0\0")
        for name_field in (LDR_ENTRY_FULL_NAME, LDR_ENTRY_BASE_NAME):
            em.uc.mem_write(entry + name_field, struct.pack("<HHI", len(name), len(name) + 2,
                                                            entry + LDR_ENTRY_NAME_TEXT))
        em.write_u32(entry + LDR_ENTRY_DLL_BASE, module.base)
        em.write_u32(entry + LDR_ENTRY_SIZE_OF_IMAGE, module.size)
        head = implementation.list_head
        tail = em.read_u32(head + 4)
        em.write_u32(entry, head)                                    # Flink
        em.write_u32(entry + 4, tail)                                # Blink
        em.write_u32(tail, entry)                                    # tail->Flink
        em.write_u32(head + 4, entry)                                # head->Blink
        if implementation.name == "XP":
            em.call(XP_RTLP_STK_MARK_DLL_RANGE, entry)
        em.world_modules.append(module)

    def load(self, module):
        for implementation in (self.xp, self.ex):
            self.load_module(implementation, module)

    def marked_megabytes(self):
        marked = set()
        for module in self.modules:
            marked |= module.megabytes()
        return marked


# ----------------------------------------------------------------- the calls
def call_on_stack(implementation, function, caller_frame_pointer, *arguments):
    """Call `function` with ESP at CALL_ESP (the return address there, the
    arguments above it) and EBP = `caller_frame_pointer`, the frame the
    called function's own frame record then names as its caller's."""
    em = implementation.em
    frame = struct.pack("<I", RETURN_SENTINEL) + b"".join(struct.pack("<I", a & 0xFFFFFFFF) for a in arguments)
    em.uc.mem_write(CALL_ESP, frame)
    em.uc.reg_write(X86.UC_X86_REG_ESP, CALL_ESP)
    em.uc.reg_write(X86.UC_X86_REG_EBP, caller_frame_pointer & 0xFFFFFFFF)
    for register in (X86.UC_X86_REG_EAX, X86.UC_X86_REG_EBX, X86.UC_X86_REG_ECX, X86.UC_X86_REG_EDX,
                     X86.UC_X86_REG_ESI, X86.UC_X86_REG_EDI):
        em.uc.reg_write(register, 0x5A5A5A5A)
    em.unhandled = None
    try:
        em.uc.emu_start(function, RETURN_SENTINEL, count=2_000_000)
    except unicorn.UcError as error:
        raise EmulationError("CPU fault at 0x%08x: %s" % (em.uc.reg_read(X86.UC_X86_REG_EIP), error))
    if em.unhandled:
        raise EmulationError("the code called %s, which this suite does not serve" % em.unhandled)
    if em.uc.reg_read(X86.UC_X86_REG_EIP) != RETURN_SENTINEL:
        raise EmulationError("the call did not return (stopped at 0x%08x)" % em.uc.reg_read(X86.UC_X86_REG_EIP))
    return em.uc.reg_read(X86.UC_X86_REG_EAX)


def lay_out(implementation, records_image, stack_end):
    em = implementation.em
    em.uc.mem_write(CALL_ESP + 0x14, bytes(records_image[CALL_ESP + 0x14 - CALL_ESP:]))
    em.write_u32(TEB_STACK_BASE, stack_end)


def run_walk(implementation, case, count, flags=0):
    em = implementation.em
    lay_out(implementation, case.image, case.stack_end)
    em.uc.mem_write(implementation.buffer, struct.pack("<I", UNWRITTEN) * OUTPUT_SLOTS)
    try:
        found = call_on_stack(implementation, implementation.walk, case.caller_frame_pointer,
                              implementation.buffer, count, flags)
    except EmulationError as error:
        return ("emulation stopped: %s" % error,)
    return found, em.read(implementation.buffer, 4 * OUTPUT_SLOTS)


def run_capture(implementation, case, frames_to_skip, frames_to_capture, with_hash):
    em = implementation.em
    lay_out(implementation, case.image, case.stack_end)
    em.uc.mem_write(implementation.buffer, struct.pack("<I", UNWRITTEN) * OUTPUT_SLOTS)
    em.write_u32(implementation.hash_slot, HASH_UNWRITTEN)
    try:
        count = call_on_stack(implementation, implementation.capture, case.caller_frame_pointer,
                              frames_to_skip, frames_to_capture, implementation.buffer,
                              implementation.hash_slot if with_hash else 0)
    except EmulationError as error:
        return ("emulation stopped: %s" % error,)
    return (count & 0xFFFF, em.read(implementation.buffer, 4 * OUTPUT_SLOTS), em.read_u32(implementation.hash_slot))


# ---------------------------------------------------- XP's algorithm, stated
def model_walk(case, count, stack_start, in_module):
    """(return addresses found, how the walk ended), from the called
    function's own frame (its caller's frame pointer, the return address)."""
    stack_end = case.stack_end
    frame_pointer, found, invalid = WALKER_FRAME, [], False
    while len(found) < count and frame_pointer < stack_end and stack_end - frame_pointer >= 8:
        if frame_pointer == WALKER_FRAME:
            next_frame, return_address = case.caller_frame_pointer, RETURN_SENTINEL
        else:
            next_frame, return_address = case.read(frame_pointer), case.read(frame_pointer + 4)
        if next_frame <= frame_pointer or next_frame >= stack_end:
            invalid = True
        if stack_start < return_address < stack_end:
            return found, "return address on the stack"
        if not in_module(return_address):
            return found, "return address outside modules"
        found.append(return_address)
        if invalid:
            return found, "broken frame chain"
        frame_pointer = next_frame
    return found, ("Count reached" if len(found) >= count else "end of the stack")


def model_capture(case, frames_to_skip, frames_to_capture, in_module):
    """XP's RtlCaptureStackBackTrace over model_walk: (count, frames, hash),
    the hash None when it is not stored (the two early returns)."""
    frames_to_skip = (frames_to_skip + 1) & 0xFFFFFFFF          # the capture's own frame
    frames_to_walk = (frames_to_capture + frames_to_skip) & 0xFFFFFFFF
    if frames_to_walk >= 64:
        return 0, [], None
    # The walk's first frame is the return address into the capture function:
    # a module's, its next frame the capture's own, and the walk's frame lies
    # far enough below the stack's end for it (every end generated is at or
    # above the capture's frame). The rest is the walk from the capture's
    # frame, whose stack starts below it.
    if frames_to_walk == 0:
        frames_found, rest = 0, []
    else:
        rest, _ = model_walk(case, frames_to_walk - 1, WALKER_FRAME - 0x1000, in_module)
        frames_found = 1 + len(rest)
    if frames_found <= frames_to_skip:
        return 0, [], None
    frames = rest[frames_to_skip - 1:frames_to_skip - 1 + frames_to_capture]
    return len(frames), frames, sum(frames) & 0xFFFFFFFF


# ---------------------------------------------------------- generated stacks
class Case:
    def __init__(self, image, stack_end, caller_frame_pointer):
        self.image, self.stack_end, self.caller_frame_pointer = image, stack_end, caller_frame_pointer

    def read(self, address):
        offset = address - CALL_ESP
        if not 0x14 <= offset <= len(self.image) - 4:
            raise AssertionError("the model read 0x%08x, outside the laid-out stack" % address)
        return struct.unpack_from("<I", self.image, offset)[0]


class Generator:
    def __init__(self, rng, world, allow_slack=True, allow_wrapping=True):
        self.rng, self.world = rng, world
        self.allow_slack, self.allow_wrapping = allow_slack, allow_wrapping

    def module_address(self):
        """Inside a module's image -- but not just below the caller's return
        address, where the capture's own frames lie: there "on the stack"
        depends on each implementation's frame sizes."""
        while True:
            module = self.rng.choice(self.world.modules)
            candidate = module.base + self.rng.randrange(module.size)
            if not WALKER_FRAME - 0x1010 <= candidate < WALKER_FRAME:
                return candidate

    def slack_address(self):
        """In a module's megabyte, past (or before) its image."""
        for _ in range(20):
            module = self.rng.choice(self.world.modules)
            end = module.base + module.size
            if end & (MEGABYTE - 1):
                candidate = end + self.rng.randrange((MEGABYTE - (end & (MEGABYTE - 1))))
                if not any(m.contains(candidate) for m in self.world.modules):
                    return candidate
            if module.base & (MEGABYTE - 1):
                candidate = (module.base & ~(MEGABYTE - 1)) + self.rng.randrange(module.base & (MEGABYTE - 1))
                if not any(m.contains(candidate) for m in self.world.modules):
                    return candidate
        return self.outside_address()

    def outside_address(self):
        marked = self.world.marked_megabytes()
        while True:
            candidate = self.rng.randrange(0x00010000, 0x80000000)
            if ((candidate >> 20) & 0x7FF) not in marked:
                return candidate

    def wrapping_address(self):
        """Past 2 GB: XP's index keeps 11 bits, so it lands on a low megabyte."""
        return 0x80000000 + self.rng.choice([self.module_address(), self.outside_address()])

    def return_address(self, stack_end):
        kinds = ["module"] * 10 + ["outside"] * 2 + ["stack"] * 2 + ["boundary", "special"]
        if self.allow_slack:
            kinds += ["slack"] * 2
        if self.allow_wrapping:
            kinds.append("wrapping")
        kind = self.rng.choice(kinds)
        if kind == "module":
            return self.module_address()
        if kind == "slack":
            return self.slack_address()
        if kind == "outside":
            return self.outside_address()
        if kind == "wrapping":
            return self.wrapping_address()
        if kind == "stack":
            return self.rng.randrange(CALL_ESP, max(CALL_ESP + 1, stack_end))
        if kind == "boundary":
            return self.rng.choice([WALKER_FRAME, WALKER_FRAME + 1, stack_end - 1, stack_end, stack_end + 1])
        specials = [0, RETURN_SENTINEL]
        if self.allow_slack:
            specials.append(0x7FFFFFFF)            # foxtrot's megabyte, past its image
        if self.allow_wrapping:
            specials.append(0xFFFFFFFF)            # index 0x7FF: foxtrot's megabyte again
        return self.rng.choice(specials)

    def stack_end(self):
        roll = self.rng.random()
        if roll < 0.06:
            return self.rng.choice([WALKER_FRAME, WALKER_FRAME + 4, WALKER_FRAME + 7, WALKER_FRAME + 8,
                                    WALKER_FRAME + 9, CALL_ESP + 0x10])
        if roll < 0.40:
            return self.rng.randrange(RECORDS_START, RECORDS_START + 0x400)
        return self.rng.randrange(RECORDS_START + 0x400, STACK_END_HIGHEST)

    def case(self, stack_end=None):
        rng = self.rng
        stack_end = self.stack_end() if stack_end is None else stack_end
        image = bytearray(RECORDS_IMAGE_END - CALL_ESP)
        record_count = rng.randrange(1, 26)
        addresses, address = [], RECORDS_START + rng.randrange(0, 0x20)
        for _ in range(record_count):
            addresses.append(address)
            gap = rng.choice([8, 8, 12, 16, 16, 24, 32, 0x40, 0x100]) if rng.random() < 0.95 else rng.randrange(1, 8)
            address += gap
            if address > STACK_END_HIGHEST - 8:
                break
        for index, record in enumerate(addresses):
            following = addresses[index + 1] if index + 1 < len(addresses) else None
            roll = rng.random()
            if following is not None and roll < 0.86:
                next_frame = following
            else:
                next_frame = rng.choice([0, record, record - 8, stack_end, stack_end - 1, stack_end - 8,
                                         stack_end + 0x100, 0xBAADF00D, record + 1, 0xFFFFFFFF])
            struct.pack_into("<II", image, record - CALL_ESP, next_frame & 0xFFFFFFFF,
                             self.return_address(stack_end) & 0xFFFFFFFF)
        roll = rng.random()
        if roll < 0.9:
            caller_frame_pointer = addresses[0]
        else:
            caller_frame_pointer = rng.choice([0, WALKER_FRAME, stack_end, stack_end - 1, 0xBAADF00D,
                                               addresses[-1]])
        return Case(image, stack_end, caller_frame_pointer)


# ------------------------------------------------------------------ the suite
def compare_case(world, case, rng, reasons, walk_counts, capture_arguments):
    marked = world.marked_megabytes()

    def in_module(address):
        return ((address >> 20) & 0x7FF) in marked

    for count in walk_counts:
        expected, reason = model_walk(case, count, WALKER_FRAME, in_module)
        reasons[reason] = reasons.get(reason, 0) + 1
        expected_buffer = b"".join(struct.pack("<I", f) for f in expected) + \
            struct.pack("<I", UNWRITTEN) * (OUTPUT_SLOTS - len(expected))
        xp = run_walk(world.xp, case, count)
        ex = run_walk(world.ex, case, count)
        check(xp == (len(expected), expected_buffer),
              "%s: XP's own walk (Count %d, end %#x, ebp %#x) differs from the stated algorithm: %r vs %r (%s)" % (
                  world.label, count, case.stack_end, case.caller_frame_pointer, xp[:1], len(expected), reason))
        check(ex == xp, "%s: RtlWalkFrameChain Count %d, end %#x, ebp %#x: XP %r, ExNtdll %r (XP's walk: %s)" % (
            world.label, count, case.stack_end, case.caller_frame_pointer, xp[:1], ex[:1], reason))

    for frames_to_skip, frames_to_capture, with_hash in capture_arguments:
        expected_count, expected_frames, expected_hash = model_capture(case, frames_to_skip, frames_to_capture,
                                                                      in_module)
        expected_buffer = b"".join(struct.pack("<I", f) for f in expected_frames) + \
            struct.pack("<I", UNWRITTEN) * (OUTPUT_SLOTS - len(expected_frames))
        expected_hash_slot = expected_hash if with_hash and expected_hash is not None else HASH_UNWRITTEN
        xp = run_capture(world.xp, case, frames_to_skip, frames_to_capture, with_hash)
        ex = run_capture(world.ex, case, frames_to_skip, frames_to_capture, with_hash)
        model_matches = len(xp) == 3 and xp[0] == expected_count and xp[1] == expected_buffer and \
            xp[2] == expected_hash_slot
        check(model_matches,
              "%s: XP's own capture (skip %d, capture %d, hash %s, end %#x) differs from the stated algorithm: "
              "%r vs %r" % (world.label, frames_to_skip, frames_to_capture, with_hash, case.stack_end,
                            xp[:1] + (xp[2:] if len(xp) == 3 else ()), (expected_count, expected_hash_slot)))
        check(ex == xp, "%s: RtlCaptureStackBackTrace skip %d capture %d hash %s (end %#x): XP %r, ExNtdll %r" % (
            world.label, frames_to_skip, frames_to_capture, with_hash, case.stack_end,
            xp[:1] + (xp[2:] if len(xp) == 3 else ()), ex[:1] + (ex[2:] if len(ex) == 3 else ())))


def capture_argument_sets(rng):
    fixed = [(0, 62, True), (0, 63, False), (10, 53, True), (10, 52, False), (1, 0, True), (0, 0, True)]
    sampled = [(rng.choice([0, 0, 1, 2, 3, 5, 9, 12, 30, 62, 63, 0xFFFFFFF0]),
                rng.choice([0, 1, 2, 4, 8, 16, 31, 40, 52, 53, 62, 64, 100, 0xFFFFFFFF]),
                rng.random() < 0.5) for _ in range(4)]
    return fixed[:2] + sampled if rng.random() < 0.7 else fixed + sampled


def walk_counts(rng):
    return sorted({rng.choice([0, 1, 2, 3, 5, 8]), rng.choice([16, 26, 30]), rng.choice([63, 64, 100])})


def run_world(world, rng, cases, reasons, generator=None):
    generator = generator or Generator(rng, world)
    for _ in range(cases):
        compare_case(world, generator.case(), rng, reasons, walk_counts(rng), capture_argument_sets(rng))


def busy_loader_marks_whole_image():
    """With the loader lock busy, an address inside an image marks the whole
    image (its regions in the memory map), as XP's loader marked it: a return
    address past the image's end but in its last megabyte then counts, as on
    XP, without another look."""
    world = World("loader lock busy, whole image", SYNTHETIC_MODULES, loader_lock_busy=True)
    delta = next(m for m in SYNTHETIC_MODULES if m.name == "delta.dll")
    past_end = delta.base + delta.size + 0x100                       # delta's last megabyte, no image
    image = bytearray(RECORDS_IMAGE_END - CALL_ESP)
    struct.pack_into("<IIII", image, RECORDS_START - CALL_ESP, RECORDS_START + 8, delta.base + 0x10,
                     0, past_end)
    case = Case(image, STACK_END_HIGHEST, RECORDS_START)
    xp, ex = run_walk(world.xp, case, 10), run_walk(world.ex, case, 10)
    check(xp[0] == 3 and ex == xp, "loader lock busy: an image's megabytes past the address are marked "
          "(XP %r, ExNtdll %r)" % (xp[:1], ex[:1]))


def busy_loader_answers_by_megabyte():
    """With the loader lock busy, each address's megabyte -- XP's index, so
    the low 2 GB -- is looked up in the memory map: the first look at it
    answers as XP's loader marks do, wherever in the megabyte the address
    lies. Each address is the first return address after the caller's, in a
    world of its own (no megabyte marked by an earlier look)."""
    bravo = next(m for m in SYNTHETIC_MODULES if m.name == "bravo.dll")
    delta = next(m for m in SYNTHETIC_MODULES if m.name == "delta.dll")
    addresses = {
        "inside an image": delta.base + 0x1234,
        "past an image, in its last megabyte": delta.base + delta.size + 0x100,
        "before an image, in its first megabyte": (bravo.base & ~(MEGABYTE - 1)) + 0x100,
        "past 2 GB, an image's megabyte 2 GB below": 0x80000000 + delta.base + 0x10,
        "0xFFFFFFFF (index 0x7FF, foxtrot's megabyte)": 0xFFFFFFFF,
        "past 2 GB, no image's megabyte 2 GB below": 0x80000000 + 0x40000000,
        "no image's megabyte": 0x40000000,
    }
    for label, address in addresses.items():
        world = World("loader lock busy, " + label, SYNTHETIC_MODULES, loader_lock_busy=True)
        image = bytearray(RECORDS_IMAGE_END - CALL_ESP)
        struct.pack_into("<IIII", image, RECORDS_START - CALL_ESP, RECORDS_START + 8, address & 0xFFFFFFFF,
                         0, delta.base + 0x10)
        case = Case(image, STACK_END_HIGHEST, RECORDS_START)
        marked = world.marked_megabytes()
        expected, _ = model_walk(case, 10, WALKER_FRAME, lambda a: ((a >> 20) & 0x7FF) in marked)
        xp, ex = run_walk(world.xp, case, 10), run_walk(world.ex, case, 10)
        check(xp[0] == len(expected) and ex == xp,
              "loader lock busy, %s (%#x): XP %r, ExNtdll %r, the stated algorithm %d" % (
                  label, address, xp[:1], ex[:1], len(expected)))


def departures(rng, reasons):
    """ExNtdll's documented departures from XP, checked on their own."""
    world = World("departures", SYNTHETIC_MODULES)
    generator = Generator(rng, world)
    for _ in range(40):
        case = generator.case(stack_end=STACK_END_HIGHEST)
        marked = world.marked_megabytes()
        expected, _ = model_walk(case, 30, WALKER_FRAME, lambda a: ((a >> 20) & 0x7FF) in marked)
        # Flags != 0: this thread's stack, as with 0.
        with_flags = run_walk(world.ex, case, 30, flags=1)
        check(with_flags[0] == len(expected), "ExNtdll: Flags 1 walks as Flags 0 (%r, expected %d)" % (
            with_flags[:1], len(expected)))
        # A walk whose own frame lies below StackLimit: 0 (XP walks on).
        for implementation in (world.xp, world.ex):
            implementation.em.write_u32(TEB_STACK_LIMIT, CALL_ESP + 0x100)
        below_limit_ex = run_walk(world.ex, case, 30)
        below_limit_xp = run_walk(world.xp, case, 30)
        check(below_limit_ex[0] == 0, "ExNtdll: a frame below StackLimit answers 0 (got %r)" % (below_limit_ex[:1],))
        check(below_limit_xp[0] == len(expected), "XP: reads no StackLimit (got %r, expected %d)" % (
            below_limit_xp[:1], len(expected)))
        for implementation in (world.xp, world.ex):
            implementation.em.write_u32(TEB_STACK_LIMIT, STACK_BASE)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--cases", type=int, default=400, help="generated stacks per world")
    parser.add_argument("--seed", type=int, default=20261216)
    options = parser.parse_args()

    for path in (XP_NTDLL, EXNTDLL, EXCORE):
        if not os.path.exists(path):
            print("SKIP: %s is missing" % path)
            return 0
    version = None
    for file_info in getattr(pefile.PE(XP_NTDLL), "FileInfo", [[]])[0]:
        for table in getattr(file_info, "StringTable", []):
            version = table.entries.get(b"FileVersion", b"").decode(errors="replace").split(" ")[0]
    if version != XP_NTDLL_VERSION:
        print("SKIP: %s is ntdll %s; the suite knows %s's internals" % (XP_NTDLL, version, XP_NTDLL_VERSION))
        return 0

    rng = random.Random(options.seed)
    reasons = {}

    run_world(World("standard", SYNTHETIC_MODULES), rng, options.cases, reasons)
    run_world(World("stack in a module's megabyte", SYNTHETIC_MODULES + [STACK_MODULE]), rng,
              options.cases // 2, reasons)

    # No module where the walk's first return address (the caller's) lies:
    # the stub area is not a module here, so every walk ends at once.
    run_world(World("caller outside modules", SYNTHETIC_MODULES, caller_in_module=False), rng,
              options.cases // 8, reasons)

    # Modules loaded after the first walks.
    late = World("modules loaded later", SYNTHETIC_MODULES)
    run_world(late, rng, options.cases // 4, reasons)
    for module in LATE_MODULES:
        late.load(module)
        run_world(late, rng, options.cases // 8, reasons)

    # The loader lock held by another thread throughout: ExNtdll looks the
    # megabyte XP's index names up in the memory map (NtQueryVirtualMemory) --
    # for addresses inside images, past or before an image in its megabyte,
    # and past 2 GB (the index wraps) alike.
    busy = World("loader lock busy", SYNTHETIC_MODULES, loader_lock_busy=True)
    run_world(busy, rng, options.cases // 2, reasons)
    check(busy.ex.em.query_count > 0, "loader lock busy: ExNtdll asked NtQueryVirtualMemory (%d times)" %
          busy.ex.em.query_count)
    run_world(busy, rng, options.cases // 4, reasons)

    busy_loader_marks_whole_image()
    busy_loader_answers_by_megabyte()
    departures(rng, reasons)

    # Every way a walk ends was reached.
    for reason in ("Count reached", "end of the stack", "return address on the stack",
                   "return address outside modules", "broken frame chain"):
        check(reasons.get(reason, 0) >= 20, "walks that ended by '%s': %d" % (reason, reasons.get(reason, 0)))
    print("walk endings: " + ", ".join("%s %d" % item for item in sorted(reasons.items())))
    print("exntdll_stacktrace_hosttest: %d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
