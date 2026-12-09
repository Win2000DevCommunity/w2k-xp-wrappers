#!/usr/bin/env python3
"""
exdbghelp_hosttest.py -- verify ExDbghelp.dll (modules/exdbghelp/), Windows
XP's minidump writer and reader for Windows 2000, on the build host.

The generator's sources are compiled 32-bit (the i386 Windows 2000 data model)
under AddressSanitizer + UndefinedBehaviorSanitizer with
test/host/exdbghelp_hostdriver.c, which replaces exdbghelp_system.c (all that
touches Windows) with a simulated Windows 2000 process: three threads (one
whose stack pointer lies outside its stack), an EXE whose file can be mapped
and a DLL that has none, a heap ending in a guard page, PEB, TEBs, process
parameters and environment, three handles.

The on-target test (test/minidumptest.c) shows that ExDbghelp writes the same
bytes as Windows XP's own dbghelp.dll for real processes. This suite covers
what a real process cannot be made to do, and checks every dump against a
model of the rules Windows XP's writer follows (written here independently of
the C code, from the reverse-engineering notes):

  * the memory-range list: unreadable pages trimmed at both ends, merging
    with every range a new one overlaps or touches (single pass, the result
    at the end of the list), carving the stacks out (a range split in two
    keeps its head and has its tail added again), the running total XP keeps
    (never shrunk by a trim), ranges past 4 GB and totals that would
    overflow -- hand-written cases and thousands of random operation
    sequences, compared with the model;
  * every one of the 2048 dump types XP's writer accepts, with an exception
    and user streams: header (status bits, flags), directory order and its
    zeroed slots, system and misc information (XP's swapped process times),
    the exception (sign extension, 15 parameters kept), the thread list
    (stack starts below ESP, or at the stack limit), contexts, the module list
    (identity from the file or from memory, long path, CodeView and misc
    records, MiniDumpFilterModulePaths), every memory range and its bytes
    (instruction windows, data sections, PEB and TEBs, private memory,
    memory around stack values, stacks filtered with MiniDumpFilterMemory),
    handle data, user streams, Memory64 for full dumps -- each region where
    XP's layout puts it;
  * the callbacks: their order and arguments, what they may change (only
    clearing flags), aborting, memory they add, a memory range that cannot
    fit (status bit 8), refusing memory ranges in a full-memory dump;
  * failures: a thread that has exited (skipped), one that cannot be opened
    or whose context cannot be read (the dump fails, every thread is resumed),
    every single allocation and every single file write failing in turn, no
    process times, no PEB, another machine, an older Windows build (the short
    context), a broken or unreadable module image -- never a leak, never a
    thread left suspended, never a mapping left open;
  * MiniDumpReadDumpStream: every stream, missing ones, NULL outputs, a
    damaged signature or version;
  * the helpers: 64-bit division, XP's bounded wide copy, the PE header
    parser's bounds.

Usage:  python3 test/host/exdbghelp_hosttest.py      (exit status 0 = all pass)
"""
import concurrent.futures
import os
import random
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, HERE, build_driver, check, report, source_files, temporary_path  # noqa: E402

DRIVER = temporary_path("exdbghelp_hostdriver")
MASK64 = (1 << 64) - 1
MASK32 = 0xFFFFFFFF

# HRESULTs.
S_OK = 0
E_ABORT = 0x80004004
E_FAIL = 0x80004005
E_OUTOFMEMORY = 0x8007000E
E_INVALIDARG = 0x80070057
E_FILE_NOT_FOUND = 0x80070002
E_ACCESS_DENIED = 0x80070005
E_WRITE_FAULT = 0x8007001D
E_BAD_IMAGE = 0x80070482
E_INVALID_CID = 0xD000000B

# MINIDUMP_TYPE.
WITH_DATA_SEGS = 0x001
WITH_FULL_MEMORY = 0x002
WITH_HANDLE_DATA = 0x004
FILTER_MEMORY = 0x008
SCAN_MEMORY = 0x010
WITH_INDIRECT_MEMORY = 0x040
FILTER_MODULE_PATHS = 0x080
WITH_PROCESS_THREAD_DATA = 0x100
WITH_PRIVATE_READ_WRITE = 0x200
WITHOUT_OPTIONAL_DATA = 0x400

# Write flags.
THREAD_WRITE_THREAD, THREAD_WRITE_STACK, THREAD_WRITE_CONTEXT = 0x01, 0x02, 0x04
THREAD_WRITE_INSTRUCTION_WINDOW, THREAD_WRITE_THREAD_DATA = 0x10, 0x20
MODULE_WRITE_MODULE, MODULE_WRITE_DATA_SEG, MODULE_WRITE_MISC, MODULE_WRITE_CV = 0x01, 0x02, 0x04, 0x08
MODULE_REFERENCED_BY_MEMORY = 0x10

# Memory range types (XP's).
MERGED, STACK, DATA_SECTION, INSTRUCTION_WINDOW, PEB, TEB, INDIRECT, PRIVATE_RW, CALLBACK = 1, 2, 4, 6, 7, 8, 9, 10, 12

# Stream types.
THREAD_LIST, MODULE_LIST, MEMORY_LIST, EXCEPTION, SYSTEM_INFO, MEMORY64_LIST, HANDLE_DATA, MISC_INFO = \
    3, 4, 5, 6, 7, 9, 12, 15

# ---------------------------------------------------------------------------
# The simulated process (exdbghelp_hostdriver.c).
# ---------------------------------------------------------------------------
PROCESS_ID = 0x4D2
EXE_BASE, DLL_BASE, HEAP_BASE = 0x00400000, 0x10000000, 0x00300000
PEB_ADDRESS, PEB_SIZE = 0x7FFDF000, 0x210
PARAMS_ADDRESS, ENV_ADDRESS = 0x00020000, 0x00010000
X86_CONTEXT_SIZE = 0x2CC


class FakeThread:
    def __init__(self, thread_id, teb, stack_base, stack_limit, esp, eip):
        self.id, self.teb, self.stack_base, self.stack_limit, self.esp, self.eip = \
            thread_id, teb, stack_base, stack_limit, esp, eip

    def stack_end(self):
        """XP: the stack range starts 4 bytes below ESP, or at the stack
        limit when that lies outside the stack."""
        below = self.esp - 4
        return below if self.stack_limit <= below < self.stack_base else self.stack_limit


THREADS = [
    FakeThread(0x104, 0x7FFDE000, 0x00130000, 0x0012E000, 0x0012FE10, EXE_BASE + 0x1010),
    FakeThread(0x108, 0x7FFDD000, 0x00230000, 0x0022F000, 0x0022FF00, DLL_BASE + 0x1100),
    FakeThread(0x10C, 0x7FFDC000, 0x00330000, 0x0032F000, 0x00500000, EXE_BASE + 0x1FF8),
]


class FakeModule:
    def __init__(self, base, checksum, stamp, path, version, cv, misc):
        self.base, self.size, self.checksum, self.stamp, self.path = base, 0x3000, checksum, stamp, path
        self.version, self.cv, self.misc = version, cv, misc
        self.data_section = (base + 0x2000, 0x180)        # .data: RVA 0x2000, VirtualSize 0x180

    def file_part(self):
        return self.path.replace("/", "\\").replace(":", "\\").rsplit("\\", 1)[-1]


MODULES = [
    # identity from the FILE (its stamp, 0x3C3C3C3C, differs from the one in memory)
    FakeModule(EXE_BASE, 0xC5C5, 0x3C3C3C3C, "C:\\Program Files\\App\\App.exe",
               tuple(0xFEEF0000 + index for index in range(13)),
               b"NB10\0\0\0\0CVCVCVCVapp.pdb\0", b"MISCMISCMISCMISC"),       # 0x18 and 0x10 bytes
    # no file: identity from memory, no version, no debug records
    FakeModule(DLL_BASE, 0xD11D, 0x22222222, "D:\\Windows 2000\\system32\\COMPONENT.DLL", (0,) * 13, b"", b""),
]

HANDLES = [  # handle, attributes, access, handle count, pointer count, type, name
    (4, 0, 0x1F0003, 2, 5, "Event", "\\BaseNamedObjects\\ExDbgEvent"),
    (8, 1, 0x120089, 2, 6, "File", ""),
    (12, 2, 0x20019, 2, 7, "Key", "\\REGISTRY\\MACHINE\\SOFTWARE"),
]
CPU = (0x756E6547, 0x49656E69, 0x6C65746E, 0x683, 0x0383FBFF, 0)
CSD = "Service Pack 4"
USER_STREAMS = [(0x10000, b"user stream\0"), (0x10001, b""), (0x10002, b"xyz")]
CREATE_TIME_SECONDS = 0x01C2A1B2C3D4E5F6 // 10 ** 7 - 11644473600
KERNEL_SECONDS, USER_SECONDS = 7, 3


def sign_extend(value):
    return value - (1 << 32) & MASK64 if value & 0x80000000 else value


def minidump_string(text):
    raw = text.encode("utf-16-le")
    return struct.pack("<I", len(raw)) + raw + b"\0\0"


def build():
    sources = [os.path.join(HERE, "exdbghelp_hostdriver.c")] + [
        path for path in source_files("modules", "exdbghelp") if not path.endswith("exdbghelp_system.c")]
    build_driver(DRIVER, sources, include_dirs=[os.path.join(ROOT, "modules", "exdbghelp")], target_32bit=True,
                 # -fshort-wchar: L"..." literals are UTF-16, as on Windows; EXDBGHELP_HOSTED: the
                 # C library's memcpy/memset instead of the module's own.
                 extra_flags=["-fshort-wchar", "-DEXDBGHELP_HOSTED", "-Wno-unused-function"])


# ---------------------------------------------------------------------------
# Running the driver.
# ---------------------------------------------------------------------------
class Run:
    """One driver run: its output, parsed."""

    def __init__(self, *arguments):
        self.arguments = [str(argument) for argument in arguments]
        completed = subprocess.run([DRIVER] + self.arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True)
        self.status, self.stderr = completed.returncode, completed.stderr
        self.lines = completed.stdout.splitlines()
        self.callbacks, self.suspends, self.contexts, self.regions, self.pages = [], {}, {}, [], {}
        self.result = self.error = self.allocations = self.total_allocations = self.mappings = None
        self.file = None
        for line in self.lines:
            words = line.split()
            if line.startswith("callback "):
                self.callbacks.append(line[len("callback "):])
            elif line.startswith("result="):
                self.result = int(words[0][7:])
                self.error = int(words[1][6:], 16)
            elif line.startswith("file "):
                self.file = bytes.fromhex(line[5:])
            elif line.startswith("suspends "):
                self.suspends[int(words[1], 16)] = int(words[2])
            elif line.startswith("allocations ") and len(words) == 6:
                self.allocations, self.total_allocations, self.mappings = int(words[1]), int(words[3]), int(words[5])
            elif line.startswith("context "):
                # the driver prints the context as DWORDs; keep it as the bytes Windows stores
                self.contexts[int(words[1], 16)] = b"".join(
                    struct.pack("<I", int(words[2][index:index + 8], 16)) for index in range(0, len(words[2]), 8))
            elif line.startswith("region "):
                self.regions.append(tuple(int(word, 16) for word in words[1:]))
            elif line.startswith("page "):
                self.pages[int(words[1], 16)] = (words[2] == "1", bytes.fromhex(words[3]))

    def clean(self):
        """The driver exited normally (no sanitizer finding, no leak), every
        thread is resumed, every allocation freed, every mapping closed."""
        return (self.status == 0 and all(count == 0 for count in self.suspends.values()) and
                len(self.suspends) == 3 and self.allocations == 0 and self.mappings == 0)

    def describe(self):
        return "%s: status %s error %s suspends %s allocations %s mappings %s %s" % (
            " ".join(self.arguments), self.status, None if self.error is None else hex(self.error), self.suspends,
            self.allocations, self.mappings, self.stderr[-600:])


def run_many(argument_lists):
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(2, os.cpu_count() or 2)) as pool:
        return list(pool.map(lambda arguments: Run(*arguments), argument_lists))


# ---------------------------------------------------------------------------
# The simulated memory, as the driver reports it.
# ---------------------------------------------------------------------------
class Memory:
    def __init__(self, run):
        self.pages = run.pages
        self.regions = sorted(run.regions)
        self.contexts = run.contexts

    def readable(self, address):
        """A 64-bit address as a 32-bit target reads it (truncated)."""
        page = self.pages.get((address & MASK32) & ~0xFFF)
        return page is not None and page[0]

    def read_partial(self, address, size):
        """Bytes up to the first unreadable page (ReadProcessMemory's partial copy)."""
        data, at = bytearray(), address & MASK32
        while size:
            chunk = min(size, 0x1000 - (at & 0xFFF))
            page = self.pages.get(at & ~0xFFF)
            if page is None or not page[0]:
                break
            data += page[1][at & 0xFFF:(at & 0xFFF) + chunk]
            at += chunk
            size -= chunk
        return bytes(data)

    def read(self, address, size):
        data = self.read_partial(address, size)
        assert len(data) == size, "model reads unreadable memory at %x" % address
        return data


# ---------------------------------------------------------------------------
# The memory-range list, as Windows XP's writer keeps it (an independent
# model: FUN_59a8c6b2 add, FUN_59a8c93d carve, FUN_59a8bd70 unlink).
# ---------------------------------------------------------------------------
class Ranges:
    def __init__(self, readable):
        self.readable = readable
        self.blocks = []                 # [start, size, type], in list order
        self.total = 0                   # XP's running total (32-bit)
        self.status = 0
        self.fail_next_allocation = False

    @staticmethod
    def next_page(address):
        return ((address + 0x1000) & MASK64) & ~0xFFF

    def add(self, kind, start, size):
        end = (start + size) & MASK64
        if end < start:
            end = MASK64                                  # wraps: up to the top
        if start == end:
            return S_OK
        if (end - start) >> 32 or (end - start) > MASK32 - self.total:
            self.status |= 8
            return E_INVALIDARG
        while not self.readable(start):                   # unreadable pages at the start
            start = self.next_page(start)
            if start == 0:
                return S_OK
            if start >= end:
                break
        if end <= start:
            return S_OK
        page = self.next_page(start)                      # the first unreadable page after
        while page < end:
            if not self.readable(page):
                end = page
                break
            page = self.next_page(page)
            if page == 0:
                break
        merged = False
        for block in list(self.blocks):                   # one pass, with the growing range
            if block[0] <= end and start <= block[0] + block[1]:
                start, end = min(start, block[0]), max(end, block[0] + block[1])
                kind = MERGED
                self.unlink(block)
                merged = True
        if not merged and self.fail_next_allocation:
            self.fail_next_allocation = False
            self.status |= 1
            return E_OUTOFMEMORY
        size = end - start if (end - start) >> 32 == 0 else MASK32
        self.blocks.append([start, size, kind])
        self.total = (self.total + size) & MASK32
        return S_OK

    def unlink(self, block):
        self.blocks = [other for other in self.blocks if other is not block]
        self.total = (self.total - block[1]) & MASK32

    def remove(self, start, size):
        end = (start + size) & MASK64
        restart = True
        while restart:
            restart = False
            for block in list(self.blocks):
                block_end = block[0] + block[1]
                if end <= block[0] or block_end <= start:
                    continue
                if block[0] < start:                       # keep the head (the total stays)
                    block[1] = (start - block[0]) & MASK32
                    if end < block_end:                    # ... and add the tail again
                        self.add(block[2], end, (block_end - end) & MASK32)
                        restart = True
                        break
                    continue
                if block_end <= end:
                    self.unlink(block)
                else:                                      # keep the tail (the total stays)
                    block[0], block[1] = end, (block_end - end) & MASK32


# ---------------------------------------------------------------------------
# What a dump must hold (the model of XP's generator on the simulated process).
# ---------------------------------------------------------------------------
class Plan:
    """A dump request: the type, exception mode, user streams, callback mode and
    the driver options."""

    def __init__(self, dump_type, exception=0, user_streams=0, callbacks=0, options=()):
        self.dump_type, self.exception, self.user_streams, self.callbacks = dump_type, exception, user_streams, callbacks
        self.options = tuple(options)
        effective = dump_type
        if effective & WITHOUT_OPTIONAL_DATA:
            effective &= ~(WITH_FULL_MEMORY | WITH_INDIRECT_MEMORY | WITH_PRIVATE_READ_WRITE)
        if effective & WITH_FULL_MEMORY:
            effective &= ~(WITH_DATA_SEGS | FILTER_MEMORY | SCAN_MEMORY | WITH_INDIRECT_MEMORY |
                           WITH_PROCESS_THREAD_DATA | WITH_PRIVATE_READ_WRITE)
        self.type = effective
        self.build = 2195
        self.times = "notimes" not in self.options
        self.handles = "nohandles" not in self.options
        self.no_stack_thread = 0x108          # whose stack the callback drops
        for option in self.options:
            if option.startswith("build="):
                self.build = int(option[6:])
            elif option.startswith("nostack="):
                self.no_stack_thread = int(option[8:], 16)
        self.context_size = X86_CONTEXT_SIZE if self.build > 2194 else 0xCC

    def arguments(self, *extra):
        return ("dump", "%x" % self.dump_type, self.exception, self.user_streams, self.callbacks) + self.options + extra


class ModelThread:
    def __init__(self, fake, flags):
        self.fake, self.flags = fake, flags
        self.end, self.base = fake.stack_end(), fake.stack_base


class ModelModule:
    def __init__(self, fake, flags):
        self.fake, self.flags = fake, flags


class Model:
    def __init__(self, plan, memory):
        self.plan, self.memory = plan, memory
        kind = plan.type
        callbacks_edit = plan.callbacks in (1, 3)
        thread_flags = THREAD_WRITE_THREAD | THREAD_WRITE_CONTEXT
        if not kind & WITH_FULL_MEMORY:
            thread_flags |= THREAD_WRITE_STACK | THREAD_WRITE_INSTRUCTION_WINDOW
        if kind & WITH_PROCESS_THREAD_DATA:
            thread_flags |= THREAD_WRITE_THREAD_DATA
        self.default_thread_flags = thread_flags
        module_flags = MODULE_WRITE_MODULE | MODULE_WRITE_MISC | MODULE_WRITE_CV
        if kind & WITH_DATA_SEGS:
            module_flags |= MODULE_WRITE_DATA_SEG
        self.default_module_flags = module_flags

        skipped = set()
        for option in plan.options:
            if option.startswith("open="):
                thread, code = option[5:].split(":")
                if int(code, 16) in (E_INVALIDARG, E_FILE_NOT_FOUND, E_INVALID_CID):
                    skipped.add(int(thread, 16))
        self.threads = [ModelThread(fake, thread_flags) for fake in THREADS
                        if fake.id not in skipped and not (callbacks_edit and fake.id == 0x10C)]
        self.modules = [ModelModule(fake, module_flags) for fake in MODULES]
        if callbacks_edit:
            # the callback answers the DLL's IncludeModuleCallback with ModuleReferencedByMemory
            # set; XP's writer masks the answer with the default flags PLUS that bit, so it stays
            self.modules[1].flags |= MODULE_REFERENCED_BY_MEMORY

        self.ranges = Ranges(memory.readable)
        ranges = self.ranges
        # 1. private read/write memory (the end of the process gathering)
        if kind & WITH_PRIVATE_READ_WRITE:
            for base, size, protect, state, region_type in memory.regions:
                if state == 0x1000 and protect & 0x44 and region_type & 0x20000:
                    ranges.add(PRIVATE_RW, base, size)
        # 2. module references and memory around stack values
        if kind & (FILTER_MEMORY | SCAN_MEMORY):
            for thread in self.threads:
                context = memory.contexts[thread.fake.id]
                values = [struct.unpack_from("<I", context, 0x9C + 4 * index)[0] for index in range(11)]
                stack = memory.read_partial(thread.end, thread.base - thread.end)
                values += [struct.unpack_from("<I", stack, offset)[0] for offset in range(0, len(stack) & ~3, 4)]
                for value in values:
                    module = self.module_at(sign_extend(value))
                    if module is not None:
                        module.flags |= MODULE_REFERENCED_BY_MEMORY
        if kind & WITH_INDIRECT_MEMORY:
            for thread in self.threads:
                stack = memory.read_partial(thread.end, thread.base - thread.end)
                if not stack:
                    break                                   # a read error ends the scan
                failed = False
                for offset in range(0, len(stack) & ~3, 4):
                    value = sign_extend(struct.unpack_from("<I", stack, offset)[0])
                    if self.module_at(value) is None:
                        if ranges.add(INDIRECT, 0 if value < 0x100 else value - 0x100, 0x400) != S_OK:
                            failed = True
                if failed:
                    break
        # 3. the callbacks
        self.full_memory_refused = False
        if callbacks_edit:
            for module in self.modules:
                if module.fake.base == EXE_BASE:
                    module.flags &= ~MODULE_WRITE_CV
            for thread in self.threads:
                if thread.fake.id == plan.no_stack_thread:
                    thread.flags &= ~THREAD_WRITE_STACK
            if plan.callbacks == 1:
                ranges.add(CALLBACK, HEAP_BASE + 0x2F00, 0x400)
            else:
                ranges.add(CALLBACK, HEAP_BASE, MASK32)
        # 4. the layout: instruction windows and TEBs, data sections, PEB
        for thread in self.threads:
            if thread.flags & THREAD_WRITE_INSTRUCTION_WINDOW:
                self.add_instruction_window(thread)
            if thread.flags & THREAD_WRITE_THREAD_DATA:
                ranges.add(TEB, thread.fake.teb, 0x1000)
        for module in self.modules:
            if module.flags & MODULE_WRITE_DATA_SEG:
                ranges.add(DATA_SECTION, *module.fake.data_section)
        if kind & WITH_PROCESS_THREAD_DATA:
            ranges.add(PEB, PEB_ADDRESS, PEB_SIZE)
            if not kind & WITHOUT_OPTIONAL_DATA:
                ranges.add(PEB, PARAMS_ADDRESS, 0x290)
                ranges.add(PEB, ENV_ADDRESS, 0x2000)
        # 5. the stacks are written with their threads
        for thread in self.threads:
            ranges.remove(thread.end, thread.base - thread.end)
        self.stacks = [thread for thread in self.threads if thread.flags & THREAD_WRITE_STACK]
        if kind & WITH_FULL_MEMORY and (ranges.blocks or ranges.total or self.stacks):
            self.full_memory_refused = True

    def module_at(self, address):
        for module in self.modules:
            if module.fake.base <= address < module.fake.base + module.fake.size:
                return module
        return None

    def add_instruction_window(self, thread):
        """XP: 0x100 bytes centred on EIP, shrunk from the left page by page
        until it can be read and still reaches EIP."""
        size, address, eip = 0x100, thread.fake.eip - 0x80, thread.fake.eip
        while True:
            data = self.memory.read_partial(address, size)
            if data and eip < address + len(data):
                self.ranges.add(INSTRUCTION_WINDOW, address, len(data))
                return
            if address & ~0xFFF == eip & ~0xFFF:
                return
            skip = (0x1000 - address) & 0xFFF
            size -= skip
            address += skip

    def stack_bytes(self, thread):
        data = bytearray(self.memory.read(thread.end, thread.base - thread.end))
        if self.plan.type & FILTER_MEMORY and thread.end % 4 == 0:
            for offset in range(0, len(data) & ~3, 4):
                value = sign_extend(struct.unpack_from("<I", data, offset)[0])
                if self.module_at(value) is not None:
                    continue
                if any(other.end <= value < other.base for other in self.threads):
                    continue
                data[offset:offset + 4] = b"\0\0\0\0"
        return bytes(data)

    def module_name(self, module):
        return module.fake.file_part() if self.plan.type & FILTER_MODULE_PATHS else module.fake.path

    def expected_exception(self):
        if self.plan.exception == 2:      # the caller's record and context
            code, parameters, context_key = 0xC0000005, 15, 0x5A
        else:                             # the target's
            code, parameters, context_key = 0xE06D7363, 3, 0xA5
        record = struct.pack("<IIQQII", code, 1, sign_extend(0x80001234), EXE_BASE + 0x1010, parameters, 0)
        record += b"".join(struct.pack("<Q", sign_extend(0xFFFF0000 + index)) for index in range(15))
        context = bytes((index ^ context_key) & 0xFF for index in range(X86_CONTEXT_SIZE))
        return record, context[:self.plan.context_size]


# ---------------------------------------------------------------------------
# Checking a dump file against the model.
# ---------------------------------------------------------------------------
class DumpChecker:
    def __init__(self, label, data, model, status_bits=0):
        self.label, self.data, self.model, self.plan = label, data, model, model.plan
        self.failures = []
        self.status_bits = status_bits

    def expect(self, condition, what, detail=""):
        if not condition:
            self.failures.append("%s %s" % (what, detail))
        return condition

    def u32(self, offset):
        return struct.unpack_from("<I", self.data, offset)[0]

    def bytes_at(self, rva, size):
        if rva + size > len(self.data):
            self.failures.append("data at %#x+%#x outside the file (%#x)" % (rva, size, len(self.data)))
            return b""
        return self.data[rva:rva + size]

    def check(self):
        try:
            self.check_all()
        except (struct.error, IndexError, KeyError, AssertionError) as problem:
            self.failures.append("unparsable: %r" % (problem,))
        check(not self.failures, "dump %s matches the model" % self.label, "; ".join(self.failures[:6]))
        return not self.failures

    def check_all(self):
        plan, model, data = self.plan, self.model, self.data
        has_exception = plan.exception != 0
        user = USER_STREAMS if plan.user_streams else []
        streams = 7 + (1 if has_exception else 0) + len(user) + (1 if plan.type & WITH_HANDLE_DATA else 0)
        # header
        signature, version, count, directory_rva, checksum, stamp, flags = struct.unpack_from("<IIIIIIQ", data, 0)
        self.expect(signature == 0x504D444D and version == 0x5128A793, "signature/version",
                    "%x %x" % (signature, version))
        self.expect(count == streams and directory_rva == 0x20, "stream count", "%d %#x" % (count, directory_rva))
        self.expect(checksum == self.status_bits, "status bits (CheckSum)", hex(checksum))
        self.expect(stamp == 0x5A5A5A5A and flags == plan.type, "stamp/flags", "%x %x" % (stamp, flags))
        entries = [struct.unpack_from("<III", data, directory_rva + 12 * index) for index in range(count)]

        # where XP's layout puts the fixed parts
        system_rva = 0x20 + 12 * streams
        misc_rva = system_rva + 0x38
        exception_rva = misc_rva + 0x18
        thread_rva = exception_rva + (0xA8 if has_exception else 0)
        thread_size = 4 + 0x30 * len(model.threads)
        module_rva = thread_rva + thread_size
        module_size = 4 + 0x6C * len(model.modules)
        strings_rva = module_rva + module_size
        names = [model.module_name(module) for module in model.modules]
        strings_size = len(minidump_string(CSD)) + sum(len(minidump_string(name)) for name in names)
        other_rva = strings_rva + strings_size

        # the "other" region: exception context, thread contexts, debug records
        cursor = other_rva
        exception_context_rva = None
        if has_exception:
            exception_context_rva, cursor = cursor, cursor + plan.context_size
        context_rvas = {}
        for thread in model.threads:
            if thread.flags & THREAD_WRITE_CONTEXT:
                context_rvas[thread.fake.id], cursor = cursor, cursor + plan.context_size
        record_rvas = {}
        for module in model.modules:
            cv = module.fake.cv if module.flags & MODULE_WRITE_CV else b""
            misc = module.fake.misc if module.flags & MODULE_WRITE_MISC else b""
            cv_rva = misc_rva_of = 0
            if cv:
                cv_rva, cursor = cursor, cursor + len(cv)
            if misc:
                misc_rva_of, cursor = cursor, cursor + len(misc)
            record_rvas[module.fake.base] = (cv_rva, misc_rva_of)
        user_rva = cursor
        user_size = sum(len(buffer) for _, buffer in user)
        descriptors_rva = user_rva + user_size
        blocks = model.ranges.blocks
        full = bool(plan.type & WITH_FULL_MEMORY)
        if full:
            descriptor_count = 0
            memory_data_rva = descriptors_rva + 16              # the planned Memory64 header
            memory_data_size = 0
        else:
            descriptor_count = len(blocks) + len(model.stacks)
            memory_data_rva = descriptors_rva + 4 + 16 * descriptor_count
            memory_data_size = model.ranges.total + sum(thread.base - thread.end for thread in model.stacks)
        handle_rva = memory_data_rva + memory_data_size

        # the directory, in XP's order; empty streams have no entry, the slots stay zero
        expected_entries = [(THREAD_LIST, thread_size, thread_rva), (MODULE_LIST, module_size, module_rva)]
        memory_entry_index = 2
        expected_entries.append(None)                          # the memory list, filled in below
        if has_exception:
            expected_entries.append((EXCEPTION, 0xA8, exception_rva))
        expected_entries += [(SYSTEM_INFO, 0x38, system_rva), (MISC_INFO, 0x18, misc_rva)]
        handle_strings = b""
        if plan.type & WITH_HANDLE_DATA and plan.handles:
            string_cursor = handle_rva
            descriptors = b""
            for handle, attributes, access, handles, pointers, type_name, object_name in HANDLES:
                type_rva = string_cursor
                handle_strings += minidump_string(type_name)
                string_cursor = handle_rva + len(handle_strings)
                object_rva = 0
                if object_name:
                    object_rva = string_cursor
                    handle_strings += minidump_string(object_name)
                    string_cursor = handle_rva + len(handle_strings)
                descriptors += struct.pack("<QIIIIII", handle, type_rva, object_rva, attributes, access, handles,
                                           pointers)
            handle_stream_rva = handle_rva + len(handle_strings)
            handle_stream = struct.pack("<IIII", 16, 32, len(HANDLES), 0) + descriptors
            expected_entries.append((HANDLE_DATA, len(handle_stream), handle_stream_rva))
            self.expect(self.bytes_at(handle_rva, len(handle_strings)) == handle_strings, "handle strings")
            self.expect(self.bytes_at(handle_stream_rva, len(handle_stream)) == handle_stream, "handle stream")
            memory64_rva = handle_stream_rva + len(handle_stream)
        else:
            memory64_rva = handle_rva
        user_cursor = user_rva
        for stream_type, buffer in user:
            if buffer:
                expected_entries.append((stream_type, len(buffer), user_cursor))
            user_cursor += len(buffer)
        self.expect(self.bytes_at(user_rva, user_size) == b"".join(buffer for _, buffer in user), "user streams")

        # memory: the list (descriptors, then the data in the same order) or Memory64
        if full:
            committed = [(base, size) for base, size, protect, state, _ in self.model.memory.regions
                         if state == 0x1000 and not protect & 0x101]
            memory64 = struct.pack("<QQ", len(committed), memory64_rva + 16 + 16 * len(committed))
            memory64 += b"".join(struct.pack("<QQ", base, size) for base, size in committed)
            expected_entries[memory_entry_index] = (MEMORY64_LIST, len(memory64), memory64_rva)
            self.expect(self.bytes_at(memory64_rva, len(memory64)) == memory64, "Memory64 descriptors")
            contents = b"".join(model.memory.read(base, size) for base, size in committed)
            self.expect(self.bytes_at(memory64_rva + len(memory64), len(contents)) == contents, "Memory64 data")
            self.expect(len(data) == memory64_rva + len(memory64) + len(contents), "file ends with the memory",
                        "%#x" % len(data))
        else:
            expected_entries[memory_entry_index] = (MEMORY_LIST, 4 + 16 * descriptor_count, descriptors_rva)
            self.expect(self.u32(descriptors_rva) == descriptor_count, "memory range count",
                        "%d, model %d" % (self.u32(descriptors_rva), descriptor_count))
            data_cursor = memory_data_rva
            stack_rvas = {}
            ranges = [(start, size, model.memory.read(start, size)) for start, size, _ in blocks]
            ranges += [(thread.end, thread.base - thread.end, model.stack_bytes(thread)) for thread in model.stacks]
            for index, (start, size, contents) in enumerate(ranges):
                descriptor = struct.unpack_from("<QII", data, descriptors_rva + 4 + 16 * index)
                if not self.expect(descriptor == (start, size, data_cursor), "memory descriptor %d" % index,
                                   "%s, model %s" % (tuple(hex(v) for v in descriptor),
                                                     (hex(start), hex(size), hex(data_cursor)))):
                    break
                self.expect(self.bytes_at(data_cursor, size) == contents, "memory bytes at %#x" % start)
                if index >= len(blocks):
                    stack_rvas[model.stacks[index - len(blocks)].fake.id] = data_cursor
                data_cursor += size
            if not plan.type & WITH_HANDLE_DATA or not plan.handles:
                self.expect(len(data) == max(data_cursor, user_rva + user_size, other_rva), "file size",
                            "%#x, model %#x" % (len(data), data_cursor))

        # the directory
        while len(expected_entries) < streams:
            expected_entries.append((0, 0, 0))
        self.expect(entries == expected_entries, "directory",
                    "%s, model %s" % (entries, expected_entries))

        # system information
        system = struct.unpack_from("<HHHBBIIIIIHH6I", data, system_rva)
        csd_rva = system[9]
        self.expect(system[:9] == (0, 6, 0x0801, 2, 1, 5, 0, plan.build, 2) and system[10:] == (0x100, 0) + CPU,
                    "system information", str(system))
        self.expect(csd_rva == strings_rva and self.bytes_at(csd_rva, len(minidump_string(CSD))) ==
                    minidump_string(CSD), "service pack string")
        # misc information: XP's writer puts the KERNEL time in ProcessUserTime
        misc = struct.unpack_from("<6I", data, misc_rva)
        if plan.times:
            expected_misc = (0x18, 3, PROCESS_ID, CREATE_TIME_SECONDS & MASK32, KERNEL_SECONDS, USER_SECONDS)
        else:
            expected_misc = (0x18, 1, PROCESS_ID, 0, 0, 0)
        self.expect(misc == expected_misc, "misc information", str(misc))
        # exception
        if has_exception:
            record, context = model.expected_exception()
            stream = self.bytes_at(exception_rva, 0xA8)
            self.expect(stream[:8] == struct.pack("<II", 0x104, 0) and stream[8:8 + 0x98] == record,
                        "exception record")
            self.expect(stream[0xA0:] == struct.pack("<II", plan.context_size, exception_context_rva),
                        "exception context location")
            self.expect(self.bytes_at(exception_context_rva, plan.context_size) == context, "exception context")
        # threads
        self.expect(self.u32(thread_rva) == len(model.threads), "thread count")
        for index, thread in enumerate(model.threads):
            entry = struct.unpack_from("<IIIIQQIIII", data, thread_rva + 4 + 0x30 * index)
            expected = (thread.fake.id, 0, 0, 0, thread.fake.teb, thread.end, thread.base - thread.end,
                        stack_rvas.get(thread.fake.id, 0) if not full else 0,
                        plan.context_size, context_rvas.get(thread.fake.id, 0))
            self.expect(entry == expected, "thread %x" % thread.fake.id,
                        "%s, model %s" % (tuple(hex(v) for v in entry), tuple(hex(v) for v in expected)))
            if thread.fake.id in context_rvas:
                self.expect(self.bytes_at(context_rvas[thread.fake.id], plan.context_size) ==
                            model.memory.contexts[thread.fake.id][:plan.context_size],
                            "thread %x context" % thread.fake.id)
        # modules
        self.expect(self.u32(module_rva) == len(model.modules), "module count")
        name_cursor = strings_rva + len(minidump_string(CSD))
        for index, module in enumerate(model.modules):
            fake = module.fake
            cv_rva, misc_rva_of = record_rvas[fake.base]
            expected = struct.pack("<QIIII", fake.base, fake.size, fake.checksum, fake.stamp, name_cursor)
            expected += struct.pack("<13I", *fake.version)
            expected += struct.pack("<IIIIQQ", len(fake.cv), cv_rva, len(fake.misc), misc_rva_of, 0, 0)
            self.expect(self.bytes_at(module_rva + 4 + 0x6C * index, 0x6C) == expected, "module %x" % fake.base)
            name = minidump_string(model.module_name(module))
            self.expect(self.bytes_at(name_cursor, len(name)) == name, "module %x name" % fake.base)
            name_cursor += len(name)
            if cv_rva:
                self.expect(self.bytes_at(cv_rva, len(fake.cv)) == fake.cv, "CodeView record")
            if misc_rva_of:
                self.expect(self.bytes_at(misc_rva_of, len(fake.misc)) == fake.misc, "misc record")


# ---------------------------------------------------------------------------
# The tests.
# ---------------------------------------------------------------------------
def test_units():
    run = Run("units")
    check(run.status == 0, "units: the driver runs clean", run.stderr[-400:])
    values = {line.split()[0]: line.split()[1:] for line in run.lines}
    check(values.get("divide") == ["%x" % (0x01C2A1B2C3D4E5F6 // 10000000)], "64-bit division", values.get("divide"))
    check(values.get("divide-max") == ["%x" % (MASK64 // 3)], "64-bit division of the largest value")
    check(values.get("divide-one") == ["123456789abcdef"], "64-bit division by one")
    # XP's bounded copy: at most capacity - 1 units and the terminator; capacity 1 writes nothing
    check(values.get("copy5") == ["abcd", "7777"], "wide copy stops at the capacity", values.get("copy5"))
    check(values.get("copy-short") == ["0061006200007777"], "wide copy of a short string stops after its NUL")
    check(values.get("copy1") == ["7777"] and values.get("copy0") == ["7777"], "wide copy with no room writes nothing")
    check(values.get("compare") == ["0", "-1", "1", "0", "1"], "wide compare", values.get("compare"))
    check(values.get("length") == ["0", "7"], "wide length")
    check(values.get("parse") == ["1", "size=3000", "checksum=5678", "stamp=1234", "table=178", "sections=2"],
          "PE headers: the module's identity and its section table", values.get("parse"))
    check(values.get("parse-tight") == ["1"] and values.get("parse-short") == ["0"],
          "PE headers: the optional header must be inside what was read")
    for name in ("parse-tiny", "parse-null", "parse-rom", "parse-outside", "parse-wrap", "parse-nope", "parse-nomz"):
        check(values.get(name) == ["0"], "PE headers refused: " + name, values.get(name))
    check(values.get("parse-pe32plus") == ["1"], "PE headers: a 64-bit optional header is accepted")


def blocks_run(operations):
    run = Run("blocks", *operations)
    results, blocks, summary = [], [], None
    for line in run.lines:
        words = line.split()
        if words[0] == "add":
            results.append(int(words[1], 16))
        elif words[0] == "block":
            blocks.append([int(words[1], 16), int(words[2], 16), int(words[3], 16)])
        elif words[0] == "count":
            summary = (int(words[1]), int(words[3], 16), int(words[5], 16))
    return run, results, blocks, summary


def model_blocks(operations):
    readable_pages, all_readable = {}, False
    for operation in operations:
        if operation.startswith("readable:"):
            readable_pages[int(operation[9:], 16) & ~0xFFF] = True
        elif operation.startswith("unreadable:"):
            readable_pages[int(operation[11:], 16) & ~0xFFF] = False
        elif operation == "allreadable":
            all_readable = True
    ranges = Ranges(lambda address: all_readable or readable_pages.get((address & MASK32) & ~0xFFF, False))
    results = []
    for operation in operations:
        if operation == "failalloc":
            ranges.fail_next_allocation = True
        elif operation.startswith("add:"):
            kind, start, size = operation[4:].split(":")
            results.append(ranges.add(int(kind, 16), int(start, 16), int(size, 16)))
        elif operation.startswith("remove:"):
            start, size = operation[7:].split(":")
            ranges.remove(int(start, 16), int(size, 16))
    return results, ranges.blocks, (len(ranges.blocks), ranges.total, ranges.status)


def check_blocks(label, operations, expected_blocks=None, expected_results=None, expected_status=None):
    run, results, blocks, summary = blocks_run(operations)
    model_results, model_list, model_summary = model_blocks(operations)
    ok = run.status == 0 and summary is not None and run.lines[-1] == "allocations 0"
    check(ok, "ranges %s: the driver runs clean, frees every range" % label, run.stderr[-400:])
    check(results == model_results and blocks == model_list and summary == model_summary,
          "ranges %s: as Windows XP keeps them" % label,
          "driver %s %s %s, model %s %s %s" % (results, blocks, summary, model_results, model_list, model_summary))
    if expected_blocks is not None:
        check(blocks == expected_blocks, "ranges %s: the expected list" % label, "%s" % blocks)
    if expected_results is not None:
        check(results == expected_results, "ranges %s: the expected results" % label, "%s" % results)
    if expected_status is not None:
        check(summary is not None and summary[2] == expected_status, "ranges %s: status bits" % label, summary)


def test_ranges():
    pages = ["readable:%x" % page for page in range(0x1000, 0x9000, 0x1000)] + ["unreadable:9000"] + \
            ["readable:%x" % page for page in range(0xA000, 0xC000, 0x1000)]
    check_blocks("plain", pages + ["add:6:1100:200"], [[0x1100, 0x200, 6]])
    check_blocks("starts unreadable", pages + ["add:6:800:1000"], [[0x1000, 0x800, 6]])
    check_blocks("ends unreadable", pages + ["add:6:8800:1000"], [[0x8800, 0x800, 6]])
    check_blocks("unreadable inside", pages + ["add:6:8800:2800"], [[0x8800, 0x800, 6]])
    check_blocks("all unreadable", pages + ["add:6:9100:200", "add:6:d000:3000"], [])
    check_blocks("size 0", pages + ["add:6:1000:0"], [], [S_OK])
    check_blocks("two apart", pages + ["add:6:1000:100", "add:7:3000:100"], [[0x1000, 0x100, 6], [0x3000, 0x100, 7]])
    check_blocks("touching merges, goes last", pages + ["add:6:2000:100", "add:7:4000:100", "add:9:1f00:100"],
                 [[0x4000, 0x100, 7], [0x1F00, 0x200, MERGED]])
    check_blocks("unreadable first page drops all", pages + ["add:6:2000:100", "add:9:f00:100"],
                 [[0x2000, 0x100, 6]])
    check_blocks("touching at the end", pages + ["add:6:1000:100", "add:9:1100:100"], [[0x1000, 0x200, MERGED]])
    check_blocks("bridging two", pages + ["add:6:1000:100", "add:7:3000:100", "add:9:1080:2000"],
                 [[0x1000, 0x2100, MERGED]])
    check_blocks("inside one", pages + ["add:6:1000:1000", "add:7:1400:10"], [[0x1000, 0x1000, MERGED]])
    # one pass: a range that grows into one already passed does not take it in
    check_blocks("single pass", pages + ["add:6:1000:100", "add:7:3000:100", "add:9:2f00:100",
                                         "add:4:1100:1e00"])
    check_blocks("wraps past the top", pages + ["add:6:fffffffffffff000:2000"], [], [S_OK])
    check_blocks("4 GB total", ["allreadable", "add:6:0:f0000000", "add:7:f0000000:20000000"],
                 [[0, 0xF0000000, 6]], [S_OK, E_INVALIDARG], 8)
    check_blocks("allocation fails", pages + ["failalloc", "add:6:1000:100", "add:6:2000:100"],
                 [[0x2000, 0x100, 6]], [E_OUTOFMEMORY, S_OK], 1)
    check_blocks("carve the middle", pages + ["add:6:1000:3000", "add:7:6000:100", "remove:1800:800"],
                 [[0x1000, 0x800, 6], [0x6000, 0x100, 7], [0x2000, 0x2000, 6]])
    check_blocks("carve all", pages + ["add:6:1000:100", "remove:f00:300"], [])
    check_blocks("carve the head", pages + ["add:6:1000:1000", "remove:f00:200"], [[0x1100, 0xF00, 6]])
    check_blocks("carve the tail", pages + ["add:6:1000:1000", "remove:1f00:200"], [[0x1000, 0xF00, 6]])
    check_blocks("carve whose tail merges", pages + ["add:6:1000:1000", "add:7:2100:100", "remove:1800:400"])
    check_blocks("carve nothing", pages + ["add:6:1000:1000", "remove:5000:200", "remove:1000:0"],
                 [[0x1000, 0x1000, 6]])

    # random sequences, compared with the model
    generator = random.Random(0xD06)
    for sequence in range(400):
        operations = []
        for page in range(0, 0x20000, 0x1000):
            if generator.random() < 0.75:
                operations.append(("readable:%x" if generator.random() < 0.8 else "unreadable:%x") % page)
        for _ in range(generator.randint(1, 14)):
            start = generator.choice([generator.randrange(0, 0x20000), generator.randrange(0, 0x20) * 0x1000])
            size = generator.choice([generator.randrange(0, 0x3000), generator.randrange(0, 0x400), 0x1000])
            if generator.random() < 0.7:
                operations.append("add:%x:%x:%x" % (generator.choice([2, 4, 6, 7, 8, 9, 10, 12]), start, size))
            else:
                operations.append("remove:%x:%x" % (start, size))
            if generator.random() < 0.05:
                operations.append("failalloc")
        run, results, blocks, summary = blocks_run(operations)
        model = model_blocks(operations)
        if not (run.status == 0 and (results, blocks, summary) == model and run.lines[-1] == "allocations 0"):
            check(False, "random ranges %d as Windows XP keeps them" % sequence,
                  "%s -> driver %s %s %s, model %s" % (operations, results, blocks, summary, model))
            break
    else:
        check(True, "400 random range sequences as Windows XP keeps them")


def memory_snapshot(options=()):
    run = Run("dump", "0", "0", "0", "0", "quiet", "memory", *options)
    check(run.status == 0 and run.pages and len(run.contexts) == 3, "the simulated memory can be read",
          run.stderr[-300:])
    return Memory(run)


def check_dump(plan, memory, label=None, status_bits=0):
    run = Run(*plan.arguments())
    label = label or " ".join(str(word) for word in plan.arguments()[1:])
    check(run.clean(), "dump %s: clean (resumed, freed, closed)" % label, run.describe())
    model = Model(plan, memory)
    if model.full_memory_refused:
        check(run.result == 0 and run.error == E_INVALIDARG, "dump %s: a full-memory dump refuses ranges" % label,
              run.describe())
        return run, model
    written = run.result == 1 and run.file is not None
    check(written, "dump %s: written" % label, run.describe())
    if written:
        DumpChecker(label, run.file, model, status_bits).check()
    return run, model


def test_every_type(memory):
    """All 2048 dump types XP's writer accepts, with the caller's exception
    and the user streams; then a spread with the target's exception, without
    either, with callbacks, and the types it refuses."""
    plans = [Plan(dump_type, 2, 1, 0) for dump_type in range(0x800)]
    plans += [Plan(dump_type, 1, 0, 0) for dump_type in range(0, 0x800, 7)]
    plans += [Plan(dump_type, 0, 0, 0) for dump_type in range(0, 0x800, 5)]
    plans += [Plan(dump_type, 2, 1, 1) for dump_type in range(0, 0x800, 3)]
    runs = run_many([plan.arguments() for plan in plans])
    failures = 0
    for plan, run in zip(plans, runs):
        label = " ".join(str(word) for word in plan.arguments()[1:])
        model = Model(plan, memory)
        ok = run.clean()
        if ok and model.full_memory_refused:
            ok = run.result == 0 and run.error == E_INVALIDARG
        elif ok:
            ok = run.result == 1 and run.file is not None
            if ok:
                checker = DumpChecker(label, run.file, model)
                try:
                    checker.check_all()
                except (struct.error, IndexError, KeyError, AssertionError) as problem:
                    checker.failures.append("unparsable: %r" % (problem,))
                ok = not checker.failures
                if not ok and failures < 5:
                    print("  dump %s: %s" % (label, "; ".join(checker.failures[:4])))
        if not ok:
            if failures < 5 and (run.result != 1 or not run.clean()):
                print("  " + run.describe())
            failures += 1
    check(failures == 0, "%d dumps of every type and combination match the model" % len(plans),
          "%d failed" % failures)
    for dump_type in (0x800, 0x1000, 0x80000000, 0xFFFFFFFF):
        run = Run("dump", "%x" % dump_type, 0, 0, 0, "quiet")
        check(run.clean() and run.result == 0 and run.error == E_INVALIDARG,
              "type %#x is refused with E_INVALIDARG" % dump_type, run.describe())


def callback_lines(plan, model, aborted=False):
    """The sequence XP's writer calls the callback in."""
    lines = ["include-thread %x flags=%x" % (fake.id, model.default_thread_flags) for fake in THREADS]
    lines += ["include-module %x flags=%x" % (fake.base, model.default_module_flags) for fake in MODULES]
    for module in model.modules:
        fake = module.fake
        # the callback sees the flags before its own edit (it drops the EXE's CodeView record)
        flags = module.flags | (MODULE_WRITE_CV if fake.base == EXE_BASE else 0)
        lines.append("module %x size=%x checksum=%x stamp=%x cv=%x misc=%x flags=%x path=%s" % (
            fake.base, fake.size, fake.checksum, fake.stamp, len(fake.cv), len(fake.misc), flags, fake.path))
        if aborted:
            return lines
    for thread in model.threads:
        flags = thread.flags | (THREAD_WRITE_STACK if thread.fake.id == plan.no_stack_thread else 0)
        lines.append("thread %x stackend=%x stackbase=%x context-size=%x eip=%x flags=%x" % (
            thread.fake.id, thread.end, thread.base, plan.context_size, thread.fake.eip, flags))
    return lines + ["memory 0", "memory 1"]


def test_callbacks(memory):
    for dump_type in (0x000, 0x001, 0x059, 0x100, 0x200, 0x080, 0x098):
        plan = Plan(dump_type, 2, 1, 1)
        run, model = check_dump(plan, memory, "callbacks type %#x" % dump_type)
        check(run.callbacks == callback_lines(plan, model), "callbacks type %#x: XP's sequence and arguments" %
              dump_type, "%s, model %s" % (run.callbacks, callback_lines(plan, model)))
    # with scan memory the modules the stacks and registers point into are marked
    plan = Plan(SCAN_MEMORY, 0, 0, 1)
    run, model = check_dump(plan, memory, "callbacks scan")
    check(any("module 400000" in line and "flags=1d" in line for line in run.callbacks) and
          any("module 10000000" in line and "flags=1d" in line for line in run.callbacks),
          "scan memory marks the modules referenced by registers and stacks", str(run.callbacks))
    # without a scan, ModuleReferencedByMemory comes only from the include callback's answer
    plan = Plan(0, 0, 0, 1)
    run, model = check_dump(plan, memory, "callbacks: the include answer's referenced bit")
    check(any("module 400000" in line and "flags=d " in line for line in run.callbacks) and
          any("module 10000000" in line and "flags=1d " in line for line in run.callbacks),
          "an include callback may set ModuleReferencedByMemory (XP keeps it)", str(run.callbacks))
    # the indirect-memory scan stops at the first stack that cannot be read (XP: FUN_59a8a124)
    for unreadable, label in ((0x104, "first"), (0x108, "second")):
        options = ("unreadablestack=%x" % unreadable, "nostack=%x" % unreadable)
        own_memory = memory_snapshot(options)
        plan = Plan(WITH_INDIRECT_MEMORY | SCAN_MEMORY, 0, 0, 1, options)
        run, model = check_dump(plan, own_memory, "indirect scan, the %s stack unreadable" % label)
        # the second thread's stack points into the heap: around HEAP_BASE + 0x2000
        heap_range = any(block[0] <= HEAP_BASE + 0x2000 < block[0] + block[1] for block in model.ranges.blocks)
        check(not heap_range if unreadable == 0x104 else not any(
                  block[2] == INDIRECT and block[0] == HEAP_BASE + 0x1F00 for block in model.ranges.blocks),
              "indirect scan with the %s stack unreadable: nothing from the stacks after it" % label,
              str(model.ranges.blocks))
    plan = Plan(WITH_INDIRECT_MEMORY, 0, 0, 0)
    model = Model(plan, memory)
    check(any(block[2] == INDIRECT and block[0] == HEAP_BASE + 0x1F00 for block in model.ranges.blocks),
          "the model: the second stack's heap pointer brings in the memory around it", str(model.ranges.blocks))
    # aborting at the first module callback
    plan = Plan(0, 0, 0, 2)
    run = Run(*plan.arguments())
    model = Model(Plan(0, 0, 0, 1), memory)
    check(run.clean() and run.result == 0 and run.error == E_ABORT, "a callback returning FALSE aborts with E_ABORT",
          run.describe())
    check(run.callbacks == callback_lines(plan, model, aborted=True), "the abort comes at the first module callback",
          str(run.callbacks))
    # a memory range that cannot fit: dropped, status bit 8 in the header
    run, model = check_dump(Plan(WITH_PRIVATE_READ_WRITE, 0, 0, 3), memory, "callback range too large", 8)
    run, model = check_dump(Plan(0, 0, 0, 3), memory, "callback 4 GB - 1 with nothing listed")
    # a full-memory dump refuses ranges a callback asks for
    check_dump(Plan(WITH_FULL_MEMORY, 0, 0, 1), memory, "full memory with a memory callback")
    check_dump(Plan(WITH_FULL_MEMORY | WITH_HANDLE_DATA, 1, 1, 0), memory, "full memory, handles, exception")


def test_failures(memory):
    # threads that exited meanwhile are skipped
    for code in (E_INVALID_CID, E_FILE_NOT_FOUND, E_INVALIDARG):
        plan = Plan(0x141, 2, 1, 0, ("open=10c:%x" % code,))
        check_dump(plan, memory, "thread gone (%#x)" % code)
        plan = Plan(0, 0, 0, 0, ("open=104:%x" % code,))
        check_dump(plan, memory, "first thread gone (%#x)" % code)
    # other failures fail the dump with that HRESULT; every thread is resumed
    for arguments, expected in (
            (("open=108:80070005",), E_ACCESS_DENIED),
            (("open=10c:80070005",), E_ACCESS_DENIED),
            (("context=104",), E_ACCESS_DENIED),
            (("context=10c",), E_ACCESS_DENIED),
            (("machine=8664",), E_INVALIDARG),
            (("badfile",), E_BAD_IMAGE),
            (("unreadabledll",), 0x8007012B),
    ):
        run = Run("dump", "141", 2, 1, 0, "quiet", *arguments)
        check(run.clean() and run.result == 0 and run.error == expected,
              "dump fails with %#x on %s, nothing left suspended or open" % (expected, " ".join(arguments)),
              run.describe())
    # an older build: the short context; no process times; no PEB
    check_dump(Plan(0x141, 2, 1, 0, ("build=2194",)), memory, "Windows 2000 build 2194: the short context")
    check_dump(Plan(0x000, 1, 0, 0, ("build=1381",)), memory, "Windows NT 4: the short context")
    check_dump(Plan(0x004, 0, 0, 0, ("notimes",)), memory, "no process times")
    check_dump(Plan(0x004, 0, 0, 0, ("nohandles",)), memory, "no handles: the slot stays zero")
    check_dump(Plan(0x001, 0, 0, 0, ("nopeb",)), memory, "no PEB without process data")
    run = Run("dump", "100", 0, 0, 0, "quiet", "nopeb")
    check(run.clean() and run.result == 0 and run.error == E_FAIL, "no PEB fails a dump with process data",
          run.describe())

    # every allocation, then every write, failing in turn
    # (a heavy dump with callbacks, but not a full-memory one: that refuses the callback's memory)
    for dump_type, exception, user, callbacks in ((0x000, 0, 0, 0), (0x7FF & ~0x402, 2, 1, 1), (0x006, 1, 1, 0),
                                                  (0x341, 2, 0, 0)):
        baseline = Run("dump", "%x" % dump_type, exception, user, callbacks, "quiet")
        total = baseline.total_allocations or 0
        runs = run_many([("dump", "%x" % dump_type, exception, user, callbacks, "alloc=%d" % number)
                         for number in range(1, total + 2)])
        bad = []
        for number, run in enumerate(runs, 1):
            if not run.clean():
                bad.append(run.describe())
            elif run.result == 0:
                if run.error != E_OUTOFMEMORY:
                    bad.append("alloc=%d failed with %#x" % (number, run.error))
            elif number <= total:
                checksum = struct.unpack_from("<I", run.file, 16)[0]
                if not checksum & 1:
                    bad.append("alloc=%d: written without status bit 1" % number)
        check(total > 5 and not bad, "type %#x: each of %d allocations failing in turn" % (dump_type, total),
              "; ".join(bad[:4]))
        writes = run_many([("dump", "%x" % dump_type, exception, user, callbacks, "quiet", "writefail=%d" % number)
                           for number in range(1, 80)])
        bad = [run.describe() for run in writes if not run.clean() or
               (run.result == 0 and run.error != E_WRITE_FAULT)]
        failed = sum(1 for run in writes if run.result == 0)
        check(not bad and failed >= 10, "type %#x: each file write failing in turn (%d failed)" % (dump_type, failed),
              "; ".join(bad[:3]))


def test_reader(memory):
    run = Run(*Plan(WITH_HANDLE_DATA, 2, 1, 0).arguments())
    check(run.result == 1, "a dump to read", run.describe())
    data = run.file
    count, directory_rva = struct.unpack_from("<II", data, 8)
    entries = [struct.unpack_from("<III", data, directory_rva + 12 * index) for index in range(count)]
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "dump.dmp")
        with open(path, "wb") as output:
            output.write(data)
        types = [0, 1, 3, 4, 5, 6, 7, 9, 12, 15, 0x10000, 0x10001, 0x10002, 0x7FFFFFFF]
        reply = Run("read", path, *("%x" % kind for kind in types))
        for kind, line in zip(types, [line for line in reply.lines if line.startswith("read ")]):
            words = line.split()
            index = next((position for position, entry in enumerate(entries) if entry[0] == kind), None)
            if index is None:
                expected = ["%x" % kind, "0", "-1", "-1", "0", "0"]
            else:
                expected = ["%x" % kind, "1", str(directory_rva + 12 * index), str(entries[index][2]),
                            str(entries[index][1]), "1"]
            check(words[1:] == expected, "MiniDumpReadDumpStream type %#x" % kind, "%s, expected %s" % (words, expected))
        check(reply.status == 0, "the reader runs clean", reply.stderr[-300:])
        # the unused (zero) directory slots read as stream type 0
        for label, patch in (("signature", (0, b"MDMQ")), ("version", (4, struct.pack("<I", 0x5128A794)))):
            damaged = bytearray(data)
            damaged[patch[0]:patch[0] + 4] = patch[1]
            with open(path, "wb") as output:
                output.write(damaged)
            reply = Run("read", path, "3", "7")
            check(all(line.split()[2] == "0" for line in reply.lines if line.startswith("read ")) and
                  reply.status == 0, "a damaged %s finds nothing" % label, str(reply.lines))
        # only the low word of the version is checked
        other = bytearray(data)
        other[6:8] = b"\x34\x12"
        with open(path, "wb") as output:
            output.write(other)
        reply = Run("read", path, "3")
        check(reply.lines and reply.lines[0].split()[2] == "1", "another implementation version is still read",
              str(reply.lines))


def main():
    build()
    test_units()
    test_ranges()
    memory = memory_snapshot()
    # the cases named in the on-target test, one by one, so a failure is easy to read
    for dump_type, exception, user, callbacks in (
            (0x000, 0, 0, 0), (0x001, 0, 0, 0), (0x002, 0, 0, 0), (0x004, 0, 0, 0), (0x008, 0, 0, 0),
            (0x010, 0, 0, 0), (0x020, 0, 0, 0), (0x040, 0, 0, 0), (0x080, 0, 0, 0), (0x100, 0, 0, 0),
            (0x200, 0, 0, 0), (0x741, 0, 0, 0), (0x006, 0, 0, 0), (0x7FF, 0, 0, 0), (0x145, 1, 0, 0),
            (0x000, 1, 0, 0), (0x040, 2, 0, 0), (0x000, 0, 1, 0), (0x059, 1, 1, 1)):
        check_dump(Plan(dump_type, exception, user, callbacks), memory)
    test_every_type(memory)
    test_callbacks(memory)
    test_failures(memory)
    test_reader(memory)
    return report()


if __name__ == "__main__":
    sys.exit(main())
