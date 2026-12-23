#!/usr/bin/env python3
"""
exmsvcrt_vistacode_hosttest.py -- hold ExMsvcrt's Windows Vista functions to
Windows Vista SP2's msvcrt.dll, answer for answer.

Windows Vista SP2's msvcrt.dll (7.0.6002), Windows 2000 SP4's (the user's own
files, never part of this repository) and the ExMsvcrt.dll the installer
ships run in one CPU emulator (pe_emulator.py). ExMsvcrt's imports from
msvcrt.dll are bound to Windows 2000's msvcrt, as the Windows 2000 loader
binds them, so what runs is the shipped module on the C runtime it runs on.
Both C runtimes are started by their own DllMain; their kernel32 calls are
served by this script (a code page 1252 machine, the "C" locale).

Each case calls Vista's function and ExMsvcrt's with the same arguments --
the same source strings and argument memory, destinations filled with the
same pattern -- after setting each runtime's errno to a sentinel, and
compares the return value, the errno afterwards, the number of invalid
parameter reports (OutputDebugStringA calls) and every byte of the
destination and the guard bytes around it:

  * strnlen, memcpy_s, strcpy_s, wcscpy_s, strcat_s, wcscat_s, strncpy_s,
    wcsncpy_s, wcsncat_s: NULL pointers, sizes 0..12, counts 0..14 and
    _TRUNCATE, sources of every length, destinations with and without a
    terminator;
  * _wsplitpath_s: paths built from drives, "\\\\?\\" prefixes, '/' and '\\',
    dots, long and empty names; every buffer NULL / too small / large enough;
  * _wmakepath_s: NULL, empty and filled parts with and without separators
    and dots; every size;
  * sprintf_s, vsprintf_s, swprintf_s, vswprintf_s, _snwprintf_s,
    _vsnwprintf_s: random formats (flags, widths and precisions with '*',
    the size letters h l ll w I I32 I64 L F N, every conversion and refused
    letters such as n a y, literal text, '%%', a '%' at the end) over random
    arguments (32- and 64-bit integers, doubles from zero to infinity, NaNs,
    denormals and the largest finite value, narrow and wide strings and
    characters, NULL, counted strings valid and refused); destination sizes
    from 1 to beyond the result; _snwprintf_s counts 0, below, at and above
    the size and _TRUNCATE.
  * _ftol2, _ftol2_sse, _ftol2_sse_excpt: doubles (zero, integers and the
    halves between them, values at the 32- and 64-bit limits and past them,
    NaNs, infinities, denormals, random bit patterns) under every rounding
    mode and precision of the x87 control word, some exceptions unmasked,
    with each runtime's SSE2 flag off and on: EDX:EAX, the status word (the
    value popped, the exception flags) and the control word afterwards.

Usage:  python3 test/host/exmsvcrt_vistacode_hosttest.py [CASES]
Environment:
    EXW_VISTA_MSVCRT  Windows Vista SP2's msvcrt.dll  (default /tmp/claude-0/vcrt/vista_msvcrt.dll)
    EXW_W2K_MSVCRT    Windows 2000 SP4's msvcrt.dll   (default /tmp/claude-0/w2kpristine/MSVCRT.DLL)
    EXW_EXMSVCRT      the ExMsvcrt.dll under test     (default build/ExMsvcrt.dll)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import EmulationError, PeEmulator  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

VISTA_MSVCRT = os.environ.get("EXW_VISTA_MSVCRT", "/tmp/claude-0/vcrt/vista_msvcrt.dll")
W2K_MSVCRT = os.environ.get("EXW_W2K_MSVCRT", "/tmp/claude-0/w2kpristine/MSVCRT.DLL")
EXMSVCRT = os.environ.get("EXW_EXMSVCRT", os.path.join(ROOT, "build", "ExMsvcrt.dll"))

ERRNO_SENTINEL = 0x7777
GUARD_BYTES = 8
GUARD_FILL = 0xAB
TRUNCATE = 0xFFFFFFFF

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 40:
            print("FAIL:", description)
    return condition


# --------------------------------------------------------------- the machine
class Machine:
    """One emulator holding both C runtimes and ExMsvcrt, started."""

    def __init__(self):
        self.em = em = PeEmulator()
        em.load(VISTA_MSVCRT)
        em.load(W2K_MSVCRT)
        em.load(EXMSVCRT)
        em.link(EXMSVCRT, "msvcrt.dll", W2K_MSVCRT)
        self.debug_reports = 0
        self.thread_slots = {}
        self.install_kernel32()
        for runtime in (VISTA_MSVCRT, W2K_MSVCRT):
            result = em.call(em.entry_point(runtime), em.modules[runtime.lower()][0], 1, 0)
            if result != 1:
                raise SystemExit("%s did not start (DllMain answered %d)" % (runtime, result))
        self.errno_function = {"vista": em.export(VISTA_MSVCRT, "_errno"),
                               "ex": em.export(W2K_MSVCRT, "_errno")}

    def install_kernel32(self):
        em = self.em
        machine = self

        def serve(name, count, dll="KERNEL32.DLL"):
            return em.handle(dll + "!" + name, count)

        @serve("RtlGetNtVersionNumbers", 3, "NTDLL.DLL")
        def _(em_, major, minor, build):
            for address, value in ((major, 6), (minor, 0), (build, 0xF0001772)):
                if address:
                    em_.write_u32(address, value)

        @serve("OutputDebugStringA", 1)
        def _(em_, text):
            machine.debug_reports += 1

        @serve("GetSystemTimeAsFileTime", 1)
        def _(em_, pointer):
            em_.uc.mem_write(pointer, b"\x11" * 8)

        for name, value in (("GetCurrentProcessId", 0x444), ("GetCurrentThreadId", 0x123), ("GetTickCount", 0x10000),
                            ("GetCurrentThread", 0xFFFFFFFE), ("GetCurrentProcess", 0xFFFFFFFF), ("GetOEMCP", 437),
                            ("GetUserDefaultLCID", 0x409), ("GetVersion", 0x17720006)):
            serve(name, 0)(lambda em_, value=value: value)

        @serve("QueryPerformanceCounter", 1)
        def _(em_, pointer):
            em_.uc.mem_write(pointer, b"\x22" * 8)
            return 1

        @serve("HeapCreate", 3)
        def _(em_, options, initial, maximum):
            return 0x00150000

        @serve("HeapSetInformation", 4)
        def _(em_, heap, information_class, information, length):
            return 1

        @serve("HeapReAlloc", 4)
        def _(em_, heap, flags, block, size):
            new = em_.allocate(size, zero=bool(flags & 8))
            if block:
                em_.uc.mem_write(new, em_.read(block, min(em_.heap_blocks.get(block, 0), size)))
            return new

        @serve("HeapSize", 3)
        def _(em_, heap, flags, block):
            return em_.heap_blocks.get(block, 0xFFFFFFFF)

        @serve("HeapValidate", 3)
        def _(em_, heap, flags, block):
            return 1

        def allocate_slot(em_, *unused):
            index = 5 + len(machine.thread_slots)
            machine.thread_slots[index] = 0
            return index

        def get_slot(em_, index):
            return machine.thread_slots.get(index, 0)

        def set_slot(em_, index, value):
            machine.thread_slots[index] = value
            return 1

        for prefix in ("Tls", "Fls"):
            serve(prefix + "Alloc", 0 if prefix == "Tls" else 1)(allocate_slot)
            serve(prefix + "GetValue", 1)(get_slot)
            serve(prefix + "SetValue", 2)(set_slot)
            serve(prefix + "Free", 1)(lambda em_, index: 1)

        for name in ("GetModuleHandleW", "GetModuleHandleA"):
            serve(name, 1)(lambda em_, module_name: 0)

        @serve("GetProcAddress", 2)
        def _(em_, module, name):
            return 0

        serve("EncodePointer", 1)(lambda em_, pointer: pointer ^ 0x5555)
        serve("DecodePointer", 1)(lambda em_, pointer: pointer ^ 0x5555)
        for name in ("InitializeCriticalSection", "EnterCriticalSection", "LeaveCriticalSection",
                     "DeleteCriticalSection"):
            serve(name, 1)(lambda em_, section: 0)
        serve("InitializeCriticalSectionAndSpinCount", 2)(lambda em_, section, spins: 1)
        serve("InitializeCriticalSectionEx", 3)(lambda em_, section, spins, flags: 1)

        def version_information(em_, pointer):
            em_.uc.mem_write(pointer + 4, struct.pack("<IIII", 6, 0, 6002, 2))
            return 1

        serve("GetVersionExA", 1)(version_information)
        serve("GetVersionExW", 1)(version_information)
        for name in ("GetStartupInfoA", "GetStartupInfoW"):
            serve(name, 1)(lambda em_, pointer: em_.uc.mem_write(pointer, struct.pack("<I", 68) + b"\0" * 64))
        serve("GetStdHandle", 1)(lambda em_, which: {0xFFFFFFF6: 0x10, 0xFFFFFFF5: 0x14,
                                                     0xFFFFFFF4: 0x18}.get(which, 0xFFFFFFFF))
        serve("GetFileType", 1)(lambda em_, handle: 2)
        serve("SetHandleCount", 1)(lambda em_, count: count)
        command_lines = {}

        def command_line(em_, wide):
            if wide not in command_lines:
                text = "test.exe\0"
                command_lines[wide] = em_.scratch(text.encode("utf-16-le") if wide else text.encode("ascii"))
            return command_lines[wide]

        serve("GetCommandLineA", 0)(lambda em_: command_line(em_, False))
        serve("GetCommandLineW", 0)(lambda em_: command_line(em_, True))
        serve("GetEnvironmentStringsW", 0)(lambda em_: em_.scratch("A=1\0\0".encode("utf-16-le")))
        serve("GetEnvironmentStringsA", 0)(lambda em_: em_.scratch(b"A=1\0\0"))
        serve("GetEnvironmentStrings", 0)(lambda em_: em_.scratch(b"A=1\0\0"))
        serve("FreeEnvironmentStringsW", 1)(lambda em_, block: 1)
        serve("FreeEnvironmentStringsA", 1)(lambda em_, block: 1)

        @serve("GetModuleFileNameA", 3)
        def _(em_, module, buffer, size):
            em_.uc.mem_write(buffer, b"C:\\test.exe\0")
            return 11

        @serve("GetModuleFileNameW", 3)
        def _(em_, module, buffer, size):
            em_.uc.mem_write(buffer, "C:\\test.exe\0".encode("utf-16-le"))
            return 11

        serve("IsValidCodePage", 1)(lambda em_, code_page: 1)

        @serve("GetCPInfo", 2)
        def _(em_, code_page, pointer):
            em_.uc.mem_write(pointer, struct.pack("<I", 1) + b"?\0" + b"\0" * 12)
            return 1

        serve("SetUnhandledExceptionFilter", 1)(lambda em_, filter_function: 0)

        @serve("InterlockedIncrement", 1)
        def _(em_, pointer):
            value = (em_.read_u32(pointer) + 1) & 0xFFFFFFFF
            em_.write_u32(pointer, value)
            return value

        @serve("InterlockedDecrement", 1)
        def _(em_, pointer):
            value = (em_.read_u32(pointer) - 1) & 0xFFFFFFFF
            em_.write_u32(pointer, value)
            return value

        @serve("InterlockedExchange", 2)
        def _(em_, pointer, value):
            old = em_.read_u32(pointer)
            em_.write_u32(pointer, value)
            return old

        @serve("InterlockedCompareExchange", 3)
        def _(em_, pointer, exchange, comparand):
            old = em_.read_u32(pointer)
            if old == comparand:
                em_.write_u32(pointer, exchange)
            return old

        serve("Sleep", 1)(lambda em_, milliseconds: 0)
        serve("GetLocaleInfoA", 4)(lambda em_, locale, kind, buffer, size: 0)
        serve("GetLocaleInfoW", 4)(lambda em_, locale, kind, buffer, size: 0)
        serve("IsProcessorFeaturePresent", 1)(lambda em_, feature: 1 if feature in (6, 10) else 0)

        def character_types(em_, info_type, source, count, types):
            length = count if count != 0xFFFFFFFF else 1
            em_.uc.mem_write(types, b"\0\0" * length)
            return 1

        serve("GetStringTypeW", 4)(character_types)
        serve("GetStringTypeA", 5)(lambda em_, locale, info_type, source, count, types:
                                   character_types(em_, info_type, source, count, types))
        serve("LCMapStringW", 6)(lambda em_, locale, flags, source, count, destination, size: 0)
        serve("LCMapStringA", 6)(lambda em_, locale, flags, source, count, destination, size: 0)
        serve("GetLastError", 0)(lambda em_: em_.last_error)

        @serve("WideCharToMultiByte", 8)
        def _(em_, code_page, flags, source, count, destination, size, default, used):
            text = em_.read_wide_string(source) + "\0" if count == 0xFFFFFFFF else \
                em_.read(source, 2 * count).decode("utf-16-le", "surrogatepass")
            data = bytearray()
            any_default = False
            for character in text:
                try:
                    data += character.encode("cp1252")
                except UnicodeEncodeError:
                    data += b"?"
                    any_default = True
            if used:
                em_.write_u32(used, 1 if any_default else 0)
            if size == 0:
                return len(data)
            if len(data) > size:
                em_.last_error = 122
                return 0
            em_.uc.mem_write(destination, bytes(data))
            return len(data)

        @serve("MultiByteToWideChar", 6)
        def _(em_, code_page, flags, source, count, destination, size):
            data = em_.read_c_string(source) + b"\0" if count == 0xFFFFFFFF else em_.read(source, count)
            text = data.decode("cp1252", errors="replace")
            if size == 0:
                return len(text)
            if len(text) > size:
                em_.last_error = 122
                return 0
            em_.uc.mem_write(destination, text.encode("utf-16-le"))
            return len(text)

    # ---------------------------------------------------------------- a call
    def errno(self, side):
        return self.em.read_u32(self.em.call(self.errno_function[side])) & 0xFFFFFFFF

    def set_errno(self, side, value):
        self.em.write_u32(self.em.call(self.errno_function[side]), value)

    def function(self, side, name):
        return self.em.export(VISTA_MSVCRT if side == "vista" else EXMSVCRT, name)

    def invoke(self, side, name, arguments):
        """(return value, errno afterwards, invalid-parameter reports)."""
        self.set_errno(side, ERRNO_SENTINEL)
        self.debug_reports = 0
        result = self.em.call(self.function(side, name), *arguments)
        return result, self.errno(side), self.debug_reports


# ------------------------------------------------------------- the buffers
def guarded(em, data_bytes, element_size):
    """Destination memory: GUARD_BYTES of fill, the data, fill again; returns
    (address of the data, total length to read back from address - guard)."""
    block = bytes([GUARD_FILL]) * GUARD_BYTES + data_bytes + bytes([GUARD_FILL]) * GUARD_BYTES
    base = em.scratch(block)
    return base + GUARD_BYTES, len(block)


def compare_call(machine, name, build_arguments, description, element_size=1):
    """Run both sides: build_arguments(em, side) -> (arguments, readback list
    of (address, length)). Compares answers and every byte read back."""
    outcomes = {}
    for side in ("vista", "ex"):
        arguments, readback = build_arguments(machine.em, side)
        try:
            answer = machine.invoke(side, name, arguments)
        except EmulationError as error:
            # An access through a bad pointer the case passed: both must fault,
            # each at its own code's address, after writing the same bytes.
            answer = ("access fault",) if "CPU fault" in str(error) else ("emulation error", str(error))
        memory = [machine.em.read(address, length) for address, length in readback]
        outcomes[side] = (answer, memory)
    same = outcomes["vista"] == outcomes["ex"]
    if not same:
        def shown(outcome):
            answer, memory = outcome
            return "%r %s" % (answer, [block[:160] for block in memory])
        check(False, "%s %s\n      Vista:    %s\n      ExMsvcrt: %s" % (name, description[:300], shown(outcomes["vista"]),
                                                                     shown(outcomes["ex"])))
    else:
        check(True, "")
    return same


# ---------------------------------------------------- string and memory cases
SOURCE_ALPHABET = "abcXYZ019 .\\/:\u00e9"
WIDE_EXTRA = "\u0410\u3042\u20ac"


def random_text(rng, wide, maximum=14):
    alphabet = SOURCE_ALPHABET + (WIDE_EXTRA if wide else "")
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, maximum)))


def encode(text, wide):
    return text.encode("utf-16-le") + b"\0\0" if wide else text.encode("cp1252") + b"\0"


def string_cases(machine, rng, count):
    em = machine.em
    for _ in range(count):
        wide = rng.random() < 0.5
        element = 2 if wide else 1
        kind = rng.choice(["copy", "cat", "ncopy", "ncat", "strnlen", "memcpy"])
        if kind == "strnlen":
            text = random_text(rng, False, 20)
            source = em.scratch(text.encode("cp1252") + b"\0")
            maximum = rng.choice([0, 1, 3, len(text), len(text) + 1, 100, 0xFFFFFFFF])
            compare_call(machine, "strnlen", lambda em_, side: ((source, maximum), []),
                         "(%r, %d)" % (text, maximum))
            continue
        if kind == "memcpy":
            size = rng.randint(0, 12)
            count_bytes = rng.choice([0, 1, size, size + 1, rng.randint(0, 16)])
            source_data = bytes(rng.randrange(256) for _ in range(16))
            source = 0 if rng.random() < 0.1 else em.scratch(source_data)
            null_destination = rng.random() < 0.1

            def build(em_, side):
                address, length = guarded(em_, bytes([0x5C]) * size, 1)
                destination = 0 if null_destination else address
                return (destination, size, source, count_bytes), [(address - GUARD_BYTES, length)]

            compare_call(machine, "memcpy_s", build, "(dst %s, size %d, src %s, count %d)" % (
                "NULL" if null_destination else "ok", size, "NULL" if not source else "ok", count_bytes))
            continue

        name = {"copy": "wcscpy_s" if wide else "strcpy_s", "cat": "wcscat_s" if wide else "strcat_s",
                "ncopy": "wcsncpy_s" if wide else "strncpy_s", "ncat": "wcsncat_s"}[kind]
        if kind == "ncat":
            wide = True
            element = 2
        size = rng.choice([0, 1, 2, 3, 5, 8, 12, rng.randint(0, 20)])
        text = random_text(rng, wide)
        null_source = rng.random() < 0.08
        null_destination = rng.random() < 0.08
        source = 0 if null_source else em.scratch(encode(text, wide))
        existing = random_text(rng, wide, max(size, 1))
        initial = bytearray(encode(existing, wide))
        initial = initial[:size * element]
        if rng.random() < 0.15 and size > 0:
            initial = bytearray(encode("q" * size, wide)[:size * element])   # no terminator inside
        initial += bytes([0x5C]) * (size * element - len(initial))
        count_value = rng.choice([0, 1, 2, 4, len(text), len(text) + 1, size, rng.randint(0, 14), TRUNCATE])

        def build(em_, side, initial=bytes(initial), wide=wide, size=size):
            address, length = guarded(em_, initial, element)
            destination = 0 if null_destination else address
            arguments = (destination, size, source) + ((count_value,) if kind in ("ncopy", "ncat") else ())
            return arguments, [(address - GUARD_BYTES, length)]

        compare_call(machine, name, build, "(size %d, src %r%s, dst %r%s)" % (
            size, None if null_source else text, "" if kind not in ("ncopy", "ncat") else ", count %d" % count_value,
            None if null_destination else bytes(initial), ""))


# --------------------------------------------------------------- path cases
PATH_PIECES = ["C:", "x:", "\\\\?\\", "\\", "/", "dir", "a.b", ".", "..", "name", "file.txt", "ext",
               "very_long_component_name", "", "e.", ".hidden", "\u00e9t\u00e9", ":", "Z"]


def path_cases(machine, rng, count):
    em = machine.em
    for _ in range(count):
        path_text = "".join(rng.choice(PATH_PIECES) for _ in range(rng.randint(0, 6)))
        null_path = rng.random() < 0.05
        path = 0 if null_path else em.scratch(encode(path_text, True))
        parts = []
        for _ in range(4):
            choice = rng.random()
            if choice < 0.15:
                parts.append((None, 0))                     # NULL, 0: part not wanted
            elif choice < 0.2:
                parts.append((None, rng.randint(1, 5)))     # mismatch: NULL with a size
            elif choice < 0.25:
                parts.append(("buffer", 0))                 # mismatch: buffer with size 0
            else:
                parts.append(("buffer", rng.choice([1, 2, 3, 4, 6, 10, 32, 260])))

        def build(em_, side):
            arguments = [path]
            readback = []
            for kind, size in parts:
                if kind is None:
                    arguments += [0, size]
                else:
                    room = max(size, 1)
                    address, length = guarded(em_, b"\x5C\x00" * room, 2)
                    arguments += [address, size]
                    readback.append((address - GUARD_BYTES, length))
            return tuple(arguments), readback

        compare_call(machine, "_wsplitpath_s", build, "(%r, %r)" % (None if null_path else path_text, parts))

    make_pieces = [None, "", "C", "c:", "dir", "dir\\", "dir/", "a\\b", "\\", "name", "file", ".txt", "txt",
                   "\u00e9", "very_long_component_name_with_more", "."]
    for _ in range(count):
        values = [rng.choice(make_pieces) for _ in range(4)]
        size = rng.choice([0, 1, 2, 3, 4, 6, 8, 12, 20, 40, 260])
        null_result = rng.random() < 0.05
        pointers = [0 if value is None else em.scratch(encode(value, True)) for value in values]

        def build(em_, side):
            address, length = guarded(em_, b"\x5C\x00" * max(size, 1), 2)
            return (0 if null_result else address, size) + tuple(pointers), [(address - GUARD_BYTES, length)]

        compare_call(machine, "_wmakepath_s", build, "(size %d, %r)" % (size, values))


# -------------------------------------------------------------- printf cases
SPECIAL_DOUBLES = [0.0, -0.0, 1.0, -1.0, 0.5, 0.1, 1.5, 2.5, 9.5, 99.5, 0.05, 1e-5, 1e-4, 123456.789, 9.999999e9,
                   1e15, 1e16, 1e17, 1e21, 1e100, 1e300, 1e-300, 5e-324, 2.2250738585072014e-308,
                   1.7976931348623157e308, 3.14159265358979, 2.718281828, 0.999999, 9.9999995, 1234.5,
                   float("inf"), float("-inf")]
NAN_BITS = [0x7FF8000000000000, 0xFFF8000000000000, 0x7FF0000000000001, 0x7FF4000000000000, 0xFFFFFFFFFFFFFFFF]


def random_double_bits(rng):
    choice = rng.random()
    if choice < 0.5:
        return struct.unpack("<Q", struct.pack("<d", rng.choice(SPECIAL_DOUBLES)))[0]
    if choice < 0.6:
        return rng.choice(NAN_BITS)
    if choice < 0.8:
        value = rng.uniform(-1e6, 1e6) * 10 ** rng.randint(-20, 20)
        return struct.unpack("<Q", struct.pack("<d", value))[0]
    return rng.getrandbits(64)


CONVERSIONS = list("CEGSXZcdefgiopsux") + ["n", "a", "A", "y", "F", "%"]
SIZES = ["", "", "", "", "h", "l", "ll", "w", "I", "I32", "I64", "L", "F", "N", "hh", "lh"]
LITERALS = ["", "", "abc", " ", "-", "%%", "\u00e9", "x y", "\u3042", "I", "Ix"]


def random_format(rng, wide):
    """A format and, for each conversion, what it reads."""
    parts = []
    for _ in range(rng.randint(1, 4)):
        literal = rng.choice(LITERALS)
        if not wide:
            literal = literal.encode("cp1252", "replace").decode("cp1252")
        parts.append(literal)
        directive = "%"
        if rng.random() < 0.4:
            directive += "".join(rng.choice("-+ #0") for _ in range(rng.randint(1, 3)))
        if rng.random() < 0.4:
            directive += rng.choice(["*", str(rng.randint(0, 25)), "30"])
        if rng.random() < 0.4:
            directive += "." + rng.choice(["", "*", str(rng.randint(0, 20)), "170", "600"])
        directive += rng.choice(SIZES)
        directive += rng.choice(CONVERSIONS)
        parts.append(directive)
    if rng.random() < 0.05:
        parts.append(rng.choice(["%", "%-", "%5", "%.", "%h"]))
    return "".join(parts)


def random_arguments(rng, em, wide_strings_area):
    """32-bit words for up to eight conversions: integers, 64-bit integers,
    doubles, strings (narrow, wide, NULL), counted strings."""
    words = []
    for _ in range(12):
        kind = rng.random()
        if kind < 0.25:
            words.append(rng.choice([0, 1, 7, 42, 255, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
                                     0x41, 0xE9, 0x3042, 0x20AC, rng.getrandbits(32)]))
        elif kind < 0.5:
            bits = random_double_bits(rng)
            words += [bits & 0xFFFFFFFF, bits >> 32]
        elif kind < 0.75:
            words.append(rng.choice(wide_strings_area))
        else:
            words.append(rng.choice([0, 1, 2, 3]) if rng.random() < 0.3 else rng.getrandbits(32) & 0xFF)
    return words


def build_string_area(em):
    """Strings and counted strings both sides read (same addresses)."""
    pointers = [0]
    texts = ["", "a", "hello", "\u00e9t\u00e9", "abc def ghi jkl", "12345678901234567890", "x" * 40]
    for text in texts:
        pointers.append(em.scratch(text.encode("cp1252") + b"\0"))
        pointers.append(em.scratch(text.encode("utf-16-le") + b"\0\0"))
    pointers.append(em.scratch("\u3042\u0410\u20ac".encode("utf-16-le") + b"\0\0"))
    for length, maximum, payload, odd_address in ((5, 10, b"hello wide", False), (10, 5, b"0123456789", False),
                                                   (4, 4, "ab".encode("utf-16-le"), False),
                                                   (3, 8, "abcd".encode("utf-16-le"), False),
                                                   (4, 8, "abcd".encode("utf-16-le"), True), (0, 0, b"", False)):
        data_address = em.scratch(b"\0" + payload + b"\0\0") + (1 if odd_address else 0)
        if not odd_address:
            data_address = em.scratch(payload + b"\0\0")
        pointers.append(em.scratch(struct.pack("<HHI", length, maximum, data_address)))
    pointers.append(em.scratch(struct.pack("<HHI", 4, 8, 0)))        # counted string with no buffer
    return pointers


def printf_cases(machine, rng, count):
    em = machine.em
    string_area = build_string_area(em)
    for _ in range(count):
        wide = rng.random() < 0.5
        format_text = random_format(rng, wide)
        format_address = em.scratch(encode(format_text, wide))
        words = random_arguments(rng, em, string_area)
        argument_block = em.scratch(b"".join(struct.pack("<I", w) for w in words) + b"\0" * 64)
        element = 2 if wide else 1
        size = rng.choice([1, 2, 3, 5, 8, 16, 40, 100, 300, 1200])
        kind = rng.choice(["s", "v"] + (["sn", "vsn"] if wide else []))
        count_value = None
        if kind in ("sn", "vsn"):
            count_value = rng.choice([0, 1, size - 1, size, size + 3, rng.randint(0, size + 5), TRUNCATE])
        null_destination = rng.random() < 0.03
        null_format = rng.random() < 0.02
        zero_size = rng.random() < 0.02

        if kind == "s":
            name = "swprintf_s" if wide else "sprintf_s"
        elif kind == "v":
            name = "vswprintf_s" if wide else "vsprintf_s"
        elif kind == "sn":
            name = "_snwprintf_s"
        else:
            name = "_vsnwprintf_s"

        def build(em_, side):
            address, length = guarded(em_, bytes([0x5C]) * (size * element), element)
            destination = 0 if null_destination else address
            used_size = 0 if zero_size else size
            fmt = 0 if null_format else format_address
            prefix = (destination, used_size) + ((count_value,) if count_value is not None else ()) + (fmt,)
            if kind in ("v", "vsn"):
                arguments = prefix + (argument_block,)
            else:
                arguments = prefix + tuple(words)
            return arguments, [(address - GUARD_BYTES, length)]

        compare_call(machine, name, build, "(%r, size %d%s%s)" % (
            format_text, size, "" if count_value is None else ", count 0x%x" % count_value,
            " NULL dst" if null_destination else "" + (" NULL fmt" if null_format else "") +
            (" size 0" if zero_size else "")))


# ------------------------------------------------------- float to integer
# A routine that loads the double into st(0) under the given x87 control
# word, calls the conversion and stores EDX:EAX, the status word (its TOP
# field shows the value was popped) and the control word afterwards:
#     fninit; fldcw [esp+0Ch]; mov eax,[esp+4]; fld qword [eax];
#     mov eax,[esp+8]; call eax; mov ecx,[esp+10h]; mov [ecx],eax;
#     mov [ecx+4],edx; fnstsw ax; mov [ecx+8],ax; fnstcw [ecx+0Ah]; ret
FTOL_CALLING_ROUTINE = bytes.fromhex("dbe3" "d96c240c" "8b442404" "dd00" "8b442408" "ffd0" "8b4c2410"
                                     "8901" "895104" "dfe0" "66894108" "d9790a" "c3")

# Rounding modes (bits 10-11) x precisions (bits 8-9), every exception
# masked; and two with an exception unmasked (_ftol2_sse_excpt's choice).
FTOL_CONTROL_WORDS = [(rounding << 10) | (precision << 8) | 0x7F
                      for rounding in range(4) for precision in (0, 2, 3)] + [0x027E, 0x025F]

FTOL_SPECIAL_DOUBLES = [0.0, -0.0, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5, 0.49999999999999994, -0.9999999999999999,
                        2147483647.0, 2147483647.5, 2147483648.0, -2147483648.0, -2147483648.5, -2147483649.0,
                        4294967295.0, 4294967296.5, 9.2233720368547758e18, -9.2233720368547758e18,
                        9.223372036854775e18, 1.8446744073709552e19, 1e300, -1e300, 5e-324, -5e-324,
                        float("inf"), float("-inf"), float("nan"), 123456.789, -98765.4321]

FTOL_FUNCTIONS = ("_ftol2", "_ftol2_sse", "_ftol2_sse_excpt")


def sse2_flag_address(machine, side):
    """The address of the runtime's SSE2 flag: _ftol2_sse starts by comparing
    it with 0 (CMP DWORD PTR [address], 0: 83 3D address 00)."""
    entry = machine.function(side, "_ftol2_sse")
    code = machine.em.read(entry, 7)
    if code[:2] != b"\x83\x3d" or code[6] != 0:
        raise SystemExit("_ftol2_sse of the %s side does not start with CMP [flag], 0" % side)
    return struct.unpack("<I", code[2:6])[0]


def ftol2_cases(machine, rng, count):
    em = machine.em
    routine = em.scratch(FTOL_CALLING_ROUTINE)
    flags = {side: sse2_flag_address(machine, side) for side in ("vista", "ex")}
    for index in range(count):
        if index < len(FTOL_SPECIAL_DOUBLES):
            value_bits = struct.unpack("<Q", struct.pack("<d", FTOL_SPECIAL_DOUBLES[index]))[0]
        elif rng.random() < 0.5:
            value_bits = struct.unpack("<Q", struct.pack("<d", rng.choice((1, -1)) * rng.uniform(0, 2.0 ** rng.randint(0, 66))))[0]
        else:
            value_bits = random_double_bits(rng)
        control_word = rng.choice(FTOL_CONTROL_WORDS)
        sse2 = rng.randint(0, 1)
        name = rng.choice(FTOL_FUNCTIONS)
        outcomes = {}
        for side in ("vista", "ex"):
            em.write_u32(flags[side], sse2)
            value = em.scratch(struct.pack("<Q", value_bits))
            result = em.scratch(16, fill=b"\xEE")
            try:
                em.call(routine, value, machine.function(side, name), control_word, result)
                outcomes[side] = em.read(result, 12)
            except EmulationError as error:
                outcomes[side] = ("fault",) if "CPU fault" in str(error) else ("emulation error", str(error))
        check(outcomes["vista"] == outcomes["ex"],
              "%s(%016x) control word %04x, SSE2 %d\n      Vista:    %r\n      ExMsvcrt: %r" % (
                  name, value_bits, control_word, sse2, outcomes["vista"], outcomes["ex"]))


def main():
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    for path in (VISTA_MSVCRT, W2K_MSVCRT, EXMSVCRT):
        if not os.path.exists(path):
            raise SystemExit("missing %s (see the environment variables in the header)" % path)
    rng = random.Random(20261223)
    # A fresh machine now and then: the emulated heap never reuses memory.
    done = 0
    while done < cases:
        machine = Machine()
        batch = min(500, cases - done)
        string_cases(machine, rng, batch)
        path_cases(machine, rng, batch // 2)
        printf_cases(machine, rng, batch)
        ftol2_cases(machine, rng, batch // 2)
        done += batch
        print("... %d cases per family, %d checks, %d failures" % (done, checks, failures))
    print("%d checks, %d failures" % (checks, failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
