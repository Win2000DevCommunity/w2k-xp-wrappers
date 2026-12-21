#!/usr/bin/env python3
"""
exmsvcrt_xpcode_hosttest.py -- hold ExMsvcrt's scanf, console and NLS-wrapper
functions to Windows XP's msvcrt.dll, answer for answer.

Windows XP SP3's msvcrt.dll and Windows 2000 SP4's (the user's own files,
never part of this repository) and the ExMsvcrt.dll the installer ships run
in one CPU emulator (pe_emulator.py). ExMsvcrt's imports from msvcrt.dll are
bound to Windows 2000's msvcrt, as the Windows 2000 loader binds them, so what
runs is the shipped module on the C runtime it runs on. The kernel32 calls of
all three are served by this script: a console (a queue of key events and
lines to read, a record of what is written and of the console modes set), the
NLS calls (recorded, answered by a fixed rule), the code-page conversions
(Windows-1252) and the module lookups. Each case runs on a fresh emulator for
Windows XP and another for ExMsvcrt, so neither side's remembered state
(the console handles, the pushed-back character, the "wide calls work" flags)
leaks into the other.

Compared:
  * _snscanf / _snwscanf: random formats (every conversion, '*', widths, the
    h l L ll I64 I32 w modifiers, scansets with ranges, ']' first and '^',
    literals, white space) over random input (digits, signs, 0x prefixes,
    floating-point text with exponents, letters, white space of every kind,
    NULs inside the allowed length, bytes above 0x7F, and for the wide one
    characters above 0xFF); a length shorter than, equal to and longer than
    the text. The return value and every byte of eight receiving buffers.
  * _cwscanf: the same formats over typed keys: the return value, the
    buffers and the echo.
  * _putwch / _cputws / _getwch / _getwche / _ungetwch / _cgetws: scripted
    sequences -- extended keys (function, cursor and keypad keys with
    Shift/Ctrl/Alt), key releases and other events, push-back, line reading
    with CR/LF -- and the Windows 9x paths (the wide console calls failing
    with ERROR_CALL_NOT_IMPLEMENTED): every answer, the text written and the
    console modes.
  * _cwprintf: formats of every conversion: the text written and the answer;
    a console that cannot be written.
  * __crtCompareStringW / __crtLCMapStringW / __crtGetStringTypeW: the
    counts cut at a NUL, the empty-string answers, the arguments the wide
    NLS calls receive, and the Windows 9x paths (code page by
    LOCALE_IDEFAULTANSICODEPAGE, the narrow calls' arguments).

Usage:  python3 test/host/exmsvcrt_xpcode_hosttest.py [CASES]
Environment:
    EXW_XP_MSVCRT    Windows XP SP3's msvcrt.dll  (default /tmp/claude-0/xp-system32/MSVCRT.DLL)
    EXW_W2K_MSVCRT   Windows 2000 SP4's msvcrt.dll (default /tmp/claude-0/w2kpristine/MSVCRT.DLL)
    EXW_EXMSVCRT     the ExMsvcrt.dll under test   (default build/ExMsvcrt.dll)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import EmulationError, EmulationStopped, PeEmulator  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

XP_MSVCRT = os.environ.get("EXW_XP_MSVCRT", "/tmp/claude-0/xp-system32/MSVCRT.DLL")
W2K_MSVCRT = os.environ.get("EXW_W2K_MSVCRT", "/tmp/claude-0/w2kpristine/MSVCRT.DLL")
EXMSVCRT = os.environ.get("EXW_EXMSVCRT", os.path.join(ROOT, "build", "ExMsvcrt.dll"))

# Addresses in the two C runtimes that are not exported (from Windows XP's
# symbols, and found in Windows 2000's by the code that fills the table):
# _cfltcvt_init fills the floating-point conversion table the scanf engines
# call _fassign through; the C runtime's start-up runs it.
XP_CFLTCVT_INIT = 0x77C4BA58
W2K_CFLTCVT_INIT = 0x78001E53

ARGUMENT_BUFFERS = 8
ARGUMENT_BUFFER_BYTES = 64
FAKE_CONSOLE_INPUT = 0x00000777
FAKE_CONSOLE_OUTPUT = 0x00000779
ERROR_CALL_NOT_IMPLEMENTED = 120

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 40:
            print("FAIL:", description)
    return condition


# ---------------------------------------------------------------- the console
class Console:
    """Key events and lines to read; what is written; the modes set."""

    def __init__(self, keys=(), lines=(), wide_calls_work=True, output_works=True, input_opens=True):
        self.keys = list(keys)          # (event_type, key_down, scan, char, control_state)
        self.lines = list(lines)        # text returned by ReadConsoleW / ReadConsoleA
        self.wide_calls_work = wide_calls_work
        self.output_works = output_works
        self.input_opens = input_opens
        self.written = []               # ("W", text) / ("A", bytes)
        self.modes = []


def code_page_1252_encode(text):
    return text.encode("cp1252", errors="replace")


def character_type(character, info_type):
    """A character's CT_CTYPE1 classification (C1_UPPER 1, LOWER 2, DIGIT 4,
    SPACE 8, PUNCT 10h, CNTRL 20h, BLANK 40h, XDIGIT 80h, ALPHA 100h), close
    enough to Windows' for the C runtimes' iswctype; other info types get a
    fixed rule (both sides are served alike)."""
    if info_type != 1:
        return (ord(character) * 7 + info_type) & 0xFFFF
    value = 0
    if character.isupper(): value |= 0x1
    if character.islower(): value |= 0x2
    if character in "0123456789": value |= 0x4
    if character.isspace(): value |= 0x8
    if character in " \t\u3000\u00a0": value |= 0x40
    if character.isalpha(): value |= 0x100
    if character in "0123456789abcdefABCDEF": value |= 0x80
    if ord(character) < 0x20 or ord(character) == 0x7F: value |= 0x20
    if not value and character.isprintable(): value |= 0x10
    return value


def install_kernel32(em, console, nls_log, nls_wide_works=True):
    """Serve the kernel32 calls of Windows XP's msvcrt, Windows 2000's and ExMsvcrt."""

    @em.handle("KERNEL32.DLL!CreateFileA", 7)
    def create_file_a(em_, name, access, share, security, disposition, flags, template):
        text = em_.read_c_string(name).decode("latin-1")
        if text == "CONIN$":
            return FAKE_CONSOLE_INPUT if console.input_opens else 0xFFFFFFFF
        if text == "CONOUT$":
            return FAKE_CONSOLE_OUTPUT
        return 0xFFFFFFFF

    @em.handle("KERNEL32.DLL!CloseHandle", 1)
    def close_handle(em_, handle):
        return 1

    @em.handle("KERNEL32.DLL!GetConsoleMode", 2)
    def get_console_mode(em_, handle, mode_pointer):
        em_.write_u32(mode_pointer, 0x1F7)
        return 1

    @em.handle("KERNEL32.DLL!SetConsoleMode", 2)
    def set_console_mode(em_, handle, mode):
        console.modes.append(mode)
        return 1

    @em.handle("KERNEL32.DLL!GetConsoleCP", 0)
    def get_console_cp(em_):
        return 1252

    @em.handle("KERNEL32.DLL!GetConsoleOutputCP", 0)
    def get_console_output_cp(em_):
        return 1252

    def write_input_record(em_, record_pointer, event, wide):
        event_type, key_down, scan, character, control = event
        if not wide:
            character = code_page_1252_encode(chr(character))[0] if character < 0x100 or chr(character).encode("cp1252", "ignore") else 0x3F
        em_.uc.mem_write(record_pointer, struct.pack("<HHIHHHHI", event_type, 0, key_down, 1, 0, scan,
                                                     character & 0xFFFF, control))

    @em.handle("KERNEL32.DLL!ReadConsoleInputW", 4)
    def read_console_input_w(em_, handle, record_pointer, length, read_pointer):
        if not console.wide_calls_work:
            em_.last_error = ERROR_CALL_NOT_IMPLEMENTED
            return 0
        if not console.keys:
            em_.stop_run()              # a real console would wait for a key
            return 0
        write_input_record(em_, record_pointer, console.keys.pop(0), True)
        em_.write_u32(read_pointer, 1)
        return 1

    @em.handle("KERNEL32.DLL!ReadConsoleInputA", 4)
    def read_console_input_a(em_, handle, record_pointer, length, read_pointer):
        if not console.keys:
            em_.stop_run()
            return 0
        write_input_record(em_, record_pointer, console.keys.pop(0), False)
        em_.write_u32(read_pointer, 1)
        return 1

    @em.handle("KERNEL32.DLL!ReadConsoleW", 5)
    def read_console_w(em_, handle, buffer, count, read_pointer, reserved):
        if not console.wide_calls_work:
            em_.last_error = ERROR_CALL_NOT_IMPLEMENTED
            return 0
        if not console.lines:
            em_.last_error = 6
            return 0
        text = console.lines.pop(0)[:count]
        em_.uc.mem_write(buffer, text.encode("utf-16-le"))
        em_.write_u32(read_pointer, len(text))
        return 1

    @em.handle("KERNEL32.DLL!ReadConsoleA", 5)
    def read_console_a(em_, handle, buffer, count, read_pointer, reserved):
        if not console.lines:
            em_.last_error = 6
            return 0
        data = code_page_1252_encode(console.lines.pop(0))[:count]
        em_.uc.mem_write(buffer, data)
        em_.write_u32(read_pointer, len(data))
        return 1

    @em.handle("KERNEL32.DLL!WriteConsoleW", 5)
    def write_console_w(em_, handle, buffer, count, written_pointer, reserved):
        if not console.wide_calls_work:
            em_.last_error = ERROR_CALL_NOT_IMPLEMENTED
            return 0
        if not console.output_works:
            em_.last_error = 6
            return 0
        console.written.append(("W", em_.read(buffer, 2 * count).decode("utf-16-le", "surrogatepass")))
        em_.write_u32(written_pointer, count)
        return 1

    @em.handle("KERNEL32.DLL!WriteConsoleA", 5)
    def write_console_a(em_, handle, buffer, count, written_pointer, reserved):
        console.written.append(("A", em_.read(buffer, count)))
        em_.write_u32(written_pointer, count)
        return 1

    @em.handle("KERNEL32.DLL!WriteFile", 5)
    def write_file(em_, handle, buffer, count, written_pointer, overlapped):
        console.written.append(("A", em_.read(buffer, count)))
        if written_pointer:
            em_.write_u32(written_pointer, count)
        return 1

    @em.handle("KERNEL32.DLL!IsDBCSLeadByteEx", 2)
    def is_dbcs_lead_byte_ex(em_, code_page, byte):
        return 0

    @em.handle("KERNEL32.DLL!WideCharToMultiByte", 8)
    def wide_char_to_multi_byte(em_, code_page, flags, source, count, destination, size, default, used):
        text = em_.read_wide_string(source) + "\0" if count == 0xFFFFFFFF else \
            em_.read(source, 2 * count).decode("utf-16-le", "surrogatepass")
        data = text.encode("cp1252", errors="replace")
        nls_log.append(("WideCharToMultiByte", code_page, flags, text, size))
        if size == 0:
            return len(data)
        if len(data) > size:
            em_.last_error = 122
            return 0
        em_.uc.mem_write(destination, data)
        return len(data)

    @em.handle("KERNEL32.DLL!MultiByteToWideChar", 6)
    def multi_byte_to_wide_char(em_, code_page, flags, source, count, destination, size):
        data = em_.read_c_string(source) + b"\0" if count == 0xFFFFFFFF else em_.read(source, count)
        text = data.decode("cp1252", errors="replace")
        nls_log.append(("MultiByteToWideChar", code_page, flags, data, size))
        if size == 0:
            return len(text)
        if len(text) > size:
            em_.last_error = 122
            return 0
        em_.uc.mem_write(destination, text.encode("utf-16-le"))
        return len(text)

    @em.handle("KERNEL32.DLL!GetLocaleInfoA", 4)
    def get_locale_info_a(em_, locale, lc_type, buffer, size):
        nls_log.append(("GetLocaleInfoA", locale, lc_type, size))
        if lc_type == 0x1004:
            value = {0x419: b"1251\0", 0x411: b"932\0"}.get(locale & 0xFFFF, b"1252\0")
            if size >= len(value):
                em_.uc.mem_write(buffer, value)
                return len(value)
        return 0

    def wide_nls(name, result_rule, pointer_positions):
        """A wide NLS call: logged by value (the buffers' addresses differ
        between the two sides, so pointers are logged as present or NULL)."""
        def serve(em_, *arguments):
            if not nls_wide_works:
                em_.last_error = ERROR_CALL_NOT_IMPLEMENTED
                return 0
            nls_log.append((name,) + tuple(("pointer" if value else "NULL") if index in pointer_positions else value
                                           for index, value in enumerate(arguments)))
            return result_rule(em_, *arguments)
        return serve

    def compare_rule(em_, locale, flags, s1, c1, s2, c2):
        t1 = em_.read_wide_string(s1) if c1 == 0xFFFFFFFF else em_.read(s1, 2 * c1).decode("utf-16-le", "replace")
        t2 = em_.read_wide_string(s2) if c2 == 0xFFFFFFFF else em_.read(s2, 2 * c2).decode("utf-16-le", "replace")
        nls_log.append(("CompareStringW-text", t1, t2))
        return 1 if t1 < t2 else (2 if t1 == t2 else 3)

    def lcmap_rule(em_, locale, flags, source, count, destination, size):
        text = em_.read_wide_string(source) + "\0" if count == 0xFFFFFFFF else \
            em_.read(source, 2 * count).decode("utf-16-le", "replace")
        out = text.upper()
        nls_log.append(("LCMapStringW-text", text))
        if size == 0:
            return len(out)
        if size < len(out):
            em_.last_error = 122
            return 0
        em_.uc.mem_write(destination, out.encode("utf-16-le"))
        return len(out)

    def string_type_rule(em_, info_type, source, count, types):
        text = em_.read_wide_string(source) if count == 0xFFFFFFFF else \
            em_.read(source, 2 * count).decode("utf-16-le", "replace")
        nls_log.append(("GetStringTypeW-text", text))
        em_.uc.mem_write(types, b"".join(struct.pack("<H", character_type(ch, info_type)) for ch in text))
        return 1

    em.handle("KERNEL32.DLL!CompareStringW", 6)(wide_nls("CompareStringW", compare_rule, (2, 4)))
    em.handle("KERNEL32.DLL!LCMapStringW", 6)(wide_nls("LCMapStringW", lcmap_rule, (2, 4)))
    em.handle("KERNEL32.DLL!GetStringTypeW", 4)(wide_nls("GetStringTypeW", string_type_rule, (1, 3)))

    @em.handle("KERNEL32.DLL!CompareStringA", 6)
    def compare_string_a(em_, locale, flags, s1, c1, s2, c2):
        t1, t2 = em_.read(s1, c1), em_.read(s2, c2)
        nls_log.append(("CompareStringA", locale, flags, t1, c1, t2, c2))
        return 1 if t1 < t2 else (2 if t1 == t2 else 3)

    @em.handle("KERNEL32.DLL!LCMapStringA", 6)
    def lc_map_string_a(em_, locale, flags, source, count, destination, size):
        data = em_.read(source, count)
        out = data.upper()
        nls_log.append(("LCMapStringA", locale, flags, data, size))
        if size == 0:
            return len(out)
        em_.uc.mem_write(destination, out[:size])
        return min(len(out), size)

    @em.handle("KERNEL32.DLL!GetStringTypeA", 5)
    def get_string_type_a(em_, locale, info_type, source, count, types):
        data = em_.read(source, count)
        nls_log.append(("GetStringTypeA", locale, info_type, data))
        em_.uc.mem_write(types, b"".join(struct.pack("<H", (b * 5 + info_type) & 0xFFFF) for b in data))
        return 1

    thread_local_slots = {}

    @em.handle("KERNEL32.DLL!TlsAlloc", 0)
    def tls_alloc(em_):
        index = 10 + len(thread_local_slots)
        thread_local_slots[index] = 0
        return index

    @em.handle("KERNEL32.DLL!TlsGetValue", 1)
    def tls_get_value(em_, index):
        em_.last_error = 0
        return thread_local_slots.get(index, 0)

    @em.handle("KERNEL32.DLL!TlsSetValue", 2)
    def tls_set_value(em_, index, value):
        thread_local_slots[index] = value
        return 1

    @em.handle("KERNEL32.DLL!GetCurrentThreadId", 0)
    def get_current_thread_id(em_):
        return 0x123

    @em.handle("KERNEL32.DLL!GetCurrentThread", 0)
    def get_current_thread(em_):
        return 0xFFFFFFFE

    w2k_base = em.modules[W2K_MSVCRT.lower()][0]

    @em.handle("KERNEL32.DLL!GetModuleHandleA", 1)
    def get_module_handle_a(em_, name):
        text = em_.read_c_string(name).decode("latin-1").lower() if name else ""
        return w2k_base if text == "msvcrt.dll" else 0

    @em.handle("KERNEL32.DLL!LoadLibraryA", 1)
    def load_library_a(em_, name):
        return get_module_handle_a(em_, name)

    @em.handle("KERNEL32.DLL!GetProcAddress", 2)
    def get_proc_address(em_, module, name):
        if module != w2k_base or name < 0x10000:
            return 0
        try:
            return em_.export(W2K_MSVCRT, em_.read_c_string(name).decode("latin-1"))
        except EmulationError:
            return 0


def new_emulator(console, nls_log, nls_wide_works=True):
    """A fresh emulator with the three images, the float tables filled and the
    C runtimes' heaps and locks served by the emulator."""
    em = PeEmulator()
    em.load(XP_MSVCRT)
    em.load(W2K_MSVCRT)
    em.load(EXMSVCRT)
    em.link(EXMSVCRT, "msvcrt.dll", W2K_MSVCRT)
    install_kernel32(em, console, nls_log, nls_wide_works)
    for runtime in (XP_MSVCRT, W2K_MSVCRT):
        for name, count in (("malloc", 1), ("free", 1), ("calloc", 2), ("_lock", 1), ("_unlock", 1)):
            address = em.export(runtime, name)
            if name == "malloc":
                em.intercept(address, 1, stdcall=False)(lambda em_, size: em_.allocate(size, zero=False))
            elif name == "calloc":
                em.intercept(address, 2, stdcall=False)(lambda em_, n, size: em_.allocate(n * size, zero=True))
            elif name == "free":
                em.intercept(address, 1, stdcall=False)(lambda em_, block: em_.release(block) and 0 if block else 0)
            else:
                em.intercept(address, 1, stdcall=False)(lambda em_, number: 0)
    em.call(XP_CFLTCVT_INIT)
    em.call(W2K_CFLTCVT_INIT)
    return em


# ------------------------------------------------------------- scanf formats
CONVERSIONS = ["d", "i", "u", "o", "x", "X", "p", "n", "c", "s", "e", "f", "g", "E", "G", "%",
               "[a-z]", "[^,]", "[]x]", "[a-]", "[-a]", "[z-a0-9]", "[^ \t\n]", "[^]]", "C", "S", "y"]
MODIFIERS = ["", "", "", "h", "l", "L", "ll", "hh", "I64", "I32", "w", "Id", "I"]


def random_format(rng, wide):
    parts = []
    for _ in range(rng.randint(1, 5)):
        if rng.random() < 0.25:
            parts.append(rng.choice([" ", "\t", ",", ":", "x", "-", "  ", "\n", "%%", "abc"]))
        conversion = rng.choice(CONVERSIONS)
        if conversion == "%":
            parts.append("%%")
            continue
        directive = "%"
        if rng.random() < 0.2:
            directive += "*"
        if rng.random() < 0.4:
            directive += str(rng.randint(0, 12))
        modifier = rng.choice(MODIFIERS)
        if modifier == "Id" and conversion not in "dioxX":
            modifier = ""
        directive += modifier.replace("Id", "I") + conversion
        parts.append(directive)
    return "".join(parts)


INPUT_TOKENS = ["0", "1", "12", "-7", "+42", "0x1F", "0X", "0x", "077", "089", "4294967296", "-2147483649",
                "18446744073709551617", "3.25", "-1.5e10", "1e", "1e+", ".5", "5.", "1.7976931348623157e308",
                "2.2250738585072014e-308", "1e-400", "3.4028235e38", "1.17549435e-38", "0.1", "abc", "xyz",
                "a-z", "ff", "FFFF", "deadBEEF", " ", "  ", "\t", "\n", "\r\n", "\v", "\f", ",", ":", "%", "]",
                "-", "+", "x", "\0", "\x80\xff\xe9", "word", "A", "z", "9", ".", "e5"]
WIDE_EXTRA_TOKENS = ["\u0410\u0411", "\u3000", "\uff11\uff12", "\u00a0", "\u2028", "\u00e9t\u00e9", "\u0660", "\u2009"]


def random_input(rng, wide):
    tokens = [rng.choice(INPUT_TOKENS + (WIDE_EXTRA_TOKENS if wide else [])) for _ in range(rng.randint(0, 7))]
    return "".join(tokens)


def setup_arguments(em, pattern_seed):
    buffers = []
    for index in range(ARGUMENT_BUFFERS):
        fill = bytes(((pattern_seed + index * 37 + k) & 0xFF) | 0x80 for k in range(ARGUMENT_BUFFER_BYTES))
        buffers.append(em.scratch(fill))
    return buffers


def read_arguments(em, buffers):
    return [em.read(address, ARGUMENT_BUFFER_BYTES) for address in buffers]


class SharedEmulator:
    """One emulator for many stateless cases (both Windows XP's and ExMsvcrt's
    functions live in it side by side), renewed now and then because the
    emulated heap never reuses memory."""

    def __init__(self, renew_every):
        self.renew_every = renew_every
        self.uses = 0
        self.em = None

    def get(self):
        if self.em is None or self.uses >= self.renew_every:
            self.em = new_emulator(Console(), [])
            self.uses = 0
        self.uses += 1
        return self.em


SCANF_EMULATOR = SharedEmulator(400)


def run_snscanf(path, wide, text, length, format_text, case_number):
    em = SCANF_EMULATOR.get()
    if wide:
        input_bytes = text.encode("utf-16-le") + "\0\uABCD\0".encode("utf-16-le")
        format_bytes = format_text.encode("utf-16-le") + b"\0\0"
        function = em.export(path, "_snwscanf")
    else:
        input_bytes = text.encode("latin-1") + b"\0\xAB\0"
        format_bytes = format_text.encode("latin-1") + b"\0"
        function = em.export(path, "_snscanf")
    input_address = em.scratch(input_bytes + b"\x55" * 16)
    format_address = em.scratch(format_bytes)
    buffers = setup_arguments(em, case_number)
    result = em.call(function, input_address, length, format_address, *buffers)
    return result, read_arguments(em, buffers)


def test_snscanf(rng, cases):
    for case_number in range(cases):
        wide = case_number % 2 == 1
        format_text = random_format(rng, wide)
        text = random_input(rng, wide)
        length = max(0, len(text) + rng.choice([-3, -1, 0, 0, 0, 1, 2]))
        try:
            xp = run_snscanf(XP_MSVCRT, wide, text, length, format_text, case_number)
            ex = run_snscanf(EXMSVCRT, wide, text, length, format_text, case_number)
        except EmulationError as error:
            check(False, "%s case %d %r %r: emulation error %s" % ("_snwscanf" if wide else "_snscanf",
                                                                    case_number, format_text, text, error))
            SCANF_EMULATOR.em = None
            continue
        description = "%s(%r, %d, %r)" % ("_snwscanf" if wide else "_snscanf", text, length, format_text)
        if check(xp[0] == ex[0], "%s: returned XP %d, ExMsvcrt %d" % (description, signed(xp[0]), signed(ex[0]))):
            for index in range(ARGUMENT_BUFFERS):
                if not check(xp[1][index] == ex[1][index], "%s: argument %d XP %s ExMsvcrt %s" %
                             (description, index, xp[1][index][:16].hex(), ex[1][index][:16].hex())):
                    break


def signed(value):
    return value - (1 << 32) if value >> 31 else value


# ------------------------------------------------------------- the console
def key(character, scan=0, control=0, down=1, event_type=1):
    return (event_type, down, scan, character, control)


TYPED_KEYS_FOR = {
    "digits": [key(ord(c)) for c in "123 -45 0x1f 3.5e2\r"],
    "words": [key(ord(c)) for c in "hello world, x:y\r"],
    "mixed": [key(0, scan=0x2A, control=0x10), key(ord("A"), control=0x10), key(0, event_type=2),
              key(ord("7"), down=0), key(ord("7")), key(0, scan=0x3B), key(ord(" ")), key(0x0410), key(ord("9"))],
}

EXTENDED_KEYS = [key(0, scan=0x3B), key(0, scan=0x3B, control=0x10), key(0, scan=0x3B, control=0x08),
                 key(0, scan=0x3B, control=0x02), key(0, scan=0x48, control=0x100), key(0, scan=0x48),
                 key(0, scan=0x1C, control=0x100), key(0, scan=0x1C, control=0x104), key(0, scan=0x35, control=0x101),
                 key(0, scan=0x58), key(0, scan=0x58, control=0x0C), key(0, scan=0x2A, control=0x10),
                 key(0, scan=0x1D, control=0x08), key(0, scan=0x47), key(0, scan=0x47, control=0x10),
                 key(0, scan=0x45), key(0, scan=0x80), key(0, scan=0x0F, control=0x10), key(ord("q")),
                 key(0, scan=0x53, control=0x103)]


def run_console_script(path, script, console_factory, nls_wide_works=True):
    """Run a list of (function, arguments) on a fresh emulator; returns the
    answers, what was written and the modes."""
    console = console_factory()
    em = new_emulator(console, [], nls_wide_works)
    answers = []
    for name, arguments in script:
        try:
            answers.append(run_console_step(em, path, name, arguments))
        except EmulationStopped:
            answers.append((name, "waits for a key"))
            break
    return answers, console.written, console.modes


def run_console_step(em, path, name, arguments):
    """Run one console function; returns its answer (and what it filled)."""
    function = em.export(path, name)
    if name == "_cgetws":
        size = arguments[0]
        buffer = em.scratch(struct.pack("<HH", size, 0x7777) + b"\xEE\xEE" * (size + 4))
        result = em.call(function, buffer)
        return (name, result - buffer if result else None, em.read(buffer, 4 + 2 * (size + 3)))
    if name == "_cputws":
        text = em.scratch(arguments[0].encode("utf-16-le") + b"\0\0")
        return (name, em.call(function, text))
    if name == "_cwscanf":
        format_address = em.scratch(arguments[0].encode("utf-16-le") + b"\0\0")
        buffers = setup_arguments(em, 5)
        result = em.call(function, format_address, *buffers)
        return (name, result, read_arguments(em, buffers))
    if name == "_cwprintf":
        format_address = em.scratch(arguments[0].encode("utf-16-le") + b"\0\0")
        values = [em.scratch(value) if isinstance(value, bytes) else value for value in arguments[1:]]
        return (name, em.call(function, format_address, *values))
    return (name, em.call(function, *arguments) & 0xFFFF)


def compare_console(description, script, console_factory):
    try:
        xp = run_console_script(XP_MSVCRT, script, console_factory)
        ex = run_console_script(EXMSVCRT, script, console_factory)
    except EmulationError as error:
        check(False, "%s: emulation error %s" % (description, error))
        return
    for index, (xp_answer, ex_answer) in enumerate(zip(xp[0], ex[0])):
        check(xp_answer == ex_answer, "%s step %d: XP %r ExMsvcrt %r" % (description, index, xp_answer, ex_answer))
    xp_text = "".join(text if kind == "W" else text.decode("cp1252") for kind, text in xp[1])
    ex_text = "".join(text if kind == "W" else text.decode("cp1252") for kind, text in ex[1])
    check(xp_text == ex_text, "%s: written XP %r ExMsvcrt %r" % (description, xp_text, ex_text))
    check([kind for kind, _ in xp[1]] == [kind for kind, _ in ex[1]], "%s: write calls differ" % description)
    check(xp[2] == ex[2], "%s: console modes XP %r ExMsvcrt %r" % (description, xp[2], ex[2]))


def test_console(rng, cases):
    # single keys, extended keys, push-back
    for wide_works in (True, False):
        factory = lambda keys=EXTENDED_KEYS, w=wide_works: Console(keys=list(keys), wide_calls_work=w)
        script = [("_getwch", ())] * 24 + [("_ungetwch", (0x41,)), ("_ungetwch", (0x42,)), ("_getwche", ()),
                                          ("_ungetwch", (0x0410,)), ("_getwch", ()), ("_ungetwch", (0xFFFF,)),
                                          ("_getwche", ()), ("_getwche", ()), ("_getwch", ())]
        compare_console("keys (wide calls %s)" % ("work" if wide_works else "fail"), script, factory)
        compare_console("echo", [("_getwche", ())] * 12,
                        lambda w=wide_works: Console(keys=[key(ord(c)) for c in "Az9 \u00e9\u0410"] + EXTENDED_KEYS[:6],
                                                     wide_calls_work=w))
        compare_console("write", [("_putwch", (0x41,)), ("_putwch", (0x0410,)), ("_putwch", (0xFFFF,)),
                                  ("_cputws", ("Hello, \u00e9\u4e2d!",)), ("_cputws", ("",))],
                        lambda w=wide_works: Console(wide_calls_work=w))
    compare_console("write, console gone", [("_putwch", (0x41,)), ("_cputws", ("abc",))],
                    lambda: Console(output_works=False))
    compare_console("read, no console", [("_getwch", ()), ("_cgetws", (10,)), ("_getwche", ())],
                    lambda: Console(input_opens=False))
    # lines
    lines = ["hello\r\n", "\r\n", "\n", "abc", "exactly10\r", "0123456789\r\n", "x\r\n", "\u0410\u0411\r\n"]
    for wide_works in (True, False):
        for size in (1, 5, 10, 13, 40):
            compare_console("_cgetws size %d (wide calls %s)" % (size, wide_works),
                            [("_cgetws", (size,))] * len(lines),
                            lambda w=wide_works: Console(lines=list(lines), wide_calls_work=w))
    # scanf from the console
    for _ in range(cases):
        format_text = random_format(rng, True)
        keys_name = rng.choice(sorted(TYPED_KEYS_FOR))
        compare_console("_cwscanf(%r) on %s" % (format_text, keys_name), [("_cwscanf", (format_text,))],
                        lambda k=keys_name: Console(keys=list(TYPED_KEYS_FOR[k]) + [key(ord("\r"))] * 4))
    # printf to the console
    printf_cases = [
        ("plain", ()), ("%d|%5d|%-5d|%05d|%+d|% d", (42, -42, 7, 7, 7, 7)), ("%u %x %X %o %#x %#o", (1, 255, 255, 8, 255, 8)),
        ("%c%C|%lc", (0x41, 0x42, 0x0410)), ("%s|%S", (b"w\0i\0d\0e\0\0\0", b"narrow\0")),
        ("%hs|%ls|%ws", (b"nar\0", b"w\0\0\0", b"x\0\0\0")), ("%.3s|%10.2s|%-6s|", (b"a\0b\0c\0d\0\0\0",) * 3),
        ("%p %n", (0x1234, b"\0\0\0\0")), ("%I64d %I64x", (5, 0, 0xFFFFFFFF, 0xFFFFFFFF)), ("%%|%5%|%y", ()),
        ("%e %f %g", (0, 0x40091EB8, 0x51EB851F, 0x40091EB8, 0x51EB851F, 0x40091EB8)),
        ("%.0f %.10e %G %#g", (0, 0x3FF80000, 0, 0x40590000, 0x33333333, 0x3FD33333, 0, 0x7FF00000)),
        ("\u00e9\u4e2d %s", (b"\x10\x04\0\0",)), ("%*d|%-*.*s", (6, 3, 8, 2, b"a\0b\0c\0\0\0")),
        ("%hd %ld %hu %hx", (0x12345, 0x12345, 0x1FFFF, 0x1ABCD)),
    ]
    for format_text, values in printf_cases:
        compare_console("_cwprintf(%r)" % format_text, [("_cwprintf", (format_text,) + tuple(values))], Console)
        compare_console("_cwprintf(%r), console gone" % format_text, [("_cwprintf", (format_text,) + tuple(values))],
                        lambda: Console(output_works=False))


# ------------------------------------------------------------- NLS wrappers
class NlsWorld:
    """An emulator whose wide NLS calls work (or fail as on Windows 9x), with
    each wrapper of both sides already called once, so each side's one-time
    probe of the wide call is behind it and the logs compare call for call."""

    def __init__(self, nls_wide_works):
        self.log = []
        self.em = new_emulator(Console(), self.log, nls_wide_works)
        self.nls_wide_works = nls_wide_works
        for path in (XP_MSVCRT, EXMSVCRT):
            self.call(path, "__crtCompareStringW", (0, 0, "a", 1, "a", 1, 0))
            self.call(path, "__crtLCMapStringW", (0, 0x200, "a", 1, ("out", 16), 4, 0))
            self.call(path, "__crtGetStringTypeW", (1, "a", 1, ("out", 16), 0, 0))
        self.uses = 0

    def call(self, path, name, arguments):
        em = self.em
        function = em.export(path, name)
        prepared, output, output_size = [], None, 0
        for argument in arguments:
            if isinstance(argument, str):
                prepared.append(em.scratch(argument.encode("utf-16-le", "surrogatepass") + b"\0\0"))
            elif isinstance(argument, tuple) and argument[0] == "out":
                output_size = argument[1]
                output = em.scratch(b"\xCC" * output_size)
                prepared.append(output)
            else:
                prepared.append(argument)
        del self.log[:]
        result = em.call(function, *prepared)
        return result, em.read(output, output_size) if output else b"", list(self.log)


NLS_WORLDS = {}


def compare_nls(name, arguments, wide_works):
    world = NLS_WORLDS.get(wide_works)
    if world is None or world.uses > 600:
        world = NLS_WORLDS[wide_works] = NlsWorld(wide_works)
    world.uses += 1
    try:
        xp = world.call(XP_MSVCRT, name, arguments)
        ex = world.call(EXMSVCRT, name, arguments)
    except EmulationError as error:
        check(False, "%s%r: emulation error %s" % (name, arguments, error))
        NLS_WORLDS.pop(wide_works, None)
        return
    description = "%s%r (wide NLS %s)" % (name, arguments, "works" if wide_works else "fails")
    check(xp[0] == ex[0], "%s: returned XP %#x ExMsvcrt %#x" % (description, xp[0], ex[0]))
    check(xp[1] == ex[1], "%s: output XP %s ExMsvcrt %s" % (description, xp[1].hex(), ex[1].hex()))
    check(xp[2] == ex[2], "%s: NLS calls XP %r ExMsvcrt %r" % (description, xp[2], ex[2]))


def test_nls(rng):
    strings = ["abc", "ab\0cd", "", "\0x", "Zebra", "\u00e9t\u00e9", "a b"]
    for wide_works in (True, False):
        for s1 in strings:
            for s2 in strings[:4]:
                for c1 in (-1, 0, 2, 5, 9):
                    for c2 in (-1, 0, 3):
                        for locale, code_page in ((0, 0), (0x419, 1252)):
                            compare_nls("__crtCompareStringW", (locale, 0x1, s1, c1 & 0xFFFFFFFF, s2,
                                                                c2 & 0xFFFFFFFF, code_page), wide_works)
        for text in strings:
            for count in (-1, 0, 2, 5, 9):
                for flags in (0x200, 0x400):
                    for size in (0, 3, 40):
                        compare_nls("__crtLCMapStringW", (0x419 if size == 3 else 0, flags, text, count & 0xFFFFFFFF,
                                                          ("out", 2 * size + 8), size, 0), wide_works)
                if count > 0:
                    for info_type in (1, 2):
                        compare_nls("__crtGetStringTypeW", (info_type, text, count, ("out", 2 * count + 8), 0, 0),
                                    wide_works)


def main():
    for path in (XP_MSVCRT, W2K_MSVCRT, EXMSVCRT):
        if not os.path.exists(path):
            print("SKIP: %s is not there" % path)
            return 0
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    rng = random.Random(20261221)
    test_snscanf(rng, cases)
    test_console(rng, max(cases // 10, 50))
    test_nls(rng)
    print("RESULT exmsvcrt_xpcode: %d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
