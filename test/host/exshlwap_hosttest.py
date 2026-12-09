#!/usr/bin/env python3
"""
exshlwap_hosttest.py -- hold ExShlwap.dll's SHRegGetValueW and SHRegGetValueA
(modules/exshlwap/exshlwap_regget.c) to Windows XP's own shlwapi.dll, on the
build host.

Both DLLs -- build/ExShlwap.dll, the very file the installer ships, and Windows
XP SP3's shlwapi.dll 6.0.2900.5512 (the user's own file, test lab only, never
part of this repository: EXW_XP_SHLWAPI, default
/tmp/claude-0/xpshlwapi/shlwapi.dll) -- run in one Unicorn emulator
(test/host/pe_emulator.py) over ONE model of what they read:

  * the registry: keys and values, RegOpenKeyExW/A, RegQueryValueExW/A (the
    ANSI form converting string data to the code page, as Windows 2000's
    does), RegCloseKey -- every key a call opens must be closed again;
  * the environment, for ExpandEnvironmentStringsW/A (Windows 2000's
    RtlExpandEnvironmentStrings_U rules: %NAME% replaced when defined, a '%'
    that starts no defined name copied as it is; a destination too small is
    filled as far as it goes);
  * the boot mode, GetSystemMetrics(SM_CLEANBOOT).

Every case runs through both DLLs, and everything a caller can observe must be
the same: the return value, the type, the size, the caller's whole buffer and
the bytes after it (neither may write there), and the heap (every block
freed). The cases: every value kind (REG_SZ terminated, unterminated, empty,
odd-sized, with embedded terminators; REG_EXPAND_SZ with defined, undefined,
growing and shrinking variables; REG_MULTI_SZ missing none, one or two
terminators; REG_DWORD / REG_QWORD / REG_BINARY of every size around 4 and 8;
REG_NONE, REG_DWORD_BIG_ENDIAN, REG_LINK and an unknown type), missing values
and keys, subkeys given or not, the default value, every SRRF_RT_* restriction
including SRRF_RT_DWORD / SRRF_RT_QWORD / SRRF_RT_ANY and none, SRRF_NOEXPAND,
SRRF_ZEROONFAILURE, the SRRF_RM_* boot modes in each boot mode, no buffer, no
size, no type, a type variable already holding something, buffers of every
size from 0 up past the value, invalid keys -- systematically, then thousands
of random combinations.

One documented difference (exshlwap_regget.c, TerminateMultiString): for a
REG_MULTI_SZ read whole whose data ends in "\\0x", XP adds one terminator where
two are missing; ExShlwap adds both. Those cases are checked against that rule
instead of against XP.

Usage:  python3 test/host/exshlwap_hosttest.py      (exit status 0 = all pass)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, check, report      # noqa: E402
from pe_emulator import PeEmulator                    # noqa: E402

# EXW_EXSHLWAP may name another build of the module (to see the suite catch a
# deliberately broken one); by default it is the shipped build/ExShlwap.dll.
EXSHLWAP = os.environ.get("EXW_EXSHLWAP", os.path.join(ROOT, "build", "ExShlwap.dll"))
XP_SHLWAPI = os.environ.get("EXW_XP_SHLWAPI", "/tmp/claude-0/xpshlwapi/shlwapi.dll")
XP_EXPECTED_SIZE = 474112                    # shlwapi.dll 6.0.2900.5512
XP_RUNNING_ON_NT_FLAG = 0x77FCD284           # set by XP shlwapi's DllMain from IsOS(OS_NT)

HKCR, HKCU, HKLM = 0x80000000, 0x80000001, 0x80000002
REG_NONE, REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD = 0, 1, 2, 3, 4
REG_DWORD_BIG_ENDIAN, REG_LINK, REG_MULTI_SZ, REG_RESOURCE_LIST, REG_QWORD = 5, 6, 7, 8, 11
ERROR_SUCCESS, ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE = 0, 2, 6
ERROR_ENVVAR_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA = 203, 87, 234
ERROR_UNSUPPORTED_TYPE = 1630
SRRF_RT_REG_MULTI_SZ, SRRF_RT_ANY = 0x20, 0xFFFF
SRRF_NOEXPAND, SRRF_ZEROONFAILURE = 0x10000000, 0x20000000
ANSI_CODE_PAGE = "cp1252"
GUARD = 16                                    # bytes after the caller's buffer that must stay untouched
FILL = 0xCC


def utf16(text):
    return text.encode("utf-16-le")


def utf16z(text):
    return utf16(text) + b"\0\0"


# ===========================================================================
# The model both DLLs read.
# ===========================================================================
class World:
    def __init__(self):
        self.keys = {}               # (root, lower-case path) -> {lower-case value name: (type, data)}
        self.handles = {}            # emulated HKEY -> (root, path)
        self.next_handle = 0x00A00000
        self.environment = {}        # upper-case name -> value
        self.clean_boot = 0

    def add_key(self, root, path):
        self.keys.setdefault((root, path.lower()), {})

    def set_value(self, root, path, name, value_type, data):
        self.keys.setdefault((root, path.lower()), {})[name.lower()] = (value_type, data)

    def key_of(self, handle):
        if handle in (HKCR, HKCU, HKLM):
            return (handle, "")
        return self.handles.get(handle)

    def open(self, handle, sub):
        base = self.key_of(handle)
        if base is None:
            return None, ERROR_INVALID_HANDLE
        root, path = base
        target = (root, (path + "\\" + sub if path and sub else (sub or path)).lower().strip("\\"))
        if target[1] and target not in self.keys and not any(
                r == target[0] and p.startswith(target[1] + "\\") for (r, p) in self.keys):
            return None, ERROR_FILE_NOT_FOUND
        handle = self.next_handle
        self.next_handle += 4
        self.handles[handle] = target
        return handle, ERROR_SUCCESS

    def expand(self, text):
        """Windows 2000's RtlExpandEnvironmentStrings_U, on a Python string."""
        result, position = [], 0
        while position < len(text):
            character = text[position]
            if character == "%":
                closing = text.find("%", position + 1)
                if closing != -1 and text[position + 1:closing].upper() in self.environment:
                    result.append(self.environment[text[position + 1:closing].upper()])
                    position = closing + 1
                    continue
            result.append(character)
            position += 1
        return "".join(result)


def serve(em, world, opened_keys, unexpected):
    """Serve the imports either DLL reaches, from the one World. Anything
    the model does not expect is recorded in `unexpected`."""

    def wide_at(address):
        return em.read_wide_string(address) if address else None

    def ansi_at(address):
        return em.read_c_string(address).decode(ANSI_CODE_PAGE, "replace") if address else None

    def open_key(em_, key, sub, options, access, result, read_name):
        name = read_name(sub)
        handle, status = world.open(key, name or "")
        if status == ERROR_SUCCESS:
            em_.write_u32(result, handle)
            opened_keys.add(handle)
        return status

    em.handle("ADVAPI32.DLL!RegOpenKeyExW", 5)(
        lambda em_, key, sub, options, access, result: open_key(em_, key, sub, options, access, result, wide_at))
    em.handle("ADVAPI32.DLL!RegOpenKeyExA", 5)(
        lambda em_, key, sub, options, access, result: open_key(em_, key, sub, options, access, result, ansi_at))

    @em.handle("ADVAPI32.DLL!RegCloseKey", 1)
    def reg_close(em_, key):
        if key in opened_keys:
            opened_keys.discard(key)
            world.handles.pop(key, None)
            return ERROR_SUCCESS
        return ERROR_INVALID_HANDLE

    def query(em_, key, name_address, reserved, type_pointer, data, size_pointer, read_name, ansi):
        base = world.key_of(key)
        if base is None:
            return ERROR_INVALID_HANDLE
        if data and not size_pointer:
            return ERROR_INVALID_PARAMETER
        name = (read_name(name_address) or "").lower()
        entry = world.keys.get(base, {}).get(name)
        if entry is None:
            return ERROR_FILE_NOT_FOUND
        value_type, payload = entry
        stored_size = len(payload)
        if ansi and value_type in (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ):
            # Windows 2000's RegQueryValueExA: the UTF-16 data converted (an odd
            # trailing byte dropped); a size asked for without a buffer, or for
            # a buffer too small, is the UTF-16 size -- an over-estimate.
            payload = payload[:len(payload) & ~1].decode("utf-16-le", "surrogatepass").encode(
                ANSI_CODE_PAGE, "replace")
        if type_pointer:
            em_.write_u32(type_pointer, value_type)
        if size_pointer:
            capacity = em_.read_u32(size_pointer)
            if data and len(payload) <= capacity:
                em_.uc.mem_write(data, payload)
                em_.write_u32(size_pointer, len(payload))
                return ERROR_SUCCESS
            em_.write_u32(size_pointer, stored_size if ansi else len(payload))
            if data:
                return ERROR_MORE_DATA
        return ERROR_SUCCESS

    em.handle("ADVAPI32.DLL!RegQueryValueExW", 6)(
        lambda em_, k, n, r, t, d, s: query(em_, k, n, r, t, d, s, wide_at, False))
    em.handle("ADVAPI32.DLL!RegQueryValueExA", 6)(
        lambda em_, k, n, r, t, d, s: query(em_, k, n, r, t, d, s, ansi_at, True))

    @em.handle("KERNEL32.DLL!ExpandEnvironmentStringsW", 3)
    def expand_wide(em_, source, destination, capacity):
        result = world.expand(em_.read_wide_string(source))
        needed = len(result) + 1
        encoded = utf16(result) + b"\0\0"
        if destination and capacity:
            em_.uc.mem_write(destination, encoded[:2 * min(capacity, needed)])
        return needed

    @em.handle("KERNEL32.DLL!ExpandEnvironmentStringsA", 3)
    def expand_ansi(em_, source, destination, capacity):
        result = world.expand(em_.read_c_string(source).decode(ANSI_CODE_PAGE, "replace"))
        encoded = result.encode(ANSI_CODE_PAGE, "replace") + b"\0"
        if destination and len(encoded) <= capacity:
            em_.uc.mem_write(destination, encoded)
        return len(encoded)

    @em.handle("USER32.DLL!GetSystemMetrics", 1)
    def get_system_metrics(em_, index):
        if index != 67:                                 # SM_CLEANBOOT is the only one asked for
            unexpected.append("GetSystemMetrics(%d)" % index)
            return 0
        return world.clean_boot

    @em.handle("KERNEL32.DLL!lstrlenW", 1)
    def lstrlen_wide(em_, text):
        return len(em_.read_wide_string(text)) if text else 0

    @em.handle("KERNEL32.DLL!lstrlenA", 1)
    def lstrlen_ansi(em_, text):
        return len(em_.read_c_string(text)) if text else 0


# ===========================================================================
# The registry the cases read.
# ===========================================================================
KEY = r"Software\ExWrapperTest"
SUBKEY = KEY + r"\Sub"
VALUES = {
    "": (REG_SZ, utf16z("the default value")),
    "sz": (REG_SZ, utf16z("hello")),
    "sz_unterminated": (REG_SZ, utf16("hello")),
    "sz_empty": (REG_SZ, b""),
    "sz_nul": (REG_SZ, b"\0\0"),
    "sz_odd": (REG_SZ, utf16z("hi") + b"x"),
    "sz_odd_unterminated": (REG_SZ, utf16("hi") + b"x"),
    "sz_one_byte": (REG_SZ, b"x"),
    "sz_embedded": (REG_SZ, utf16("a\0b\0")),
    "sz_long": (REG_SZ, utf16z("L" * 40)),
    "sz_accents": (REG_SZ, utf16z("caf\u00e9 \u0416")),
    "exp": (REG_EXPAND_SZ, utf16z(r"%WINDIR%\system32")),
    "exp_unterminated": (REG_EXPAND_SZ, utf16("%ONE%")),
    "exp_undefined": (REG_EXPAND_SZ, utf16z("%NOPE%x")),
    "exp_grows": (REG_EXPAND_SZ, utf16z("%LONG%")),
    "exp_shrinks": (REG_EXPAND_SZ, utf16z("%ONE%%ONE%")),
    "exp_plain": (REG_EXPAND_SZ, utf16z("1")),
    "exp_empty": (REG_EXPAND_SZ, b""),
    "exp_percent": (REG_EXPAND_SZ, utf16z("100% %ONE% %%")),
    "exp_odd": (REG_EXPAND_SZ, utf16("%ONE%") + b"z"),
    "multi": (REG_MULTI_SZ, utf16("a\0bc\0\0")),
    "multi_missing_one": (REG_MULTI_SZ, utf16("a\0bc\0")),
    "multi_missing_two": (REG_MULTI_SZ, utf16("a\0bc")),
    "multi_ends_nul_x": (REG_MULTI_SZ, utf16("a\0b")),          # the documented difference
    "multi_empty": (REG_MULTI_SZ, b""),
    "multi_nul": (REG_MULTI_SZ, b"\0\0"),
    "multi_one": (REG_MULTI_SZ, utf16("x")),
    "multi_odd": (REG_MULTI_SZ, utf16("ab\0") + b"q"),
    "dword": (REG_DWORD, struct.pack("<I", 0x12345678)),
    "dword_short": (REG_DWORD, b"\x01\x00"),
    "dword_long": (REG_DWORD, struct.pack("<Q", 7)),
    "dword_empty": (REG_DWORD, b""),
    "qword": (REG_QWORD, struct.pack("<Q", 0x1122334455667788)),
    "qword_short": (REG_QWORD, struct.pack("<I", 9)),
    "binary0": (REG_BINARY, b""),
    "binary3": (REG_BINARY, b"\x01\x02\x03"),
    "binary4": (REG_BINARY, b"\x01\x02\x03\x04"),
    "binary5": (REG_BINARY, b"\x01\x02\x03\x04\x05"),
    "binary8": (REG_BINARY, bytes(range(8))),
    "binary9": (REG_BINARY, bytes(range(9))),
    "none": (REG_NONE, b"\x00\x01"),
    "big_endian": (REG_DWORD_BIG_ENDIAN, b"\x00\x00\x00\x01"),
    "link": (REG_LINK, utf16("\\Registry\\Machine")),
    "resource_list": (REG_RESOURCE_LIST, b"\x01" * 6),
    "unknown_type": (0x77, b"\x05\x06"),
}
VALUE_NAMES = list(VALUES) + ["missing"]
ENVIRONMENT = {"WINDIR": r"D:\WINNT", "ONE": "1", "LONG": "x" * 50, "EMPTY": ""}


def build_world():
    world = World()
    world.environment.update(ENVIRONMENT)
    for name, (value_type, data) in VALUES.items():
        world.set_value(HKLM, KEY, name, value_type, data)
        world.set_value(HKCU, SUBKEY, name, value_type, data)
    world.add_key(HKLM, KEY + r"\Empty")
    return world


# ===========================================================================
# One call through one DLL.
# ===========================================================================
class Caller:
    def __init__(self, em, world, opened_keys, path, label):
        self.em, self.world, self.opened_keys, self.label = em, world, opened_keys, label
        self.wide = em.export(path, "SHRegGetValueW")
        self.ansi = em.export(path, "SHRegGetValueA")

    def call(self, case):
        """Run one case; return everything a caller can observe."""
        em = self.em
        encode = (lambda s: utf16z(s)) if case["wide"] else (lambda s: s.encode(ANSI_CODE_PAGE) + b"\0")
        sub = em.scratch(encode(case["sub"])) if case["sub"] is not None else 0
        name = em.scratch(encode(case["name"])) if case["name"] is not None else 0
        type_pointer = em.scratch(struct.pack("<I", case["type_in"])) if case["type_in"] is not None else 0
        buffer = em.scratch(bytes([FILL]) * (case["capacity"] + GUARD)) if case["capacity"] is not None else 0
        size_pointer = em.scratch(struct.pack("<I", case["size_in"])) if case["size_in"] is not None else 0
        key = case["key"]
        if key == "opened":
            key, _ = self.world.open(HKLM, KEY)          # a key the caller opened itself
        self.world.clean_boot = case["clean_boot"]
        self.opened_keys.clear()
        blocks_before = dict(em.heap_blocks)
        status = em.call(self.wide if case["wide"] else self.ansi,
                         key, sub, name, case["flags"], type_pointer, buffer, size_pointer)
        leaked = {a: s for a, s in em.heap_blocks.items() if a not in blocks_before}
        return {
            "status": status,
            "type": em.read_u32(type_pointer) if type_pointer else None,
            "size": em.read_u32(size_pointer) if size_pointer else None,
            "buffer": em.read(buffer, case["capacity"] + GUARD) if buffer else None,
            "leaked": leaked,
            "keys_left_open": len(self.opened_keys),
        }


def reads_test_values(case):
    """Does the case read from a key holding VALUES?"""
    return ((case["key"] == HKLM and case["sub"] == KEY) or (case["key"] == HKCU and case["sub"] == SUBKEY) or
            (case["key"] == "opened" and not case["sub"]))


def multi_string_difference(case):
    """For a case reading a REG_MULTI_SZ whole into the buffer whose data ends
    in "\\0x": the data as read and the character size; else None. (Cases the
    arguments or the boot mode stop before the read are told apart by XP's
    result in compare().)"""
    if case["capacity"] is None or case["size_in"] is None or case["name"] not in VALUES:
        return None
    if not reads_test_values(case):
        return None
    value_type, data = VALUES[case["name"]]
    if value_type != REG_MULTI_SZ:
        return None
    unit = 2 if case["wide"] else 1
    if not case["wide"]:
        data = data[:len(data) & ~1].decode("utf-16-le").encode(ANSI_CODE_PAGE, "replace")
    if len(data) > case["size_in"]:
        return None
    characters = [data[i:i + unit] for i in range(0, len(data) - len(data) % unit, unit)]
    zero = b"\0" * unit
    if len(characters) >= 2 and characters[-1] != zero and characters[-2] == zero:
        return data, unit
    return None


def expected_for_multi_difference(case, xp, data, unit):
    """What ExShlwap returns where XP's TerminateMultiString adds one
    terminator for two missing: two are added (and counted)."""
    characters = len(data) // unit
    room = case["size_in"] // unit                     # the buffer size the call is given
    flags = case["flags"]
    terminated = characters + 2 <= room
    permitted = bool(flags & SRRF_RT_REG_MULTI_SZ) or (flags & 0xFFFF) == SRRF_RT_ANY
    status = (ERROR_SUCCESS if terminated else ERROR_MORE_DATA) if permitted else ERROR_UNSUPPORTED_TYPE
    buffer = bytearray([FILL]) * (case["capacity"] + GUARD)
    buffer[:len(data)] = data
    if terminated:
        buffer[characters * unit:(characters + 2) * unit] = b"\0" * (2 * unit)
    if status != ERROR_SUCCESS and (flags & SRRF_ZEROONFAILURE):
        buffer[:case["size_in"]] = b"\0" * case["size_in"]
    expected = dict(xp)
    expected.update(status=status, size=(characters + 2) * unit, buffer=bytes(buffer))
    return expected


def describe(case):
    return ("%s key=%r sub=%r name=%r flags=0x%x type_in=%r capacity=%r size_in=%r boot=%d"
            % ("W" if case["wide"] else "A", case["key"], case["sub"], case["name"], case["flags"],
               case["type_in"], case["capacity"], case["size_in"], case["clean_boot"]))


def compare(xp_caller, ex_caller, case, label=None):
    xp = xp_caller.call(case)
    ex = ex_caller.call(case)
    check(not xp["leaked"], "XP leaks nothing", describe(case))
    check(not ex["leaked"], "ExShlwap frees every block it allocates", "%s: %r" % (describe(case), ex["leaked"]))
    check(not ex["keys_left_open"], "ExShlwap closes every key it opens", describe(case))
    difference = multi_string_difference(case)
    if difference is not None and xp["status"] in (ERROR_SUCCESS, ERROR_MORE_DATA, ERROR_UNSUPPORTED_TYPE):
        expected = expected_for_multi_difference(case, xp, *difference)
        same = ex == expected
        check(same, label or "REG_MULTI_SZ ending in \\0x: both terminators added",
              "%s\n   expected=%r\n   ex      =%r\n   xp      =%r" % (describe(case), expected, ex, xp))
        return same
    same = xp == ex
    check(same, label or "same result as XP", "%s\n   xp=%r\n   ex=%r" % (describe(case), xp, ex))
    return same


# ===========================================================================
# The cases.
# ===========================================================================
RESTRICTIONS = [0x0, 0x1, 0x2, 0x4, 0x6, 0x8, 0x10, 0x18, 0x20, 0x40, 0x48, 0x2 | 0x20, 0x7F, 0xFFFF,
                0x2 | 0x10, 0x80, 0x8000, 0x3]
MODIFIERS = [0, SRRF_NOEXPAND, SRRF_ZEROONFAILURE, SRRF_NOEXPAND | SRRF_ZEROONFAILURE]
BOOT_MODES = [0, 0x10000, 0x20000, 0x40000, 0x30000, 0x70000]


def base_case(**overrides):
    case = {"wide": True, "key": HKLM, "sub": KEY, "name": "sz", "flags": 0xFFFF, "type_in": 0xCCCCCCCC,
            "capacity": 64, "size_in": 64, "clean_boot": 0}
    case.update(overrides)
    return case


def systematic_cases():
    for wide in (True, False):
        for name in VALUE_NAMES:
            for restriction in RESTRICTIONS:
                for modifier in MODIFIERS:
                    flags = restriction | modifier
                    # a generous buffer, a size query, and buffers around the value's size
                    stored = len(VALUES[name][1]) if name in VALUES else 4
                    for capacity in sorted({0, 1, 2, 3, 4, 5, 8, stored - 2, stored - 1, stored, stored + 1,
                                            stored + 2, stored + 3, 64, 200}):
                        if capacity < 0:
                            continue
                        yield base_case(wide=wide, name=name, flags=flags, capacity=capacity, size_in=capacity)
                    yield base_case(wide=wide, name=name, flags=flags, capacity=None, size_in=0)
                    yield base_case(wide=wide, name=name, flags=flags, capacity=None, size_in=None)
                    yield base_case(wide=wide, name=name, flags=flags, type_in=None)
    # the type variable the caller passes in, read back after failures
    for wide in (True, False):
        for type_in in (None, 0, 1, 2, 3, 4, 7, 11, 0xCCCCCCCC):
            for name in ("missing", "sz", "exp", "multi_missing_two", "dword"):
                for flags in (0xFFFF, 0x2, 0x2 | SRRF_NOEXPAND, 0x6 | SRRF_NOEXPAND, 0x10 | SRRF_ZEROONFAILURE):
                    for capacity in (None, 0, 3, 64):
                        yield base_case(wide=wide, name=name, flags=flags, type_in=type_in, capacity=capacity,
                                        size_in=capacity if capacity is not None else 7)
    # keys and subkeys
    for wide in (True, False):
        for key, sub in [(HKLM, KEY), (HKLM, None), (HKLM, ""), ("opened", None), ("opened", ""),
                         ("opened", "Empty"), (HKLM, KEY + r"\Missing"), (HKCU, SUBKEY), (HKCU, KEY),
                         (0, KEY), (0, None), (0x1234, None), (0x1234, KEY), (HKCR, None)]:
            for name in (None, "", "sz", "missing", "exp", "dword"):
                for flags in (0xFFFF, 0x2, 0x0, 0x2 | SRRF_ZEROONFAILURE):
                    yield base_case(wide=wide, key=key, sub=sub, name=name, flags=flags)
    # a buffer without a size, and the boot-mode restriction in each boot mode
    for wide in (True, False):
        for flags in (0xFFFF, 0x2, 0xFFFF | SRRF_ZEROONFAILURE):
            yield base_case(wide=wide, flags=flags, size_in=None)
        for boot in BOOT_MODES:
            for clean_boot in (0, 1, 2, 3):
                for name in ("sz", "missing"):
                    yield base_case(wide=wide, flags=0x2 | boot, clean_boot=clean_boot, name=name)
                    yield base_case(wide=wide, flags=0x2 | boot | SRRF_ZEROONFAILURE, clean_boot=clean_boot,
                                    name=name, capacity=8, size_in=8)


def random_cases(count, seed):
    generator = random.Random(seed)
    for _ in range(count):
        key, sub = generator.choice([(HKLM, KEY), (HKLM, KEY), ("opened", None), (HKCU, SUBKEY),
                                     (HKLM, KEY + r"\Missing"), (0, None), (HKLM, "")])
        restriction = generator.choice(RESTRICTIONS + [generator.randrange(0x10000)])
        flags = restriction | generator.choice(MODIFIERS) | generator.choice(BOOT_MODES + [0, 0, 0])
        if generator.random() < 0.1:
            flags |= generator.choice([0x40000000, 0x80000000, 0x00800000])
        capacity = generator.choice([None, 0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 40, 64, 100, 128])
        size_in = capacity if capacity is not None else generator.choice([None, 0, 50])
        if capacity is not None and generator.random() < 0.15:
            size_in = generator.choice([None, max(0, capacity - 1)])
            if size_in is not None and size_in > capacity:
                size_in = capacity
        yield base_case(wide=generator.random() < 0.6, key=key, sub=sub, name=generator.choice(VALUE_NAMES),
                        flags=flags, type_in=generator.choice([None, 0xCCCCCCCC, 1, 2, 7]),
                        capacity=capacity, size_in=size_in, clean_boot=generator.choice([0, 0, 1, 2]))


def main():
    if not os.path.exists(EXSHLWAP):
        print("build/ExShlwap.dll missing -- run build/build.sh first")
        return 1
    if not (os.path.exists(XP_SHLWAPI) and os.path.getsize(XP_SHLWAPI) == XP_EXPECTED_SIZE):
        print("NOTE: Windows XP SP3's shlwapi.dll 6.0.2900.5512 not found (EXW_XP_SHLWAPI); nothing to compare")
        return 0

    world = build_world()
    opened_keys = set()
    unexpected = []
    em = PeEmulator()
    serve(em, world, opened_keys, unexpected)
    em.load(XP_SHLWAPI)
    em.load(EXSHLWAP)
    # XP shlwapi's DllMain records IsOS(OS_NT) here; its SHRegGetValue then
    # takes the Windows NT path (the Unicode registry functions). The suite
    # sets the flag as DllMain would on Windows 2000 and XP rather than run
    # the whole DllMain, which loads shlwapi's resource DLL.
    em.write_u32(XP_RUNNING_ON_NT_FLAG, 1)
    xp = Caller(em, world, opened_keys, XP_SHLWAPI, "xp")
    ex = Caller(em, world, opened_keys, EXSHLWAP, "ex")

    cases = list(systematic_cases())
    for case in cases:
        compare(xp, ex, case)
    for case in random_cases(6000, 20261208):
        compare(xp, ex, case, "random case")
    check(not unexpected, "no import is called in a way the model does not expect", unexpected[:5])
    print("%d systematic and 6000 random cases" % len(cases))
    return report()


if __name__ == "__main__":
    sys.exit(main())
