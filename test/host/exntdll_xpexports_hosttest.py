#!/usr/bin/env python3
"""
exntdll_xpexports_hosttest.py -- hold ExNtdll's bsearch,
RtlGetNtVersionNumbers and RtlNtPathNameToDosPathName to Windows XP's ntdll.

Git for Windows 2.10 (the last release for Windows XP) needs both from ntdll:
its MinGW-w64 programs import bsearch, its MSYS2 runtime msys-2.0.dll imports
RtlGetNtVersionNumbers. Windows 2000's ntdll has neither; the augmented ntdll
forwards them to ExNtdll.

  * bsearch -- Windows XP SP3's ntdll.dll (the user's own file, never part of
    this repository) and the ExNtdll.dll the installer ships run side by side
    in the CPU emulator (pe_emulator.py), with a comparison function served by
    Python that records every element it is shown. Compared for every case:
    the element returned AND the sequence of elements compared, so the
    particular equal element XP returns among duplicates and the order of the
    calls are held too. Arrays of every length 0..48 with many equal keys, and
    every key below, between, on and above their values; element widths 1, 4,
    12; an empty array at address 0; a NULL key (XP passes it on).
  * RtlGetNtVersionNumbers -- ExNtdll alone (XP's returns its own build's
    constants, 5 / 1 / 0xF0000A28, which the suite checks as the reference
    shape): the emulated machine is a Windows 2000 one -- KUSER_SHARED_DATA
    says 5.0, ntdll.dll's version resource is Windows 2000's own (the user's
    file) -- and the PEB says another version, as for a program given one.
    The answer must be the system's: 5, 0, 0xF0000893 (2195 with the free
    build's nibble); each output written only when its pointer is not NULL;
    the resource read once; a checked build's VS_FF_DEBUG giving 0xC; and the
    PEB's build only as the last resort when ntdll has no readable resource.

RtlNtPathNameToDosPathName is imported by Windows' installer of optional
components, which Windows Media Player 10's setup brings along. Both versions get
the same names in the same memory -- the kernel's and the programs' names of every
kind, whole and cut off after every character, in both cases, with a place marked
in them or not, in buffers that are large enough or must grow --, and the answer,
the name, the buffer's sizes, the marked place and every byte of the memory have to
be the same afterwards.

Usage:  python3 test/host/exntdll_xpexports_hosttest.py
Environment:
    EXW_XP_NTDLL    Windows XP SP3's ntdll.dll (default /tmp/claude-0/xpntdll/NTDLL.DLL)
    EXW_W2K_NTDLL   Windows 2000's ntdll.dll, for its version resource
                    (default /tmp/claude-0/w2k-ie6-system32/NTDLL.DLL)
    EXW_EXNTDLL     the ExNtdll.dll under test (default build/ExNtdll.dll)
"""
import os
import random
import struct
import sys

import pefile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import EmulationError, PeEmulator, TEB_BASE  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

XP_NTDLL = os.environ.get("EXW_XP_NTDLL", "/tmp/claude-0/xpntdll/NTDLL.DLL")
W2K_NTDLL = os.environ.get("EXW_W2K_NTDLL", "/tmp/claude-0/w2k-ie6-system32/NTDLL.DLL")
EXNTDLL = os.environ.get("EXW_EXNTDLL", os.path.join(ROOT, "build", "ExNtdll.dll"))

SHARED_USER_DATA = 0x7FFE0000
PEB_ADDRESS = 0x31F00000
FAKE_NTDLL_HANDLE = 0x77F80000          # what GetModuleHandleW("ntdll.dll") answers
FAKE_RESOURCE_INFO = 0x0BAD0001
FAKE_RESOURCE_DATA = 0x0BAD0002
UNSET = 0xA5A5A5A5

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 40:
            print("FAIL:", description)


def export_address(em, path, name):
    return em.export(path, name)


# ------------------------------------------------------------------- bsearch
class Recorder:
    """The comparison function both implementations call: compares the key's
    value with the element's (both read as `width`-byte little-endian
    unsigned numbers, or a fixed value when the key is NULL) and records the
    element's address."""

    def __init__(self):
        self.width = 4
        self.null_key_value = None
        self.probes = []

    def compare(self, em, key, element):
        self.probes.append(element)
        if key == 0:
            wanted = self.null_key_value
        else:
            wanted = int.from_bytes(em.read(key, self.width), "little")
        value = int.from_bytes(em.read(element, self.width), "little")
        return 0xFFFFFFFF if wanted < value else (1 if wanted > value else 0)


def run_search(em, function, recorder, key_address, base, count, width, comparator):
    recorder.probes = []
    recorder.width = width
    try:
        result = em.call(function, key_address, base, count, width, comparator)
    except EmulationError as error:
        return "emulation stopped: %s" % error, []
    return result, list(recorder.probes)


def test_bsearch(em, xp_bsearch, ex_bsearch, recorder, comparator):
    rng = random.Random(20261209)
    cases = 0
    for width in (1, 4, 12):
        for count in range(0, 49):
            for _ in range(6):
                # sorted values from a small range: many equal keys
                values = sorted(rng.randrange(0, max(2, count // 2 + 2)) for _ in range(count))
                array = b"".join(v.to_bytes(width, "little") for v in values)
                base = em.scratch(array if array else b"\0")
                for wanted in range(-1, (values[-1] if values else 0) + 2):
                    key = em.scratch(max(wanted, 0).to_bytes(width, "little") if wanted >= 0
                                     else b"\0" * width)
                    if wanted < 0:
                        continue
                    xp = run_search(em, xp_bsearch, recorder, key, base, count, width, comparator)
                    ex = run_search(em, ex_bsearch, recorder, key, base, count, width, comparator)
                    cases += 1
                    check(xp == ex, "bsearch width %d count %d values %s key %d: XP %s, ExNtdll %s"
                          % (width, count, values, wanted,
                             (hex(xp[0]) if isinstance(xp[0], int) else xp[0], [hex(p) for p in xp[1]]),
                             (hex(ex[0]) if isinstance(ex[0], int) else ex[0], [hex(p) for p in ex[1]])))
    # an empty array at address 0, and with a real base
    for base in (0, em.scratch(b"\1\0\0\0")):
        key = em.scratch(struct.pack("<I", 1))
        xp = run_search(em, xp_bsearch, recorder, key, base, 0, 4, comparator)
        ex = run_search(em, ex_bsearch, recorder, key, base, 0, 4, comparator)
        check(xp == ex == (0, []), "bsearch of nothing at 0x%08x: XP %s, ExNtdll %s" % (base, xp, ex))
        cases += 1
    # a NULL key reaches the comparison function
    values = [1, 2, 2, 2, 3, 4, 4, 5, 6, 7]
    base = em.scratch(b"".join(struct.pack("<I", v) for v in values))
    for wanted in range(0, 9):
        recorder.null_key_value = wanted
        xp = run_search(em, xp_bsearch, recorder, 0, base, len(values), 4, comparator)
        ex = run_search(em, ex_bsearch, recorder, 0, base, len(values), 4, comparator)
        check(xp == ex and xp[1], "bsearch with a NULL key, value %d: XP %s, ExNtdll %s" % (wanted, xp, ex))
        cases += 1
    return cases


# ------------------------------------------------ RtlNtPathNameToDosPathName
NAME_ROOM = 0x200                       # bytes of each name's memory
KERNEL_AND_DOS_NAMES = (
    "\\??\\C:\\Folder\\File.txt", "\\??\\UNC\\Server\\Share\\File", "\\??\\unc\\server\\share", "\\??\\Unc/Server",
    "\\??\\UNC", "\\??\\UNCLE\\File", "\\??\\", "\\??/C:", "\\?\\C:\\File", "\\\\?\\C:\\File", "\\\\?\\UNC\\S\\s", "\\\\.\\COM1", "\\\\.",
    "\\\\?", "\\\\Server\\Share\\File", "//Server/Share", "\\/Server", "\\Device\\HarddiskVolume1\\File", "/Folder", "C:\\Folder\\File",
    "C:/Folder", "C:File", "C:", "C", "Folder\\File", "File", ":\\", "\0:\\File", ".", "..\\File", "\\DosDevices\\C:\\File",
    "\\??\\Volume{00000000-0000-0000-0000-000000000000}\\File", "\\??\\C:\\" + "long\\" * 40)


def run_name(em, function, memory, name, extra_bytes, size, mark, with_disposition, flags=0):
    """The function's answer for `name` in the memory at `memory`, and all it has left there."""
    record, disposition, place, text = memory, memory + 0x20, memory + 0x24, memory + 0x40
    data = name.encode("utf-16-le") + extra_bytes
    em.uc.mem_write(text, b"\xA5" * NAME_ROOM)
    em.uc.mem_write(text, data)
    em.uc.mem_write(record, struct.pack("<HHIIIIIII", len(data), 0x5A5A, text, text, text, size, NAME_ROOM, 0, 0))
    em.write_u32(disposition, UNSET)
    em.write_u32(place, 0 if mark is None else text + 2 * mark)
    try:
        status = em.call(function, flags, record, disposition if with_disposition else 0, place)
    except EmulationError as error:
        return "emulation stopped: %s" % error
    return status, em.read(memory, 0x40 + NAME_ROOM)


def test_path_names():
    em = PeEmulator()
    em.load(XP_NTDLL)
    em.load(EXNTDLL)
    xp_function, ex_function = (em.export(path, "RtlNtPathNameToDosPathName") for path in (XP_NTDLL, EXNTDLL))
    memory = em.scratch(b"\0" * (0x40 + NAME_ROOM))
    cases = 0

    def compare(*case, **more):
        nonlocal cases
        cases += 1
        xp, ex = run_name(em, xp_function, memory, *case, **more), run_name(em, ex_function, memory, *case, **more)
        check(xp == ex and not isinstance(xp, str), "RtlNtPathNameToDosPathName %s %s: XP %s, ExNtdll %s" % (case, more, xp, ex))

    for whole in KERNEL_AND_DOS_NAMES:
        for length in range(len(whole) + 1):
            name = whole[:length]
            for with_disposition in (True, False):
                compare(name, b"", NAME_ROOM, None, with_disposition)
            compare(name, b"", 2 * length, None, True)                          # no room for the zero behind it
            compare(name, b"", 0, None, True)                                   # the buffer has to grow
            compare(name, b"\x41", NAME_ROOM, None, True)                       # half a character more
        for mark in range(-1, len(whole) + 2):
            compare(whole, b"", NAME_ROOM, mark, True)
    compare("\\??\\C:\\File", b"", NAME_ROOM, None, True, flags=1)
    # no name, no place for the name's place
    for function in (xp_function, ex_function):
        cell = em.scratch(struct.pack("<I", UNSET))
        check((em.call(function, 0, 0, cell, 0), em.read_u32(cell)) == (0xC000000D, 0), "RtlNtPathNameToDosPathName without a name")
    return cases


# ---------------------------------------------------- RtlGetNtVersionNumbers
def version_resource(path):
    """The raw VS_VERSIONINFO block of a PE file."""
    pe = pefile.PE(path)
    for kind in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if kind.id == 16:
            entry = kind.directory.entries[0].directory.entries[0]
            return pe.get_data(entry.data.struct.OffsetToData, entry.data.struct.Size)
    raise SystemExit("%s has no version resource" % path)


class VersionMachine:
    """The kernel32 resource calls ExNtdll makes, answered from a block."""

    def __init__(self, em, block):
        self.block_address = em.scratch(block)
        self.block_size = len(block)
        self.find_calls = 0
        self.available = True

        @em.handle("KERNEL32.DLL!GetModuleHandleW", 1)
        def get_module_handle(em_, name):
            text = em_.read_wide_string(name).lower() if name else ""
            return FAKE_NTDLL_HANDLE if text in ("ntdll.dll", "ntdll") else 0

        @em.handle("KERNEL32.DLL!FindResourceW", 3)
        def find_resource(em_, module, name, kind):
            self.find_calls += 1
            if not self.available or module != FAKE_NTDLL_HANDLE or name != 1 or kind != 16:
                return 0
            return FAKE_RESOURCE_INFO

        @em.handle("KERNEL32.DLL!SizeofResource", 2)
        def sizeof_resource(em_, module, info):
            return self.block_size if info == FAKE_RESOURCE_INFO else 0

        @em.handle("KERNEL32.DLL!LoadResource", 2)
        def load_resource(em_, module, info):
            return FAKE_RESOURCE_DATA if info == FAKE_RESOURCE_INFO else 0

        @em.handle("KERNEL32.DLL!LockResource", 1)
        def lock_resource(em_, data):
            return self.block_address if data == FAKE_RESOURCE_DATA else 0


def call_version(em, function, major=True, minor=True, build=True):
    cells = [em.scratch(struct.pack("<I", UNSET)) if wanted else 0 for wanted in (major, minor, build)]
    em.call(function, *cells)
    return tuple(em.read_u32(cell) if cell else None for cell in cells)


def build_version_emulator(block):
    em = PeEmulator()
    em.load(EXNTDLL)
    em.uc.mem_map(SHARED_USER_DATA, 0x1000)
    em.write_u32(SHARED_USER_DATA + 0x26C, 5)            # NtMajorVersion: Windows 2000
    em.write_u32(SHARED_USER_DATA + 0x270, 0)            # NtMinorVersion
    em.uc.mem_map(PEB_ADDRESS, 0x1000)
    em.write_u32(TEB_BASE + 0x30, PEB_ADDRESS)
    # the PEB of a program given another version (ExCompat writes these)
    em.write_u32(PEB_ADDRESS + 0xA4, 5)
    em.write_u32(PEB_ADDRESS + 0xA8, 1)
    em.uc.mem_write(PEB_ADDRESS + 0xAC, struct.pack("<H", 2600))
    machine = VersionMachine(em, block)
    return em, machine, em.export(EXNTDLL, "RtlGetNtVersionNumbers")


def test_version():
    block = bytearray(version_resource(W2K_NTDLL))
    fixed = block.find(struct.pack("<I", 0xFEEF04BD))
    file_version_ls = struct.unpack_from("<I", block, fixed + 12)[0]
    system_build = file_version_ls >> 16
    check(system_build == 2195, "Windows 2000's ntdll.dll is build 2195 (got %d)" % system_build)

    # XP's own answers, for the shape (its build constants)
    em = PeEmulator()
    em.load(XP_NTDLL)
    xp = call_version(em, em.export(XP_NTDLL, "RtlGetNtVersionNumbers"))
    check(xp == (5, 1, 0xF0000A28), "Windows XP's RtlGetNtVersionNumbers: %s" % (xp,))

    # Windows 2000 + ExWrapper: the system's version, not the PEB's
    em, machine, function = build_version_emulator(bytes(block))
    answer = call_version(em, function)
    check(answer == (5, 0, 0xF0000000 | system_build),
          "ExNtdll on Windows 2000: %s (want 5, 0, 0x%08X)" % (answer, 0xF0000000 | system_build))
    for wanted in ((False, False, False), (True, False, False), (False, True, False), (False, False, True),
                   (True, True, False), (False, True, True), (True, False, True)):
        partial = call_version(em, function, *wanted)
        expected = tuple(value if want else None for value, want in zip(answer, wanted))
        check(partial == expected, "outputs %s: %s (want %s)" % (wanted, partial, expected))
    finds = machine.find_calls
    call_version(em, function)
    call_version(em, function)
    check(machine.find_calls == finds, "the resource is read once (%d more reads)" % (machine.find_calls - finds))

    # a checked build's resource: VS_FF_DEBUG in the flags (and the mask)
    checked = bytearray(block)
    struct.pack_into("<I", checked, fixed + 24, struct.unpack_from("<I", checked, fixed + 24)[0] | 1)
    struct.pack_into("<I", checked, fixed + 28, struct.unpack_from("<I", checked, fixed + 28)[0] | 1)
    em, machine, function = build_version_emulator(bytes(checked))
    answer = call_version(em, function)
    check(answer == (5, 0, 0xC0000000 | system_build), "checked build: %s" % (answer,))

    # the flag outside the mask does not count
    unmasked = bytearray(block)
    struct.pack_into("<I", unmasked, fixed + 24, struct.unpack_from("<I", unmasked, fixed + 24)[0] & ~1)
    struct.pack_into("<I", unmasked, fixed + 28, struct.unpack_from("<I", unmasked, fixed + 28)[0] | 1)
    em, machine, function = build_version_emulator(bytes(unmasked))
    answer = call_version(em, function)
    check(answer == (5, 0, 0xF0000000 | system_build), "VS_FF_DEBUG outside the mask: %s" % (answer,))

    # no readable resource: the PEB's build (the last resort), not kept
    em, machine, function = build_version_emulator(bytes(block))
    machine.available = False
    answer = call_version(em, function)
    check(answer == (5, 0, 0xF0000000 | 2600), "no resource: the PEB's build, %s" % (answer,))
    machine.available = True
    answer = call_version(em, function)
    check(answer == (5, 0, 0xF0000000 | system_build), "the resource read once it is there: %s" % (answer,))

    # a damaged block (wrong signature, wrong key, too short) is not used
    for label, damage in (("signature", lambda b: struct.pack_into("<I", b, fixed, 0)),
                          ("key", lambda b: struct.pack_into("<H", b, 6, ord("X"))),
                          ("value length", lambda b: struct.pack_into("<H", b, 2, 10))):
        damaged = bytearray(block)
        damage(damaged)
        em, machine, function = build_version_emulator(bytes(damaged))
        answer = call_version(em, function)
        check(answer == (5, 0, 0xF0000000 | 2600), "damaged %s: the PEB's build, %s" % (label, answer))
    em, machine, function = build_version_emulator(bytes(block[:60]))
    answer = call_version(em, function)
    check(answer == (5, 0, 0xF0000000 | 2600), "truncated block: the PEB's build, %s" % (answer,))


def main():
    for path in (XP_NTDLL, W2K_NTDLL, EXNTDLL):
        if not os.path.exists(path):
            print("SKIP: %s not found" % path)
            return 0
    em = PeEmulator()
    em.load(XP_NTDLL)
    em.load(EXNTDLL)
    recorder = Recorder()
    comparator = em._stub_for("SUITE!Compare")
    em.handle("SUITE!Compare", 2, stdcall=False)(recorder.compare)
    cases = test_bsearch(em, em.export(XP_NTDLL, "bsearch"), em.export(EXNTDLL, "bsearch"), recorder, comparator)
    names = test_path_names()
    test_version()
    print("%d checks (%d bsearch cases, %d path names), %d failures" % (checks, cases, names, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
