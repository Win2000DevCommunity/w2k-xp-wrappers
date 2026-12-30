#!/usr/bin/env python3
"""
exversion_hosttest.py -- hold ExVersion.dll, and the Windows XP version rules
it shares with ExCompat.dll, to Windows XP SP3's own version functions -- and
to Windows 2000's, where ExVersion must answer as Windows 2000 -- on the build
host.

PART 1 -- THE RULES (modules/exversion/exversion_verify.c)
  Built natively (32-bit, AddressSanitizer + UndefinedBehaviorSanitizer) with
  exversion_hostdriver.c. Windows XP SP3's ntdll.dll runs in the Unicorn
  emulator (pe_emulator.py) over a PEB and shared user data this suite lays
  out. For every case the "current" version is what Windows XP's own
  RtlGetVersion makes of that data, and Windows XP's RtlVerifyVersionInfo is
  compared with ExvVerifyVersionInfo (and ExvVerifyResult with kernel32's
  mapping). The cases: each type bit with each condition 0..7 against values
  below, equal to and above the current ones; marked and unmarked condition
  masks; the hierarchy of major, minor and service pack (a condition handed
  down, a part that settles the comparison); the decimal-text comparison of
  the minor version and the service-pack minor number (2 against 10, negative
  values); the suite with VER_AND, VER_OR and other conditions; random
  requests, masks and machines. Also ExvPackVersion against Windows XP's
  kernel32!GetVersion, and Windows 2000's RtlGetVersion followed by
  ExvHideTerminalSuiteOnWorkstation against Windows XP's RtlGetVersion.

PART 2 -- THE SHIPPED ExVersion.dll
  The very binary the installer ships runs in one emulator beside Windows 2000
  SP4 + Update Rollup 1's kernel32.dll and ntdll.dll (its originals, which the
  augmented kernel32 keeps at the aliases 1132..1136) and Windows XP SP3's
  (the reference). Its kernel32 imports are served here: GetProcAddress gives
  the aliases and ntdll's routines, VirtualQuery says which module a call
  comes from (a synthetic image whose version resource gives product 14 or
  11, or no image at all), and ntdll's registry routines serve the module
  policy. Everything a caller can see is compared -- the return value, the
  last error (and whether one was set), and the whole output structure:
    * a module of the policy's product in a program that sees Windows 2000,
      and any module of a program given Windows XP SP3 (its PEB), get exactly
      what Windows XP SP3's own functions give on a Windows XP SP3 machine with
      the same suite and product type;
    * the Direct3D runtime -- an image whose export directory names it
      d3d9.dll or D3D8.DLL -- in a program given Windows XP SP3 gets exactly
      what Windows XP SP3's own functions give on the RUNNING system's numbers
      (5.0, ntdll's build 2195, the service pack of the CSDVersion value the
      kernel reads at boot: 4, 3 or none), read once per process -- in
      ExVersion's DllMain, before ExCompat could present the record -- and
      read again after a failed read; an image named d3d9x.dll is not the
      runtime;
      in a program that sees Windows 2000 the runtime gets Windows 2000's own
      answers;
    * every other module, and every module while the policy is absent, names
      no product, is malformed or cannot be read, gets exactly what Windows
      2000's own functions give; an unreadable policy is read again later;
    * Windows' own modules -- an image whose file the memory manager names in
      the system directory (or a folder below it) or in the side-by-side
      store, both found from ntdll.dll's own file name -- in a program given
      Windows XP SP3 get exactly what Windows XP SP3's own functions give on
      the RUNNING system's numbers, whatever the case of the names, the drive
      or the name of the Windows folder; a folder whose name merely begins
      like system32, the program's own executable in the system directory,
      and a file whose name cannot be read keep the program's version; a
      module of the policy's product in the system directory keeps the
      policy's; in a program that sees Windows 2000 such a module gets
      Windows 2000's own answers. (NtQueryVirtualMemory, information class
      MemorySectionName, is served here with the file names each case lays
      out.)
    * Windows Installer's engine -- an image in the system directory whose
      export directory names it msi.dll -- sees what the program sees: it
      asks for the packages it installs.

The Windows DLLs are the user's own files (never part of this repository):
  EXW_XP_NTDLL, EXW_XP_KERNEL32     Windows XP SP3, 5.1.2600.5512
                                    (default /tmp/claude-0/xp-system32/...)
  EXW_W2K_NTDLL, EXW_W2K_KERNEL32   Windows 2000 SP4 + Update Rollup 1,
                                    5.0.2195.7006 (default /tmp/claude-0/w2kpristine/...)
  EXW_EXVERSION                     default build/ExVersion.dll
A part whose files are missing is reported as skipped.

Usage:  python3 test/host/exversion_hosttest.py [--cases N]
Exit status 0 = every check passed.
"""
import argparse
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, LineDriver, build_driver, check, report, temporary_path   # noqa: E402
import pefile                                                                                   # noqa: E402
from pe_emulator import PeEmulator, RETURN_SENTINEL, TEB_BASE                                   # noqa: E402
import imageversion_hosttest as images                                                          # noqa: E402

XP_NTDLL = os.environ.get("EXW_XP_NTDLL", "/tmp/claude-0/xp-system32/NTDLL.DLL")
XP_KERNEL32 = os.environ.get("EXW_XP_KERNEL32", "/tmp/claude-0/xp-system32/KERNEL32.DLL")
W2K_NTDLL = os.environ.get("EXW_W2K_NTDLL", "/tmp/claude-0/w2kpristine/NTDLL.DLL")
W2K_KERNEL32 = os.environ.get("EXW_W2K_KERNEL32", "/tmp/claude-0/w2kpristine/KERNEL32.DLL")
EXVERSION = os.environ.get("EXW_EXVERSION", os.path.join(ROOT, "build", "ExVersion.dll"))
DRIVER = temporary_path("exversion_hostdriver")

# Where the suite lays out the process: the PEB, the shared user data.
PEB_BASE = 0x7FFDF000
SHARED_USER_DATA = 0x7FFE0000
TEB_LAST_ERROR = TEB_BASE + 0x34
UNTOUCHED_LAST_ERROR = 0xDEADBEEF

# The modules a call can come from: (base, product major or None for an image
# without a version resource). "Not an image" is the stack-like private memory.
CALLER_OFFICE = 0x40000000          # product 14 (the Office 2010 family)
CALLER_OTHER = 0x41000000           # product 11
CALLER_NO_VERSION = 0x42000000      # an image with no version resource
CALLER_D3D9 = 0x43000000            # export name "d3d9.dll" (Direct3D 9), no version resource
CALLER_D3D8 = 0x44000000            # export name "D3D8.DLL" (Direct3D 8), product 5
CALLER_NEAR_D3D = 0x45000000        # export name "d3d9x.dll": not the runtime
CALLER_INSTALLER = 0x46000000       # export name "MSI.dll": Windows Installer's engine
CALLER_NEAR_INSTALLER = 0x47000000  # export name "msip.dll": one of Windows' other modules
CALLER_PRIVATE = None               # not an image at all

# The keys ExVersion reads (NT paths, compared without case).
APPCOMPAT_KEY = "\\registry\\machine\\software\\exwrapper\\appcompat"
WINDOWS_CONTROL_KEY = "\\registry\\machine\\system\\currentcontrolset\\control\\windows"
APPCOMPAT_KEY_HANDLE, WINDOWS_CONTROL_KEY_HANDLE = 0xABC, 0xCDE

POLICY_VALUE = "5.1.2600.3 product=14"
ALIAS_FIRST = 1132
VERSION_FUNCTIONS = ("GetVersion", "GetVersionExA", "GetVersionExW", "VerifyVersionInfoA", "VerifyVersionInfoW")

VER_MINORVERSION, VER_MAJORVERSION, VER_BUILDNUMBER, VER_PLATFORMID = 1, 2, 4, 8
VER_SERVICEPACKMINOR, VER_SERVICEPACKMAJOR, VER_SUITENAME, VER_PRODUCT_TYPE = 0x10, 0x20, 0x40, 0x80
TYPE_BITS = (VER_MINORVERSION, VER_MAJORVERSION, VER_BUILDNUMBER, VER_PLATFORMID,
             VER_SERVICEPACKMINOR, VER_SERVICEPACKMAJOR, VER_SUITENAME, VER_PRODUCT_TYPE)

STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_BUFFER_OVERFLOW = 0x80000005
STATUS_INVALID_ADDRESS = 0xC0000141
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
MEMORY_SECTION_NAME = 2             # NtQueryVirtualMemory's information class

# The files the memory manager names (NT paths), as a machine with Windows in
# C:\WINNT lays them out; a case can lay out others.
NTDLL_FILE = "\\Device\\HarddiskVolume1\\WINNT\\system32\\ntdll.dll"
PROGRAM_FOLDER = "\\Device\\HarddiskVolume1\\Program Files\\Probe\\"


# --------------------------------------------------------------------------
# A machine: what the PEB and the shared user data say.
# --------------------------------------------------------------------------
class Machine:
    def __init__(self, major, minor, build, platform, sp_major, sp_minor, csd_text, suite, product_type,
                 nt_major=None, nt_minor=None):
        self.major, self.minor, self.build, self.platform = major, minor, build, platform
        self.sp_major, self.sp_minor, self.csd_text = sp_major, sp_minor, csd_text
        self.suite, self.product_type = suite, product_type
        self.nt_major = major if nt_major is None else nt_major      # the running system's version
        self.nt_minor = minor if nt_minor is None else nt_minor

    def with_changes(self, **changes):
        copy = Machine(self.major, self.minor, self.build, self.platform, self.sp_major, self.sp_minor,
                       self.csd_text, self.suite, self.product_type, self.nt_major, self.nt_minor)
        for name, value in changes.items():
            setattr(copy, name, value)
        return copy


def xp_sp3(suite, product_type):
    return Machine(5, 1, 2600, 2, 3, 0, "Service Pack 3", suite, product_type)


def w2k_sp4(suite, product_type):
    return Machine(5, 0, 2195, 2, 4, 0, "Service Pack 4", suite, product_type)


def map_process(em):
    """A PEB (pointed at by the TEB) and the shared user data."""
    em.uc.mem_map(PEB_BASE, 0x1000)
    em.uc.mem_map(SHARED_USER_DATA, 0x1000)
    em.write_u32(TEB_BASE + 0x30, PEB_BASE)


def apply_machine(em, machine):
    peb = PEB_BASE
    em.write_u32(peb + 0xA4, machine.major)
    em.write_u32(peb + 0xA8, machine.minor)
    em.uc.mem_write(peb + 0xAC, struct.pack("<HBB", machine.build & 0xFFFF, machine.sp_minor & 0xFF,
                                            machine.sp_major & 0xFF))
    em.write_u32(peb + 0xB0, machine.platform)
    text_address = peb + 0x800
    if machine.csd_text is None:
        pointer = 0
    else:
        em.uc.mem_write(text_address, machine.csd_text.encode("utf-16-le") + b"\0\0")
        pointer = text_address
    em.write_u32(peb + 0x1E0, pointer)          # Windows 2000: PEB.CSDVersion.Buffer
    em.write_u32(peb + 0x1F4, pointer)          # Windows XP:   PEB.CSDVersion.Buffer
    shared = SHARED_USER_DATA
    em.write_u32(shared + 0x264, machine.product_type)                 # NtProductType
    em.uc.mem_write(shared + 0x268, b"\x01")                           # ProductTypeIsValid
    em.write_u32(shared + 0x26C, machine.nt_major)
    em.write_u32(shared + 0x270, machine.nt_minor)
    em.uc.mem_write(shared + 0x2D0, struct.pack("<H", machine.suite & 0xFFFF))


# --------------------------------------------------------------------------
# OSVERSIONINFO structures
# --------------------------------------------------------------------------
def version_info_w(size, major, minor, build, platform, sp_major, sp_minor, suite, product_type, reserved=0,
                   text=""):
    data = struct.pack("<IIIII", size, major & 0xFFFFFFFF, minor & 0xFFFFFFFF, build & 0xFFFFFFFF,
                       platform & 0xFFFFFFFF)
    data += text.encode("utf-16-le").ljust(256, b"\0")
    data += struct.pack("<HHHBB", sp_major & 0xFFFF, sp_minor & 0xFFFF, suite & 0xFFFF, product_type & 0xFF,
                        reserved & 0xFF)
    return data


def version_info_a(size, major, minor, build, platform, sp_major, sp_minor, suite, product_type, reserved=0):
    data = struct.pack("<IIIII", size, major & 0xFFFFFFFF, minor & 0xFFFFFFFF, build & 0xFFFFFFFF,
                       platform & 0xFFFFFFFF)
    data += b"\0" * 128
    data += struct.pack("<HHHBB", sp_major & 0xFFFF, sp_minor & 0xFFFF, suite & 0xFFFF, product_type & 0xFF,
                        reserved & 0xFF)
    return data


def unpack_current(data):
    """The eight members RtlVerifyVersionInfo compares, from an OSVERSIONINFOEXW."""
    major, minor, build, platform = struct.unpack_from("<IIII", data, 4)
    sp_major, sp_minor, suite, product_type = struct.unpack_from("<HHHB", data, 0x114)
    return (major, minor, build, platform, sp_major, sp_minor, suite, product_type)


# --------------------------------------------------------------------------
# Requests and condition masks
# --------------------------------------------------------------------------
def set_condition(mask, type_bit, condition):
    """VerSetConditionMask (identical in Windows 2000 SP4 and Windows XP)."""
    if type_bit == 0:
        return 0
    index = type_bit.bit_length()
    return (mask | ((condition & 7) << (index * 3 - 3)) | (1 << 63)) & ((1 << 64) - 1)


def near(rng, value, bits=32):
    """A value related to `value`: equal, one below or above, or extreme."""
    limit = (1 << bits) - 1
    return rng.choice([value, value, (value + 1) & limit, (value - 1) & limit, 0, limit,
                       (1 << (bits - 1)) & limit, ((1 << (bits - 1)) - 1) & limit, rng.getrandbits(bits)])


def random_machine(rng):
    return Machine(major=rng.choice([4, 5, 5, 6, rng.getrandbits(32)]),
                   minor=rng.choice([0, 1, 2, 10, 20, 9, rng.getrandbits(32)]),
                   build=rng.choice([1381, 2195, 2600, 3790, rng.getrandbits(16)]),
                   platform=rng.choice([0, 1, 2, 2, rng.getrandbits(32)]),
                   sp_major=rng.choice([0, 1, 2, 3, 4, 10, rng.getrandbits(8)]),
                   sp_minor=rng.choice([0, 0, 1, 2, 10, rng.getrandbits(8)]),
                   csd_text="Service Pack 3",
                   suite=rng.choice([0, 0x100, 0x110, 0x10, 0x300, rng.getrandbits(16)]),
                   product_type=rng.choice([0, 1, 1, 2, 3]))


def random_request(rng, machine):
    return dict(major=near(rng, machine.major), minor=rng.choice([near(rng, machine.minor), 1, 2, 10, 20, 100]),
                build=near(rng, machine.build), platform=near(rng, machine.platform),
                sp_major=near(rng, machine.sp_major, 16), sp_minor=near(rng, machine.sp_minor, 16),
                suite=rng.choice([0, machine.suite, machine.suite | (1 << rng.randrange(16)),
                                  1 << rng.randrange(16), rng.getrandbits(16)]),
                product_type=rng.choice([machine.product_type, 1, 2, 3, rng.getrandbits(8)]))


def random_mask(rng):
    kind = rng.randrange(6)
    if kind <= 2:                                                   # what programs build
        mask = 0
        for bit in TYPE_BITS:
            if rng.random() < 0.6:
                mask = set_condition(mask, bit, rng.choice([1, 2, 3, 4, 5, 6, 7, 0, rng.randrange(8)]))
        return mask if mask else set_condition(0, rng.choice(TYPE_BITS), rng.randrange(8))
    if kind == 3:                                                   # unmarked, small
        return rng.getrandbits(24)
    if kind == 4:                                                   # unmarked, anything
        return rng.getrandbits(63)
    return rng.getrandbits(64)                                      # anything


def random_type_mask(rng):
    return rng.choice([rng.getrandbits(8), rng.getrandbits(8), rng.choice(TYPE_BITS), 0, rng.getrandbits(32),
                       VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR,
                       VER_MAJORVERSION | VER_MINORVERSION])


# --------------------------------------------------------------------------
# PART 1 -- the rules against Windows XP's ntdll
# --------------------------------------------------------------------------
class XpRules:
    """Windows XP SP3's ntdll (and kernel32's GetVersion) in an emulator."""

    def __init__(self):
        self.em = PeEmulator()
        map_process(self.em)
        self.em.load(XP_NTDLL)
        self.em.load(XP_KERNEL32)
        self.em.link(XP_KERNEL32, "ntdll.dll", XP_NTDLL)
        self.rtl_verify = self.em.export(XP_NTDLL, "RtlVerifyVersionInfo")
        self.rtl_get_version = self.em.export(XP_NTDLL, "RtlGetVersion")
        self.get_version = self.em.export(XP_KERNEL32, "GetVersion")

    def current(self, machine):
        """What Windows XP's RtlGetVersion reports for `machine` (OSVERSIONINFOEXW)."""
        apply_machine(self.em, machine)
        address = self.em.scratch(version_info_w(0x11C, 0, 0, 0, 0, 0, 0, 0, 0))
        status = self.em.call(self.rtl_get_version, address)
        check(status == 0, "XP's RtlGetVersion succeeds")
        return self.em.read(address, 0x11C)

    def verify(self, machine, request, type_mask, mask):
        apply_machine(self.em, machine)
        address = self.em.scratch(version_info_w(0x11C, **request))
        return self.em.call(self.rtl_verify, address, type_mask, mask & 0xFFFFFFFF, mask >> 32)

    def packed_version(self, machine):
        apply_machine(self.em, machine)
        return self.em.call(self.get_version)


def driver_verify(driver, request, type_mask, mask, current):
    fields = ("major", "minor", "build", "platform", "sp_major", "sp_minor", "suite", "product_type")
    reply = driver.call("verify", *(["%#x" % request[name] for name in fields] +
                                    ["%#x" % type_mask, "%#x" % (mask & 0xFFFFFFFF), "%#x" % (mask >> 32)] +
                                    ["%#x" % value for value in current]))
    parts = dict(part.split("=") for part in reply.split())
    return int(parts["status"], 16), int(parts["result"]), int(parts["error"])


def expected_win32(status):
    """kernel32!VerifyVersionInfoW's mapping, as disassembled (0x7C81FB0E)."""
    if status == 0xC000000D:
        return 0, 160
    if status == 0xC0000059:
        return 0, 1150
    return 1, 0


def rules_part(arguments):
    print("== part 1: Windows XP's version rules (exversion_verify.c) against XP's ntdll ==")
    build_driver(DRIVER, [os.path.join(HERE, "exversion_hostdriver.c"),
                          os.path.join(ROOT, "modules", "exversion", "exversion_verify.c")],
                 include_dirs=[os.path.join(ROOT, "modules", "exversion")], target_32bit=True)
    driver = LineDriver(DRIVER)
    xp = XpRules()
    rng = random.Random(20261209)
    compared = differences = 0
    verdicts = {}

    def compare(machine, request, type_mask, mask, label):
        nonlocal compared, differences
        current = unpack_current(xp.current(machine))
        xp_status = xp.verify(machine, request, type_mask, mask)
        status, result, error = driver_verify(driver, request, type_mask, mask, current)
        compared += 1
        verdicts[xp_status] = verdicts.get(xp_status, 0) + 1
        same = (status == xp_status and (result, error) == expected_win32(xp_status))
        if not same:
            differences += 1
            if differences <= 15:
                print("   DIFF %s: type=%#x mask=%#018x request=%s current=%s: XP %#x, ours %#x (%d, %d)" % (
                    label, type_mask, mask, request, current, xp_status, status, result, error))

    # Systematic: each type bit, each condition, values below / equal / above.
    base = w2k_sp4(0x100, 1).with_changes(minor=1, sp_minor=1)
    fields = {VER_MAJORVERSION: "major", VER_MINORVERSION: "minor", VER_BUILDNUMBER: "build",
              VER_PLATFORMID: "platform", VER_SERVICEPACKMAJOR: "sp_major", VER_SERVICEPACKMINOR: "sp_minor",
              VER_PRODUCT_TYPE: "product_type", VER_SUITENAME: "suite"}
    machine_values = dict(major=base.major, minor=base.minor, build=base.build, platform=base.platform,
                          sp_major=base.sp_major, sp_minor=base.sp_minor, suite=base.suite,
                          product_type=base.product_type)
    for bit in TYPE_BITS:
        name = fields[bit]
        for condition in range(8):
            for delta in (-1, 0, 1, 9):
                request = dict(machine_values)
                request[name] = (machine_values[name] + delta) & (0xFF if name == "product_type" else 0xFFFF)
                for marked in (True, False):
                    mask = set_condition(0, bit, condition) if marked else (condition | condition << 2 |
                                                                             condition << 4 | condition << 16)
                    compare(base, request, bit, mask, "type %#x condition %d delta %d marked=%s" % (
                        bit, condition, delta, marked))
    # The hierarchy and the decimal text: minor versions and service-pack minors.
    for current_minor, requested_minor in ((1, 10), (2, 10), (10, 2), (10, 10), (0, 0xFFFFFFFF),
                                           (0xFFFFFFFF, 0), (0x80000000, 7), (19, 2), (100, 99)):
        for condition in range(1, 6):
            for major_condition in (1, 3, 5):
                machine = base.with_changes(minor=current_minor)
                request = dict(machine_values, minor=requested_minor)
                mask = set_condition(set_condition(0, VER_MAJORVERSION, major_condition), VER_MINORVERSION,
                                     condition)
                compare(machine, request, VER_MAJORVERSION | VER_MINORVERSION, mask, "decimal minor")
                request = dict(machine_values, sp_minor=requested_minor & 0xFFFF)
                compare(machine.with_changes(sp_minor=current_minor & 0xFF), request,
                        VER_SERVICEPACKMINOR | VER_SERVICEPACKMAJOR,
                        set_condition(set_condition(0, VER_SERVICEPACKMAJOR, major_condition),
                                      VER_SERVICEPACKMINOR, condition), "decimal service-pack minor")
    # The suite: AND / OR / other, the type mask with and without VER_SUITENAME.
    for current_suite in (0, 0x100, 0x110, 0x112, 0xFFFF):
        for requested_suite in (0, 0x100, 0x10, 0x110, 0x2, 0x8000, 0xFFFF):
            for condition in range(8):
                for type_mask in (VER_SUITENAME, VER_SUITENAME | VER_MAJORVERSION, VER_MAJORVERSION):
                    for mask in (set_condition(set_condition(0, VER_SUITENAME, condition), VER_MAJORVERSION, 3),
                                 condition | (3 << 4)):
                        compare(base.with_changes(suite=current_suite), dict(machine_values, suite=requested_suite),
                                type_mask, mask, "suite")
    # Random.
    for _ in range(arguments.cases):
        machine = random_machine(rng)
        compare(machine, random_request(rng, machine), random_type_mask(rng), random_mask(rng), "random")
    check(differences == 0, "%d cases: ExvVerifyVersionInfo identical to Windows XP's RtlVerifyVersionInfo" %
          compared, differences)
    print("   %d cases compared; Windows XP's verdicts: %s" % (
        compared, ", ".join("%#x x%d" % item for item in sorted(verdicts.items()))))
    check(len(verdicts) == 3, "the cases reach all three verdicts (success, mismatch, invalid parameter)")

    # GetVersion's packing.
    packing_differences = 0
    for _ in range(2000):
        machine = random_machine(rng)
        xp_value = xp.packed_version(machine)
        ours = int(driver.call("pack", "%#x" % machine.major, "%#x" % machine.minor, "%#x" % machine.build,
                               "%#x" % machine.platform).split("=")[1], 16)
        if ours != xp_value:
            packing_differences += 1
    check(packing_differences == 0, "ExvPackVersion is Windows XP's GetVersion (2000 machines)", packing_differences)
    check(xp.packed_version(xp_sp3(0, 1)) == 0x0A280105, "Windows XP SP3's GetVersion is 0x0A280105")

    # Windows 2000's RtlGetVersion + the workstation suite rule == Windows XP's RtlGetVersion.
    if os.path.exists(W2K_NTDLL):
        w2k = PeEmulator()
        map_process(w2k)
        w2k.load(W2K_NTDLL)
        w2k_get_version = w2k.export(W2K_NTDLL, "RtlGetVersion")
        rule_differences = 0
        for _ in range(500):
            machine = random_machine(rng)
            xp_current = unpack_current(xp.current(machine))
            apply_machine(w2k, machine)
            address = w2k.scratch(version_info_w(0x11C, 0, 0, 0, 0, 0, 0, 0, 0))
            w2k.call(w2k_get_version, address)
            w2k_current = list(unpack_current(w2k.read(address, 0x11C)))
            w2k_current[6] = int(driver.call("hide", "%#x" % w2k_current[6], "%#x" % w2k_current[7]).split("=")[1],
                                 16)
            if tuple(w2k_current) != xp_current:
                rule_differences += 1
                if rule_differences <= 5:
                    print("   DIFF RtlGetVersion: W2K+rule %s, XP %s" % (w2k_current, xp_current))
        check(rule_differences == 0,
              "Windows 2000's RtlGetVersion with the workstation suite rule is Windows XP's (500 machines)",
              rule_differences)
    else:
        print("   (no Windows 2000 ntdll.dll -- RtlGetVersion comparison skipped)")
    driver.process.stdin.close()
    driver.process.wait()


# --------------------------------------------------------------------------
# PART 2 -- the shipped ExVersion.dll
# --------------------------------------------------------------------------
class Policy:
    """What ntdll's registry routines answer about HKLM\\SOFTWARE\\ExWrapper\\AppCompat, "*"."""

    def __init__(self, value=POLICY_VALUE, key_status=0, value_type=1):
        self.value, self.key_status, self.value_type = value, key_status, value_type
        self.reads = 0


class SystemServicePack:
    """What ntdll's registry routines answer about
    HKLM\\SYSTEM\\CurrentControlSet\\Control\\Windows, CSDVersion -- the
    REG_DWORD (major << 8 | minor) the kernel reads at boot. None: no value."""

    def __init__(self, csd_version=0x400, key_status=0, value_type=4):
        self.csd_version, self.key_status, self.value_type = csd_version, key_status, value_type
        self.reads = 0

    def machine(self, suite, product_type):
        """The running system this value describes, as a Windows 2000 SP4 machine's PEB would."""
        major = (self.csd_version or 0) >> 8 if self.value_type == 4 else 0
        return w2k_sp4(suite, product_type).with_changes(
            sp_major=major, sp_minor=0, csd_text="Service Pack %d" % major if major else "")


class ExVersionWorld:
    """ExVersion.dll beside Windows 2000's and Windows XP's kernel32/ntdll."""

    def __init__(self, policy, run_dll_main=True, aliases=True, system=None, ntdll_file=NTDLL_FILE):
        self.policy = policy
        self.system = system if system is not None else SystemServicePack()
        self.caller = CALLER_OFFICE
        # The file each image is a view of (None: the memory manager cannot name it).
        self.ntdll_file = ntdll_file
        self.caller_files = {base: PROGRAM_FOLDER + "probe%x.dll" % (base >> 24)
                             for base in (CALLER_OFFICE, CALLER_OTHER, CALLER_NO_VERSION,
                                          CALLER_D3D9, CALLER_D3D8, CALLER_NEAR_D3D)}
        self.section_name_queries = 0
        em = self.em = PeEmulator()
        map_process(em)
        self.w2k_ntdll = em.load(W2K_NTDLL)
        self.w2k_kernel32 = em.load(W2K_KERNEL32)
        em.link(W2K_KERNEL32, "ntdll.dll", W2K_NTDLL)
        em.load(XP_NTDLL)
        em.load(XP_KERNEL32)
        em.link(XP_KERNEL32, "ntdll.dll", XP_NTDLL)
        self.exversion = em.load(EXVERSION)
        self._map_caller_images()
        self.ansi_stub = self._serve("NTDLL.DLL!RtlUnicodeStringToAnsiString", 3, self._unicode_to_ansi)
        for kernel32 in (W2K_KERNEL32, XP_KERNEL32):
            self._repoint_import(kernel32, "RtlUnicodeStringToAnsiString", self.ansi_stub)
        self.registry_stubs = {
            "NtOpenKey": self._serve("NTDLL.DLL!NtOpenKey", 3, self._nt_open_key),
            "NtQueryValueKey": self._serve("NTDLL.DLL!NtQueryValueKey", 6, self._nt_query_value_key),
            "NtClose": self._serve("NTDLL.DLL!NtClose", 1, lambda em, handle: 0),
        }
        self.query_virtual_memory_stub = self._serve("NTDLL.DLL!NtQueryVirtualMemory", 6,
                                                     self._nt_query_virtual_memory)
        self.registry_stubs["NtQueryVirtualMemory"] = self.query_virtual_memory_stub
        self.aliases = aliases
        self._serve_kernel32_imports()
        self.functions = {name: em.export(EXVERSION, name) for name in VERSION_FUNCTIONS}
        self.w2k = {name: em.export(W2K_KERNEL32, name) for name in VERSION_FUNCTIONS}
        self.xp = {name: em.export(XP_KERNEL32, name) for name in VERSION_FUNCTIONS}
        if run_dll_main:
            # The kernel fills the shared user data before any code of a process
            # runs, and ExVersion's DllMain reads the running system from it.
            apply_machine(em, w2k_sp4(0, 1))
            em.call(em.entry_point(EXVERSION), self.exversion, 1, 0)

    # ---- the process's modules ------------------------------------------
    def _map_caller_images(self):
        for base, product in ((CALLER_OFFICE, 14), (CALLER_OTHER, 11), (CALLER_NO_VERSION, None)):
            if product is None:
                resources = images.resource_section({3: [(1, [(0x409, b"\x28\0\0\0" + b"\0" * 36)])]})
            else:
                resources = images.resource_section({16: [(1, [(0x409, images.version_block(product, 0))])]})
            image = images.pe_image(resources)
            size = images.SECTION_RVA + (len(resources) + 0xFFF) // 0x1000 * 0x1000
            self.em.uc.mem_map(base, size)
            self.em.uc.mem_write(base, image[:images.FILE_ALIGNMENT])
            self.em.uc.mem_write(base + images.SECTION_RVA, resources)
        # The Direct3D runtime and a near miss, recognised by their export names.
        product5 = images.resource_section({16: [(1, [(0x409, images.version_block(5, 3))])]})
        for base, image in ((CALLER_D3D9, images.pe_image_with_exports(b"d3d9.dll\0")),
                            (CALLER_D3D8, images.pe_image_with_exports(b"D3D8.DLL\0", resources=product5)),
                            (CALLER_NEAR_D3D, images.pe_image_with_exports(b"d3d9x.dll\0")),
                            (CALLER_INSTALLER, images.pe_image_with_exports(b"MSI.dll\0")),
                            (CALLER_NEAR_INSTALLER, images.pe_image_with_exports(b"msip.dll\0"))):
            self._map_image_bytes(base, image)

    def _map_image_bytes(self, base, image):
        """Map a PE image built in memory as the loader would: the headers, and
        each section's raw data at its RVA, in one view of SizeOfImage."""
        pe = pefile.PE(data=image)
        self.em.uc.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF)
        self.em.uc.mem_write(base, image[:pe.OPTIONAL_HEADER.SizeOfHeaders])
        for section in pe.sections:
            data = section.get_data()
            if data:
                self.em.uc.mem_write(base + section.VirtualAddress, data)

    def _serve(self, qualified_name, argument_count, function):
        stub = self.em._stub_for(qualified_name)
        self.em.handle(qualified_name, argument_count)(function)
        return stub

    def _repoint_import(self, importer, name, address):
        _, pe = self.em.modules[importer.lower()]
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for item in entry.imports:
                if item.name and item.name.decode() == name:
                    self.em.write_u32(item.address, address)

    def _mapped(self, address, size):
        end = address + max(size, 1)
        for begin, last, _ in self.em.uc.mem_regions():
            if begin <= address and end - 1 <= last:
                return True
        return False

    # ---- ntdll services ExVersion and both kernel32s reach ----------------
    @staticmethod
    def _unicode_to_ansi(em, destination, source, allocate):
        length, _ = struct.unpack("<HH", em.read(source, 4))
        text = em.read(em.read_u32(source + 4), length).decode("utf-16-le")
        encoded = text.encode("cp1252", "replace")
        maximum = struct.unpack("<H", em.read(destination + 2, 2))[0]
        status = 0
        if len(encoded) >= maximum:
            if maximum == 0:
                return STATUS_BUFFER_OVERFLOW
            encoded = encoded[:maximum - 1]
            status = STATUS_BUFFER_OVERFLOW
        em.uc.mem_write(em.read_u32(destination + 4), encoded + b"\0")
        em.uc.mem_write(destination, struct.pack("<H", len(encoded)))
        return status

    def _nt_query_virtual_memory(self, em, process, address, information_class, information, length,
                                 return_length):
        """MemorySectionName: the NT path of the file the region at `address` is
        a view of -- a UNICODE_STRING, then its characters and a terminator."""
        check(process == 0xFFFFFFFF and information_class == MEMORY_SECTION_NAME,
              "ExVersion asks the memory manager only for MemorySectionName in its own process",
              (hex(process), information_class))
        self.section_name_queries += 1
        if address == self.query_virtual_memory_stub:
            name = self.ntdll_file                      # the routine lies in ntdll.dll
        else:
            name = self.caller_files.get(address)
            check(address in self.caller_files, "ExVersion asks only about ntdll and the calling image",
                  hex(address))
        if name is None:
            return STATUS_INVALID_ADDRESS
        data = name.encode("utf-16-le")
        needed = 8 + len(data) + 2
        if return_length:
            em.write_u32(return_length, needed)
        if length < needed:
            return STATUS_BUFFER_OVERFLOW
        em.uc.mem_write(information, struct.pack("<HHI", len(data), len(data) + 2, information + 8) + data + b"\0\0")
        return 0

    def _nt_open_key(self, em, key_pointer, access, attributes):
        name = em.read_u32(attributes + 8)
        length = struct.unpack("<H", em.read(name, 2))[0]
        path = em.read(em.read_u32(name + 4), length).decode("utf-16-le").lower()
        check(path in (APPCOMPAT_KEY, WINDOWS_CONTROL_KEY),
              "ExVersion opens only HKLM\\SOFTWARE\\ExWrapper\\AppCompat and "
              "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Windows", path)
        check(access == 1, "ExVersion asks only for KEY_QUERY_VALUE", hex(access))
        source, handle = ((self.policy, APPCOMPAT_KEY_HANDLE) if path == APPCOMPAT_KEY
                          else (self.system, WINDOWS_CONTROL_KEY_HANDLE))
        source.reads += 1
        if source.key_status:
            return source.key_status
        em.write_u32(key_pointer, handle)
        return 0

    def _nt_query_value_key(self, em, key, value_name, information_class, information, length, result_length):
        name_length = struct.unpack("<H", em.read(value_name, 2))[0]
        name = em.read(em.read_u32(value_name + 4), name_length).decode("utf-16-le")
        check(information_class == 2 and ((key == APPCOMPAT_KEY_HANDLE and name == "*") or
                                          (key == WINDOWS_CONTROL_KEY_HANDLE and name == "CSDVersion")),
              "ExVersion reads \"*\" or \"CSDVersion\" as KeyValuePartialInformation",
              (hex(key), name, information_class))
        if key == APPCOMPAT_KEY_HANDLE:
            if self.policy.value is None:
                return STATUS_OBJECT_NAME_NOT_FOUND
            data, value_type = self.policy.value.encode("utf-16-le") + b"\0\0", self.policy.value_type
        else:
            if self.system.csd_version is None:
                return STATUS_OBJECT_NAME_NOT_FOUND
            data, value_type = struct.pack("<I", self.system.csd_version), self.system.value_type
        needed = 12 + len(data)
        if result_length:
            em.write_u32(result_length, needed)
        if length < needed:
            return STATUS_BUFFER_OVERFLOW
        em.uc.mem_write(information, struct.pack("<III", 0, value_type, len(data)) + data)
        return 0

    # ---- ExVersion's kernel32 imports ------------------------------------
    def _serve_kernel32_imports(self):
        em = self.em
        world = self

        @em.handle("KERNEL32.DLL!DisableThreadLibraryCalls", 1)
        def disable_thread_library_calls(em, module):
            return 1

        @em.handle("KERNEL32.DLL!GetModuleHandleW", 1)
        def get_module_handle(em, name):
            module = em.read_wide_string(name).lower()
            return {"kernel32.dll": world.w2k_kernel32, "ntdll.dll": world.w2k_ntdll}.get(module, 0)

        @em.handle("KERNEL32.DLL!GetProcAddress", 2)
        def get_proc_address(em, module, name):
            if module == world.w2k_kernel32:
                if name < 0x10000:
                    index = name - ALIAS_FIRST
                    if world.aliases and 0 <= index < len(VERSION_FUNCTIONS):
                        return world.w2k[VERSION_FUNCTIONS[index]]
                    return 0
                # an augmented kernel32 without aliases: the name leads back to ExVersion
                text = em.read_c_string(name).decode()
                return world.functions.get(text, 0)
            if module == world.w2k_ntdll:
                text = em.read_c_string(name).decode()
                if text in world.registry_stubs:
                    return world.registry_stubs[text]
                if text == "RtlUnicodeStringToAnsiString":
                    return world.ansi_stub
                return em.export(W2K_NTDLL, text)
            return 0

        @em.handle("KERNEL32.DLL!InterlockedExchange", 2)
        def interlocked_exchange(em, target, value):
            old = em.read_u32(target)
            em.write_u32(target, value)
            return old

        @em.handle("KERNEL32.DLL!InterlockedCompareExchange", 3)
        def interlocked_compare_exchange(em, target, exchange, comparand):
            old = em.read_u32(target)
            if old == comparand:
                em.write_u32(target, exchange)
            return old

        @em.handle("KERNEL32.DLL!IsBadReadPtr", 2)
        def is_bad_read_ptr(em, address, size):
            return 0 if world._mapped(address, size) else 1

        @em.handle("KERNEL32.DLL!SetLastError", 1)
        def set_last_error(em, error):
            em.write_u32(TEB_LAST_ERROR, error)

        @em.handle("KERNEL32.DLL!VirtualQuery", 3)
        def virtual_query(em, address, buffer, size):
            check(address == RETURN_SENTINEL, "ExVersion asks about the address its call returns to", hex(address))
            if world.caller is CALLER_PRIVATE:
                information = struct.pack("<IIIIIII", address & ~0xFFF, address & ~0xFFF, 4, 0x1000,
                                          0x1000, 4, 0x20000)                         # MEM_PRIVATE
            else:
                information = struct.pack("<IIIIIII", world.caller + 0x1000, world.caller, 0x80, 0x1000,
                                          0x1000, 0x20, 0x1000000)                    # MEM_IMAGE
            em.uc.mem_write(buffer, information)
            return 28

    # ---- calls -----------------------------------------------------------
    def call(self, function, *arguments):
        self.em.write_u32(TEB_LAST_ERROR, UNTOUCHED_LAST_ERROR)
        result = self.em.call(function, *arguments)
        return result, self.em.read_u32(TEB_LAST_ERROR)


def outcome(world, function, name, case):
    """Run one case of `name` through `function`; everything a caller sees."""
    kind = case[0]
    if name == "GetVersion":
        return world.call(function)
    if name in ("GetVersionExW", "GetVersionExA"):
        size = case[1]
        buffer = world.em.scratch(struct.pack("<I", size) + b"\xCC" * 0x200)
        result, error = world.call(function, buffer)
        return result, error, world.em.read(buffer, 0x204)
    _, request, type_mask, mask = case
    address = world.em.scratch(request)
    result, error = world.call(function, address, type_mask, mask & 0xFFFFFFFF, mask >> 32)
    return result, error, world.em.read(address, len(request))


def cases_for(name, rng, machine, count):
    if name == "GetVersion":
        return [("call",)]
    if name == "GetVersionExW":
        return [("size", size) for size in (0x11C, 0x114, 0, 0x113, 0x11D, 0x9C, 0x94, 0xFFFFFFFF)]
    if name == "GetVersionExA":
        return [("size", size) for size in (0x9C, 0x94, 0, 0x93, 0x9D, 0x11C, 0x114, 0xFFFFFFFF)]
    wide = name.endswith("W")
    cases = []
    for index in range(count):
        request = random_request(rng, machine)
        if index % 4 == 0:              # a typical "Windows XP SP3 or later?" request
            request = dict(major=5, minor=1, build=0, platform=2, sp_major=3, sp_minor=0,
                           suite=rng.choice([0, 0xCCCC]), product_type=0)
        size = rng.choice([0x11C if wide else 0x9C, 0, 0xFFFF])
        data = (version_info_w if wide else version_info_a)(size, **request)
        mask = random_mask(rng) if index % 4 else (set_condition(set_condition(set_condition(
            0, VER_MAJORVERSION, 3), VER_MINORVERSION, 3), VER_SERVICEPACKMAJOR, 3))
        type_mask = random_type_mask(rng) if index % 4 else VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR
        cases.append(("verify", data, type_mask, mask))
    return cases


def compare_world(world, label, machine_for_exversion, reference, reference_machine, rng, count):
    """Every function, every case: ExVersion on machine_for_exversion against
    `reference` ("xp" or "w2k") on reference_machine."""
    differences = total = 0
    for name in VERSION_FUNCTIONS:
        for case in cases_for(name, rng, machine_for_exversion, count):
            apply_machine(world.em, reference_machine)
            expected = outcome(world, getattr(world, reference)[name], name, case)
            apply_machine(world.em, machine_for_exversion)
            got = outcome(world, world.functions[name], name, case)
            total += 1
            if expected != got:
                differences += 1
                if differences <= 8:
                    print("   DIFF %s %s %s: %s %s, ExVersion %s" % (
                        label, name, case[:1] + tuple(hex(value) if isinstance(value, int) else "..."
                                                       for value in case[1:]),
                        reference, expected[:2], got[:2]))
    check(differences == 0, "%s: %d calls identical to %s" % (
        label, total, "Windows XP SP3's" if reference == "xp" else "Windows 2000's"), differences)


def exversion_part(arguments):
    print("== part 2: the shipped ExVersion.dll against Windows XP's and Windows 2000's kernel32 ==")
    rng = random.Random(1132)
    count = max(arguments.cases // 20, 50)
    for suite, product_type in ((0, 1), (0x10, 1), (0x110, 3), (0x2, 2)):
        xp_machine = xp_sp3(suite, product_type)
        w2k_machine = w2k_sp4(suite, product_type)
        given_xp = xp_machine.with_changes(nt_major=5, nt_minor=0)    # a W2K program given XP SP3
        world = ExVersionWorld(Policy())
        label = "suite %#x type %d" % (suite, product_type)

        world.caller = CALLER_OFFICE
        compare_world(world, "policy module (%s)" % label, w2k_machine, "xp", xp_machine, rng, count)
        for caller, caller_label in ((CALLER_OTHER, "product 11"), (CALLER_NO_VERSION, "no version resource"),
                                     (CALLER_PRIVATE, "not an image")):
            world.caller = caller
            compare_world(world, "%s module (%s)" % (caller_label, label), w2k_machine, "w2k", w2k_machine,
                          rng, count // 2)
        for caller in (CALLER_OFFICE, CALLER_OTHER, CALLER_PRIVATE):
            world.caller = caller
            compare_world(world, "program given XP SP3, caller %s (%s)" % (
                "none" if caller is None else hex(caller), label), given_xp, "xp", xp_machine, rng, count // 2)
        check(world.policy.reads == 1, "the policy is read once per process (%s)" % label, world.policy.reads)

        # The Direct3D runtime: the running system's own version in a program given XP SP3,
        # Windows 2000's own answers in a program that sees Windows 2000.
        for caller, caller_label in ((CALLER_D3D9, "d3d9.dll"), (CALLER_D3D8, "D3D8.DLL")):
            world.caller = caller
            compare_world(world, "%s in a program given XP SP3 (%s)" % (caller_label, label), given_xp, "xp",
                          world.system.machine(suite, product_type), rng, count // 2)
            compare_world(world, "%s in a program that sees Windows 2000 (%s)" % (caller_label, label),
                          w2k_machine, "w2k", w2k_machine, rng, count // 4)
        world.caller = CALLER_NEAR_D3D
        compare_world(world, "d3d9x.dll in a program given XP SP3 (%s)" % label, given_xp, "xp", xp_machine,
                      rng, count // 4)
        check(world.system.reads == 1, "the running system's service pack is read once per process (%s)" % label,
              world.system.reads)

    # Windows' own modules: an image whose file lies in the system directory or the
    # side-by-side store gets the running system's version in a program given XP SP3.
    suite, product_type = 0x100, 1
    w2k_machine = w2k_sp4(suite, product_type)
    given_xp = xp_sp3(suite, product_type).with_changes(nt_major=5, nt_minor=0)
    running = SystemServicePack().machine(suite, product_type)
    system32 = "\\Device\\HarddiskVolume1\\WINNT\\system32\\"
    placements = (
        ("system32", system32 + "shlwapi.dll", "running"),
        ("a folder below system32", system32 + "spool\\drivers\\w32x86\\3\\probe.dll", "running"),
        ("the side-by-side store", "\\Device\\HarddiskVolume1\\WINNT\\WinSxS\\x86_Microsoft.Windows."
         "Common-Controls_6595b64144ccf1df_6.0.2600.5512_x-ww_35d4ce83\\comctl32.dll", "running"),
        ("system32, other case", "\\DEVICE\\HARDDISKVOLUME1\\winnt\\SYSTEM32\\SHLWAPI.DLL", "running"),
        ("a folder named like system32x", "\\Device\\HarddiskVolume1\\WINNT\\system32x\\probe.dll", "program"),
        ("the Windows folder itself", "\\Device\\HarddiskVolume1\\WINNT\\probe.dll", "program"),
        ("another volume's system32", "\\Device\\HarddiskVolume2\\WINNT\\system32\\probe.dll", "program"),
        ("a file the memory manager cannot name", None, "program"),
    )
    for placement_label, file_name, expected in placements:
        world = ExVersionWorld(Policy())
        world.caller = CALLER_OTHER
        world.caller_files[CALLER_OTHER] = file_name
        reference_machine = running if expected == "running" else xp_sp3(suite, product_type)
        compare_world(world, "product 11 module in %s, program given XP SP3" % placement_label, given_xp, "xp",
                      reference_machine, rng, 20)
        if expected == "running":
            compare_world(world, "product 11 module in %s, program that sees Windows 2000" % placement_label,
                          w2k_machine, "w2k", w2k_machine, rng, 10)

    # Windows Installer's engine lies in the system directory, but asks for the packages: it sees
    # what the program sees. Its neighbours there see the running system.
    for caller, file_name, label, reference_machine in (
            (CALLER_INSTALLER, system32 + "msi.dll", "Windows Installer's engine", xp_sp3(suite, product_type)),
            (CALLER_NEAR_INSTALLER, system32 + "msip.dll", "a module with a similar name", running)):
        world = ExVersionWorld(Policy())
        world.caller = caller
        world.caller_files[caller] = file_name
        compare_world(world, "%s, program given XP SP3" % label, given_xp, "xp", reference_machine, rng, 20)
        compare_world(world, "%s, program that sees Windows 2000" % label, w2k_machine, "w2k", w2k_machine, rng, 10)

    # Windows on another drive in a folder called "Windows": the folders come from ntdll's own file.
    world = ExVersionWorld(Policy(), ntdll_file="\\Device\\HarddiskVolume3\\Windows\\System32\\ntdll.dll")
    world.caller = CALLER_OTHER
    for file_name, expected in (("\\Device\\HarddiskVolume3\\Windows\\WinSxS\\x86_a\\a.dll", "running"),
                                ("\\Device\\HarddiskVolume3\\Windows\\System32\\b.dll", "running"),
                                ("\\Device\\HarddiskVolume1\\WINNT\\system32\\c.dll", "program")):
        world.caller_files[CALLER_OTHER] = file_name
        compare_world(world, "Windows in D:\\Windows, module %s, program given XP SP3" % file_name, given_xp, "xp",
                      running if expected == "running" else xp_sp3(suite, product_type), rng, 10)

    # The program's own executable in the system directory keeps the program's version.
    world = ExVersionWorld(Policy())
    world.caller = CALLER_OTHER
    world.caller_files[CALLER_OTHER] = system32 + "notepad.exe"
    world.em.write_u32(PEB_BASE + 0x08, CALLER_OTHER)                  # PEB.ImageBaseAddress
    compare_world(world, "the program's executable in system32, program given XP SP3", given_xp, "xp",
                  xp_sp3(suite, product_type), rng, 20)
    world.em.write_u32(PEB_BASE + 0x08, 0)

    # A module of the policy's product in the system directory keeps the policy's version.
    world = ExVersionWorld(Policy())
    world.caller = CALLER_OFFICE
    world.caller_files[CALLER_OFFICE] = system32 + "spool\\drivers\\w32x86\\3\\mxdwdrv.dll"
    compare_world(world, "a product 14 module under system32, program given XP SP3", given_xp, "xp",
                  xp_sp3(suite, product_type), rng, 20)
    compare_world(world, "a product 14 module under system32, program that sees Windows 2000", w2k_machine, "xp",
                  xp_sp3(suite, product_type), rng, 10)

    # The folders are found once, in DllMain: afterwards one question per call, about the caller only.
    world = ExVersionWorld(Policy())
    found_in_dll_main = world.section_name_queries
    world.caller = CALLER_OTHER
    apply_machine(world.em, given_xp)
    world.call(world.functions["GetVersion"])
    world.call(world.functions["GetVersion"])
    check(found_in_dll_main == 1 and world.section_name_queries == 3,
          "the folders are found once, in DllMain; each later call asks about its caller only",
          (found_in_dll_main, world.section_name_queries))
    # A program that sees Windows 2000 never asks the memory manager.
    world = ExVersionWorld(Policy())
    world.caller = CALLER_OTHER
    apply_machine(world.em, w2k_machine)
    before = world.section_name_queries
    world.call(world.functions["GetVersion"])
    check(world.section_name_queries == before, "a program that sees Windows 2000 asks no file name",
          (before, world.section_name_queries))

    # The policy: absent, not naming a product, malformed, not a string, too long: Windows 2000's answers.
    w2k_machine = w2k_sp4(0, 1)
    for policy, policy_label in ((Policy(value=None), "no \"*\" value"),
                                 (Policy(key_status=STATUS_OBJECT_NAME_NOT_FOUND), "no AppCompat key"),
                                 (Policy(key_status=0xC000003A), "no ExWrapper key"),
                                 (Policy(value="5.1.2600.3"), "a policy without a product"),
                                 (Policy(value="xp product=14"), "a malformed version"),
                                 (Policy(value_type=4), "a policy that is not a string"),
                                 (Policy(value="5.1.2600.3 product=14" + " " * 200), "a policy too long")):
        world = ExVersionWorld(policy)
        world.caller = CALLER_OFFICE
        compare_world(world, "policy module, %s" % policy_label, w2k_machine, "w2k", w2k_machine, rng, 20)
        check(policy.reads == 1, "%s: read once, then kept" % policy_label, policy.reads)

    # The running system's service pack as the kernel read it: SP3, none (no value), not a DWORD.
    given_xp_w2k = xp_sp3(0, 1).with_changes(nt_major=5, nt_minor=0)
    for system, system_label in ((SystemServicePack(csd_version=0x300), "CSDVersion 0x300"),
                                 (SystemServicePack(csd_version=None), "no CSDVersion value"),
                                 (SystemServicePack(csd_version=0x400, value_type=1), "a CSDVersion that is not a DWORD")):
        world = ExVersionWorld(Policy(), system=system)
        world.caller = CALLER_D3D9
        compare_world(world, "d3d9.dll in a program given XP SP3, %s" % system_label, given_xp_w2k, "xp",
                      system.machine(0, 1), rng, 20)
        check(system.reads == 1, "%s: read once, then kept" % system_label, system.reads)

    # An unreadable service pack (an impersonating thread) is not kept: that call gets the
    # program's version, the next reads again and gets the running system's.
    system = SystemServicePack(key_status=STATUS_ACCESS_DENIED)
    world = ExVersionWorld(Policy(), system=system)
    world.caller = CALLER_D3D9
    apply_machine(world.em, given_xp_w2k)
    first = world.call(world.functions["GetVersion"])
    system.key_status = 0
    second = world.call(world.functions["GetVersion"])
    third = world.call(world.functions["GetVersion"])
    check(first[0] == 0x0A280105 and second[0] == third[0] == 0x08930005 and system.reads == 3,
          "an unreadable service pack (in DllMain and at the first call) gives that call the program's "
          "version and is read again; then the running system's version applies and is kept",
          (hex(first[0]), hex(second[0]), hex(third[0]), system.reads))

    # An unreadable policy (an impersonating thread) is not kept: read again, then applied.
    policy = Policy(key_status=STATUS_ACCESS_DENIED)
    world = ExVersionWorld(policy)
    world.caller = CALLER_OFFICE
    apply_machine(world.em, w2k_machine)
    first = world.call(world.functions["GetVersion"])
    policy.key_status = 0
    second = world.call(world.functions["GetVersion"])
    third = world.call(world.functions["GetVersion"])
    check(first[0] == 0x08930005 and second[0] == third[0] == 0x0A280105 and policy.reads == 2,
          "an unreadable policy gives Windows 2000's answer and is read again; then it applies and is kept",
          (hex(first[0]), hex(second[0]), hex(third[0]), policy.reads))

    # No DllMain before the first call (a DLL initialised earlier asks first), and a forwarding
    # kernel32 without its aliases (the name leads back to ExVersion: never called).
    world = ExVersionWorld(Policy(), run_dll_main=False)
    world.caller = CALLER_OFFICE
    compare_world(world, "policy module, before ExVersion's DllMain", w2k_machine, "xp", xp_sp3(0, 1), rng, 20)
    world = ExVersionWorld(Policy(), aliases=False)
    world.caller = CALLER_OTHER
    apply_machine(world.em, w2k_machine)
    buffer = world.em.scratch(struct.pack("<I", 0x11C) + b"\xCC" * 0x200)
    result, error = world.call(world.functions["GetVersionExW"], buffer)
    check(result == 0 and error == 127, "without the aliases: ERROR_PROC_NOT_FOUND, never a call back into itself",
          (result, error))
    result, error = world.call(world.functions["GetVersion"])
    check(result == 0x08930005 and error == UNTOUCHED_LAST_ERROR,
          "without the aliases GetVersion still packs the PEB's version, setting no error", (hex(result), hex(error)))

    # The answers themselves, spelled out once.
    world = ExVersionWorld(Policy())
    apply_machine(world.em, w2k_sp4(0, 1))
    world.caller = CALLER_OFFICE
    buffer = world.em.scratch(struct.pack("<I", 0x11C) + b"\xCC" * 0x200)
    result, _ = world.call(world.functions["GetVersionExW"], buffer)
    data = world.em.read(buffer, 0x11C)
    check(result == 1 and struct.unpack_from("<IIII", data, 4) == (5, 1, 2600, 2) and
          data[0x14:0x14 + 30].decode("utf-16-le") == "Service Pack 3\0" and
          struct.unpack_from("<HH", data, 0x114) == (3, 0),
          "an Office 2010 module on Windows 2000 SP4 sees 5.1.2600, \"Service Pack 3\", SP 3.0")
    world.caller = CALLER_OTHER
    buffer = world.em.scratch(struct.pack("<I", 0x11C) + b"\xCC" * 0x200)
    result, _ = world.call(world.functions["GetVersionExW"], buffer)
    data = world.em.read(buffer, 0x11C)
    check(result == 1 and struct.unpack_from("<IIII", data, 4) == (5, 0, 2195, 2) and
          data[0x14:0x14 + 30].decode("utf-16-le") == "Service Pack 4\0",
          "every other module of the same program sees 5.0.2195, \"Service Pack 4\"")
    apply_machine(world.em, xp_sp3(0, 1).with_changes(nt_major=5, nt_minor=0))
    world.caller = CALLER_D3D9
    buffer = world.em.scratch(struct.pack("<I", 0x9C) + b"\xCC" * 0x200)
    result, _ = world.call(world.functions["GetVersionExA"], buffer)
    data = world.em.read(buffer, 0x9C)
    check(result == 1 and struct.unpack_from("<IIII", data, 4) == (5, 0, 2195, 2) and
          data[0x14:0x14 + 15] == b"Service Pack 4\0" and struct.unpack_from("<HH", data, 0x94) == (4, 0),
          "Direct3D 9 in an Office program (given XP SP3) on Windows 2000 SP4 sees 5.0.2195, "
          "\"Service Pack 4\", SP 4.0 -- the Windows 2000 its kernel is")
    world.caller = CALLER_OTHER
    result, _ = world.call(world.functions["GetVersion"])
    check(result == 0x0A280105, "the program's other modules still see Windows XP SP3", hex(result))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=20000, help="random cases in part 1")
    arguments = parser.parse_args()

    if all(os.path.exists(path) for path in (XP_NTDLL, XP_KERNEL32)):
        rules_part(arguments)
    else:
        print("(no Windows XP SP3 ntdll.dll / kernel32.dll -- part 1 skipped)")
    if all(os.path.exists(path) for path in (XP_NTDLL, XP_KERNEL32, W2K_NTDLL, W2K_KERNEL32, EXVERSION)):
        exversion_part(arguments)
    else:
        print("(Windows XP SP3's or Windows 2000's kernel32/ntdll, or ExVersion.dll, missing -- part 2 skipped)")
    return report()


if __name__ == "__main__":
    sys.exit(main())
