#!/usr/bin/env python3
"""
exspool_hosttest.py -- hold ExSpool's IsValidDevmodeW / IsValidDevmodeA to
Windows XP's own, on the build host.

Both DLLs run inside one Unicorn emulator (pe_emulator.py): Windows XP SP3's
winspool.drv (5.1.2600.5512, the user's own copy -- never part of this
repository) and the ExSpool.dll the build produced, the very binary the
installer ships. Every case starts both from the same bytes, and everything a
caller can see is compared: the return value, the last error (and whether it
was set at all), and the whole DEVMODE buffer afterwards -- the functions write
a NUL into a device or form name that has none.

The cases, for the Unicode and the ANSI form:
  * every dmSize from 0 to past the end of the structure, with no fields and
    with each DM_* field alone (the size each field needs);
  * dmDriverExtra 0..8 and random, against dmSize multiples of 4 and not;
  * the size argument: 0, below the fixed header, one short of
    dmSize + dmDriverExtra, exact, roomy, huge;
  * names with and without a NUL (also at the first and last character), with
    and without DM_FORMNAME;
  * random dmFields words and random bytes everywhere else; a NULL DEVMODE.

XP's two tables (0x73006150 / 0x7301E800) are also compared with ExSpool's,
byte for byte. What the emulator cannot do -- raise an exception -- is
covered on Windows XP and Windows 2000 by test/devmodetest.c (pages that
cannot be read or written); here ExSpool's own handling of them is checked
against XP's rule (its __except returns the exception code) with
IsBadReadPtr / IsBadWritePtr answers the suite chooses.

Usage:  python3 test/host/exspool_hosttest.py [--cases N]
        EXW_XP_WINSPOOL=<XP SP3 winspool.drv>   (default /tmp/claude-0/xp-system32/WINSPOOL.DRV)
        EXW_EXSPOOL=<ExSpool.dll>                (default build/ExSpool.dll)
Exit status 0 = every case identical.
"""
import argparse
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, check, report      # noqa: E402
from pe_emulator import PeEmulator                    # noqa: E402

XP_WINSPOOL = os.environ.get("EXW_XP_WINSPOOL", "/tmp/claude-0/xp-system32/WINSPOOL.DRV")
EXSPOOL = os.environ.get("EXW_EXSPOOL", os.path.join(ROOT, "build", "ExSpool.dll"))

# Windows XP SP3 winspool.drv 5.1.2600.5512: where its tables are.
XP_IMAGE_BASE = 0x73000000
XP_TABLE_W = 0x73006150
XP_TABLE_A = 0x7301E800
TABLE_ENTRIES = 31                        # 30 fields and the terminating zero entry

UNTOUCHED_LAST_ERROR = 0xDEADBEEF
ERROR_INVALID_DATA = 13
STATUS_ACCESS_VIOLATION = 0xC0000005
DM_FORMNAME = 0x00010000

# The two layouts: (name, size of a character, end of the fixed header,
# offset of dmSize, of dmDriverExtra, of dmFields, of dmFormName, full size).
FORMS = {
    "W": dict(char=2, header=0x4C, size_at=0x44, extra_at=0x46, fields_at=0x48, form_at=0x66, full=0xDC),
    "A": dict(char=1, header=0x2C, size_at=0x24, extra_at=0x26, fields_at=0x28, form_at=0x46, full=0x9C),
}
FIELD_BITS = [1 << bit for bit in range(30)]


def build_devmode(form, rng, dm_size, extra, fields, size_argument, device_nul, form_nul):
    """The bytes of one DEVMODE buffer (at least size_argument bytes)."""
    layout = FORMS[form]
    length = max(size_argument, layout["full"] + extra, dm_size + extra, layout["header"]) + 16
    data = bytearray(rng.randrange(1, 256) for _ in range(length))
    struct.pack_into("<HHI", data, layout["size_at"], dm_size & 0xFFFF, extra & 0xFFFF, fields)
    character = layout["char"]
    for start, nul in ((0, device_nul), (layout["form_at"], form_nul)):
        # names of non-zero characters, then a NUL where the case wants one
        for index in range(32):
            data[start + character * index:start + character * (index + 1)] = (
                bytes([rng.randrange(0x21, 0x7F)]) + b"\x01" * (character - 1))
        if nul is not None:
            data[start + character * nul:start + character * (nul + 1)] = b"\0" * character
    return bytes(data)


class Comparison:
    def __init__(self, em, xp_functions, ex_functions):
        self.em = em
        self.xp = xp_functions
        self.ex = ex_functions
        self.cases = 0
        self.valid = 0
        self.differences = 0

    def run(self, form, data, size_argument, label, null_pointer=False):
        """Run one case through XP's and ExSpool's function; compare."""
        outcomes = []
        for functions in (self.xp, self.ex):
            address = 0 if null_pointer else self.em.scratch(data)
            result = self.em.call(functions[form], address, size_argument, last_error=UNTOUCHED_LAST_ERROR)
            after = b"" if null_pointer else self.em.read(address, len(data))
            outcomes.append((result, self.em.last_error, after))
        self.cases += 1
        self.valid += 1 if outcomes[0][0] == 1 else 0
        same = outcomes[0] == outcomes[1]
        if not same:
            self.differences += 1
            if self.differences <= 12:
                xp, ex = outcomes
                print("   DIFF %s %s size=%d: XP result=%d error=0x%X, ExSpool result=%d error=0x%X%s" % (
                    form, label, size_argument, xp[0], xp[1], ex[0], ex[1],
                    "" if xp[2] == ex[2] else " (buffers differ)"))
        return outcomes[0]


def systematic_cases(comparison, form, rng):
    layout = FORMS[form]
    # every dmSize, no fields and each field alone, exact size argument
    for dm_size in range(0, layout["full"] + 8):
        for fields in [0] + FIELD_BITS:
            data = build_devmode(form, rng, dm_size, 0, fields, dm_size, 0, 0)
            comparison.run(form, data, max(dm_size, layout["header"]), "dmSize=%#x fields=%#x" % (dm_size, fields))
    # driver extra against aligned and unaligned public parts
    for dm_size in (layout["header"], layout["header"] + 1, layout["header"] + 2, layout["full"] - 1,
                    layout["full"], layout["full"] + 2, layout["full"] + 4):
        for extra in list(range(0, 9)) + [rng.randrange(9, 0x400) for _ in range(4)]:
            for size_argument in (dm_size + extra - 1, dm_size + extra, dm_size + extra + 7):
                data = build_devmode(form, rng, dm_size, extra, rng.choice([0, DM_FORMNAME, 0xFFFFFFFF]),
                                     size_argument, 3, 5)
                comparison.run(form, data, size_argument, "dmSize=%#x extra=%d" % (dm_size, extra))
    # the size argument
    for size_argument in (0, 1, layout["header"] - 1, layout["header"], layout["full"] - 1, layout["full"],
                          0x7FFFFFFF, 0xFFFFFFFF):
        data = build_devmode(form, rng, layout["full"], 0, DM_FORMNAME, min(size_argument, 0x400), 0, 0)
        comparison.run(form, data, size_argument, "size argument")
    # names: NUL at every position, none, with and without DM_FORMNAME
    for device_nul in [None] + list(range(32)):
        for form_nul in (None, 0, 31):
            for fields in (0, DM_FORMNAME):
                data = build_devmode(form, rng, layout["full"], 0, fields, layout["full"], device_nul, form_nul)
                comparison.run(form, data, layout["full"], "names %s/%s fields=%#x" % (device_nul, form_nul, fields))
    # a DEVMODE too short to hold the form name, claiming it
    for dm_size in (layout["form_at"], layout["form_at"] + 32 * layout["char"] - 1):
        data = build_devmode(form, rng, dm_size, 0, DM_FORMNAME, dm_size, None, None)
        comparison.run(form, data, dm_size, "short form name")
    # no DEVMODE at all
    comparison.run(form, b"", 0x400, "NULL", null_pointer=True)


def random_cases(comparison, form, rng, count):
    layout = FORMS[form]
    for _ in range(count):
        dm_size = rng.choice([rng.randrange(0, 0x110), layout["full"], layout["header"],
                              rng.randrange(layout["header"], layout["full"] + 1)])
        extra = rng.choice([0, 0, rng.randrange(0, 16), rng.randrange(0, 0x800)])
        fields = rng.choice([0, rng.getrandbits(32), rng.getrandbits(32) & 0x3FFFFFFF, rng.choice(FIELD_BITS),
                             rng.choice(FIELD_BITS) | DM_FORMNAME])
        size_argument = rng.choice([dm_size + extra, dm_size + extra - 1, dm_size + extra + rng.randrange(0, 64),
                                    rng.randrange(0, 0x900)]) & 0xFFFFFFFF
        device_nul = rng.choice([None, rng.randrange(32)])
        form_nul = rng.choice([None, rng.randrange(32)])
        data = build_devmode(form, rng, dm_size, extra, fields, min(size_argument, 0x1000), device_nul, form_nul)
        comparison.run(form, data, size_argument, "random")


def table_checks(em, ex_pe):
    """XP's two field tables, found byte for byte in ExSpool's image."""
    image = b"".join(section.get_data() for section in ex_pe.sections)
    for form, address in (("W", XP_TABLE_W), ("A", XP_TABLE_A)):
        table = em.read(address, TABLE_ENTRIES * 8)
        check(struct.unpack_from("<II", table, (TABLE_ENTRIES - 1) * 8) == (0, 0),
              "XP's %s table ends with a zero entry where expected" % form)
        check(table in image, "ExSpool holds XP's %s field table byte for byte" % form)


def fault_rule_checks(em, ex_functions, rng):
    """ExSpool's stand-in for XP's __except: IsBadReadPtr / IsBadWritePtr
    answers chosen here; XP's handler returns the exception code, which
    IsValidDevmode records as the last error."""
    state = {"bad_read": set(), "bad_write": set()}

    @em.handle("KERNEL32.DLL!IsBadReadPtr", 2)
    def is_bad_read_ptr(em, address, length):
        return 1 if any(address <= bad < address + max(length, 1) for bad in state["bad_read"]) else 0

    @em.handle("KERNEL32.DLL!IsBadWritePtr", 2)
    def is_bad_write_ptr(em, address, length):
        return 1 if any(address <= bad < address + max(length, 1) for bad in state["bad_write"]) else 0

    for form in ("W", "A"):
        layout = FORMS[form]
        character = layout["char"]
        cases = [
            # (device NUL at, unreadable device character, unwritable last character, expected verdict)
            (None, 31, None, "fault"),        # the first character read cannot be read
            (None, 10, None, "fault"),        # no NUL before the unreadable character
            (20, 10, None, "valid"),          # the NUL (searched from the end) comes first
            (None, None, 31, "fault"),        # the NUL cannot be written
            (5, None, 31, "valid"),           # a NUL: nothing written
        ]
        for device_nul, unreadable, unwritable, expected in cases:
            data = build_devmode(form, rng, layout["full"], 0, 0, layout["full"], device_nul, 0)
            address = em.scratch(data)
            state["bad_read"] = set() if unreadable is None else {address + character * unreadable}
            state["bad_write"] = set() if unwritable is None else {address + character * unwritable}
            result = em.call(ex_functions[form], address, layout["full"], last_error=UNTOUCHED_LAST_ERROR)
            if expected == "fault":
                ok = result == 0 and em.last_error == STATUS_ACCESS_VIOLATION
            else:
                ok = result == 1 and em.last_error == UNTOUCHED_LAST_ERROR
            check(ok, "%s: device name NUL=%s unreadable=%s unwritable=%s -> %s" % (
                form, device_nul, unreadable, unwritable, expected), (result, hex(em.last_error)))
        # the form name, read only when DM_FORMNAME is set
        data = build_devmode(form, rng, layout["full"], 0, 0, layout["full"], 0, None)
        address = em.scratch(data)
        state["bad_read"] = {address + layout["form_at"] + character * 31}
        state["bad_write"] = set()
        result = em.call(ex_functions[form], address, layout["full"], last_error=UNTOUCHED_LAST_ERROR)
        check(result == 1, "%s: an unreadable form name is not read without DM_FORMNAME" % form)
        data = build_devmode(form, rng, layout["full"], 0, DM_FORMNAME, layout["full"], 0, None)
        address = em.scratch(data)
        state["bad_read"] = {address + layout["form_at"] + character * 31}
        result = em.call(ex_functions[form], address, layout["full"], last_error=UNTOUCHED_LAST_ERROR)
        check(result == 0 and em.last_error == STATUS_ACCESS_VIOLATION,
              "%s: an unreadable form name with DM_FORMNAME -> STATUS_ACCESS_VIOLATION" % form)
    state["bad_read"] = set()
    state["bad_write"] = set()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=20000, help="random cases per form")
    arguments = parser.parse_args()
    for path, what in ((XP_WINSPOOL, "Windows XP SP3's winspool.drv"), (EXSPOOL, "ExSpool.dll")):
        if not os.path.exists(path):
            print("(no %s at %s -- skipped)" % (what, path))
            return 0

    em = PeEmulator()
    xp_base = em.load(XP_WINSPOOL)
    check(xp_base == XP_IMAGE_BASE, "XP's winspool.drv is the 5.1.2600.5512 image at 0x73000000")
    em.load(EXSPOOL)
    _, ex_pe = em.modules[EXSPOOL.lower()]

    # ExSpool's guards: every byte the cases lay out is readable and writable.
    @em.handle("KERNEL32.DLL!IsBadReadPtr", 2)
    def is_bad_read_ptr(em, address, length):
        return 0

    @em.handle("KERNEL32.DLL!IsBadWritePtr", 2)
    def is_bad_write_ptr(em, address, length):
        return 0

    xp_functions = {"W": em.export(XP_WINSPOOL, "IsValidDevmodeW"), "A": em.export(XP_WINSPOOL, "IsValidDevmodeA")}
    ex_functions = {"W": em.export(EXSPOOL, "IsValidDevmodeW"), "A": em.export(EXSPOOL, "IsValidDevmodeA")}

    table_checks(em, ex_pe)
    rng = random.Random(20261209)
    comparison = Comparison(em, xp_functions, ex_functions)
    for form in ("W", "A"):
        systematic_cases(comparison, form, rng)
        random_cases(comparison, form, rng, arguments.cases)
    check(comparison.differences == 0, "%d cases: XP and ExSpool identical (result, last error, buffer)" %
          comparison.cases, comparison.differences)
    print("   %d cases compared (%d valid, %d invalid by XP's verdict)" % (
        comparison.cases, comparison.valid, comparison.cases - comparison.valid))
    # the suite must have exercised both verdicts and the fix-ups
    for form in ("W", "A"):
        layout = FORMS[form]
        data = build_devmode(form, rng, layout["full"], 0, DM_FORMNAME, layout["full"], None, None)
        result, error, after = comparison.run(form, data, layout["full"], "fix-up probe")
        character = layout["char"]
        check(result == 1 and error == UNTOUCHED_LAST_ERROR and
              after[31 * character:32 * character] == b"\0" * character and
              after[layout["form_at"] + 31 * character:layout["form_at"] + 32 * character] == b"\0" * character,
              "%s: names without a NUL get one in their last character, the call succeeds" % form)
        data = build_devmode(form, rng, layout["header"], 0, 1 << 28, layout["header"], 0, 0)
        result, error, _ = comparison.run(form, data, layout["header"], "invalid probe")
        check(result == 0 and error == ERROR_INVALID_DATA, "%s: a field past dmSize -> ERROR_INVALID_DATA" % form)

    fault_rule_checks(em, ex_functions, rng)
    return report()


if __name__ == "__main__":
    sys.exit(main())
