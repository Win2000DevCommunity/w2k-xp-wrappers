#!/usr/bin/env python3
"""
exole_storage_hosttest.py -- hold ExOle's argument checks for StgCreateStorageEx
and StgOpenStorageEx (modules/exole/exole_stgcheck.c) to Windows XP's own code.

ExOle accepts Windows XP's STGOPTIONS version 2 (modules/exole/exole_storage.c)
and, for such a call, runs XP's checks in XP's order before it hands the call
to Windows 2000's routine. Those checks are reproduced from Windows XP SP3's
ole32.dll (5.1.2600.5512, the user's own copy -- never part of this
repository), whose internal routines this suite runs in a Unicorn emulator
(pe_emulator.py), at their addresses:

    0x7753AB34  the attributes          (grfAttrs, stgfmt)
    0x7753AB58  the access mode         (grfMode, creating)
    0x775036CA  sharing / transactions  (grfMode, rootStorage)
    0x7753BB01  STGOPTIONS              (block, stgfmt, creating)

ExOle's versions are compiled 32-bit for the host under AddressSanitizer +
UndefinedBehaviorSanitizer with test/host/exole_storage_hostdriver.c; every
case goes through both and the HRESULTs must be equal:

  * attributes: every stgfmt 0..6 with no attribute, FILE_FLAG_NO_BUFFERING,
    other single bits and a spread of random values;
  * access mode and sharing: EVERY combination of the 14 flags the rules look
    at (access, sharing, STGM_CREATE, TRANSACTED, CONVERT, PRIORITY,
    NOSCRATCH, NOSNAPSHOT, DIRECT_SWMR, DELETEONRELEASE, SIMPLE: 16384 modes),
    creating/opening and root/not root, plus every undefined bit and random
    modes;
  * STGOPTIONS: versions 0, 1, 2, 3 and 0xFFFF, `reserved` 0/1, sector sizes
    0, 512, 1024, 4096, 8192, no / a readable / an unreadable template name,
    no / a readable / an unreadable block, formats 0, 3, 4, 5, creating and
    opening.

Windows XP probes the caller's pointers (the block, the template name) only
when its pointer-validation compatibility flag (PEB+0x1D8, bit 0x80) is set
for the program; ExOle always probes them, as Windows 2000 does. The suite runs
XP's code with that flag set and serves its IsBadReadPtr with the driver's
model (address 0x1 unreadable, everything else readable), so the two are
compared on the same footing -- and, with the flag clear, checks XP's answers
for readable blocks are the same.

Usage:  python3 test/host/exole_storage_hosttest.py   (exit status 0 = identical)
        EXW_XP_OLE32=<XP SP3 ole32.dll>   (default /tmp/claude-0/xpref/OLE32.XPSP3.DLL)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, HERE, LineDriver, build_driver, check, report, temporary_path  # noqa: E402
from pe_emulator import TEB_BASE, PeEmulator                                                   # noqa: E402

XP_OLE32 = os.environ.get("EXW_XP_OLE32", "/tmp/claude-0/xpref/OLE32.XPSP3.DLL")
XP_OLE32_TIMESTAMP = 0x4802A111                 # 5.1.2600.5512 (xpsp.080413-2108)
DRIVER = temporary_path("exole_storage_hostdriver")

XP_VERIFY_ATTRIBUTES = 0x7753AB34
XP_VERIFY_MODE = 0x7753AB58
XP_VERIFY_SHARING = 0x775036CA
XP_VERIFY_OPTIONS = 0x7753BB01

POINTER_VALIDATION_FLAG = 0x80                  # PEB+0x1D8: probe callers' pointers
UNREADABLE_ADDRESS = 0x1

# The grfMode bits the rules look at (objbase.h).
MODE_BITS = (0x1, 0x2,                          # access
             0x10, 0x20, 0x40,                  # sharing
             0x1000,                            # STGM_CREATE
             0x10000, 0x20000, 0x40000,         # TRANSACTED, CONVERT, PRIORITY
             0x100000, 0x200000, 0x400000,      # NOSCRATCH, NOSNAPSHOT, DIRECT_SWMR
             0x4000000, 0x8000000)              # DELETEONRELEASE, SIMPLE
UNDEFINED_BITS = 0xF388EF8C


class XpOle32:
    """Windows XP SP3's ole32.dll in the emulator, its checks callable."""

    def __init__(self, path):
        import pefile
        if pefile.PE(path, fast_load=True).FILE_HEADER.TimeDateStamp != XP_OLE32_TIMESTAMP:
            raise SystemExit("%s is not Windows XP SP3's ole32.dll 5.1.2600.5512" % path)
        self.emulator = PeEmulator()
        self.emulator.load(path)
        # A PEB for the compatibility-flag test (TEB+0x30 -> PEB).
        self.peb = self.emulator.scratch(b"\0" * 0x400)
        self.emulator.write_u32(TEB_BASE + 0x30, self.peb)

        @self.emulator.handle("KERNEL32.DLL!IsBadReadPtr", 2)
        def is_bad_read_pointer(em, address, length):
            return 1 if address == UNREADABLE_ADDRESS or address == 0 else 0

        self.template = self.emulator.scratch("t.txt\0".encode("utf-16-le"))

    def set_pointer_validation(self, enabled):
        self.emulator.write_u32(self.peb + 0x1D8, POINTER_VALIDATION_FLAG if enabled else 0)

    def attributes(self, attributes, stgfmt):
        return self.emulator.call(XP_VERIFY_ATTRIBUTES, attributes, stgfmt)

    def mode(self, mode, creating):
        return self.emulator.call(XP_VERIFY_MODE, mode, creating)

    def sharing(self, mode, root):
        return self.emulator.call(XP_VERIFY_SHARING, mode, root)

    def options(self, block, version, reserved, sector, template, stgfmt, creating):
        template_address = (0, self.template, UNREADABLE_ADDRESS)[template]
        if block == 1:
            address = self.emulator.scratch(struct.pack("<HHII", version, reserved, sector, template_address))
        else:
            address = (0, None, UNREADABLE_ADDRESS)[block]
        return self.emulator.call(XP_VERIFY_OPTIONS, address, stgfmt, creating)


def every_mode():
    """Every combination of MODE_BITS."""
    for selection in range(1 << len(MODE_BITS)):
        mode = 0
        for index, bit in enumerate(MODE_BITS):
            if selection & (1 << index):
                mode |= bit
        yield mode


def main():
    if not os.path.exists(XP_OLE32):
        print("SKIP: Windows XP SP3's ole32.dll not found (%s; set EXW_XP_OLE32)" % XP_OLE32)
        return 0
    build_driver(DRIVER, [os.path.join(HERE, "exole_storage_hostdriver.c"),
                          os.path.join(ROOT, "modules", "exole", "exole_stgcheck.c")],
                 target_32bit=True)
    ours = LineDriver(DRIVER)
    xp = XpOle32(XP_OLE32)
    xp.set_pointer_validation(True)
    rng = random.Random(20261209)

    def compare(kind, arguments, xp_result):
        reply = ours.call(kind, *("%x" % value for value in arguments))
        mine = int(reply, 16)
        check(mine == xp_result, "%s %s" % (kind, " ".join("%x" % v for v in arguments)),
              "ExOle %08x, Windows XP %08x" % (mine, xp_result))

    # Attributes.
    attribute_values = [0, 1, 0x80, 0x100, 0x4000, 0x20000000, 0x20000001, 0x60000000, 0xFFFFFFFF]
    attribute_values += [rng.getrandbits(32) for _ in range(200)] + [1 << bit for bit in range(32)]
    for stgfmt in range(7):
        for attributes in attribute_values:
            compare("attributes", (attributes, stgfmt), xp.attributes(attributes, stgfmt))

    # Access mode and sharing: every combination of the flags, both flavours.
    modes = list(every_mode())
    extra = []
    for mode in rng.sample(modes, 512):
        for bit in range(32):
            if UNDEFINED_BITS & (1 << bit):
                extra.append(mode | (1 << bit))
    extra += [rng.getrandbits(32) for _ in range(2000)] + [0x70, 0x30, 0x50, 0x3, 0x13]
    for mode in modes + extra:
        for flag in (0, 1):
            compare("mode", (mode, flag), xp.mode(mode, flag))
            compare("sharing", (mode, flag), xp.sharing(mode, flag))

    # STGOPTIONS, with XP's pointer validation on (ExOle always validates).
    for block in (0, 1, 2):
        versions = (0, 1, 2, 3, 0xFFFF) if block == 1 else (2,)
        for version in versions:
            for reserved in ((0, 1) if block == 1 else (0,)):
                for sector in ((0, 512, 1024, 4096, 8192) if block == 1 else (512,)):
                    for template in (0, 1, 2):
                        for stgfmt in (0, 3, 4, 5):
                            for creating in (0, 1):
                                arguments = (block, version, reserved, sector, template, stgfmt, creating)
                                compare("options", arguments, xp.options(*arguments))

    # With the flag clear, XP probes nothing: for readable blocks and names
    # its answers are the same as with it (and as ExOle's).
    xp.set_pointer_validation(False)
    for version in (0, 1, 2, 3):
        for sector in (512, 4096, 1024):
            for template in (0, 1):
                for stgfmt in (0, 5):
                    for creating in (0, 1):
                        arguments = (1, version, 0, sector, template, stgfmt, creating)
                        compare("options", arguments, xp.options(*arguments))
    return report()


if __name__ == "__main__":
    raise SystemExit(main())
