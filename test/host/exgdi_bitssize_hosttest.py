#!/usr/bin/env python3
"""
exgdi_bitssize_hosttest.py -- hold ExGdi's GdiGetBitmapBitsSize to Windows
XP's gdi32, answer for answer.

GdiGetBitmapBitsSize(BITMAPINFO *) gives the number of bytes a DIB's pixel
data occupies; Windows XP's gdi32 exports it, Windows 2000's does not, the
augmented gdi32 forwards it to ExGdi. Windows XP SP3's gdi32.dll (the user's
own file, never part of this repository) and the ExGdi.dll the installer ships
run side by side in the CPU emulator (pe_emulator.py), on:

  * BITMAPCOREHEADERs (biSize 12) and BITMAPINFOHEADERs of every size field;
  * every compression value from 0 to 15 and some large ones -- XP computes
    the size for BI_RGB, BI_BITFIELDS and 10 and answers biSizeImage for the
    others, whatever it holds;
  * negative heights (top-down DIBs) and widths, zero and large plane and bit
    counts, products that overflow 32 bits (XP's imul wraps, its division by
    8 is signed);
  * random headers (seeded, reproducible).

Usage:  python3 test/host/exgdi_bitssize_hosttest.py
Environment:
    EXW_XP_GDI32   Windows XP SP3's gdi32.dll (default /tmp/claude-0/xp-system32/GDI32.DLL)
    EXW_EXGDI      the ExGdi.dll under test (default build/ExGdi.dll)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import EmulationError, PeEmulator  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

XP_GDI32 = os.environ.get("EXW_XP_GDI32", "/tmp/claude-0/xp-system32/GDI32.DLL")
EXGDI = os.environ.get("EXW_EXGDI", os.path.join(ROOT, "build", "ExGdi.dll"))

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 25:
            print("FAIL:", description)


def core_header(width, height, planes, bit_count):
    return struct.pack("<IHHHH", 12, width & 0xFFFF, height & 0xFFFF, planes & 0xFFFF, bit_count & 0xFFFF)


def info_header(size, width, height, planes, bit_count, compression, size_image):
    return struct.pack("<IiiHHII", size, width, height, planes & 0xFFFF, bit_count & 0xFFFF,
                       compression & 0xFFFFFFFF, size_image & 0xFFFFFFFF) + b"\0" * 16


def main():
    for path in (XP_GDI32, EXGDI):
        if not os.path.exists(path):
            print("SKIP: %s is not there" % path)
            return 0
    em = PeEmulator()
    em.load(XP_GDI32)
    em.load(EXGDI)
    xp = em.export(XP_GDI32, "GdiGetBitmapBitsSize")
    ex = em.export(EXGDI, "GdiGetBitmapBitsSize")

    headers = []
    for width, height in ((1, 1), (3, 5), (31, 2), (32, 2), (33, 7), (640, 480), (0xFFFF, 0xFFFF), (0, 9)):
        for planes in (0, 1, 2, 7):
            for bit_count in (0, 1, 4, 8, 16, 24, 32, 33, 0xFFFF):
                headers.append(core_header(width, height, planes, bit_count))
    for size in (40, 52, 56, 108, 124, 41, 0):
        for compression in list(range(16)) + [0x7FFFFFFF, 0xFFFFFFFF]:
            for width, height in ((1, 1), (17, -3), (-17, 3), (640, 480), (0x7FFFFFFF, 2), (100000, -100000),
                                  (3, -0x80000000)):
                for planes, bit_count in ((1, 1), (1, 24), (1, 32), (0, 8), (3, 7), (0xFFFF, 0xFFFF)):
                    headers.append(info_header(size, width, height, planes, bit_count, compression, 0x12345))
    rng = random.Random(20261221)
    for _ in range(20000):
        if rng.random() < 0.2:
            headers.append(core_header(rng.getrandbits(16), rng.getrandbits(16), rng.getrandbits(16),
                                       rng.getrandbits(16)))
        else:
            headers.append(info_header(rng.choice((40, 12 + rng.getrandbits(1), rng.getrandbits(32))),
                                       rng.getrandbits(32) - (1 << 31), rng.getrandbits(32) - (1 << 31),
                                       rng.choice((1, rng.getrandbits(16))), rng.choice((1, 4, 8, 24, 32, rng.getrandbits(16))),
                                       rng.choice((0, 1, 2, 3, 10, rng.getrandbits(32))), rng.getrandbits(32)))

    for header in headers:
        address = em.scratch(header)
        try:
            xp_answer = em.call(xp, address)
            ex_answer = em.call(ex, address)
        except EmulationError as error:
            check(False, "header %s: %s" % (header.hex(), error))
            continue
        check(xp_answer == ex_answer, "header %s: XP %#x, ExGdi %#x" % (header[:24].hex(), xp_answer, ex_answer))
        check(bytes(em.read(address, len(header))) == header, "header %s left unchanged" % header[:24].hex())
    print("%d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
