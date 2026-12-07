#!/usr/bin/env python3
"""
bulk_patch_iso_subsys.py -- lower the declared Windows version of every XP-era
executable embedded in a UDF/ISO image, in place, so Windows 2000 will load them.

Windows XP-built binaries carry subsystem version 5.1; Windows 2000 refuses to
load anything above 5.0 ("not a valid Win32 application"). The Office 2010 ISO
holds ~120 such binaries. UDF stores each file contiguously and uncompressed, so
we can walk the whole image, find every embedded PE32 whose subsystem version is
5.1, and rewrite just the two minor-version bytes (operating-system and
subsystem) from 1 to 0 -- turning "needs Windows XP" into "needs Windows 2000"
without moving a single byte or disturbing the UDF structure.

Only the version bytes are touched. The PE checksum is deliberately NOT
recomputed: the Windows loader verifies the checksum only for kernel-mode and
boot/Known DLLs, never for the ordinary user-mode EXEs and DLLs an application
installer loads, so leaving it stale is harmless here and avoids having to
recover each embedded file's exact length from the UDF directory.

A match must pass strict validation before it is touched -- 'MZ', a sane
e_lfanew, a 'PE\\0\\0' signature, an i386 PE32 optional header, a GUI/CUI
subsystem, and a plausible section count -- so random 'MZ' bytes inside a
compressed payload are never mistaken for a real header.

Usage:
    bulk_patch_iso_subsys.py <image> [--dry-run]
"""
import sys, struct, mmap

def main(argv):
    if len(argv) < 2:
        sys.stderr.write(__doc__); return 2
    image = argv[1]
    dry = "--dry-run" in argv[2:]

    f = open(image, "r+b")
    mm = mmap.mmap(f.fileno(), 0)
    n = len(mm)
    patched = 0
    scanned = 0
    pos = 0
    while True:
        i = mm.find(b"MZ", pos)
        if i < 0:
            break
        pos = i + 2
        # --- strict PE32 validation -------------------------------------------
        if i + 0x40 > n:
            continue
        e = struct.unpack_from("<I", mm, i + 0x3C)[0]
        if e < 0x40 or e > 0x400 or i + e + 0x78 > n:      # plausible e_lfanew
            continue
        off = i + e
        if mm[off:off + 4] != b"PE\0\0":
            continue
        machine = struct.unpack_from("<H", mm, off + 4)[0]
        nsec    = struct.unpack_from("<H", mm, off + 6)[0]
        oh      = off + 24
        magic   = struct.unpack_from("<H", mm, oh)[0]
        if machine != 0x14C or magic != 0x10B or not (1 <= nsec <= 96):
            continue
        subsys = struct.unpack_from("<H", mm, oh + 68)[0]
        if subsys not in (2, 3):                            # GUI / console only
            continue
        scanned += 1
        maj_ss = struct.unpack_from("<H", mm, oh + 48)[0]
        min_ss = struct.unpack_from("<H", mm, oh + 50)[0]
        if maj_ss == 5 and min_ss >= 1:
            if not dry:
                struct.pack_into("<H", mm, oh + 50, 0)      # MinorSubsystemVersion
                struct.pack_into("<H", mm, oh + 42, 0)      # MinorOperatingSystemVersion
            patched += 1

    if not dry:
        mm.flush()
    mm.close(); f.close()
    print("scanned %d PE32 images; %s %d that required subsystem 5.1 -> 5.0"
          % (scanned, "would patch" if dry else "patched", patched))
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
