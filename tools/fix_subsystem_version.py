#!/usr/bin/env python3
"""
fix_subsystem_version.py -- lower a PE image's required Windows version so the
                            Windows 2000 loader will accept it.

Windows 2000 (NT 5.0) refuses to load any executable whose PE optional header
declares a *subsystem version* higher than 5.00 -- the kernel's image validator
(MiVerifyImageHeader) treats "needs a newer Windows than this" as a bad image and
fails process/section creation with STATUS_INVALID_IMAGE_FORMAT, which surfaces to
the user as the dialog:

    "<path> is not a valid Win32 application."

Windows XP-era toolchains stamp binaries with MajorSubsystemVersion=5,
MinorSubsystemVersion=1 (i.e. "5.1", meaning Windows XP). Such a binary is a
perfectly valid i386 PE that only uses APIs Windows 2000 either already has or
that ExWrapper now supplies through the system-DLL forwarders -- the single thing
standing between it and loading is that version stamp. This tool rewrites the
version fields down to 5.00 (and the "operating system version" field likewise),
and fixes up the PE checksum, leaving everything else byte-for-byte intact.

It is the deliberate counterpart to patching the kernel's version check (as some
"extended kernel" projects do): rather than weakening the OS for every process, we
lower the *declared requirement* of the specific binaries we want to run, which is
reversible, auditable, and leaves the Windows 2000 kernel untouched.

Only the MINOR version digits are changed (5.1 -> 5.0); a binary that genuinely
needs a major version above 5 is left alone and reported, because lowering that
would be dishonest about what the binary does and would not load correctly anyway.

Usage:
    fix_subsystem_version.py <pe-file> [<pe-file> ...]
    fix_subsystem_version.py --out <dir> <pe-file> [...]   # write copies into <dir>

Exit status is non-zero if any file could not be made loadable.
"""
import sys, os, struct

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]


def recompute_checksum(data):
    """Standard PE image checksum (matches CheckSumMappedFile)."""
    e_lfanew = u32(data, 0x3C)
    csum_off = e_lfanew + 4 + 20 + 64
    data[csum_off:csum_off + 4] = b"\0\0\0\0"
    total = 0
    for i in range(0, len(data) & ~1, 2):
        total += u16(data, i)
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total + (total >> 16)) & 0xFFFF
    total = (total + len(data)) & 0xFFFFFFFF
    data[csum_off:csum_off + 4] = struct.pack("<I", total)
    return total


def patch(path, out_path):
    """Lower <path>'s declared Windows version to 5.0; write to out_path.
    Returns True if the result should load on Windows 2000."""
    d = bytearray(open(path, "rb").read())
    if d[0:2] != b"MZ":
        print("  %s: not a PE (no MZ) -- skipped" % path); return True
    e = u32(d, 0x3C)
    if d[e:e + 4] != b"PE\0\0":
        print("  %s: not a PE (no PE signature) -- skipped" % path); return True
    oh = e + 4 + 20
    magic = u16(d, oh)
    if magic != 0x10B:
        print("  %s: not a 32-bit PE (magic 0x%x) -- skipped" % (path, magic)); return True

    # Optional-header version fields (offsets within the optional header):
    #   +40 MajorOperatingSystemVersion   +42 MinorOperatingSystemVersion
    #   +48 MajorSubsystemVersion         +50 MinorSubsystemVersion
    maj_os,  min_os  = u16(d, oh + 40), u16(d, oh + 42)
    maj_ss,  min_ss  = u16(d, oh + 48), u16(d, oh + 50)

    ok = True
    changed = False
    # The decisive field for the "not a valid Win32 application" rejection is the
    # subsystem version. Clamp both the OS and subsystem versions to 5.0.
    for label, moff, ioff, maj, minr in (
            ("subsystem", oh + 48, oh + 50, maj_ss, min_ss),
            ("OS",        oh + 40, oh + 42, maj_os, min_os)):
        if maj > 5:
            print("  %s: %s MajorVersion %d > 5 -- cannot safely lower; left as-is"
                  % (path, label, maj)); ok = False
        elif maj == 5 and minr > 0:
            struct.pack_into("<H", d, ioff, 0)          # minor 1 (XP) -> 0 (2000)
            changed = True

    if changed:
        recompute_checksum(d)
    open(out_path, "wb").write(d)
    tag = ("patched %d.%d/%d.%d -> %d.%d/%d.%d"
           % (maj_os, min_os, maj_ss, min_ss,
              u16(d, oh + 40), u16(d, oh + 42), u16(d, oh + 48), u16(d, oh + 50))) \
          if changed else "already <= 5.0; copied unchanged" if out_path != path else "already <= 5.0"
    print("  %s: %s" % (os.path.basename(path), tag))
    return ok


def main(argv):
    out_dir = None
    args = argv[1:]
    if args and args[0] == "--out":
        out_dir = args[1]; args = args[2:]
        os.makedirs(out_dir, exist_ok=True)
    if not args:
        sys.stderr.write(__doc__); return 2
    all_ok = True
    for p in args:
        out = os.path.join(out_dir, os.path.basename(p)) if out_dir else p
        all_ok &= patch(p, out)
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
