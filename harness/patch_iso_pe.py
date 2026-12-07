#!/usr/bin/env python3
"""
patch_iso_pe.py -- overwrite a PE file embedded in a UDF/ISO image in place.

The Office 2010 ISO is UDF, which we cannot repack with the tooling available
here, but UDF stores each file's data as a contiguous, uncompressed extent. So to
replace one of its executables with a version whose PE header has been patched
(subsystem version 5.1 -> 5.0, so Windows 2000 will load it), we simply locate the
original file's bytes inside the image and overwrite them with the patched bytes.
Both are exactly the same length, so the UDF directory structure, extent lengths
and everything else stay valid -- only the file's contents change.

The original is located by its first 4 KiB (a signature unique enough to pin one
file), then the full original span is verified byte-for-byte before anything is
written, so we never patch the wrong region.

Usage:
    patch_iso_pe.py <image> <original-file> <patched-file> [<orig> <patched> ...]
"""
import sys, mmap

def patch_one(mm, original, patched):
    orig = open(original, "rb").read()
    new  = open(patched,  "rb").read()
    if len(orig) != len(new):
        print("  SKIP %s: length mismatch (%d vs %d)" % (original, len(orig), len(new)))
        return False
    sig = orig[:4096]
    pos = mm.find(sig)
    if pos < 0:
        print("  SKIP %s: not found in image" % original)
        return False
    if mm.find(sig, pos + 1) != -1:
        print("  WARN %s: signature not unique; using first match at 0x%x" % (original, pos))
    if mm[pos:pos + len(orig)] != orig:
        print("  SKIP %s: full-content verify failed at 0x%x" % (original, pos))
        return False
    mm[pos:pos + len(new)] = new
    print("  patched %s at offset 0x%x (%d bytes)" % (original.split('/')[-1], pos, len(new)))
    return True

def main(argv):
    if len(argv) < 4 or (len(argv) - 2) % 2:
        sys.stderr.write(__doc__); return 2
    image = argv[1]
    pairs = list(zip(argv[2::2], argv[3::2]))
    with open(image, "r+b") as f:
        mm = mmap.mmap(f.fileno(), 0)
        ok = True
        for orig, patched in pairs:
            ok &= patch_one(mm, orig, patched)
        mm.flush(); mm.close()
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
