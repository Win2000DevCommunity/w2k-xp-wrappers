#!/usr/bin/env python3
"""
redirect_import_names.py -- repoint selected imports of a PE to a differently
                            named export, by rewriting the imported function's
                            name string in place.

This is the lightweight half of ExWrapper's per-application API redirection. When
we want a specific binary (e.g. Office 2010's setup.exe) to call an ExWrapper
implementation of an API instead of the system one -- for example to route its
GetVersionEx / VerifyVersionInfo through the _COMPAT_VER_NNN version-spoofing
variants -- we do NOT rebuild its import table. Instead we exploit two facts:

  1. The Windows loader resolves an import purely by the NUL-terminated name in
     the Import-by-Name table; the accompanying "hint" is only an optimisation,
     re-verified against the real export name and silently corrected on a miss.
  2. The system DLL has been given an extra forwarder export under a new name
     (same length as the original) that points at the ExWrapper function.

So replacing the import name "GetVersionExW" with the same-length forwarder name
"NNNVersionExW" makes the loader bind that import to the forwarder -- and thence
to ExKernel -- while every other binary, and the real kernel32 export of the
original name, is left untouched. Because the replacement is the same length, no
offsets move and the rest of the file is byte-for-byte identical.

The names MUST be the same length (the whole point is an in-place edit). Every
occurrence of "<old>\\0" is replaced, which also catches a binary's internal
GetProcAddress name tables, so those dynamic lookups are redirected too. The PE
checksum is recomputed afterwards (harmless for the user-mode binaries this
targets, but kept correct).

Usage:
    redirect_import_names.py <in> <out> OldName=NewName [OldName=NewName ...]
"""
import sys, struct

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]

def recompute_checksum(data):
    e = u32(data, 0x3C)
    csum_off = e + 4 + 20 + 64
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

def main(argv):
    if len(argv) < 4:
        sys.stderr.write(__doc__); return 2
    d = bytearray(open(argv[1], "rb").read())
    changed = 0
    for spec in argv[3:]:
        old, new = spec.split("=", 1)
        if len(old) != len(new):
            sys.stderr.write("length mismatch: %s (%d) != %s (%d)\n"
                             % (old, len(old), new, len(new)))
            return 2
        pat = old.encode("latin1") + b"\0"
        rep = new.encode("latin1") + b"\0"
        n = d.count(pat)
        if n == 0:
            print("  %s: not found (skipped)" % old); continue
        d = bytearray(d.replace(pat, rep))
        changed += n
        print("  %s -> %s  (%d occurrence%s)" % (old, new, n, "" if n == 1 else "s"))
    if changed:
        recompute_checksum(d)
    open(argv[2], "wb").write(d)
    print("wrote %s (%d name(s) redirected)" % (argv[2], changed))
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
