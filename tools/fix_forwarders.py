#!/usr/bin/env python3
# ---------------------------------------------------------------------------
# fix_forwarders.py -- correct forwarder target strings in a PE export table.
#
# When lld-link emits an export forwarder from a module-definition file on the
# i386 target (e.g. "LZCopy = lz32.LZCopy"), it incorrectly prefixes the target
# DLL name with the i386 symbol-decoration underscore, producing the forwarder
# string "_lz32.LZCopy". At run time the loader would then look for a module
# named "_lz32.dll", which does not exist, and the forwarded export would fail
# to resolve.
#
# This tool walks the export directory, finds every forwarder (an export whose
# address points back inside the export directory, i.e. to a "Dll.Function"
# string rather than to code), and removes a single spurious leading underscore
# from the target so that "_lz32.LZCopy" becomes the correct "lz32.LZCopy".
# The export's address RVA is left unchanged -- the string is shifted left in
# place -- so nothing else in the file moves.
#
# Usage:  python3 fix_forwarders.py <pe-file> [<pe-file> ...]
# ---------------------------------------------------------------------------
import struct
import sys


def rva_to_offset(sections, rva):
    for va, vsize, raw_ptr, raw_size in sections:
        if va <= rva < va + max(vsize, raw_size):
            return raw_ptr + (rva - va)
    return None


def fix_pe(path):
    data = bytearray(open(path, 'rb').read())

    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b'PE\0\0':
        raise ValueError('%s: not a PE file' % path)

    num_sections = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_hdr      = pe_off + 24
    magic        = struct.unpack_from('<H', data, opt_hdr)[0]
    data_dir     = opt_hdr + (96 if magic == 0x10b else 112)

    export_rva, export_size = struct.unpack_from('<II', data, data_dir)  # dir[0]
    if export_rva == 0:
        return 0                                   # no exports at all

    # Section table, for RVA -> file-offset translation.
    section_table = opt_hdr + struct.unpack_from('<H', data, pe_off + 20)[0]
    sections = []
    for i in range(num_sections):
        base = section_table + i * 40
        vs, va, rs, ptr = struct.unpack_from('<IIII', data, base + 8)
        sections.append((va, vs, ptr, rs))

    export_off = rva_to_offset(sections, export_rva)
    num_functions = struct.unpack_from('<I', data, export_off + 20)[0]
    functions_rva = struct.unpack_from('<I', data, export_off + 28)[0]
    functions_off = rva_to_offset(sections, functions_rva)

    fixed = 0
    export_end = export_rva + export_size
    for i in range(num_functions):
        func_rva = struct.unpack_from('<I', data, functions_off + i * 4)[0]
        # A forwarder's "address" points inside the export directory (to the
        # "Dll.Function" string) instead of to code elsewhere in the image.
        if func_rva == 0 or not (export_rva <= func_rva < export_end):
            continue
        str_off = rva_to_offset(sections, func_rva)
        if data[str_off:str_off + 1] != b'_':
            continue                               # already correct
        # Shift the NUL-terminated string left by one byte, dropping the '_'.
        j = str_off
        while data[j] != 0:
            data[j] = data[j + 1]
            j += 1
        fixed += 1

    if fixed:
        open(path, 'wb').write(data)
    return fixed


def main(argv):
    if len(argv) < 2:
        print('usage: fix_forwarders.py <pe-file> [<pe-file> ...]', file=sys.stderr)
        return 2
    for path in argv[1:]:
        try:
            n = fix_pe(path)
        except Exception as exc:  # noqa: BLE001
            print('  %-24s ERROR: %s' % (path, exc))
            continue
        if n:
            print('  %-24s fixed %d forwarder target(s)' % (path, n))
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
