#!/usr/bin/env python3
"""
check_module_slots.py -- hold ExWrapper's module DLLs to their address block.

Every ExWrapper module (ExCore and the Ex* modules, uxtheme, Bcrypt, wmiutils,
ExWbem, ExCompat, ExVersion) has a slot of its own in one block of a process's
address space, 0x5C000000-0x5CFFFFFF: a preferred base on a 256 KB (0x40000)
boundary, and an image no larger than its slot, so that no two of them overlap
and none reaches into the address range programs give their own DLLs (see
build/build.sh, "Where the modules live in a process", for why that range
matters: a module there makes Windows relocate the program's DLL, and a
relocated DLL is private memory in every process).

    check_module_slots.py DLL...

Fails (exit status 1, a line per problem) when a DLL lies outside the block,
is not on a slot boundary, outgrows its slot or overlaps another; prints the
layout otherwise.
"""
import struct
import sys

BLOCK_START = 0x5C000000
BLOCK_END = 0x5D000000
SLOT_BYTES = 0x40000


def image_base_and_size(path):
    with open(path, "rb") as image:
        header = image.read(4096)
    if header[:2] != b"MZ":
        raise ValueError("not a PE image")
    nt_headers = struct.unpack_from("<I", header, 0x3C)[0]
    if header[nt_headers:nt_headers + 4] != b"PE\0\0":
        raise ValueError("not a PE image")
    optional_header = nt_headers + 24
    if struct.unpack_from("<H", header, optional_header)[0] != 0x10B:
        raise ValueError("not a 32-bit image")
    image_base = struct.unpack_from("<I", header, optional_header + 28)[0]
    size_of_image = struct.unpack_from("<I", header, optional_header + 56)[0]
    return image_base, size_of_image


def main(paths):
    problems = []
    layout = []
    for path in paths:
        try:
            base, size = image_base_and_size(path)
        except (OSError, ValueError) as error:
            problems.append("%s: %s" % (path, error))
            continue
        name = path.replace("\\", "/").rsplit("/", 1)[-1]
        if not BLOCK_START <= base < BLOCK_END:
            problems.append("%s: base 0x%08X is outside the modules' block 0x%08X-0x%08X"
                            % (name, base, BLOCK_START, BLOCK_END - 1))
        elif (base - BLOCK_START) % SLOT_BYTES:
            problems.append("%s: base 0x%08X is not on a slot boundary (0x%X)" % (name, base, SLOT_BYTES))
        if size > SLOT_BYTES:
            problems.append("%s: its image (0x%X bytes) outgrows its slot (0x%X): give it two slots, or the"
                            " next free one, in build/build.sh" % (name, size, SLOT_BYTES))
        layout.append((base, base + size, name))
    layout.sort()
    for (base, end, name), (next_base, _, next_name) in zip(layout, layout[1:]):
        if end > next_base:
            problems.append("%s (0x%08X-0x%08X) overlaps %s (0x%08X)" % (name, base, end, next_name, next_base))
    if problems:
        for problem in problems:
            print("check_module_slots: " + problem)
        return 1
    for base, end, name in layout:
        print("   0x%08X-0x%08X  %s" % (base, end, name))
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
