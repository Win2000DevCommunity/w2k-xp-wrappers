#!/usr/bin/env python3
"""analyze_ramdump.py -- offline analysis of the RAM image frozen at the Office 2010 SPP
proof-of-purchase validator (written by capture_ramdump.py).

Answers: was the pkeyconfig license's embedded pkeyConfigData payload ever base64-DECODED into
memory, and if so, is it inside OSPPSVC.EXE's address space?

How:
  1. Walk osppsvc's own page tables (Windows 2000 non-PAE x86: CR3 -> page directory -> page
     tables) straight out of the physical RAM image, building a physical-page -> virtual-page map
     for its user space (0x00000000-0x7FFEFFFF).
  2. Search the whole image for marker strings, in both UTF-8 and UTF-16LE:
       DECODED payload markers  -- plaintext that only exists once the base64 is decoded;
       SANITY markers           -- the license text and the still-encoded base64, which must be
                                   present if the license was loaded at all.
  3. Report each hit with its physical address and, when it lies in osppsvc, its virtual address.

Usage:  python3 analyze_ramdump.py [ram_image] [metadata]
"""
import mmap, struct, sys

RAM_IMAGE_PATH = sys.argv[1] if len(sys.argv) > 1 else "/tmp/claude-0/ram_at_validator.bin"
METADATA_PATH  = sys.argv[2] if len(sys.argv) > 2 else "/tmp/claude-0/ram_at_validator.meta"

PAGE_SIZE            = 0x1000
PAGE_PRESENT         = 0x001
PDE_LARGE_PAGE       = 0x080          # 4 MiB page (PSE)
USER_SPACE_PDE_COUNT = 512            # 512 x 4 MiB = the 2 GiB user half
MAX_HITS_PER_PATTERN = 12

DECODED_PAYLOAD_MARKERS = [
    "pkc:ProductKeyConfiguration",
    "pkc:KeyRange",
    "pkc:RefGroupId",
]
SANITY_MARKERS = [
    "msft:sl/PKEYCONFIG/SIGNED",                     # the pkeyconfig license's own text
    "PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0i",     # head of the still-ENCODED payload
]

def load_metadata(path):
    values = {}
    for line in open(path):
        if "=" in line:
            key, value = line.strip().split("=", 1)
            values[key] = int(value, 16)
    return values

def build_physical_to_virtual_map(ram, cr3):
    """Physical page -> list of user-space virtual pages, for the process whose page directory
    is at physical address `cr3` (non-PAE two-level paging)."""
    physical_to_virtual = {}
    def read_u32(physical_address):
        if physical_address + 4 > len(ram):
            return 0
        return struct.unpack_from("<I", ram, physical_address)[0]
    for directory_index in range(USER_SPACE_PDE_COUNT):
        pde = read_u32(cr3 + 4 * directory_index)
        if not pde & PAGE_PRESENT:
            continue
        if pde & PDE_LARGE_PAGE:                      # one 4 MiB mapping
            large_base = pde & 0xFFC00000
            for page in range(1024):
                physical_to_virtual.setdefault(large_base + page * PAGE_SIZE, []).append(
                    (directory_index << 22) | (page << 12))
            continue
        page_table = pde & 0xFFFFF000
        for table_index in range(1024):
            pte = read_u32(page_table + 4 * table_index)
            if pte & PAGE_PRESENT:
                physical_to_virtual.setdefault(pte & 0xFFFFF000, []).append(
                    (directory_index << 22) | (table_index << 12))
    return physical_to_virtual

def search(ram, label, text, physical_to_virtual):
    hits_in_osppsvc = hits_total = 0
    for encoding in ("utf-8", "utf-16-le"):
        needle = text.encode(encoding)
        position = ram.find(needle)
        shown = 0
        while position != -1:
            hits_total += 1
            page = position & ~(PAGE_SIZE - 1)
            virtual_pages = physical_to_virtual.get(page, [])
            if virtual_pages:
                hits_in_osppsvc += 1
            if shown < MAX_HITS_PER_PATTERN:
                where = ("osppsvc VA " + ", ".join("0x%08x" % (v + (position & 0xFFF)) for v in virtual_pages)
                         if virtual_pages else "not mapped in osppsvc")
                print("    [%s %-9s] phys 0x%08x  %s" % (label, encoding, position, where))
                shown += 1
            position = ram.find(needle, position + 1)
    return hits_total, hits_in_osppsvc

def main():
    metadata = load_metadata(METADATA_PATH)
    cr3 = metadata["osppsvc_cr3"]
    with open(RAM_IMAGE_PATH, "rb") as image_file:
        ram = mmap.mmap(image_file.fileno(), 0, access=mmap.ACCESS_READ)
        print("RAM image: %d MiB; osppsvc CR3 = 0x%08x; validator collection = 0x%x" % (
            len(ram) >> 20, cr3, metadata.get("collection", 0)))
        physical_to_virtual = build_physical_to_virtual_map(ram, cr3)
        print("osppsvc user-space pages mapped: %d (%.1f MiB)\n" % (
            len(physical_to_virtual), len(physical_to_virtual) * PAGE_SIZE / 1048576.0))
        verdict = {}
        for group_name, markers in (("SANITY ", SANITY_MARKERS), ("DECODED", DECODED_PAYLOAD_MARKERS)):
            print("== %s markers ==" % group_name.strip())
            for marker in markers:
                total, in_osppsvc = search(ram, group_name, marker, physical_to_virtual)
                print("  %-44s total hits %-4d in osppsvc %d" % (marker[:44], total, in_osppsvc))
                verdict[(group_name, marker)] = (total, in_osppsvc)
            print()
        decoded_anywhere = any(v[0] for (g, _), v in verdict.items() if g == "DECODED")
        decoded_in_osppsvc = any(v[1] for (g, _), v in verdict.items() if g == "DECODED")
        print("VERDICT: decoded pkeyConfigData present in RAM: %s; inside osppsvc: %s" % (
            decoded_anywhere, decoded_in_osppsvc))

if __name__ == "__main__":
    main()
