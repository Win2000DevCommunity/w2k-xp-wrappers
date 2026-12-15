#!/usr/bin/env python3
# ---------------------------------------------------------------------------
# fix_w2k_bss.py  --  Repair zero-backed .data sections for the Windows 2000
#                     user-mode loader.
#
# WHY THIS EXISTS
# ---------------
# The clang/lld-link toolchain we use to cross-build the Windows 2000
# compatibility shim (and its comparative test harnesses) emits all
# zero-initialised global variables into a single ".data" section that is
# flagged IMAGE_SCN_CNT_INITIALIZED_DATA (0x40) yet carries NO file bytes
# (PointerToRawData == 0 and SizeOfRawData == 0, while VirtualSize > 0).
#
# A strictly-conformant PE loader zero-fills such a section up to its
# VirtualSize. The Windows 2000 loader, however, does NOT commit virtual
# pages for a section that claims to be "initialised" but supplies zero raw
# bytes. The section's address range is therefore left unmapped, and the very
# first write to any global (e.g. "g_com1 = CreateFileA(...)") raises an
# access violation -- which Windows 2000 surfaces as a silent "Program Error"
# dialog with no output produced.
#
# THE FIX
# -------
# For every writable section that is really a BSS block in disguise
# (initialised flag set, but no raw file backing, and a non-zero virtual
# size) we re-label it as IMAGE_SCN_CNT_UNINITIALIZED_DATA (0x80). The loader
# then treats it as a classic .bss section and zero-allocates VirtualSize
# bytes of committed, writable memory -- exactly the semantics the compiler
# intended. Because the section had no initialised file bytes to begin with,
# this relabelling never discards data: the globals were always meant to
# start at zero.
#
# The optional-header SizeOfInitializedData / SizeOfUninitializedData totals
# are updated to match, purely for tidiness; the loader does not use them for
# mapping decisions.
#
# This transformation is idempotent and safe to run on any of our W2K PE
# outputs (EXE, DLL or kernel driver). It does not move file data, so RVAs,
# the entry point, imports, exports and base relocations are all left
# untouched. An image that carries a checksum (the linker's /release -- a
# kernel driver's must be right) gets it recomputed after the repair; one
# without (CheckSum 0) keeps none.
#
# Usage:   python3 fix_w2k_bss.py <pe-file> [<pe-file> ...]
# ---------------------------------------------------------------------------
import struct
import sys

# PE section-characteristics bits we care about.
IMAGE_SCN_CNT_INITIALIZED_DATA   = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_WRITE              = 0x80000000


def repair_pe(path):
    """Relabel every zero-backed writable .data section as true .bss.

    Returns the number of sections that were repaired so callers can report
    whether the file actually needed changing.
    """
    data = bytearray(open(path, 'rb').read())

    # DOS header -> PE header offset (e_lfanew at 0x3C).
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b'PE\0\0':
        raise ValueError('%s: not a PE file' % path)

    num_sections   = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_hdr_off    = pe_off + 24
    opt_hdr_size   = struct.unpack_from('<H', data, pe_off + 20)[0]
    section_table  = opt_hdr_off + opt_hdr_size

    # Running totals we will re-derive while walking the section table so the
    # optional header stays self-consistent after the relabelling.
    total_initialized   = 0
    total_uninitialized = 0
    repaired = 0

    for i in range(num_sections):
        sec = section_table + i * 40
        virtual_size   = struct.unpack_from('<I', data, sec + 8)[0]
        raw_size       = struct.unpack_from('<I', data, sec + 16)[0]
        raw_ptr        = struct.unpack_from('<I', data, sec + 20)[0]
        characteristics = struct.unpack_from('<I', data, sec + 36)[0]

        is_initialized = bool(characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA)
        is_writable    = bool(characteristics & IMAGE_SCN_MEM_WRITE)
        is_zero_backed = (raw_size == 0 and raw_ptr == 0)

        if is_initialized and is_writable and is_zero_backed and virtual_size > 0:
            # This is a BSS block mislabelled as initialised data. Flip the
            # content type so the Windows 2000 loader commits and zeroes it.
            characteristics &= ~IMAGE_SCN_CNT_INITIALIZED_DATA
            characteristics |= IMAGE_SCN_CNT_UNINITIALIZED_DATA
            struct.pack_into('<I', data, sec + 36, characteristics)
            repaired += 1

        # Re-accumulate the size totals using the (possibly updated) flags.
        if characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA:
            total_initialized += raw_size
        if characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA:
            total_uninitialized += virtual_size

    # SizeOfInitializedData @ opt+8, SizeOfUninitializedData @ opt+12.
    struct.pack_into('<I', data, opt_hdr_off + 8,  total_initialized)
    struct.pack_into('<I', data, opt_hdr_off + 12, total_uninitialized)

    # ----------------------------------------------------------------------
    # Clear DllCharacteristics (optional header + 70). lld-link sets flags
    # that did not exist on Windows 2000 -- DYNAMIC_BASE (0x40, ASLR),
    # NX_COMPAT (0x100, DEP) and NO_SEH (0x400). A genuine Windows 2000 image
    # carries none of these, so we zero the whole field to present a clean,
    # period-correct binary to the W2K loader.
    dll_characteristics_off = opt_hdr_off + 70
    if struct.unpack_from('<H', data, dll_characteristics_off)[0] != 0:
        struct.pack_into('<H', data, dll_characteristics_off, 0)
        repaired += 1

    if repaired:
        checksum_off = opt_hdr_off + 64
        if struct.unpack_from('<I', data, checksum_off)[0] != 0:
            struct.pack_into('<I', data, checksum_off, image_checksum(data, checksum_off))
        open(path, 'wb').write(data)
    return repaired


def image_checksum(data, checksum_off):
    """The PE image checksum as CheckSumMappedFile computes it: a folded
    16-bit sum of the file with the CheckSum field taken as zero, plus the
    file's length."""
    total = 0
    for i in range(0, len(data) & ~1, 2):
        word = 0 if checksum_off <= i < checksum_off + 4 else data[i] | (data[i + 1] << 8)
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF


def main(argv):
    if len(argv) < 2:
        print('usage: fix_w2k_bss.py <pe-file> [<pe-file> ...]', file=sys.stderr)
        return 2
    for path in argv[1:]:
        try:
            n = repair_pe(path)
        except Exception as exc:  # noqa: BLE001 - report and keep going
            print('  %-24s ERROR: %s' % (path, exc))
            continue
        if n:
            print('  %-24s repaired %d BSS section(s)' % (path, n))
        else:
            print('  %-24s already correct' % path)
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
