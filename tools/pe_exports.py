#!/usr/bin/env python3
"""
pe_exports.py -- extract the exported-function NAMES from a 32-bit PE image.

Used to compute the Windows XP - Windows 2000 export delta: every function XP's
system DLLs export that the matching Windows 2000 DLL does not. That delta is the
authoritative target list for the W2K compatibility shim.

Pure-stdlib PE parsing (no pefile dependency). Handles PE32 (and PE32+). Returns
the list of export NAMES, which is what matters for shimming: an application
imports a function by name, and the shim must provide that name.
"""
import struct, sys

def _u16(d, o): return struct.unpack_from('<H', d, o)[0]
def _u32(d, o): return struct.unpack_from('<I', d, o)[0]

def export_names(path):
    """Return a sorted list of exported symbol names for the PE at `path`."""
    data = open(path, 'rb').read()
    if data[:2] != b'MZ':
        raise ValueError('%s: not an MZ/PE image (magic %r)' % (path, data[:4]))
    pe = _u32(data, 0x3C)
    if data[pe:pe+4] != b'PE\0\0':
        raise ValueError('%s: missing PE signature' % path)

    num_sections = _u16(data, pe + 6)
    opt_hdr      = pe + 24
    opt_size     = _u16(data, pe + 20)
    opt_magic    = _u16(data, opt_hdr)             # 0x10B=PE32, 0x20B=PE32+

    # The data-directory array sits at a different offset in PE32 vs PE32+.
    data_dir = opt_hdr + (96 if opt_magic == 0x10B else 112)
    export_rva = _u32(data, data_dir)              # directory entry 0 = exports
    if export_rva == 0:
        return []

    # Build an RVA -> file-offset map from the section table.
    section_table = opt_hdr + opt_size
    sections = []
    for i in range(num_sections):
        sh = section_table + i * 40
        virt_addr = _u32(data, sh + 12)
        virt_size = _u32(data, sh + 8)
        raw_ptr   = _u32(data, sh + 20)
        raw_size  = _u32(data, sh + 16)
        sections.append((virt_addr, max(virt_size, raw_size), raw_ptr))

    def rva_to_off(rva):
        for virt_addr, span, raw_ptr in sections:
            if virt_addr <= rva < virt_addr + span:
                return raw_ptr + (rva - virt_addr)
        return None

    exp_off     = rva_to_off(export_rva)
    num_names   = _u32(data, exp_off + 24)
    names_rva   = _u32(data, exp_off + 32)         # RVA of the name-pointer array
    names_arr   = rva_to_off(names_rva)

    out = []
    for i in range(num_names):
        name_rva = _u32(data, names_arr + i * 4)
        name_off = rva_to_off(name_rva)
        end = data.index(b'\0', name_off)
        out.append(data[name_off:end].decode('latin1'))
    return sorted(out)

if __name__ == '__main__':
    for n in export_names(sys.argv[1]):
        print(n)
