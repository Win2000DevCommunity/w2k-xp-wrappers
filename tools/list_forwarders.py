#!/usr/bin/env python3
# =============================================================================
# list_forwarders.py -- dump a PE's exports, separating real (code) exports from
# forwarder exports (whose EAT entry points at a "TargetDll.Func" string inside
# the export directory). Used to extract the exact set of ExWrapper forwarders an
# augmented system DLL carries, so they can be re-applied verbatim onto a
# different base binary (e.g. the Update Rollup 1 version of the same DLL).
#
# Output: one line per export --  <ordinal>\t<name|'(noname)'>\t<CODE|FWD>\t<target>
# =============================================================================
import sys, struct

def u16(b, o): return struct.unpack_from('<H', b, o)[0]
def u32(b, o): return struct.unpack_from('<I', b, o)[0]

def rva_to_off(data, rva):
    pe = u32(data, 0x3c)
    nsec = u16(data, pe + 6)
    opt = pe + 24
    sot = opt + u16(data, pe + 20) - (opt - (pe + 24))  # not used; compute below
    # section headers start after the optional header
    opt_size = u16(data, pe + 20)
    sec = pe + 24 + opt_size
    for i in range(nsec):
        s = sec + i * 40
        va = u32(data, s + 12); vs = u32(data, s + 8)
        raw = u32(data, s + 20); rawsz = u32(data, s + 16)
        if va <= rva < va + max(vs, rawsz):
            return raw + (rva - va)
    return None

def cstr(data, off):
    e = data.index(b'\x00', off)
    return data[off:e].decode('latin1')

def main():
    data = open(sys.argv[1], 'rb').read()
    pe = u32(data, 0x3c)
    opt = pe + 24
    magic = u16(data, opt)
    ddir = opt + (112 if magic == 0x20b else 96)
    exp_rva = u32(data, ddir + 0); exp_sz = u32(data, ddir + 0 + 4)
    if not exp_rva:
        print('(no exports)'); return
    eo = rva_to_off(data, exp_rva)
    base = u32(data, eo + 16)            # ordinal base
    naddr = u32(data, eo + 20)           # number of EAT entries
    nname = u32(data, eo + 24)           # number of named entries
    eat = rva_to_off(data, u32(data, eo + 28))
    npt = rva_to_off(data, u32(data, eo + 32))
    aot = rva_to_off(data, u32(data, eo + 36))

    # map export-index -> name (for named exports)
    idx_name = {}
    for i in range(nname):
        name_rva = u32(data, npt + i * 4)
        ordv = u16(data, aot + i * 2)
        idx_name[ordv] = cstr(data, rva_to_off(data, name_rva))

    fwd_lo, fwd_hi = exp_rva, exp_rva + exp_sz
    for i in range(naddr):
        fn_rva = u32(data, eat + i * 4)
        if fn_rva == 0:
            continue
        name = idx_name.get(i, '(noname)')
        if fwd_lo <= fn_rva < fwd_hi:                 # forwarder
            tgt = cstr(data, rva_to_off(data, fn_rva))
            print('%d\t%s\tFWD\t%s' % (base + i, name, tgt))
        else:
            print('%d\t%s\tCODE\t' % (base + i, name))

if __name__ == '__main__':
    main()
