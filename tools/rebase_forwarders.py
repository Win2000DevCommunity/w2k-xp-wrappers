#!/usr/bin/env python3
# =============================================================================
# rebase_forwarders.py -- re-apply an augmented system DLL's ExWrapper forwarder
# exports onto a DIFFERENT base binary of the same DLL.
#
# WHY
# ---
# The forwarder-augmented system DLLs (kernel32, user32, ntdll, shell32, ...) were
# originally built on top of the Windows 2000 SP4 binaries. To base the wrappers
# on the Update Rollup 1 (2005) binaries instead -- so they carry Rollup 1's code
# fixes as well as the ExWrapper forwarders -- we take the exact set of ExWrapper
# forwarders the SP4-based augmented DLL carries and re-apply them to the Rollup 1
# base, producing a Rollup 1-based augmented DLL with the identical forwarder set.
#
# A forwarder whose NAME the Rollup 1 base already exports natively is skipped:
# Rollup 1 backported some of the very XP-era APIs we forward (e.g. kernel32's
# HeapSetInformation / HeapQueryInformation), and the genuine Microsoft
# implementation is preferred over our shim -- and a duplicate export name would
# corrupt the name table the loader binary-searches. Such skips are reported.
#
# This handles the pure-ADDITION augmentations (kernel32/user32/ntdll/shell32).
# The redirect-style augmentations (advapi32/rpcrt4/msv1_0) are rebuilt by re-
# running their dedicated augment_*.py tools on the Rollup 1 base instead, because
# they also republish the original export at a fixed ordinal.
#
# USAGE: rebase_forwarders.py <augmented.dll> <base.dll> <out.dll>
# =============================================================================
import sys, os, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extend_pe_exports import extend

def _u16(b, o): return struct.unpack_from('<H', b, o)[0]
def _u32(b, o): return struct.unpack_from('<I', b, o)[0]

def _rva_to_off(data, rva):
    pe = _u32(data, 0x3c)
    nsec = _u16(data, pe + 6)
    sec = pe + 24 + _u16(data, pe + 20)
    for i in range(nsec):
        s = sec + i * 40
        va = _u32(data, s + 12); vs = _u32(data, s + 8)
        raw = _u32(data, s + 20); rawsz = _u32(data, s + 16)
        if va <= rva < va + max(vs, rawsz):
            return raw + (rva - va)
    return None

def _cstr(data, off):
    return data[off:data.index(b'\x00', off)].decode('latin1')

def read_exports(path):
    """Return (names_set, forwarders) where forwarders is a list of
    (name, 'TargetDll.Func') for every forwarder export."""
    data = open(path, 'rb').read()
    pe = _u32(data, 0x3c); opt = pe + 24
    magic = _u16(data, opt)
    ddir = opt + (112 if magic == 0x20b else 96)
    exp_rva = _u32(data, ddir); exp_sz = _u32(data, ddir + 4)
    names = set(); forwarders = []
    if not exp_rva:
        return names, forwarders
    eo = _rva_to_off(data, exp_rva)
    base = _u32(data, eo + 16); naddr = _u32(data, eo + 20); nname = _u32(data, eo + 24)
    eat = _rva_to_off(data, _u32(data, eo + 28))
    npt = _rva_to_off(data, _u32(data, eo + 32))
    aot = _rva_to_off(data, _u32(data, eo + 36))
    idx_name = {}
    for i in range(nname):
        nm = _cstr(data, _rva_to_off(data, _u32(data, npt + i * 4)))
        names.add(nm)
        idx_name[_u16(data, aot + i * 2)] = nm
    lo, hi = exp_rva, exp_rva + exp_sz
    for i in range(naddr):
        fn = _u32(data, eat + i * 4)
        if fn == 0:
            continue
        if lo <= fn < hi and i in idx_name:
            forwarders.append((idx_name[i], _cstr(data, _rva_to_off(data, fn))))
    return names, forwarders

def main(argv):
    if len(argv) != 4:
        sys.stderr.write('usage: rebase_forwarders.py <augmented.dll> <base.dll> <out.dll>\n')
        return 2
    aug_path, base_path, out_path = argv[1], argv[2], argv[3]

    _, aug_fwds = read_exports(aug_path)
    base_names, _ = read_exports(base_path)

    additions, skipped = [], []
    for name, target in aug_fwds:
        if not target.split('.', 1)[0].startswith('Ex'):
            continue                                  # only ExWrapper forwarders
        if name in base_names:
            skipped.append((name, target))            # base provides it natively
        else:
            additions.append((name, target, None))

    nf, nn = extend(base_path, out_path, additions=additions)
    print('%s: re-based %d ExWrapper forwarders onto %s (%d EAT slots, %d names)'
          % (os.path.basename(out_path), len(additions), os.path.basename(base_path), nf, nn))
    for name, target in skipped:
        print('   skipped %-28s (base already exports it; keeping native) [was -> %s]' % (name, target))
    return 0

if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
