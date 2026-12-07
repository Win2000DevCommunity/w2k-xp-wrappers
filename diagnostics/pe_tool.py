#!/usr/bin/env python3
# pe_tool.py -- PE import/export table reader (32-bit) for the MSI 4.5 foundation
# gap analysis. imports(path) -> {dll: set(names), dll: set(('@',ordinal))};
# exports(path) -> set(names). Handles forwarders in exports (name kept).
import struct

def _secs(d):
    pe = struct.unpack_from("<I", d, 0x3c)[0]; opt = pe + 24
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    secoff = opt + struct.unpack_from("<H", d, pe + 20)[0]
    secs = []
    for i in range(nsec):
        s = d[secoff + i*40: secoff + i*40 + 40]
        secs.append((struct.unpack_from("<I", s, 12)[0],   # VA
                     struct.unpack_from("<I", s, 8)[0],     # vsize
                     struct.unpack_from("<I", s, 20)[0]))   # raw ptr
    return pe, opt, secs

def _r2o(secs, rva):
    # map an RVA to a file offset, tolerating sections whose virtual size is
    # rounded differently from raw size by preferring the section with the
    # largest containing span.
    best = None
    for va, vs, pr in secs:
        span = max(vs, 0x1000)
        if va <= rva < va + span + 0x1000:
            cand = pr + (rva - va)
            if best is None or va > best[0]:
                best = (va, cand)
    return best[1] if best else None

def imports(path):
    d = open(path, "rb").read()
    pe, opt, secs = _secs(d)
    imp_rva, imp_sz = struct.unpack_from("<II", d, opt + 96 + 1*8)
    out = {}
    if not imp_rva:
        return out
    i = _r2o(secs, imp_rva)
    while True:
        oft, _, _, nameRva, firstThunk = struct.unpack_from("<IIIII", d, i)
        if nameRva == 0:
            break
        no = _r2o(secs, nameRva)
        dll = d[no:d.index(b"\0", no)].decode("latin1")
        names = out.setdefault(dll, set())
        tn = _r2o(secs, oft if oft else firstThunk); k = 0
        while True:
            t = struct.unpack_from("<I", d, tn + k*4)[0]
            if t == 0:
                break
            if t & 0x80000000:
                names.add("@%d" % (t & 0xffff))
            else:
                no2 = _r2o(secs, t) + 2
                names.add(d[no2:d.index(b"\0", no2)].decode("latin1"))
            k += 1
        i += 20
    return out

def exports(path):
    d = open(path, "rb").read()
    pe, opt, secs = _secs(d)
    exp_rva, exp_sz = struct.unpack_from("<II", d, opt + 96 + 0*8)
    names = set()
    if not exp_rva:
        return names
    eo = _r2o(secs, exp_rva)
    nNames = struct.unpack_from("<I", d, eo + 24)[0]
    addrNames = struct.unpack_from("<I", d, eo + 32)[0]
    an = _r2o(secs, addrNames)
    for i in range(nNames):
        nr = struct.unpack_from("<I", d, an + i*4)[0]
        o = _r2o(secs, nr)
        names.add(d[o:d.index(b"\0", o)].decode("latin1"))
    return names

if __name__ == "__main__":
    import sys
    for p in sys.argv[1:]:
        imp = imports(p)
        print("="*60); print(p)
        for dll in sorted(imp):
            nm = sorted(imp[dll])
            print("  %-16s (%d)" % (dll, len(nm)))
            for x in nm:
                print("      ", x)
