#!/usr/bin/env python3
# symres.py -- resolve module RVAs to the nearest-preceding exported symbol, to
# turn a raw stack backtrace (module+0xoffset) into approximate function names.
# usage: symres.py <dll> <hexoffset> [<hexoffset> ...]
import struct, sys

def export_map(path):
    d = open(path, "rb").read()
    pe = struct.unpack_from("<I", d, 0x3c)[0]; opt = pe + 24
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    secoff = opt + struct.unpack_from("<H", d, pe + 20)[0]
    secs = []
    for i in range(nsec):
        s = d[secoff + i*40: secoff + i*40 + 40]
        secs.append((struct.unpack_from("<I", s, 12)[0],
                     struct.unpack_from("<I", s, 8)[0],
                     struct.unpack_from("<I", s, 20)[0]))
    def r2o(rva):
        best = None
        for va, vs, pr in secs:
            if va <= rva < va + max(vs, 0x1000) + 0x1000:
                if best is None or va > best[0]: best = (va, pr + (rva - va))
        return best[1] if best else None
    exp_rva = struct.unpack_from("<I", d, opt + 96)[0]
    eo = r2o(exp_rva)
    nfun = struct.unpack_from("<I", d, eo + 20)[0]
    nnam = struct.unpack_from("<I", d, eo + 24)[0]
    af = r2o(struct.unpack_from("<I", d, eo + 28)[0])
    an = r2o(struct.unpack_from("<I", d, eo + 32)[0])
    ao = r2o(struct.unpack_from("<I", d, eo + 36)[0])
    rva2name = {}
    for i in range(nnam):
        nr = struct.unpack_from("<I", d, an + i*4)[0]
        o = r2o(nr); name = d[o:d.index(b"\0", o)].decode("latin1")
        ordn = struct.unpack_from("<H", d, ao + i*2)[0]
        frva = struct.unpack_from("<I", d, af + ordn*4)[0]
        rva2name[frva] = name
    return sorted(rva2name.items())

def nearest(table, rva):
    lo, hi, best = 0, len(table) - 1, None
    for r, n in table:
        if r <= rva: best = (r, n)
        else: break
    return best

if __name__ == "__main__":
    tbl = export_map(sys.argv[1])
    for h in sys.argv[2:]:
        off = int(h, 16)
        b = nearest(tbl, off)
        if b: print("  +0x%-6x -> %s+0x%x" % (off, b[1], off - b[0]))
        else: print("  +0x%-6x -> (below first export)" % off)
