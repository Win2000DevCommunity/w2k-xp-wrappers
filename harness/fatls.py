#!/usr/bin/env python3
"""fatls.py -- list a directory in the W2K FAT32 system partition (8.3 names).
usage:  W2KIMG=... PART_OFF=... fatls.py PART...     (empty PART... lists root)
   e.g. fatls.py WINNT Temp        lists C:\\WINNT\\TEMP
Prints: NAME.EXT  size  firstCluster  attr   (skips LFN and deleted entries)."""
import sys, struct, os
IMG = os.environ.get("W2KIMG", "/home/claude/vm/w2k.img")
PART_OFF = int(os.environ.get("PART_OFF", "32256"))

def listdir(path_parts):
    f = open(IMG, "rb")
    def rd(off, n): f.seek(PART_OFF + off); return f.read(n)
    bpb = rd(0, 512)
    bps  = struct.unpack_from("<H", bpb, 11)[0]; spc = bpb[13]
    rsvd = struct.unpack_from("<H", bpb, 14)[0]; nfat = bpb[16]
    fatsz = struct.unpack_from("<I", bpb, 36)[0]; rootcl = struct.unpack_from("<I", bpb, 44)[0]
    cb = bps * spc; fat_off = rsvd * bps; data_off = (rsvd + nfat * fatsz) * bps
    fatb = rd(fat_off, fatsz * bps)
    def fget(cl): return struct.unpack_from("<I", fatb, cl * 4)[0] & 0x0FFFFFFF
    def coff(cl): return data_off + (cl - 2) * cb
    def chain(st):
        cl, out = st, []
        while 2 <= cl < 0x0FFFFFF8: out.append(cl); cl = fget(cl)
        return out
    def readdir(st):
        ents = []
        for cl in chain(st):
            d = rd(coff(cl), cb)
            for i in range(0, len(d), 32): ents.append(d[i:i + 32])
        return ents
    def find(ents, name):
        for e in ents:
            if e[0] in (0, 0xE5) or e[11] == 0x0F: continue
            nm = e[0:8].rstrip(b' '); ext = e[8:11].rstrip(b' ')
            full = nm + (b'.' + ext if ext else b'')
            if full.upper() == name.encode().upper(): return e
        return None
    cur = rootcl
    for comp in path_parts:
        e = find(readdir(cur), comp)
        if not e: raise FileNotFoundError(comp)
        cur = (struct.unpack_from("<H", e, 20)[0] << 16) | struct.unpack_from("<H", e, 26)[0]
    rows = []
    for e in readdir(cur):
        if e[0] in (0, 0xE5) or e[11] == 0x0F: continue
        nm = e[0:8].rstrip(b' '); ext = e[8:11].rstrip(b' ')
        full = (nm + (b'.' + ext if ext else b'')).decode("latin1")
        size = struct.unpack_from("<I", e, 28)[0]
        first = (struct.unpack_from("<H", e, 20)[0] << 16) | struct.unpack_from("<H", e, 26)[0]
        rows.append((full, size, first, e[11]))
    return rows

if __name__ == "__main__":
    for full, size, first, attr in listdir(sys.argv[1:]):
        print("  %-14s %10d  cl=%-8d attr=0x%02x" % (full, size, first, attr))
