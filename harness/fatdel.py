#!/usr/bin/env python3
"""Delete an 8.3 file from the W2K FAT32 system partition: mark dir entry 0xE5
and free its cluster chain in ALL FAT copies. Dry-run unless --commit.
usage: W2KIMG=... fatdel.py --commit PART...   e.g. fatdel.py --commit DOCUME~1 ... KDDARM.EXE"""
import sys, os, struct
IMG = os.environ.get('W2KIMG', '/home/claude/vm/w2k.img'); PART_OFF = int(os.environ.get("PART_OFF","32256"))

def main(parts, commit):
    f = open(IMG, 'r+b')
    def rd(off, n): f.seek(PART_OFF+off); return f.read(n)
    def wr(off, b): f.seek(PART_OFF+off); f.write(b)
    bpb = rd(0, 512)
    bps = struct.unpack_from("<H", bpb, 11)[0]; spc = bpb[13]
    rsvd = struct.unpack_from("<H", bpb, 14)[0]; nfat = bpb[16]
    fatsz = struct.unpack_from("<I", bpb, 36)[0]; rootcl = struct.unpack_from("<I", bpb, 44)[0]
    cb = bps*spc; fat_off = rsvd*bps; data_off = (rsvd+nfat*fatsz)*bps
    fatb = bytearray(rd(fat_off, fatsz*bps))
    def fget(cl): return struct.unpack_from("<I", fatb, cl*4)[0] & 0x0FFFFFFF
    def coff(cl): return data_off+(cl-2)*cb
    def chain(st):
        cl = st; out = []
        while 2 <= cl < 0x0FFFFFF8: out.append(cl); cl = fget(cl)
        return out
    def readdir(st):
        ents = []
        for cl in chain(st):
            d = rd(coff(cl), cb)
            for i in range(0, len(d), 32): ents.append((cl, i, d[i:i+32]))
        return ents
    def find(ents, name):
        for cl, i, e in ents:
            if e[0] in (0, 0xE5) or e[11] == 0x0F: continue
            nm = e[0:8].rstrip(b' '); ext = e[8:11].rstrip(b' ')
            full = nm+(b'.'+ext if ext else b'')
            if full.upper() == name.encode().upper(): return (cl, i, e)
        return None
    # walk to parent dir
    cur = rootcl
    for comp in parts[:-1]:
        hit = find(readdir(cur), comp)
        if not hit: raise SystemExit("not found: %s" % comp)
        _, _, e = hit
        cur = (struct.unpack_from("<H", e, 20)[0] << 16) | struct.unpack_from("<H", e, 26)[0]
    hit = find(readdir(cur), parts[-1])
    if not hit: raise SystemExit("file not found: %s" % parts[-1])
    dcl, doff, e = hit
    fstart = (struct.unpack_from("<H", e, 20)[0] << 16) | struct.unpack_from("<H", e, 26)[0]
    fsize = struct.unpack_from("<I", e, 28)[0]
    cl_chain = chain(fstart) if fstart >= 2 else []
    print("delete %s  size=%d firstcl=%d clusters=%d  direntry(cluster=%d,off=%d)" %
          (parts[-1], fsize, fstart, len(cl_chain), dcl, doff))
    if not commit:
        print("(dry-run; pass --commit to apply)"); return
    # free clusters in the in-memory FAT image
    for cl in cl_chain: struct.pack_into("<I", fatb, cl*4, 0)
    # write ALL fat copies
    for n in range(nfat):
        wr(fat_off + n*fatsz*bps, bytes(fatb))
    # mark dir entry deleted
    wr(coff(dcl) + doff, b'\xE5')
    f.flush(); os.fsync(f.fileno())
    print("deleted; freed %d clusters; updated %d FAT copies" % (len(cl_chain), nfat))

if __name__ == "__main__":
    args = sys.argv[1:]; commit = "--commit" in args
    parts = [a for a in args if a != "--commit"]
    main(parts, commit)
