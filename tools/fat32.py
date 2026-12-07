#!/usr/bin/env python3
"""General FAT32 reader/lister for the ExWrapper W2K test images.

Reads files and lists directories straight out of a raw disk image's FAT32
partition, without mounting it. The image path and the partition's byte
offset are given explicitly so the same tool serves every test image
(C: w2koffice.img at 32256, the 10 GB data image at 1048576, etc.).

usage:
  fat32.py IMG OFF ls  [DIR-PART ...]        list a directory (root if none)
  fat32.py IMG OFF cat FILE-PART ...         print a file (raw bytes to stdout)
  fat32.py IMG OFF get OUTDIR FILE-PART ...  copy a file out to OUTDIR
Path parts are 8.3 names, one argument per path component, e.g.
  fat32.py w2koffice.img 32256 cat WINNT system32 drivers etc hosts
"""
import sys, struct, os

def mount(img, part_off):
    f = open(img, "rb")
    def rd(off, n):
        f.seek(part_off + off); return f.read(n)
    bpb = rd(0, 512)
    bps   = struct.unpack_from("<H", bpb, 11)[0]
    spc   = bpb[13]
    rsvd  = struct.unpack_from("<H", bpb, 14)[0]
    nfat  = bpb[16]
    fatsz = struct.unpack_from("<I", bpb, 36)[0]
    rootcl= struct.unpack_from("<I", bpb, 44)[0]
    cb = bps * spc
    fat_off  = rsvd * bps
    data_off = (rsvd + nfat * fatsz) * bps
    fatb = rd(fat_off, fatsz * bps)
    def fget(cl): return struct.unpack_from("<I", fatb, cl * 4)[0] & 0x0FFFFFFF
    def coff(cl): return data_off + (cl - 2) * cb
    def chain(st):
        cl = st; out = []
        while 2 <= cl < 0x0FFFFFF8:
            out.append(cl); cl = fget(cl)
        return out
    def readdir(st):
        ents = []
        for cl in chain(st):
            d = rd(coff(cl), cb)
            for i in range(0, len(d), 32):
                ents.append(d[i:i+32])
        return ents
    def entname(e):
        nm = e[0:8].rstrip(b' '); ext = e[8:11].rstrip(b' ')
        return (nm + (b'.' + ext if ext else b'')).decode('latin1')
    def find(ents, name):
        for e in ents:
            if e[0] in (0, 0xE5) or e[11] == 0x0F: continue
            if entname(e).upper() == name.upper(): return e
        return None
    def start_cluster(e):
        return (struct.unpack_from("<H", e, 20)[0] << 16) | struct.unpack_from("<H", e, 26)[0]
    def size(e): return struct.unpack_from("<I", e, 28)[0]
    return locals()

def walk_to_dir(fs, parts):
    cur = fs["rootcl"]
    for comp in parts:
        e = fs["find"](fs["readdir"](cur), comp)
        if not e: sys.exit("NOT FOUND: " + comp)
        cur = fs["start_cluster"](e)
    return cur

def read_file(fs, parts):
    cur = fs["rootcl"]
    for comp in parts[:-1]:
        e = fs["find"](fs["readdir"](cur), comp)
        if not e: sys.exit("NOT FOUND: " + comp)
        cur = fs["start_cluster"](e)
    e = fs["find"](fs["readdir"](cur), parts[-1])
    if not e: sys.exit("NOT FOUND: " + parts[-1])
    data = b""
    for cl in fs["chain"](fs["start_cluster"](e)):
        data += open(fs["f"].name, "rb").read(0)  # noop keep handle semantics
    # re-read via fs rd
    data = b""
    cb = fs["cb"]
    for cl in fs["chain"](fs["start_cluster"](e)):
        data += fs["rd"](fs["coff"](cl), cb)
    return data[:fs["size"](e)]

def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    img, off, cmd = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    fs = mount(img, off)
    if cmd == "ls":
        cur = walk_to_dir(fs, sys.argv[4:])
        for e in fs["readdir"](cur):
            if e[0] in (0, 0xE5) or e[11] == 0x0F: continue
            attr = e[11]; nm = fs["entname"](e); sz = fs["size"](e)
            tag = "<DIR>" if attr & 0x10 else str(sz)
            print(f"{tag:>10}  {nm}")
    elif cmd == "cat":
        sys.stdout.buffer.write(read_file(fs, sys.argv[4:]))
    elif cmd == "get":
        outdir = sys.argv[4]; parts = sys.argv[5:]
        os.makedirs(outdir, exist_ok=True)
        data = read_file(fs, parts)
        outp = os.path.join(outdir, parts[-1])
        open(outp, "wb").write(data)
        print(f"wrote {len(data)} bytes -> {outp}")
    else:
        sys.exit("unknown cmd: " + cmd)

if __name__ == "__main__":
    main()
