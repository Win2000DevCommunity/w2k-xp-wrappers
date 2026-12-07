#!/usr/bin/env python3
"""Minimal FAT32 in-place file replacer for the W2K system partition.
Pure-overwrite only (no cluster allocation): safe when the replacement needs
<= the current cluster count. Dry-run by default."""
import sys, struct

IMG = "/home/claude/vm/w2k.img"
PART_OFF = int(_os.environ.get("PART_OFF","32256"))  # LBA 63 * 512
PATH = ["WINNT", "SYSTEM32", "DRIVERS", "VWIFI.SYS"]

def main(src_new, commit):
    f = open(IMG, "r+b")
    def rd(off, n):
        f.seek(PART_OFF + off); return f.read(n)
    bpb = rd(0, 512)
    bps   = struct.unpack_from("<H", bpb, 11)[0]      # bytes/sector
    spc   = bpb[13]                                     # sectors/cluster
    rsvd  = struct.unpack_from("<H", bpb, 14)[0]       # reserved sectors
    nfat  = bpb[16]                                     # number of FATs
    fatsz = struct.unpack_from("<I", bpb, 36)[0]       # sectors per FAT (FAT32)
    rootcl= struct.unpack_from("<I", bpb, 44)[0]       # root dir first cluster
    cluster_bytes = bps * spc
    fat_off = rsvd * bps
    data_off = (rsvd + nfat * fatsz) * bps
    print(f"bytes/sec={bps} sec/clus={spc} cluster_bytes={cluster_bytes} "
          f"reserved={rsvd} nFAT={nfat} fatSectors={fatsz} rootClus={rootcl}")

    def fat_entry(cl):
        off = fat_off + cl * 4
        return struct.unpack_from("<I", rd(off, 4), 0)[0] & 0x0FFFFFFF
    def set_fat_entry(cl, val):
        off = fat_off + cl * 4
        for fi in range(nfat):
            f.seek(PART_OFF + off + fi * fatsz * bps)
            cur = struct.unpack("<I", f.read(4))[0]
            new = (cur & 0xF0000000) | (val & 0x0FFFFFFF)
            f.seek(PART_OFF + off + fi * fatsz * bps)
            f.write(struct.pack("<I", new))
    def clus_off(cl):
        return data_off + (cl - 2) * cluster_bytes
    def chain(start):
        cl = start; out = []
        while 2 <= cl < 0x0FFFFFF8:
            out.append(cl); cl = fat_entry(cl)
            if len(out) > 1_000_000: break
        return out
    def read_dir(start_cl):
        entries = []
        for cl in chain(start_cl):
            data = rd(clus_off(cl), cluster_bytes)
            for i in range(0, len(data), 32):
                entries.append((cl, i, data[i:i+32]))
        return entries
    def find(entries, name83):
        for (cl, i, e) in entries:
            if e[0] in (0x00, 0xE5): continue
            if e[11] == 0x0F: continue  # LFN
            nm = e[0:8].rstrip(b" "); ext = e[8:11].rstrip(b" ")
            full = nm + (b"." + ext if ext else b"")
            if full.upper() == name83.encode().upper():
                return (cl, i, e)
        return None

    # traverse
    cur_start = rootcl
    ent = None
    for comp in PATH:
        entries = read_dir(cur_start)
        ent = find(entries, comp)
        if not ent:
            print(f"NOT FOUND: {comp}"); return
        cl, i, e = ent
        hi = struct.unpack_from("<H", e, 20)[0]; lo = struct.unpack_from("<H", e, 26)[0]
        start = (hi << 16) | lo
        size = struct.unpack_from("<I", e, 28)[0]
        attr = e[11]
        print(f"  {comp}: startClus={start} size={size} attr=0x{attr:02x} dir@clus={cl} off={i}")
        cur_start = start
    # ent is VWIFI.SYS
    cl_dir, i_dir, e = ent
    hi = struct.unpack_from("<H", e, 20)[0]; lo = struct.unpack_from("<H", e, 26)[0]
    fstart = (hi << 16) | lo
    fsize = struct.unpack_from("<I", e, 28)[0]
    fchain = chain(fstart)
    print(f"\nVWIFI.SYS: start={fstart} size={fsize} clusters={len(fchain)} chain={fchain}")

    new = open(src_new, "rb").read()
    import math
    need = max(1, math.ceil(len(new) / cluster_bytes))
    print(f"new size={len(new)} needs {need} clusters; have {len(fchain)}")
    if need > len(fchain):
        print("!! needs MORE clusters than available — pure-overwrite unsafe. ABORT (use CD route).")
        return
    if not commit:
        print("\n(dry run) — would overwrite in place. Re-run with commit=1 to write.")
        return

    # write data across first `need` clusters
    pos = 0
    for k in range(need):
        cl = fchain[k]
        buf = new[pos:pos+cluster_bytes]
        buf = buf + b"\x00" * (cluster_bytes - len(buf))
        f.seek(PART_OFF + clus_off(cl)); f.write(buf)
        pos += cluster_bytes
    # if fewer clusters needed, truncate chain + free the rest
    if need < len(fchain):
        set_fat_entry(fchain[need-1], 0x0FFFFFFF)  # EOC
        for cl in fchain[need:]:
            set_fat_entry(cl, 0)
        print(f"truncated chain to {need} clusters, freed {len(fchain)-need}")
    # update dir entry size
    f.seek(PART_OFF + clus_off(cl_dir) + i_dir + 28)
    f.write(struct.pack("<I", len(new)))
    f.flush()
    import os; os.fsync(f.fileno())
    print(f"COMMITTED: wrote {len(new)} bytes into {need} cluster(s), updated dir size.")

if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "/home/claude/project/qemu/virtual-wifi/build/vwifi.sys"
    commit = len(sys.argv) > 2 and sys.argv[2] == "commit=1"
    main(src, commit)
