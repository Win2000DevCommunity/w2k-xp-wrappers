#!/usr/bin/env python3
# fat32tool.py -- minimal, dependency-free FAT32 reader/writer for updating files
# inside a raw partitioned disk image when no vfat driver or mtools are available.
#
# Supports: list a directory, and replace/create a file's contents (growing its
# cluster chain from the free list when the new data is larger). Long file names
# (VFAT LFN) are reconstructed for matching and preserved on in-place overwrite.
#
# Usage:
#   fat32tool.py <image> ls <PATH>                 (PATH like /EXWRAP or /)
#   fat32tool.py <image> put <PATH> <localfile>    (PATH like /EXWRAP/catverify.exe)
import sys, struct

SECTOR = 512
PART_LBA = 2048                         # partition 1 start (from this image's MBR)

class FAT32:
    def __init__(self, path, writable=False):
        self.path = path
        self.f = open(path, 'r+b' if writable else 'rb')
        self.base = PART_LBA * SECTOR
        bpb = self._rd(self.base, 512)
        self.bps   = struct.unpack_from('<H', bpb, 0x0B)[0]
        self.spc   = bpb[0x0D]
        self.rsvd  = struct.unpack_from('<H', bpb, 0x0E)[0]
        self.nfat  = bpb[0x10]
        self.fatsz = struct.unpack_from('<I', bpb, 0x24)[0]
        self.rootc = struct.unpack_from('<I', bpb, 0x2C)[0]
        self.fat0  = self.base + self.rsvd * self.bps
        self.data  = self.base + (self.rsvd + self.nfat * self.fatsz) * self.bps
        self.csz   = self.spc * self.bps

    def _rd(self, off, n):
        self.f.seek(off); return self.f.read(n)
    def _wr(self, off, b):
        self.f.seek(off); self.f.write(b)

    def clus_off(self, c):
        return self.data + (c - 2) * self.csz

    def fat_get(self, c):
        v = struct.unpack_from('<I', self._rd(self.fat0 + c * 4, 4), 0)[0]
        return v & 0x0FFFFFFF
    def fat_set(self, c, v):
        v &= 0x0FFFFFFF
        for i in range(self.nfat):                 # keep every FAT copy in sync
            off = self.base + (self.rsvd + i * self.fatsz) * self.bps + c * 4
            old = struct.unpack_from('<I', self._rd(off, 4), 0)[0]
            self._wr(off, struct.pack('<I', (old & 0xF0000000) | v))

    def chain(self, c):
        out = []
        while 2 <= c < 0x0FFFFFF8:
            out.append(c); c = self.fat_get(c)
        return out

    def free_clusters(self, need):
        """Return `need` free cluster numbers by scanning the FAT."""
        total = self.fatsz * self.bps // 4
        found = []
        for c in range(3, total):
            if self.fat_get(c) == 0:
                found.append(c)
                if len(found) == need:
                    return found
        raise RuntimeError("not enough free clusters")

    def read_dir(self, start_cluster):
        """Yield (name, attr, first_cluster, size, entry_offset) for a directory."""
        lfn = ''
        for c in self.chain(start_cluster):
            base = self.clus_off(c)
            data = self._rd(base, self.csz)
            for e in range(0, len(data), 32):
                ent = data[e:e+32]
                if ent[0] == 0x00: return
                if ent[0] == 0xE5: lfn=''; continue
                attr = ent[0x0B]
                if attr == 0x0F:                    # LFN fragment
                    seq = ent[0]
                    chars = (ent[1:11] + ent[14:26] + ent[28:32])
                    piece = chars.decode('utf-16-le', 'ignore')
                    piece = piece.split('\xff')[0].split('\x00')[0]
                    lfn = piece + lfn if (seq & 0x40)==0 else piece  # order: pieces prepend
                    # (seq&0x40 marks the LAST logical piece = first stored)
                    continue
                # 8.3 entry
                nm = ent[0:8].decode('latin1').rstrip()
                ext = ent[8:11].decode('latin1').rstrip()
                short = nm + ('.'+ext if ext else '')
                name = lfn if lfn else short
                lfn = ''
                first = (struct.unpack_from('<H', ent, 0x14)[0] << 16) | \
                         struct.unpack_from('<H', ent, 0x1A)[0]
                size = struct.unpack_from('<I', ent, 0x1C)[0]
                yield (name, attr, first, size, base + e)

    def find(self, path):
        """Resolve /A/B/C to its (name,attr,first,size,entry_offset)."""
        parts = [p for p in path.split('/') if p]
        cluster = self.rootc; cur = None
        for i, part in enumerate(parts):
            cur = None
            for item in self.read_dir(cluster):
                if item[0].lower() == part.lower():
                    cur = item; break
            if cur is None: return None
            if i < len(parts)-1: cluster = cur[2]
        return cur

    def create83(self, dirpath, shortname, localdata):
        """Create a new file with an 8.3 (no-LFN) name inside an existing dir.
        shortname must be uppercase 8.3, e.g. 'CATV.EXE'. Returns clusters used."""
        d = self.find(dirpath) if dirpath not in ('/','') else None
        dir_cluster = self.rootc if dirpath in ('/','') else d[2]
        # 8.3 field: 8-byte name + 3-byte ext, space padded
        nm, _, ext = shortname.partition('.')
        field = (nm[:8].ljust(8) + ext[:3].ljust(3)).encode('ascii')
        # allocate the data chain
        need_cl = max(1, (len(localdata) + self.csz - 1)//self.csz)
        clusters = self.free_clusters(need_cl)
        for i, c in enumerate(clusters):
            self.fat_set(c, clusters[i+1] if i+1 < len(clusters) else 0x0FFFFFFF)
        pos = 0
        for c in clusters:
            blk = localdata[pos:pos+self.csz]
            if len(blk) < self.csz: blk += b'\x00'*(self.csz-len(blk))
            self._wr(self.clus_off(c), blk); pos += self.csz
        # build the 32-byte 8.3 directory entry
        hi = (clusters[0] >> 16) & 0xFFFF; lo = clusters[0] & 0xFFFF
        ent = bytearray(32)
        ent[0:11] = field
        ent[0x0B] = 0x20                              # ARCHIVE
        struct.pack_into('<H', ent, 0x14, hi)
        struct.pack_into('<H', ent, 0x1A, lo)
        struct.pack_into('<I', ent, 0x1C, len(localdata))
        # find a free slot in the directory (0x00 or 0xE5), extend dir if needed
        for c in self.chain(dir_cluster):
            base = self.clus_off(c); data = self._rd(base, self.csz)
            for e in range(0, len(data), 32):
                if data[e] in (0x00, 0xE5):
                    self._wr(base + e, bytes(ent))
                    if data[e] == 0x00 and e+32 < len(data):
                        self._wr(base + e + 32, b'\x00')   # keep end-marker
                    self.f.flush()
                    return (len(localdata), len(clusters))
        raise RuntimeError("no free directory slot (dir-extend not implemented)")

    def _free_chain(self, first):
        for c in self.chain(first):
            self.fat_set(c, 0)

    def delete_tree(self, path):
        """Recursively delete a file or directory and free all its clusters.
        Marks the directory entry deleted (0xE5) in its parent."""
        ent = self.find(path)
        if ent is None:
            return False
        name, attr, first, size, eoff = ent
        if attr & 0x10:                      # directory: recurse into children first
            for item in list(self.read_dir(first)):
                if item[0] in ('.', '..'):
                    continue
                child = path.rstrip('/') + '/' + item[0]
                self.delete_tree(child)
        if first >= 2:
            self._free_chain(first)
        self._wr(eoff, b'\xe5')              # mark the 8.3 entry deleted
        self.f.flush()
        return True

    def put(self, path, localdata):
        ent = self.find(path)
        if ent is None:
            raise RuntimeError("target not found (create-new not implemented): "+path)
        name, attr, first, oldsize, eoff = ent
        chain = self.chain(first)
        have = len(chain) * self.csz
        need_cl = max(1, (len(localdata) + self.csz - 1)//self.csz)
        if need_cl > len(chain):                    # grow the chain
            extra = self.free_clusters(need_cl - len(chain))
            prev = chain[-1]
            for nc in extra:
                self.fat_set(prev, nc); prev = nc; chain.append(nc)
            self.fat_set(prev, 0x0FFFFFFF)
        elif need_cl < len(chain):                  # shrink: free the tail
            keep = chain[:need_cl]
            for fc in chain[need_cl:]: self.fat_set(fc, 0)
            self.fat_set(keep[-1], 0x0FFFFFFF)
            chain = keep
        # write data across the chain
        pos = 0
        for c in chain:
            blk = localdata[pos:pos+self.csz]
            if len(blk) < self.csz: blk = blk + b'\x00'*(self.csz-len(blk))
            self._wr(self.clus_off(c), blk); pos += self.csz
        # update the directory entry's size field
        self._wr(eoff + 0x1C, struct.pack('<I', len(localdata)))
        self.f.flush()
        return (oldsize, len(localdata), len(chain))

if __name__ == '__main__':
    img, op = sys.argv[1], sys.argv[2]
    if op == 'ls':
        fsx = FAT32(img)
        ent = fsx.find(sys.argv[3]) if sys.argv[3] not in ('/','') else None
        cluster = fsx.rootc if sys.argv[3] in ('/','') else ent[2]
        for it in fsx.read_dir(cluster):
            print("%-28s attr=%02x first=%-8d size=%d" % (it[0], it[1], it[2], it[3]))
    elif op == 'put':
        data = open(sys.argv[4],'rb').read()
        fsx = FAT32(img, writable=True)
        old,new,ncl = fsx.put(sys.argv[3], data)
        print("put %s : %d -> %d bytes (%d clusters)" % (sys.argv[3], old, new, ncl))
    elif op == 'create':        # create <DIRPATH> <SHORT8.3> <localfile>
        data = open(sys.argv[5],'rb').read()
        fsx = FAT32(img, writable=True)
        sz,ncl = fsx.create83(sys.argv[3], sys.argv[4], data)
        print("created %s/%s : %d bytes (%d clusters)" % (sys.argv[3], sys.argv[4], sz, ncl))
    elif op == 'rmtree':        # rmtree <PATH>
        fsx = FAT32(img, writable=True)
        ok = fsx.delete_tree(sys.argv[3])
        print("rmtree %s : %s" % (sys.argv[3], "done" if ok else "not found"))
