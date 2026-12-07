#!/usr/bin/env python3
# fatdeploy_mypal.py -- deploy a set of (longname, srcfile) into a directory of a
# powered-off W2K FAT32 image, writing proper VFAT long-name entries so the loader
# resolves names like "api-ms-win-crt-runtime-l1-1-0.dll". Creates the target
# directory if needed, extends it across clusters as entries fill, and allocates
# data clusters from an in-memory copy of the FAT (fast for large files such as the
# 86 MB xul.dll). FAT is written back to all copies once at the end.
#
# Usage: W2KIMG=... PART_OFF=... fatdeploy_mypal.py <destdir> <srcdir>
#   Deploys every regular file directly inside <srcdir> into <destdir> on the image
#   (non-recursive; subdirectories are skipped).
import sys, struct, os, glob

IMG  = os.environ['W2KIMG']
POFF = int(os.environ.get('PART_OFF', '32256'))

class FAT:
    def __init__(self):
        self.f = open(IMG, 'r+b')
        bs = self._rd(POFF, 512)
        self.BPS  = struct.unpack_from('<H', bs, 0x0b)[0]
        self.SPC  = bs[0x0d]
        self.RSVD = struct.unpack_from('<H', bs, 0x0e)[0]
        self.NFAT = bs[0x10]
        self.FSZ  = struct.unpack_from('<I', bs, 0x24)[0]
        self.ROOT = struct.unpack_from('<I', bs, 0x2c)[0]
        self.FAT0 = POFF + self.RSVD * self.BPS
        self.DATA = POFF + (self.RSVD + self.NFAT * self.FSZ) * self.BPS
        self.CLUSZ = self.SPC * self.BPS
        self.NCLUS = self.FSZ * self.BPS // 4
        self.fat = bytearray(self._rd(self.FAT0, self.FSZ * self.BPS))  # FAT #0 in memory
        self.cursor = 3
    def _rd(self, off, n): self.f.seek(off); return self.f.read(n)
    def _wr(self, off, b): self.f.seek(off); self.f.write(b)
    def get(self, c): return struct.unpack_from('<I', self.fat, c*4)[0] & 0x0fffffff
    def set(self, c, v):
        old = struct.unpack_from('<I', self.fat, c*4)[0]
        struct.pack_into('<I', self.fat, c*4, (old & 0xf0000000) | (v & 0x0fffffff))
    def clus_off(self, c): return self.DATA + (c-2) * self.CLUSZ
    def alloc(self):
        while self.cursor < self.NCLUS:
            if self.get(self.cursor) == 0:
                self.set(self.cursor, 0x0fffffff); c = self.cursor; self.cursor += 1; return c
            self.cursor += 1
        raise RuntimeError("image full")
    def chain(self, c):
        out = []
        while 2 <= c < 0x0ffffff8: out.append(c); c = self.get(c)
        return out
    def flush(self):
        for i in range(self.NFAT):
            self._wr(POFF + (self.RSVD + i*self.FSZ)*self.BPS, bytes(self.fat))
        self.f.flush()
    def read_cluster(self, c): return self._rd(self.clus_off(c), self.CLUSZ)
    def write_cluster(self, c, data):
        if len(data) < self.CLUSZ: data = data + b'\x00' * (self.CLUSZ - len(data))
        self._wr(self.clus_off(c), data[:self.CLUSZ])

def split83_base(name):
    name = name.upper()
    b, e = (name.rsplit('.', 1) + [''])[:2] if '.' in name else (name, '')
    keep = lambda s: ''.join(ch for ch in s if ch.isalnum())
    return keep(b), keep(e)[:3]

def make_sfn(longname, taken):
    b, e = split83_base(longname)
    for n in range(1, 10000):
        suf = '~%d' % n
        base = (b[:8-len(suf)] + suf)[:8]
        short = (base + '        ')[:8] + (e + '   ')[:3]
        if short not in taken:
            taken.add(short); return short.encode('latin1')
    raise RuntimeError("no free SFN")

def lfn_checksum(sfn11):
    s = 0
    for ch in sfn11:
        s = ((((s & 1) << 7) | (s >> 1)) + ch) & 0xFF
    return s

def build_entries(longname, sfn11, first_cluster, size):
    """Return the list of 32-byte dir entries: LFN entries (reverse order) + SFN."""
    chk = lfn_checksum(sfn11)
    u16 = [ord(c) for c in longname] + [0x0000]           # name + NUL terminator
    while len(u16) % 13 != 0: u16.append(0xFFFF)           # pad to 13-char groups
    nparts = len(u16) // 13
    entries = []
    for part in range(nparts):                            # part 0 = first 13 chars
        seq = part + 1
        chars = u16[part*13:(part+1)*13]
        e = bytearray(32)
        e[0] = seq | (0x40 if part == nparts - 1 else 0)  # last logical entry flag
        e[0x0b] = 0x0F; e[0x0c] = 0; e[0x0d] = chk; e[0x1a] = 0; e[0x1b] = 0
        for i, pos in enumerate([1,3,5,7,9]):   struct.pack_into('<H', e, pos, chars[i])
        for i, pos in enumerate([14,16,18,20,22,24]): struct.pack_into('<H', e, pos, chars[5+i])
        for i, pos in enumerate([28,30]):       struct.pack_into('<H', e, pos, chars[11+i])
        entries.append(bytes(e))
    entries.reverse()                                     # highest seq first on disk
    sfn = bytearray(32)
    sfn[0:11] = sfn11; sfn[0x0b] = 0x20                   # archive
    struct.pack_into('<H', sfn, 0x14, (first_cluster >> 16) & 0xffff)
    struct.pack_into('<H', sfn, 0x1a, first_cluster & 0xffff)
    struct.pack_into('<I', sfn, 0x1c, size)
    struct.pack_into('<H', sfn, 0x16, 0x4821); struct.pack_into('<H', sfn, 0x18, 0x5961)
    entries.append(bytes(sfn))
    return entries

class DirWriter:
    """Appends dir entries to a directory cluster chain, extending it as needed."""
    def __init__(self, fat, start_cluster):
        self.fat = fat; self.clusters = fat.chain(start_cluster)
        self.slots = []  # flat list of (cluster, offset_in_cluster) for every 32-byte slot
        self._index()
        self.taken = set()
        self.pos = 0
        # pre-scan existing SFNs + skip used slots (. .. and anything already there)
        for ci, (c, off) in enumerate(self.slots):
            ent = fat._rd(fat.clus_off(c) + off, 32)
            if ent[0] in (0x00, 0xe5):
                self.pos = ci; break
            if ent[0x0b] != 0x0F:
                self.taken.add(bytes(ent[0:11]))
            self.pos = ci + 1
    def _index(self):
        self.slots = []
        for c in self.clusters:
            for off in range(0, self.fat.CLUSZ, 32):
                self.slots.append((c, off))
    def _extend(self):
        newc = self.fat.alloc()
        self.fat.write_cluster(newc, b'\x00' * self.fat.CLUSZ)
        self.fat.set(self.clusters[-1], newc)
        self.clusters.append(newc)
        self._index()
    def add(self, entries):
        if self.pos + len(entries) > len(self.slots):
            self._extend()
        for e in entries:
            c, off = self.slots[self.pos]
            self.fat._wr(self.fat.clus_off(c) + off, e)
            self.pos += 1

def find_dir(fat, parts):
    cluster = fat.ROOT
    for p in parts:
        tgt = (p.upper() + '           ')[:11].encode('latin1')
        # match by SFN only (dirs we create are 8.3)
        nextc = None
        for c in fat.chain(cluster):
            data = fat.read_cluster(c)
            for off in range(0, fat.CLUSZ, 32):
                ent = data[off:off+32]
                if ent[0] in (0x00, 0xe5) or ent[0x0b] == 0x0F: continue
                if ent[0:11] == tgt and (ent[0x0b] & 0x10):
                    nextc = (struct.unpack_from('<H', ent, 0x14)[0] << 16) | struct.unpack_from('<H', ent, 0x1a)[0]
                    break
            if nextc is not None: break
        if nextc is None: return None
        cluster = nextc
    return cluster

def mkdir(fat, parent_cluster, name8):
    newc = fat.alloc()
    buf = bytearray(fat.CLUSZ)
    dot = bytearray(32); dot[0:11] = b'.          '; dot[0x0b]=0x10
    struct.pack_into('<H', dot, 0x14, (newc>>16)&0xffff); struct.pack_into('<H', dot, 0x1a, newc&0xffff)
    dd = bytearray(32); dd[0:11] = b'..         '; dd[0x0b]=0x10
    pc = 0 if parent_cluster == fat.ROOT else parent_cluster
    struct.pack_into('<H', dd, 0x14, (pc>>16)&0xffff); struct.pack_into('<H', dd, 0x1a, pc&0xffff)
    buf[0:32]=dot; buf[32:64]=dd
    fat.write_cluster(newc, bytes(buf))
    ent = bytearray(32); ent[0:11]=(name8.upper()+'           ')[:11].encode('latin1'); ent[0x0b]=0x10
    struct.pack_into('<H', ent, 0x14, (newc>>16)&0xffff); struct.pack_into('<H', ent, 0x1a, newc&0xffff)
    DirWriter(fat, parent_cluster).add([bytes(ent)])
    return newc

def write_file_data(fat, data):
    if len(data) == 0: return 0
    first = None; prev = None
    for off in range(0, len(data), fat.CLUSZ):
        c = fat.alloc()
        fat.write_cluster(c, data[off:off+fat.CLUSZ])
        if first is None: first = c
        if prev is not None: fat.set(prev, c)
        prev = c
    return first

def main():
    destdir, srcdir = sys.argv[1], sys.argv[2]
    fat = FAT()
    # ensure destdir exists (single-level, 8.3)
    dc = find_dir(fat, [destdir])
    if dc is None:
        dc = mkdir(fat, fat.ROOT, destdir)
    dw = DirWriter(fat, dc)
    files = sorted(f for f in glob.glob(os.path.join(srcdir, '*')) if os.path.isfile(f))
    for src in files:
        longname = os.path.basename(src)
        data = open(src, 'rb').read()
        sfn = make_sfn(longname, dw.taken)
        first = write_file_data(fat, data)
        dw.add(build_entries(longname, sfn, first, len(data)))
        print("  +%s (%d bytes)" % (longname, len(data)))
    fat.flush()
    print("deployed %d files to %s" % (len(files), destdir))

main()
