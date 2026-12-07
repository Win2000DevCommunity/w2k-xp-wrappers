#!/usr/bin/env python3
# Minimal FAT32 file injector for the powered-off w2k.img.
# Usage: fatput.py <srcfile|-> <DEST like /WINNT/SYSTEM32/DRV19.DLL> [--data <bytes>]
# Overwrites an existing 8.3 file (reusing its dir entry) or creates a new one
# in an existing directory. Updates all FAT copies.
import struct, sys, os

IMG = os.environ.get('W2KIMG', '/home/claude/vm/w2k.img')
POFF = int(os.environ.get('PART_OFF', '32256'))

f = open(IMG, 'r+b')
def rd(off, n): f.seek(off); return f.read(n)
def wr(off, b): f.seek(off); f.write(b)

bs = rd(POFF, 512)
BPS = struct.unpack_from('<H', bs, 0x0b)[0]
SPC = bs[0x0d]
RSVD = struct.unpack_from('<H', bs, 0x0e)[0]
NFAT = bs[0x10]
FSZ = struct.unpack_from('<I', bs, 0x24)[0]
ROOTC = struct.unpack_from('<I', bs, 0x2c)[0]
FAT0 = POFF + RSVD * BPS
DATA = POFF + (RSVD + NFAT * FSZ) * BPS
CLUSZ = SPC * BPS

def fat_get(c):
    return struct.unpack_from('<I', rd(FAT0 + c*4, 4), 0)[0] & 0x0fffffff
def fat_set(c, v):
    for i in range(NFAT):
        base = POFF + (RSVD + i*FSZ) * BPS
        old = struct.unpack_from('<I', rd(base + c*4, 4), 0)[0]
        nv = (old & 0xf0000000) | (v & 0x0fffffff)
        wr(base + c*4, struct.pack('<I', nv))
def clus_off(c): return DATA + (c-2) * CLUSZ

def read_chain(c):
    out = bytearray()
    while 2 <= c < 0x0ffffff8:
        out += rd(clus_off(c), CLUSZ); c = fat_get(c)
    return bytes(out)

def chain_clusters(c):
    cl = []
    while 2 <= c < 0x0ffffff8:
        cl.append(c); c = fat_get(c)
    return cl

def alloc_clusters(n):
    # scan FAT for free (0) clusters
    total = FSZ * BPS // 4
    found = []
    c = 3
    while c < total and len(found) < n:
        if fat_get(c) == 0:
            found.append(c)
        c += 1
    if len(found) < n:
        raise RuntimeError("not enough free clusters")
    for i in range(n):
        fat_set(found[i], found[i+1] if i+1 < n else 0x0fffffff)
    return found

def free_chain(c):
    for cc in chain_clusters(c):
        fat_set(cc, 0)

def list_dir_entries(dir_cluster):
    """Return list of (byte_offset_in_image, raw32) for each 32-byte slot."""
    out = []
    c = dir_cluster
    while 2 <= c < 0x0ffffff8:
        base = clus_off(c)
        for i in range(0, CLUSZ, 32):
            out.append((base + i, rd(base + i, 32)))
        c = fat_get(c)
    return out

def split83(name):
    name = name.upper()
    if '.' in name:
        b, e = name.rsplit('.', 1)
    else:
        b, e = name, ''
    b = (b + '        ')[:8]
    e = (e + '   ')[:3]
    return b, e

def find_dir(path_parts):
    cluster = ROOTC
    for p in path_parts:
        b, e = split83(p)
        target = (b + e).encode('latin1')
        nextc = None
        for off, ent in list_dir_entries(cluster):
            if ent[0] in (0x00, 0xe5): continue
            if ent[0x0b] == 0x0f: continue
            if ent[0:11] == target and (ent[0x0b] & 0x10):
                nextc = (struct.unpack_from('<H', ent, 0x14)[0] << 16) | struct.unpack_from('<H', ent, 0x1a)[0]
                break
        if nextc is None:
            raise RuntimeError("dir not found: %s" % p)
        cluster = nextc
    return cluster

def put(dest, data):
    parts = [x for x in dest.split('/') if x]
    fname = parts[-1]
    dir_cluster = find_dir(parts[:-1]) if len(parts) > 1 else ROOTC
    b, e = split83(fname)
    target = (b + e).encode('latin1')
    nclus = max(1, (len(data) + CLUSZ - 1) // CLUSZ)
    # find existing entry
    ent_off = None
    for off, ent in list_dir_entries(dir_cluster):
        if ent[0] in (0x00, 0xe5): continue
        if ent[0x0b] == 0x0f: continue
        if ent[0:11] == target and not (ent[0x0b] & 0x10):
            ent_off = off
            oldclus = (struct.unpack_from('<H', ent, 0x14)[0] << 16) | struct.unpack_from('<H', ent, 0x1a)[0]
            if oldclus >= 2:
                free_chain(oldclus)
            break
    clusters = alloc_clusters(nclus)
    # write data
    for i, c in enumerate(clusters):
        chunk = data[i*CLUSZ:(i+1)*CLUSZ]
        if len(chunk) < CLUSZ:
            chunk = chunk + b'\x00' * (CLUSZ - len(chunk))
        wr(clus_off(c), chunk)
    first = clusters[0]
    if ent_off is None:
        # find a free slot (0x00 or 0xe5) in the directory
        ent_off = None
        for off, ent in list_dir_entries(dir_cluster):
            if ent[0] in (0x00, 0xe5):
                ent_off = off; break
        if ent_off is None:
            raise RuntimeError("no free dir slot (dir extension not implemented)")
    e32 = bytearray(32)
    e32[0:11] = target
    e32[0x0b] = 0x20  # archive
    struct.pack_into('<H', e32, 0x14, (first >> 16) & 0xffff)
    struct.pack_into('<H', e32, 0x1a, first & 0xffff)
    struct.pack_into('<I', e32, 0x1c, len(data))
    # minimal date/time
    struct.pack_into('<H', e32, 0x16, 0x4821)
    struct.pack_into('<H', e32, 0x18, 0x5961)
    wr(ent_off, bytes(e32))
    f.flush()
    print("wrote %s  (%d bytes, %d clusters, first=%d) at direntry 0x%x" % (dest, len(data), nclus, first, ent_off))

if __name__ == '__main__':
    src = sys.argv[1]; dest = sys.argv[2]
    if src == '-':
        data = sys.stdin.buffer.read()
    else:
        data = open(src, 'rb').read()
    put(dest, data)
