#!/usr/bin/env python3
# fatmkdir.py -- create a directory (mkdir -p style) in the W2K FAT32 system
# partition of a powered-off image. Reuses the same on-disk FAT32 layout the
# other fat tools use. Usage:  W2KIMG=... PART_OFF=... fatmkdir.py PART [PART...]
#   e.g.  fatmkdir.py MYPAL           -> C:\MYPAL
#         fatmkdir.py MYPAL BROWSER   -> C:\MYPAL\BROWSER (creates MYPAL first)
import sys, struct, os

IMG  = os.environ.get('W2KIMG', '/home/claude/vm/w2k.img')
POFF = int(os.environ.get('PART_OFF', '32256'))
f = open(IMG, 'r+b')
def rd(off, n): f.seek(off); return f.read(n)
def wr(off, b): f.seek(off); f.write(b)

bs   = rd(POFF, 512)
BPS  = struct.unpack_from('<H', bs, 0x0b)[0]
SPC  = bs[0x0d]
RSVD = struct.unpack_from('<H', bs, 0x0e)[0]
NFAT = bs[0x10]
FSZ  = struct.unpack_from('<I', bs, 0x24)[0]
ROOTC= struct.unpack_from('<I', bs, 0x2c)[0]
FAT0 = POFF + RSVD * BPS
DATA = POFF + (RSVD + NFAT * FSZ) * BPS
CLUSZ= SPC * BPS

def fat_get(c): return struct.unpack_from('<I', rd(FAT0 + c*4, 4), 0)[0] & 0x0fffffff
def fat_set(c, v):
    for i in range(NFAT):
        base = POFF + (RSVD + i*FSZ) * BPS
        old = struct.unpack_from('<I', rd(base + c*4, 4), 0)[0]
        wr(base + c*4, struct.pack('<I', (old & 0xf0000000) | (v & 0x0fffffff)))
def clus_off(c): return DATA + (c-2) * CLUSZ

def alloc_cluster():
    total = FSZ * BPS // 4
    c = 3
    while c < total:
        if fat_get(c) == 0:
            fat_set(c, 0x0fffffff)
            # zero the new cluster
            wr(clus_off(c), b'\x00' * CLUSZ)
            return c
        c += 1
    raise RuntimeError("no free cluster")

def list_dir_entries(cluster):
    out = []
    c = cluster
    while 2 <= c < 0x0ffffff8:
        base = clus_off(c)
        for i in range(0, CLUSZ, 32):
            out.append((base + i, rd(base + i, 32)))
        c = fat_get(c)
    return out

def split83(name):
    name = name.upper()
    b, e = (name.rsplit('.', 1) + [''])[:2] if '.' in name else (name, '')
    return ((b + '        ')[:8] + (e + '   ')[:3]).encode('latin1')

def find_dir(parts):
    cluster = ROOTC
    for p in parts:
        target = split83(p); nextc = None
        for off, ent in list_dir_entries(cluster):
            if ent[0] in (0x00, 0xe5) or ent[0x0b] == 0x0f: continue
            if ent[0:11] == target and (ent[0x0b] & 0x10):
                nextc = (struct.unpack_from('<H', ent, 0x14)[0] << 16) | struct.unpack_from('<H', ent, 0x1a)[0]
                break
        if nextc is None: return None
        cluster = nextc
    return cluster

def dir_entry_bytes(name11, attr, first_cluster, size):
    e = bytearray(32)
    e[0:11] = name11
    e[0x0b] = attr
    struct.pack_into('<H', e, 0x14, (first_cluster >> 16) & 0xffff)
    struct.pack_into('<H', e, 0x1a, first_cluster & 0xffff)
    struct.pack_into('<I', e, 0x1c, size)
    struct.pack_into('<H', e, 0x16, 0x4821)   # time
    struct.pack_into('<H', e, 0x18, 0x5961)   # date
    return bytes(e)

def add_entry(parent_cluster, entry):
    # find a free slot (0x00 or 0xe5)
    for off, ent in list_dir_entries(parent_cluster):
        if ent[0] in (0x00, 0xe5):
            wr(off, entry); return
    raise RuntimeError("parent directory full (extension not implemented)")

def mkdir_one(parent_parts, name):
    parent = find_dir(parent_parts)
    if parent is None:
        raise RuntimeError("parent not found: %s" % '/'.join(parent_parts))
    if find_dir(parent_parts + [name]) is not None:
        return  # already exists
    newc = alloc_cluster()
    # '.' and '..' entries inside the new directory
    wr(clus_off(newc),      dir_entry_bytes(b'.          ', 0x10, newc, 0))
    dotdot_cluster = 0 if parent == ROOTC else parent
    wr(clus_off(newc) + 32, dir_entry_bytes(b'..         ', 0x10, dotdot_cluster, 0))
    # entry in the parent
    add_entry(parent, dir_entry_bytes(split83(name), 0x10, newc, 0))
    f.flush()
    print("mkdir %s\\%s (cluster %d)" % ('\\'.join(parent_parts) or '<root>', name, newc))

if __name__ == '__main__':
    parts = sys.argv[1:]
    for i in range(len(parts)):
        mkdir_one(parts[:i], parts[i])   # mkdir -p
