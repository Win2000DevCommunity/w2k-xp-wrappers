#!/usr/bin/env python3
# fat_put.py -- create or replace a single file at an arbitrary path inside a
# powered-off W2K FAT32 image. If the file exists it is replaced in place (its
# directory slot and name are reused); otherwise it is added with a proper VFAT
# long-name entry. Parent directories must already exist.
#
# Usage: W2KIMG=... PART_OFF=... fat_put.py "<image\\path\\file>" <local-src>
#   The image path uses backslashes or slashes; the leading drive is ignored.
import sys, os, struct

_src = open(os.path.join(os.path.dirname(__file__), "fatdeploy_mypal.py")).read().split("def main()")[0]
_ns = {}
exec(_src, _ns)
FAT             = _ns['FAT']
make_sfn        = _ns['make_sfn']
build_entries   = _ns['build_entries']
DirWriter       = _ns['DirWriter']
write_file_data = _ns['write_file_data']


def read_dir_raw(fat, cluster):
    """name(lower) -> (dir_cluster, dir_offset, first_cluster, size) for live entries."""
    out = {}; lfn = []
    for c in fat.chain(cluster):
        data = fat.read_cluster(c)
        for off in range(0, fat.CLUSZ, 32):
            e = data[off:off+32]
            if e[0] == 0x00: return out
            if e[0] == 0xE5: lfn = []; continue
            if e[0x0b] == 0x0F:
                ch = b''.join(e[p:p+2] for p in (1,3,5,7,9,14,16,18,20,22,24,28,30))
                lfn.append((e[0] & 0x1f, ch)); continue
            if lfn:
                lfn.sort(); nm = b''.join(x for _, x in lfn).decode('utf-16-le').split('\x00')[0]
            else:
                nm = (e[0:8].rstrip() + (b'.' + e[8:11].rstrip() if e[8:11].strip() else b'')).decode('latin1')
            fc = (struct.unpack_from('<H', e, 0x14)[0] << 16) | struct.unpack_from('<H', e, 0x1a)[0]
            out[nm.lower()] = (c, off, fc, struct.unpack_from('<I', e, 0x1c)[0])
            lfn = []
    return out


def nav(fat, parts):
    c = fat.ROOT
    for p in parts:
        ents = read_dir_raw(fat, c)
        if p.lower() not in ents:
            raise SystemExit("path component not found: %s" % p)
        c = ents[p.lower()][2]
    return c


def replace_in_place(fat, dir_cluster, dir_off, data):
    ent = bytearray(fat._rd(fat.clus_off(dir_cluster) + dir_off, 32))
    old = (struct.unpack_from('<H', ent, 0x14)[0] << 16) | struct.unpack_from('<H', ent, 0x1a)[0]
    for c in fat.chain(old):              # free old data chain
        fat.set(c, 0)
    first = write_file_data(fat, data)
    struct.pack_into('<H', ent, 0x14, (first >> 16) & 0xffff)
    struct.pack_into('<H', ent, 0x1a, first & 0xffff)
    struct.pack_into('<I', ent, 0x1c, len(data))
    fat._wr(fat.clus_off(dir_cluster) + dir_off, bytes(ent))


def main():
    image_path, local = sys.argv[1], sys.argv[2]
    parts = [p for p in image_path.replace('\\', '/').split('/') if p and ':' not in p]
    dirs, fname = parts[:-1], parts[-1]
    data = open(local, 'rb').read()
    fat = FAT()
    dcluster = nav(fat, dirs)
    ents = read_dir_raw(fat, dcluster)
    if fname.lower() in ents:
        dc, do, _, oldsz = ents[fname.lower()]
        replace_in_place(fat, dc, do, data)
        print("replaced %s: %d -> %d bytes" % (fname, oldsz, len(data)))
    else:
        dw = DirWriter(fat, dcluster)
        sfn = make_sfn(fname, dw.taken)
        first = write_file_data(fat, data)
        dw.add(build_entries(fname, sfn, first, len(data)))
        print("added %s: %d bytes" % (fname, len(data)))
    fat.flush()


main()
