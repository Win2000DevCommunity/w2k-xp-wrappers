#!/usr/bin/env python3
# fat_sys32_deploy.py -- deploy the forwarder-augmented oleaut32.dll and the new
# ExOleaut.dll into C:\WINNT\SYSTEM32 of a powered-off W2K FAT32 image, the same
# way the image already carries augmented kernel32/user32/advapi32.
#
#   * oleaut32.dll ALREADY EXISTS in system32 -> replace it in place: free the
#     old cluster chain, allocate a fresh chain for the augmented bytes, and
#     update the existing directory entry's first-cluster + size. The directory
#     slot (and its 8.3 short name OLEAUT32.DLL) is reused, so no stale duplicate
#     entry is ever created.
#   * ExOleaut.dll is NEW in system32 -> append a normal VFAT long-name entry.
#
# Usage: W2KIMG=... PART_OFF=... fat_sys32_deploy.py <oleaut32_aug> <exoleaut_dll>
import sys, os, struct, glob

# Reuse the proven FAT class + directory helpers from the Mypal deployer.
_src = open(os.path.join(os.path.dirname(__file__), "fatdeploy_mypal.py")).read().split("def main()")[0]
_ns = {}
exec(_src, _ns)
FAT          = _ns['FAT']
find_dir     = _ns['find_dir']
build_entries= _ns['build_entries']
DirWriter    = _ns['DirWriter']
make_sfn     = _ns['make_sfn']
write_file_data = _ns['write_file_data']


def read_dir_raw(fat, start):
    """Yield (name, dir_cluster, dir_offset, first_cluster, size, attr) for every
    live entry, resolving VFAT long names. dir_cluster/dir_offset locate the SFN
    entry on disk so we can rewrite it in place."""
    out = []; lfn = []
    for c in fat.chain(start):
        base = fat.clus_off(c)
        data = fat.read_cluster(c)
        for off in range(0, fat.CLUSZ, 32):
            e = data[off:off+32]
            if e[0] == 0x00:
                return out
            if e[0] == 0xE5:
                lfn = []; continue
            if e[0x0b] == 0x0F:
                chars = b''.join(e[p:p+2] for p in (1,3,5,7,9,14,16,18,20,22,24,28,30))
                lfn.append((e[0] & 0x1f, chars)); continue
            if lfn:
                lfn.sort(); nm = b''.join(ch for _, ch in lfn).decode('utf-16-le').split('\x00')[0]
            else:
                nm = (e[0:8].rstrip() + (b'.' + e[8:11].rstrip() if e[8:11].strip() else b'')).decode('latin1')
            fc = (struct.unpack_from('<H', e, 0x14)[0] << 16) | struct.unpack_from('<H', e, 0x1a)[0]
            sz = struct.unpack_from('<I', e, 0x1c)[0]
            out.append((nm, c, off, fc, sz, e[0x0b]))
            lfn = []
    return out


def free_chain(fat, first):
    """Release every cluster of a file's chain back to the FAT (set to 0)."""
    for c in fat.chain(first):
        fat.set(c, 0)


def replace_file_in_place(fat, dir_cluster, dir_off, data):
    """Rewrite the data of an existing directory entry: free its old chain,
    allocate+write a new one, and patch the entry's first-cluster + size fields.
    The directory slot and name are untouched."""
    ent = bytearray(fat._rd(fat.clus_off(dir_cluster) + dir_off, 32))
    old_first = (struct.unpack_from('<H', ent, 0x14)[0] << 16) | struct.unpack_from('<H', ent, 0x1a)[0]
    free_chain(fat, old_first)
    new_first = write_file_data(fat, data)
    struct.pack_into('<H', ent, 0x14, (new_first >> 16) & 0xffff)
    struct.pack_into('<H', ent, 0x1a, new_first & 0xffff)
    struct.pack_into('<I', ent, 0x1c, len(data))
    fat._wr(fat.clus_off(dir_cluster) + dir_off, bytes(ent))


def main():
    oleaut_aug, exoleaut = sys.argv[1], sys.argv[2]
    fat = FAT()
    sys32 = find_dir(fat, ["WINNT", "SYSTEM32"])
    if sys32 is None:
        raise SystemExit("WINNT\\SYSTEM32 not found")
    entries = read_dir_raw(fat, sys32)
    by_name = {nm.lower(): (dc, do, fc, sz) for nm, dc, do, fc, sz, a in entries}

    # 1) Replace oleaut32.dll in place with the augmented copy.
    data = open(oleaut_aug, 'rb').read()
    if 'oleaut32.dll' not in by_name:
        raise SystemExit("oleaut32.dll not present in system32 -- unexpected")
    dc, do, oldfc, oldsz = by_name['oleaut32.dll']
    replace_file_in_place(fat, dc, do, data)
    print("  replaced oleaut32.dll: %d -> %d bytes (dir slot reused)" % (oldsz, len(data)))

    # 2) Add ExOleaut.dll (new) with a VFAT long-name entry.
    exo = open(exoleaut, 'rb').read()
    dw = DirWriter(fat, sys32)
    if 'exoleaut.dll' in by_name:
        print("  ExOleaut.dll already present -- skipping add (use replace path if updating)")
    else:
        sfn = make_sfn("ExOleaut.dll", dw.taken)
        first = write_file_data(fat, exo)
        dw.add(build_entries("ExOleaut.dll", sfn, first, len(exo)))
        print("  added ExOleaut.dll: %d bytes" % len(exo))

    fat.flush()
    print("flushed FAT; system32 deploy complete")


main()
