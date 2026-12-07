#!/usr/bin/env python3
# fatdeploy_tree.py -- recursively mirror a source directory TREE into a
# destination directory of a powered-off W2K FAT32 image, creating
# subdirectories as needed and writing proper VFAT long-name entries for every
# file and directory (so names like "channel-prefs.js", "blocklist.xml" and
# "VisualElements_150.png" resolve exactly). Idempotent: any file or directory
# that already exists in the destination (matched case-insensitively by long or
# short name) is left untouched -- so re-running after the flat top-level deploy
# only adds the missing subtrees (browser/, defaults/, fonts/, uninstall/).
#
# This complements fatdeploy_mypal.py (which deploys a single flat directory):
# Mypal's browser application resources live in browser/omni.ja and the other
# subdirectories, which the non-recursive deployer could not reach.
#
# Usage: W2KIMG=... PART_OFF=... fatdeploy_tree.py <dest_path> <src_dir>
#   e.g. fatdeploy_tree.py MYPAL /tmp/claude-0/mypal_zip/mypal
#   <dest_path> is a backslash- or forward-slash-separated path under the image
#   root (each component an existing or to-be-created directory).
import sys, os, struct

# Reuse the proven FAT primitives from the flat deployer.
_src = open(os.path.join(os.path.dirname(__file__), "fatdeploy_mypal.py")).read().split("def main()")[0]
_ns = {}
exec(_src, _ns)
FAT             = _ns['FAT']
make_sfn        = _ns['make_sfn']
build_entries   = _ns['build_entries']
DirWriter       = _ns['DirWriter']
write_file_data = _ns['write_file_data']


def list_dir(fat, cluster):
    """Return {lowercased_name: (first_cluster, is_dir)} for every live entry in
    a directory, resolving VFAT long names (and falling back to the 8.3 name)."""
    out = {}; lfn = []
    for c in fat.chain(cluster):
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
            out[nm.lower()] = (fc, bool(e[0x0b] & 0x10))
            lfn = []
    return out


def make_dir_entries(longname, sfn11, dir_cluster):
    """Build the LFN+SFN directory-record list for a subdirectory: reuse the
    file-entry builder (which emits the long-name run + an 8.3 record) and flip
    the final 8.3 record to a directory (attribute 0x10, size 0)."""
    entries = build_entries(longname, sfn11, dir_cluster, 0)
    sfn = bytearray(entries[-1])
    sfn[0x0b] = 0x10                     # FILE_ATTRIBUTE_DIRECTORY
    struct.pack_into('<I', sfn, 0x1c, 0) # directories carry size 0
    entries[-1] = bytes(sfn)
    return entries


def create_subdir(fat, parent_cluster, dw, name):
    """Allocate a new directory (with '.'/'..'), link it into the parent via the
    given DirWriter, and return its cluster."""
    newc = fat.alloc()
    buf = bytearray(fat.CLUSZ)
    dot = bytearray(32); dot[0:11] = b'.          '; dot[0x0b] = 0x10
    struct.pack_into('<H', dot, 0x14, (newc >> 16) & 0xffff); struct.pack_into('<H', dot, 0x1a, newc & 0xffff)
    dd = bytearray(32); dd[0:11] = b'..         '; dd[0x0b] = 0x10
    pc = 0 if parent_cluster == fat.ROOT else parent_cluster
    struct.pack_into('<H', dd, 0x14, (pc >> 16) & 0xffff); struct.pack_into('<H', dd, 0x1a, pc & 0xffff)
    buf[0:32] = dot; buf[32:64] = dd
    fat.write_cluster(newc, bytes(buf))
    sfn = make_sfn(name, dw.taken)
    dw.add(make_dir_entries(name, sfn, newc))
    return newc


def deploy_into(fat, src_dir, dest_cluster):
    """Recursively deploy the contents of src_dir into the directory at
    dest_cluster, skipping anything already present."""
    existing = list_dir(fat, dest_cluster)
    dw = DirWriter(fat, dest_cluster)
    for name in sorted(os.listdir(src_dir)):
        sp = os.path.join(src_dir, name)
        key = name.lower()
        if os.path.isdir(sp):
            if key in existing and existing[key][1]:
                child = existing[key][0]                     # reuse existing subdir
            else:
                child = create_subdir(fat, dest_cluster, dw, name)
            deploy_into(fat, sp, child)
        else:
            if key in existing:
                print("  = skip (exists) %s" % name)
                continue
            data = open(sp, 'rb').read()
            sfn = make_sfn(name, dw.taken)
            first = write_file_data(fat, data)
            dw.add(build_entries(name, sfn, first, len(data)))
            print("  + %s (%d bytes)" % (os.path.join(src_dir, name).split('mypal/', 1)[-1], len(data)))


def resolve_dest(fat, path):
    """Navigate (creating nothing) to an existing destination directory given a
    slash/backslash path under the root."""
    parts = [p for p in path.replace('\\', '/').split('/') if p]
    cluster = fat.ROOT
    for p in parts:
        ents = list_dir(fat, cluster)
        if p.lower() not in ents or not ents[p.lower()][1]:
            raise SystemExit("destination path component not found: %s" % p)
        cluster = ents[p.lower()][0]
    return cluster


def main():
    dest_path, src_dir = sys.argv[1], sys.argv[2]
    fat = FAT()
    dest = resolve_dest(fat, dest_path)
    print("deploying tree %s -> %s (cluster %d)" % (src_dir, dest_path, dest))
    deploy_into(fat, src_dir, dest)
    fat.flush()
    print("flushed FAT; tree deploy complete")


main()
