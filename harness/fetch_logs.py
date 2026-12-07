#!/usr/bin/env python3
"""fetch_logs.py -- copy every file under a folder of the FAT32 data disk
(office_data.img, E: in the guest) to a host directory, recursing into
sub-folders, and write a UTF-8 text twin (<name>.utf8.txt) of each log so the
host tools can grep it: UTF-16 (BOM or NUL-interleaved) and ANSI logs are both
handled. Directory entries are read by their 8.3 names (the LFN entries the
guest wrote are skipped), exactly like fatls.py/fatread.py.

usage: W2KIMG=... PART_OFF=... fetch_logs.py OUTDIR [FOLDER...]
       (FOLDER defaults to LOGS; nested parts e.g. LOGS MSI)
"""
import os
import struct
import sys

IMG = os.environ.get("W2KIMG", "/home/claude/vm/office_data.img")
PART_OFF = int(os.environ.get("PART_OFF", "1048576"))


class Fat32:
    def __init__(self, path, partition_offset):
        self.f = open(path, "rb")
        self.base = partition_offset
        bpb = self.read(0, 512)
        self.bytes_per_sector = struct.unpack_from("<H", bpb, 11)[0]
        sectors_per_cluster = bpb[13]
        reserved = struct.unpack_from("<H", bpb, 14)[0]
        fat_count = bpb[16]
        fat_sectors = struct.unpack_from("<I", bpb, 36)[0]
        self.root_cluster = struct.unpack_from("<I", bpb, 44)[0]
        self.cluster_bytes = self.bytes_per_sector * sectors_per_cluster
        self.fat = self.read(reserved * self.bytes_per_sector, fat_sectors * self.bytes_per_sector)
        self.data = (reserved + fat_count * fat_sectors) * self.bytes_per_sector

    def read(self, offset, length):
        self.f.seek(self.base + offset)
        return self.f.read(length)

    def chain(self, cluster):
        clusters = []
        while 2 <= cluster < 0x0FFFFFF8:
            clusters.append(cluster)
            cluster = struct.unpack_from("<I", self.fat, cluster * 4)[0] & 0x0FFFFFFF
        return clusters

    def cluster_data(self, cluster):
        return self.read(self.data + (cluster - 2) * self.cluster_bytes, self.cluster_bytes)

    def entries(self, cluster):
        """Yield (name, is_directory, first_cluster, size) of live 8.3 entries."""
        for c in self.chain(cluster):
            block = self.cluster_data(c)
            for i in range(0, len(block), 32):
                e = block[i:i + 32]
                if e[0] == 0:
                    return
                if e[0] == 0xE5 or e[11] == 0x0F or e[11] & 0x08:
                    continue
                base = e[0:8].rstrip(b" ").decode("latin1")
                ext = e[8:11].rstrip(b" ").decode("latin1")
                name = base + ("." + ext if ext else "")
                if name in (".", ".."):
                    continue
                first = (struct.unpack_from("<H", e, 20)[0] << 16) | struct.unpack_from("<H", e, 26)[0]
                yield name, bool(e[11] & 0x10), first, struct.unpack_from("<I", e, 28)[0]

    def find_folder(self, parts):
        cluster = self.root_cluster
        for part in parts:
            for name, is_dir, first, _ in self.entries(cluster):
                if is_dir and name.upper() == part.upper():
                    cluster = first
                    break
            else:
                raise FileNotFoundError("\\".join(parts))
        return cluster

    def read_file(self, first, size):
        out = bytearray()
        for c in self.chain(first):
            out += self.cluster_data(c)
            if len(out) >= size:
                break
        return bytes(out[:size])


def to_text(data):
    """Decode a Windows log to str: UTF-16 with/without BOM, else ANSI."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    sample = data[:4096]
    if len(sample) > 64 and sample[1::2].count(0) > len(sample) // 4:
        return data.decode("utf-16-le", "replace")
    return data.decode("cp1252", "replace")


def copy_tree(fs, cluster, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    for name, is_dir, first, size in list(fs.entries(cluster)):
        target = os.path.join(out_dir, name)
        if is_dir:
            copy_tree(fs, first, target)
            continue
        data = fs.read_file(first, size)
        with open(target, "wb") as handle:
            handle.write(data)
        with open(target + ".utf8.txt", "w", encoding="utf-8") as handle:
            handle.write(to_text(data).replace("\r\n", "\n"))
        print("%10d  %s" % (size, target))


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    folder = sys.argv[2:] or ["LOGS"]
    fs = Fat32(IMG, PART_OFF)
    copy_tree(fs, fs.find_folder(folder), sys.argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
