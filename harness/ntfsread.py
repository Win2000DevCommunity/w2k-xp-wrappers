#!/usr/bin/env python3
"""ntfsread.py -- read-only access to the NTFS system partition of a powered-off
Windows 2000 disk image (raw, MBR-partitioned), for offline post-mortems: list a
folder, copy a file out, or hash files, without booting the guest.

Uses the pure-Python NTFS parser `dissect.ntfs` (pip install dissect.ntfs).
Paths are given guest-style and resolved case-insensitively, e.g.
    WINNT/system32/ExRpcrt4.dll
The image is opened read-only, so it is safe on a master image; do not point it
at an image a running VM is writing (the on-disk state may be inconsistent).

usage:
  ntfsread.py IMAGE ls   PATH            list a folder
  ntfsread.py IMAGE get  PATH OUTFILE    copy a file out
  ntfsread.py IMAGE md5  PATH...         md5 + size of files
Environment: PART_OFF (partition byte offset, default: first NTFS partition
found in the MBR, else 32256).
"""
import hashlib
import os
import struct
import sys

from dissect.ntfs import NTFS


class PartitionView:
    """A file-like window onto one partition of a raw disk image."""

    def __init__(self, handle, offset):
        self.handle, self.offset, self.position = handle, offset, 0

    def seek(self, position, whence=0):
        if whence == 0:
            self.position = position
        elif whence == 1:
            self.position += position
        else:
            raise OSError("seek from end is not supported")
        return self.position

    def tell(self):
        return self.position

    def read(self, length=-1):
        self.handle.seek(self.offset + self.position)
        data = self.handle.read(length)
        self.position += len(data)
        return data


def first_ntfs_partition(handle):
    handle.seek(0)
    mbr = handle.read(512)
    for index in range(4):
        entry = mbr[446 + 16 * index: 446 + 16 * (index + 1)]
        if entry[4] == 0x07:                           # NTFS/IFS partition type
            return struct.unpack_from("<I", entry, 8)[0] * 512
    return 32256


def resolve(volume, path):
    parts = [p for p in path.replace("\\", "/").split("/") if p]
    entry = volume.mft.get("/")
    for part in parts:
        match = None
        for name, child in entry.listdir().items():
            if name.lower() == part.lower():
                match = child.dereference()          # index entry -> its MFT record
                break
        if match is None:
            raise FileNotFoundError(path)
        entry = match
    return entry


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    image, command, paths = sys.argv[1], sys.argv[2], sys.argv[3:]
    handle = open(image, "rb")
    offset = int(os.environ["PART_OFF"]) if "PART_OFF" in os.environ else first_ntfs_partition(handle)
    volume = NTFS(PartitionView(handle, offset))
    if command == "ls":
        folder = resolve(volume, paths[0])
        for name, child in sorted(folder.listdir().items(), key=lambda item: item[0].lower()):
            if name in (".", ".."):
                continue
            record = child.dereference()
            if record.is_dir():
                kind = "<DIR>"
            else:
                try:
                    kind = "%10d" % record.size()
                except Exception:                  # metadata file without an unnamed $DATA
                    kind = "-"
            print("%10s  %s" % (kind, name))
    elif command == "get":
        data = resolve(volume, paths[0]).open().read()
        with open(paths[1], "wb") as out:
            out.write(data)
        print("%d bytes -> %s" % (len(data), paths[1]))
    elif command == "md5":
        for path in paths:
            try:
                data = resolve(volume, path).open().read()
                print("%s  %8d  %s" % (hashlib.md5(data).hexdigest(), len(data), path))
            except FileNotFoundError:
                print("%-32s  %8s  %s" % ("(missing)", "-", path))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
