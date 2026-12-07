#!/usr/bin/env python3
"""
mkfat32.py -- create a raw hard-disk image containing a single MBR partition
formatted as FAT32. Used to build a dedicated, empty "Office local cache" drive
(MSOCache / LOCALCACHEDRIVE target) so the Office 2010 install has room for its
~1.5 GB Local Installation Source without touching the small system volume.

No mkfs.vfat / mtools are present in this environment, so the on-disk structures
are written here directly, following Microsoft's FAT32 "fatgen" specification.
The image is created sparse (a single trailing byte extends it); only the MBR,
reserved sectors, the two FATs' first sectors, and the root-directory cluster are
actually written, so host disk use grows only as the guest fills the volume.

usage: mkfat32.py <image-path> <size-in-MB> [volume-label]
"""
import struct, sys, os

SECTOR = 512
PART_START_LBA = 2048          # 1 MiB alignment, the modern convention
SEC_PER_CLUS = 8               # 4 KiB clusters -- standard for multi-GB FAT32
RSVD_SEC = 32                  # reserved sectors (boot + FSInfo + backups)
NUM_FATS = 2


def chs(lba, heads=255, spt=63):
    """Encode an LBA as a packed 3-byte CHS triple (clamped to the 1023/254/63
    maximum, which is how LBA partitions advertise an out-of-range geometry)."""
    c = lba // (heads * spt)
    h = (lba // spt) % heads
    s = (lba % spt) + 1
    if c > 1023:
        c, h, s = 1023, 254, 63
    return bytes([h & 0xFF, ((s & 0x3F) | ((c >> 2) & 0xC0)) & 0xFF, c & 0xFF])


def build(path, size_mb, label):
    label = (label.upper() + " " * 11)[:11].encode("ascii")
    total_sectors = (size_mb * 1024 * 1024) // SECTOR
    vol_sectors = total_sectors - PART_START_LBA

    # FAT size per Microsoft fatgen: enough FAT sectors to map every data cluster.
    tmp1 = vol_sectors - RSVD_SEC
    tmp2 = (256 * SEC_PER_CLUS + NUM_FATS) // 2
    fat_sz = (tmp1 + (tmp2 - 1)) // tmp2       # sectors per FAT

    # ---- Master Boot Record (disk sector 0) ----
    mbr = bytearray(SECTOR)
    part = bytearray(16)
    part[0] = 0x80                              # bootable flag
    part[1:4] = chs(PART_START_LBA)             # CHS first sector
    part[4] = 0x0C                              # type: FAT32 LBA
    part[5:8] = chs(PART_START_LBA + vol_sectors - 1)
    struct.pack_into("<I", part, 8, PART_START_LBA)
    struct.pack_into("<I", part, 12, vol_sectors)
    mbr[446:462] = part
    mbr[510] = 0x55; mbr[511] = 0xAA

    # ---- FAT32 boot sector / BPB (partition sector 0) ----
    bs = bytearray(SECTOR)
    bs[0:3] = b"\xEB\x58\x90"                   # jmp + nop
    bs[3:11] = b"MSWIN4.1"                      # OEM name
    struct.pack_into("<H", bs, 11, SECTOR)      # bytes/sector
    bs[13] = SEC_PER_CLUS
    struct.pack_into("<H", bs, 14, RSVD_SEC)    # reserved sectors
    bs[16] = NUM_FATS
    struct.pack_into("<H", bs, 17, 0)           # root entries (0 on FAT32)
    struct.pack_into("<H", bs, 19, 0)           # total sectors 16 (0 -> use 32)
    bs[21] = 0xF8                               # media: fixed disk
    struct.pack_into("<H", bs, 22, 0)           # FATSz16 (0 on FAT32)
    struct.pack_into("<H", bs, 24, 63)          # sectors/track
    struct.pack_into("<H", bs, 26, 255)         # heads
    struct.pack_into("<I", bs, 28, PART_START_LBA)   # hidden sectors
    struct.pack_into("<I", bs, 32, vol_sectors)      # total sectors 32
    struct.pack_into("<I", bs, 36, fat_sz)           # FATSz32
    struct.pack_into("<H", bs, 40, 0)           # ext flags (FAT mirroring on)
    struct.pack_into("<H", bs, 42, 0)           # filesystem version
    struct.pack_into("<I", bs, 44, 2)           # root cluster
    struct.pack_into("<H", bs, 48, 1)           # FSInfo sector
    struct.pack_into("<H", bs, 50, 6)           # backup boot sector
    bs[64] = 0x80                               # drive number
    bs[66] = 0x29                               # extended boot signature
    struct.pack_into("<I", bs, 67, 0x12345678)  # volume serial
    bs[71:82] = label                           # volume label
    bs[82:90] = b"FAT32   "                     # filesystem type string
    bs[510] = 0x55; bs[511] = 0xAA

    # ---- FSInfo sector (partition sector 1) ----
    data_sectors = vol_sectors - RSVD_SEC - NUM_FATS * fat_sz
    count_clusters = data_sectors // SEC_PER_CLUS
    fsinfo = bytearray(SECTOR)
    struct.pack_into("<I", fsinfo, 0, 0x41615252)     # lead signature
    struct.pack_into("<I", fsinfo, 484, 0x61417272)   # struct signature
    struct.pack_into("<I", fsinfo, 488, count_clusters - 1)  # free count (root uses 1)
    struct.pack_into("<I", fsinfo, 492, 3)            # next free cluster hint
    struct.pack_into("<I", fsinfo, 508, 0xAA550000)   # trail signature

    # ---- FAT (first sectors of each copy) ----
    fat0 = bytearray(SECTOR)
    struct.pack_into("<I", fat0, 0, 0x0FFFFFF8)       # entry 0: media | EOC bits
    struct.pack_into("<I", fat0, 4, 0x0FFFFFFF)       # entry 1: clean/EOC
    struct.pack_into("<I", fat0, 8, 0x0FFFFFFF)       # entry 2: root dir EOC

    # ---- Root directory cluster: a single volume-label entry ----
    root = bytearray(SEC_PER_CLUS * SECTOR)
    vol = bytearray(32)
    vol[0:11] = label
    vol[11] = 0x08                                    # ATTR_VOLUME_ID
    root[0:32] = vol

    fat_off = RSVD_SEC * SECTOR
    fat2_off = fat_off + fat_sz * SECTOR
    data_off = fat_off + NUM_FATS * fat_sz * SECTOR   # cluster 2 starts here

    with open(path, "wb") as f:
        f.truncate(total_sectors * SECTOR)            # sparse allocation
        f.seek(0);                      f.write(mbr)
        base = PART_START_LBA * SECTOR
        f.seek(base);                   f.write(bs)
        f.seek(base + SECTOR);          f.write(fsinfo)
        f.seek(base + 6 * SECTOR);      f.write(bs)        # backup boot sector
        f.seek(base + 7 * SECTOR);      f.write(fsinfo)    # backup FSInfo
        f.seek(base + fat_off);         f.write(fat0)
        f.seek(base + fat2_off);        f.write(fat0)
        f.seek(base + data_off);        f.write(root)

    print("created %s: %d MB, partition @LBA %d (offset %d), %d clusters of %d KB, FATsz=%d sec, label=%s"
          % (path, size_mb, PART_START_LBA, base, count_clusters,
             SEC_PER_CLUS * SECTOR // 1024, fat_sz, label.decode().strip()))
    print("PART_OFF for fat tools: %d" % base)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__); sys.exit(1)
    build(sys.argv[1], int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else "NO NAME")
