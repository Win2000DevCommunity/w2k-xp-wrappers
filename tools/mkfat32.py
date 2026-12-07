#!/usr/bin/env python3
"""
mkfat32.py -- create a raw disk image containing a single FAT32 partition,
formatted empty. Used to give the Windows 2000 VM a dedicated large data
volume for installing Office 2010 (the 4 GB system image is too small for
Office plus its MSOCache local install source).

The produced image has a classic MBR with one primary partition (type 0x0C,
FAT32 LBA) starting at LBA 2048, and a textbook FAT32 volume (2 FATs, 4 KB
clusters, empty root directory) following Microsoft's FAT spec, including the
FSInfo sector and a backup boot sector. No boot code is needed -- the volume
is data-only; Windows 2000 mounts it as the next available drive letter.

Usage:  mkfat32.py <image_path> <size_GB> [volume_label]
"""
import sys, struct, os

SECTOR = 512

def main(argv):
    path = argv[1]; size_gb = float(argv[2])
    label = (argv[3] if len(argv) > 3 else "OFFICE").upper()[:11].ljust(11)
    disk_sectors = int(size_gb * (1024**3) // SECTOR)
    part_start = 2048                       # 1 MiB aligned
    part_sectors = disk_sectors - part_start
    sec_per_clus = 8                        # 4 KB clusters
    reserved = 32
    num_fats = 2

    # Microsoft FAT32 FAT-size formula
    tmp1 = part_sectors - reserved
    tmp2 = (256 * sec_per_clus + num_fats) // 2
    fatsz = (tmp1 + tmp2 - 1) // tmp2

    data_start = reserved + num_fats * fatsz
    cluster_count = (part_sectors - data_start) // sec_per_clus
    print("disk=%d sectors (%.2f GB), partition=%d sectors, FATsz=%d, clusters=%d"
          % (disk_sectors, size_gb, part_sectors, fatsz, cluster_count))

    # --- create the sparse image ------------------------------------------
    f = open(path, "wb")
    f.truncate(disk_sectors * SECTOR)

    # --- MBR --------------------------------------------------------------
    mbr = bytearray(512)
    # partition entry 0 at 0x1BE
    pe = 0x1BE
    mbr[pe] = 0x00                                   # not bootable
    # CHS fields left approximate (LBA is authoritative for modern BIOS/QEMU)
    mbr[pe+1:pe+4] = bytes([0xFE, 0xFF, 0xFF])
    mbr[pe+4] = 0x0C                                 # FAT32 LBA
    mbr[pe+5:pe+8] = bytes([0xFE, 0xFF, 0xFF])
    struct.pack_into("<I", mbr, pe+8, part_start)
    struct.pack_into("<I", mbr, pe+12, part_sectors)
    mbr[510] = 0x55; mbr[511] = 0xAA
    f.seek(0); f.write(mbr)

    # --- FAT32 boot sector (BPB) -----------------------------------------
    bs = bytearray(512)
    bs[0:3] = bytes([0xEB, 0x58, 0x90])
    bs[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bs, 11, SECTOR)           # bytes/sector
    bs[13] = sec_per_clus
    struct.pack_into("<H", bs, 14, reserved)
    bs[16] = num_fats
    struct.pack_into("<H", bs, 17, 0)                # root entries (0 for FAT32)
    struct.pack_into("<H", bs, 19, 0)                # totSec16 (0 -> use 32)
    bs[21] = 0xF8                                     # media
    struct.pack_into("<H", bs, 22, 0)                # FATsz16 (0 for FAT32)
    struct.pack_into("<H", bs, 24, 63)               # sectors/track
    struct.pack_into("<H", bs, 26, 255)              # heads
    struct.pack_into("<I", bs, 28, part_start)       # hidden sectors
    struct.pack_into("<I", bs, 32, part_sectors)     # totSec32
    struct.pack_into("<I", bs, 36, fatsz)            # FATsz32
    struct.pack_into("<H", bs, 40, 0)                # ext flags
    struct.pack_into("<H", bs, 42, 0)                # fs version
    struct.pack_into("<I", bs, 44, 2)                # root cluster
    struct.pack_into("<H", bs, 48, 1)                # FSInfo sector
    struct.pack_into("<H", bs, 50, 6)                # backup boot sector
    bs[64] = 0x80                                    # drive number
    bs[66] = 0x29                                    # ext boot sig
    struct.pack_into("<I", bs, 67, 0x12345678)       # volume id
    bs[71:82] = label.encode("latin-1")
    bs[82:90] = b"FAT32   "
    bs[510] = 0x55; bs[511] = 0xAA
    f.seek(part_start * SECTOR); f.write(bs)

    # --- FSInfo sector ----------------------------------------------------
    fsi = bytearray(512)
    struct.pack_into("<I", fsi, 0, 0x41615252)       # lead sig
    struct.pack_into("<I", fsi, 484, 0x61417272)     # struct sig
    struct.pack_into("<I", fsi, 488, cluster_count-1)  # free count
    struct.pack_into("<I", fsi, 492, 3)              # next free cluster
    struct.pack_into("<I", fsi, 508, 0xAA550000)     # trail sig
    f.seek((part_start+1) * SECTOR); f.write(fsi)

    # backup boot + fsinfo at offset 6/7
    f.seek((part_start+6) * SECTOR); f.write(bs)
    f.seek((part_start+7) * SECTOR); f.write(fsi)

    # --- FATs: entries 0,1 reserved, entry 2 = root EOC -------------------
    fat = bytearray(fatsz * SECTOR)
    struct.pack_into("<I", fat, 0, 0x0FFFFFF8)
    struct.pack_into("<I", fat, 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 8, 0x0FFFFFFF)       # root dir cluster EOC
    for i in range(num_fats):
        f.seek((part_start + reserved + i*fatsz) * SECTOR); f.write(fat)

    # --- root directory cluster: a volume-label entry --------------------
    rootoff = (part_start + data_start) * SECTOR
    vol = bytearray(32)
    vol[0:11] = label.encode("latin-1")
    vol[11] = 0x08                                   # ATTR_VOLUME_ID
    f.seek(rootoff); f.write(vol)

    f.close()
    print("formatted", path)

if __name__ == "__main__":
    main(sys.argv)
