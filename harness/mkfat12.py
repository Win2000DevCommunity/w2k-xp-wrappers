#!/usr/bin/env python3
"""Create a 1.44MB FAT12 floppy image containing given files (8.3 names).
Minimal but valid BPB/FAT/root-dir, enough for W2K Setup to read A:\\winnt.sif."""
import sys, struct

SECT=512; TOTAL=2880; FATSZ=9; NFATS=2; ROOTENT=224; RESV=1
root_sector = RESV + NFATS*FATSZ            # 19
root_sectors = (ROOTENT*32 + SECT-1)//SECT  # 14
data_sector = root_sector + root_sectors    # 33

def build(files, out):
    img = bytearray(b'\x00'*(SECT*TOTAL))
    # boot sector / BPB
    bs = bytearray(SECT)
    bs[0:3] = b'\xEB\x3C\x90'
    bs[3:11] = b'MSDOS5.0'
    struct.pack_into('<HBHBHHBHHHII', bs, 11,
        SECT, 1, RESV, NFATS, ROOTENT, TOTAL, 0xF0, FATSZ, 18, 2, 0, 0)
    bs[510]=0x55; bs[511]=0xAA
    img[0:SECT]=bs
    # FAT tables: entry0/1 reserved (F0 FF FF)
    fat=bytearray(FATSZ*SECT)
    def set12(fat,cl,val):
        off=cl+cl//2
        if cl&1:
            fat[off]=(fat[off]&0x0F)|((val<<4)&0xF0); fat[off+1]=(val>>4)&0xFF
        else:
            fat[off]=val&0xFF; fat[off+1]=(fat[off+1]&0xF0)|((val>>8)&0x0F)
    set12(fat,0,0xFF0); set12(fat,1,0xFFF)
    root=bytearray(root_sectors*SECT)
    cluster=2; rootidx=0
    for name,data in files:
        base,_,ext=name.partition('.')
        nm=(base.upper()[:8]).ljust(8)+(ext.upper()[:3]).ljust(3)
        nclust=max(1,(len(data)+SECT-1)//SECT)
        first=cluster
        for i in range(nclust):
            if i<nclust-1: set12(fat,cluster,cluster+1)
            else: set12(fat,cluster,0xFFF)
            cluster+=1
        e=bytearray(32)
        e[0:11]=nm.encode('latin-1'); e[11]=0x20
        struct.pack_into('<H',e,26,first)
        struct.pack_into('<I',e,28,len(data))
        root[rootidx*32:rootidx*32+32]=e; rootidx+=1
        # write data
        start=(data_sector+(first-2))*SECT
        img[start:start+len(data)]=data
    img[RESV*SECT:RESV*SECT+len(fat)]=fat
    img[(RESV+FATSZ)*SECT:(RESV+FATSZ)*SECT+len(fat)]=fat   # 2nd FAT copy
    img[root_sector*SECT:root_sector*SECT+len(root)]=root
    open(out,'wb').write(img)
    print("wrote",out,len(img),"bytes; files:",[n for n,_ in files])

if __name__=="__main__":
    sif=open(sys.argv[1],'rb').read()
    build([("WINNT.SIF",sif)], sys.argv[2])
