import struct, sys
out, files = sys.argv[1], sys.argv[2:]   # files as name=path pairs
SEC=512; TOTAL=2880; SPF=9; ROOTENT=224; RSVD=1; NFAT=2
img=bytearray(SEC*TOTAL)
# --- boot sector / BPB (standard 1.44MB) ---
bs=img
bs[0:3]=b'\xEB\x3C\x90'; bs[3:11]=b'MSDOS5.0'
struct.pack_into('<H',bs,11,SEC); bs[13]=1; struct.pack_into('<H',bs,14,RSVD)
bs[16]=NFAT; struct.pack_into('<H',bs,17,ROOTENT); struct.pack_into('<H',bs,19,TOTAL)
bs[21]=0xF0; struct.pack_into('<H',bs,22,SPF); struct.pack_into('<H',bs,24,18); struct.pack_into('<H',bs,26,2)
bs[38]=0x29; struct.pack_into('<I',bs,39,0x12345678); bs[43:54]=b'UNATTEND   '; bs[54:62]=b'FAT12   '
bs[510]=0x55; bs[511]=0xAA
fat1=RSVD*SEC; fat2=fat1+SPF*SEC; root=fat2+SPF*SEC; data=root+ROOTENT*32
fat=bytearray(SPF*SEC); 
def setfat(cl,val):
    off=cl+cl//2
    if cl&1: fat[off]=(fat[off]&0x0F)|((val<<4)&0xF0); fat[off+1]=(val>>4)&0xFF
    else: fat[off]=val&0xFF; fat[off+1]=(fat[off+1]&0xF0)|((val>>8)&0x0F)
setfat(0,0xFF0); setfat(1,0xFFF)
nextcl=2; rootoff=root
for pair in files:
    name,path=pair.split('=',1); data_b=open(path,'rb').read()
    ncl=max(1,(len(data_b)+SEC-1)//SEC); first=nextcl
    for i in range(ncl):
        cl=nextcl; nextcl+=1
        setfat(cl, 0xFFF if i==ncl-1 else cl+1)
        img[data+(cl-2)*SEC: data+(cl-2)*SEC+len(data_b[i*SEC:(i+1)*SEC])]=data_b[i*SEC:(i+1)*SEC]
    # 8.3 dir entry
    base,ext=(name.split('.')+[''])[:2]
    e=bytearray(32); e[0:8]=base.upper().ljust(8)[:8].encode(); e[8:11]=ext.upper().ljust(3)[:3].encode()
    e[11]=0x20; struct.pack_into('<H',e,26,first); struct.pack_into('<I',e,28,len(data_b))
    img[rootoff:rootoff+32]=e; rootoff+=32
img[fat1:fat1+SPF*SEC]=fat; img[fat2:fat2+SPF*SEC]=fat
open(out,'wb').write(img)
print("wrote",out,"with",files)
