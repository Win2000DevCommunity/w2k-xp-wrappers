import struct
IMG="/home/claude/vm/w2koffice.img"
f=open(IMG,'rb'); PART=32256
f.seek(PART); bs=f.read(512)
bps=struct.unpack_from('<H',bs,11)[0]; spc=bs[13]; rsvd=struct.unpack_from('<H',bs,14)[0]
nfat=bs[16]; fatsz=struct.unpack_from('<I',bs,36)[0]; rootclus=struct.unpack_from('<I',bs,44)[0]
FATST=PART+rsvd*bps; DATA=FATST+nfat*fatsz*bps; CLUSZ=spc*bps
def fat(c):
    f.seek(FATST+c*4); return struct.unpack('<I',f.read(4))[0]&0x0FFFFFFF
def cloff(c): return DATA+(c-2)*CLUSZ
def chain(c):
    out=[];seen=set()
    while 2<=c<0x0FFFFFF8 and c not in seen: seen.add(c);out.append(c); c=fat(c)
    return out
def readdir(clus):
    raw=b''
    for c in chain(clus): f.seek(cloff(c)); raw+=f.read(CLUSZ)
    ents=[]; i=0; lfn=''
    while i<len(raw):
        e=raw[i:i+32]
        if len(e)<32 or e[0]==0: break
        if e[0]==0xE5: i+=32; lfn=''; continue
        if e[11]==0x0F:
            chars=e[1:11]+e[14:26]+e[28:32]
            lfn=chars.decode('utf-16-le','ignore').split('\x00')[0]+lfn; i+=32; continue
        nm=e[0:8].decode('latin-1').rstrip()+('.'+e[8:11].decode('latin-1').rstrip() if e[8:11].strip() else '')
        wt=struct.unpack_from('<H',e,22)[0]; wd=struct.unpack_from('<H',e,24)[0]
        yr=1980+((wd>>9)&0x7f); mo=(wd>>5)&0xf; dy=wd&0x1f; hh=(wt>>11)&0x1f; mm=(wt>>5)&0x3f
        start=(struct.unpack_from('<H',e,20)[0]<<16)|struct.unpack_from('<H',e,26)[0]
        size=struct.unpack_from('<I',e,28)[0]
        ents.append((lfn or nm, nm, e[11], start, size, "%04d-%02d-%02d %02d:%02d"%(yr,mo,dy,hh,mm))); lfn=''
        i+=32
    return ents
def find(ents,name):
    u=name.upper()
    for e in ents:
        if e[0].upper()==u or e[1].upper()==u: return e
def walkdir(path):
    cur=rootclus
    for p in path: cur=find(readdir(cur),p)[3]
    return readdir(cur)
def readfile(e):
    raw=b''
    for c in chain(e[3]): f.seek(cloff(c)); raw+=f.read(CLUSZ)
    return raw[:e[4]]
