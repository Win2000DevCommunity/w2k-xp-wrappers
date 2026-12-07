import os,struct,sys
IMG=os.environ["W2KIMG"]; PART_OFF=int(os.environ.get("PART_OFF","32256"))
f=open(IMG,"rb")
def rd(o,n): f.seek(PART_OFF+o); return f.read(n)
bpb=rd(0,512); bps=struct.unpack_from("<H",bpb,11)[0]; spc=bpb[13]
rsvd=struct.unpack_from("<H",bpb,14)[0]; nfat=bpb[16]; fatsz=struct.unpack_from("<I",bpb,36)[0]; rootcl=struct.unpack_from("<I",bpb,44)[0]
cb=bps*spc; fat_off=rsvd*bps; data_off=(rsvd+nfat*fatsz)*bps; fatb=rd(fat_off,fatsz*bps)
def fget(c): return struct.unpack_from("<I",fatb,c*4)[0]&0x0FFFFFFF
def chain(s):
    c=s;o=[];seen=set()
    while 2<=c<0x0FFFFFF8 and c not in seen: seen.add(c);o.append(c);c=fget(c)
    return o
def coff(c): return data_off+(c-2)*cb
def rdir(s):
    e=[]
    for c in chain(s):
        d=rd(coff(c),cb)
        for i in range(0,len(d),32): e.append(d[i:i+32])
    return e
pat=[p.upper() for p in sys.argv[1:]]
def walk(cl,path,depth):
    if depth>8: return
    for e in rdir(cl):
        if e[0]==0: break
        if e[0]==0xE5 or e[11]==0x0F: continue
        nm=e[0:8].rstrip(b' ');ext=e[8:11].rstrip(b' ');full=(nm+(b'.'+ext if ext else b'')).decode('latin1')
        attr=e[11];st=(struct.unpack_from("<H",e,20)[0]<<16)|struct.unpack_from("<H",e,26)[0]
        sz=struct.unpack_from("<I",e,28)[0]
        up=full.upper()
        if any(p in up for p in pat) or any(p in path.upper() for p in pat):
            print("%s%s  %s"%(path+'/',full,'<DIR>' if attr&0x10 else str(sz)))
        if attr&0x10 and full not in ('.','..'): walk(st,path+'/'+full,depth+1)
walk(rootcl,'',0)
