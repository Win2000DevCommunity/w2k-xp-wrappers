import os,struct,sys
IMG=os.environ.get("W2KIMG","/home/claude/vm/w2koffice.img"); PART_OFF=int(os.environ.get("PART_OFF","32256"))
f=open(IMG,"rb")
def rd(off,n): f.seek(PART_OFF+off); return f.read(n)
bpb=rd(0,512); bps=struct.unpack_from("<H",bpb,11)[0]; spc=bpb[13]
rsvd=struct.unpack_from("<H",bpb,14)[0]; nfat=bpb[16]
fatsz=struct.unpack_from("<I",bpb,36)[0]; rootcl=struct.unpack_from("<I",bpb,44)[0]
cb=bps*spc; fat_off=rsvd*bps; data_off=(rsvd+nfat*fatsz)*bps
fatb=rd(fat_off,fatsz*bps)
def fget(cl): return struct.unpack_from("<I",fatb,cl*4)[0]&0x0FFFFFFF
def chain(st):
    cl=st;out=[];seen=set()
    while 2<=cl<0x0FFFFFF8 and cl not in seen: seen.add(cl);out.append(cl);cl=fget(cl)
    return out
def coff(cl): return data_off+(cl-2)*cb
def readdir(st):
    ents=[]
    for cl in chain(st):
        d=rd(coff(cl),cb)
        for i in range(0,len(d),32): ents.append(d[i:i+32])
    return ents
targets=[t.upper().encode() for t in sys.argv[1:]] or [b'MSI.DLL',b'MSIHND.DLL',b'MSIEXEC.EXE']
def walk(cl,path,depth):
    if depth>7: return
    lfn=''
    for e in readdir(cl):
        if e[0]==0: break
        if e[0]==0xE5: continue
        if e[11]==0x0F:  # LFN
            continue
        nm=e[0:8].rstrip(b' ');ext=e[8:11].rstrip(b' ')
        full=nm+(b'.'+ext if ext else b'')
        attr=e[11];size=struct.unpack_from("<I",e,28)[0]
        st=(struct.unpack_from("<H",e,20)[0]<<16)|struct.unpack_from("<H",e,26)[0]
        if attr&0x10:
            if full in (b'.',b'..'): continue
            walk(st,path+'/'+full.decode('latin1'),depth+1)
        else:
            if full.upper() in targets:
                print("%10d  %s/%s  start_cl=%d  contiguous=%s"%(size,path,full.decode('latin1'),st,
                      'Y' if chain(st)==list(range(st,st+ (size+cb-1)//cb)) else 'N'))
walk(rootcl,'',0)
