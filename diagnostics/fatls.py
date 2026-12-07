import sys,struct
IMG=sys.argv[1]; POFF=int(sys.argv[2])
f=open(IMG,'rb')
def rd(o,n): f.seek(POFF+o); return f.read(n)
bpb=rd(0,512)
bps=struct.unpack_from('<H',bpb,11)[0]; spc=bpb[13]; rsvd=struct.unpack_from('<H',bpb,14)[0]
nfat=bpb[16]; spf=struct.unpack_from('<I',bpb,36)[0]; rootclus=struct.unpack_from('<I',bpb,44)[0]
fatoff=rsvd*bps; dataoff=(rsvd+nfat*spf)*bps; clusz=spc*bps
def fatget(c):
    f.seek(POFF+fatoff+c*4); return struct.unpack('<I',f.read(4))[0]&0x0FFFFFFF
def cloff(c): return dataoff+(c-2)*clusz
def chain(c):
    out=[]
    while 2<=c<0x0FFFFFF8:
        out.append(c); c=fatget(c)
    return out
def listdir(startclus, path=''):
    data=b''
    for c in chain(startclus): data+=rd(cloff(c),clusz)
    i=0; lfn=''
    while i<len(data):
        e=data[i:i+32]; i+=32
        if e[0]==0: break
        if e[0]==0xE5: continue
        attr=e[11]
        if attr==0x0F:  # LFN
            continue
        name=e[0:8].decode('latin1').rstrip(); ext=e[8:11].decode('latin1').rstrip()
        nm=name+('.'+ext if ext else '')
        clus=(struct.unpack_from('<H',e,20)[0]<<16)|struct.unpack_from('<H',e,26)[0]
        sz=struct.unpack_from('<I',e,28)[0]
        isdir=bool(attr&0x10)
        if nm in ('.','..'): continue
        print(('%s%s%s'%(path, nm, '/' if isdir else '')).ljust(50), '' if isdir else sz)
        if isdir and path.count('/')<2 and clus>=2:
            listdir(clus, path+nm+'/')
f=open(IMG,'rb')
listdir(rootclus)
