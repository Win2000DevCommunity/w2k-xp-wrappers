import sys, struct
IMG="/home/claude/vm/w2k.img"; PART_OFF=32256
f=open(IMG,"rb")
def rd(off,n): f.seek(PART_OFF+off); return f.read(n)
bpb=rd(0,512)
bps=struct.unpack_from("<H",bpb,11)[0]; spc=bpb[13]
rsvd=struct.unpack_from("<H",bpb,14)[0]; nfat=bpb[16]
fatsz=struct.unpack_from("<I",bpb,36)[0]; rootcl=struct.unpack_from("<I",bpb,44)[0]
cb=bps*spc; fat_off=rsvd*bps; data_off=(rsvd+nfat*fatsz)*bps
fatb=rd(fat_off,fatsz*bps)
def fget(cl): return struct.unpack_from("<I",fatb,cl*4)[0]&0x0FFFFFFF
def coff(cl): return data_off+(cl-2)*cb
def chain(st):
    cl=st; out=[]
    while 2<=cl<0x0FFFFFF8: out.append(cl); cl=fget(cl)
    return out
def readdir(st):
    for cl in chain(st):
        d=rd(coff(cl),cb)
        for i in range(0,len(d),32): yield d[i:i+32]
def find(st,name):
    for e in readdir(st):
        if e[0] in (0,0xE5) or e[11]==0x0F: continue
        nm=e[0:8].rstrip(b' '); ext=e[8:11].rstrip(b' ')
        full=nm+(b'.'+ext if ext else b'')
        if full.upper()==name.encode().upper():
            st=(struct.unpack_from("<H",e,20)[0]<<16)|struct.unpack_from("<H",e,26)[0]
            sz=struct.unpack_from("<I",e,28)[0]; return st,sz
    return None
cur=rootcl
for comp in sys.argv[1:-1]:
    r=find(cur,comp); cur=r[0]
r=find(cur,sys.argv[-1])
st,sz=r; out=b''
for cl in chain(st): out+=rd(coff(cl),cb)
sys.stdout.buffer.write(out[:sz])
