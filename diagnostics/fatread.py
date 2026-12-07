#!/usr/bin/env python3
# Read-only FAT32 tool for w2k.img system partition. usage:
#   fatread.py ls PATH            (PATH uses / ; empty = root)
#   fatread.py cat PATH > out
import sys,struct
IMG="/home/claude/vm/w2k.img"; PART_OFF=32256
f=open(IMG,'rb')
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
    while 2<=cl<0x0FFFFFF8 and len(out)<400000: out.append(cl); cl=fget(cl)
    return out
def readdir(st):
    out=[]; lfn=''
    for cl in chain(st):
        d=rd(coff(cl),cb)
        for i in range(0,len(d),32):
            e=d[i:i+32]
            if e[0]==0: return out
            if e[0]==0xE5: lfn=''; continue
            if e[11]==0x0F:
                seq=e[0]&0x1f; part=(e[1:11]+e[14:26]+e[28:32]).decode('utf-16le','replace')
                lfn=part.split('\x00')[0]+lfn if False else part.split('\x00')[0]+('' )  # keep simple
                continue
            short=e[0:8].decode('latin1').rstrip()+('.'+e[8:11].decode('latin1').rstrip() if e[8:11].strip() else '')
            out.append((short,e[11],struct.unpack_from('<H',e,26)[0]|(struct.unpack_from('<H',e,20)[0]<<16),struct.unpack_from('<I',e,28)[0]))
            lfn=''
    return out
def resolve(path):
    cl=rootcl
    parts=[p for p in path.replace('\\','/').split('/') if p]
    for p in parts:
        found=None
        for (n,a,s,z) in readdir(cl):
            if n.upper()==p.upper() or n.upper().startswith(p.upper()[:8]):
                found=(n,a,s,z); break
        if not found: return None
        cl=found[2]; last=found
    return (cl,last if parts else (None,0x10,rootcl,0))
act=sys.argv[1]; path=sys.argv[2] if len(sys.argv)>2 else ''
if act=='ls':
    r=resolve(path) if path else (rootcl,None)
    cl=r[0] if path else rootcl
    for (n,a,s,z) in readdir(cl):
        print("%-14s %s cl=%d"%(n,'<DIR>' if a&0x10 else z,s))
elif act=='cat':
    r=resolve(path)
    if not r: sys.exit("not found")
    cl,(n,a,s,z)=r
    b=b''
    for c in chain(s): b+=rd(coff(c),cb)
    sys.stdout.buffer.write(b[:z])
