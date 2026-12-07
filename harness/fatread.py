#!/usr/bin/env python3
"""Read a file out of the W2K FAT32 system partition in w2k.img (8.3 path parts).
usage: fatread.py OUTDIR  PART...   e.g.  fatread.py /tmp/w2kdll WINNT system32 KERNEL32.DLL"""
import sys, struct, os
import os as _os
IMG=_os.environ.get("W2KIMG","/home/claude/vm/w2k.img"); PART_OFF=int(_os.environ.get("PART_OFF","32256"))
def read_file(path_parts):
    f=open(IMG,"rb")
    def rd(off,n): f.seek(PART_OFF+off); return f.read(n)
    bpb=rd(0,512)
    bps=struct.unpack_from("<H",bpb,11)[0]; spc=bpb[13]
    rsvd=struct.unpack_from("<H",bpb,14)[0]; nfat=bpb[16]
    fatsz=struct.unpack_from("<I",bpb,36)[0]; rootcl=struct.unpack_from("<I",bpb,44)[0]
    cb=bps*spc; fat_off=rsvd*bps; data_off=(rsvd+nfat*fatsz)*bps
    fatb=rd(fat_off, fatsz*bps)
    def fget(cl): return struct.unpack_from("<I",fatb,cl*4)[0] & 0x0FFFFFFF
    def coff(cl): return data_off+(cl-2)*cb
    def chain(st):
        cl=st; out=[]
        while 2<=cl<0x0FFFFFF8: out.append(cl); cl=fget(cl)
        return out
    def readdir(st):
        ents=[]
        for cl in chain(st):
            d=rd(coff(cl),cb)
            for i in range(0,len(d),32): ents.append(d[i:i+32])
        return ents
    def find(ents,name):
        for e in ents:
            if e[0] in (0,0xE5) or e[11]==0x0F: continue
            nm=e[0:8].rstrip(b' '); ext=e[8:11].rstrip(b' ')
            full=nm+(b'.'+ext if ext else b'')
            if full.upper()==name.encode().upper(): return e
        return None
    cur=rootcl; e=None
    for comp in path_parts:
        e=find(readdir(cur),comp)
        if not e: raise FileNotFoundError(comp)
        cur=(struct.unpack_from("<H",e,20)[0]<<16)|struct.unpack_from("<H",e,26)[0]
    fstart=(struct.unpack_from("<H",e,20)[0]<<16)|struct.unpack_from("<H",e,26)[0]
    fsize=struct.unpack_from("<I",e,28)[0]
    data=b''
    for cl in chain(fstart): data+=rd(coff(cl),cb)
    return data[:fsize]

if __name__=="__main__":
    outdir=sys.argv[1]; parts=sys.argv[2:]
    os.makedirs(outdir,exist_ok=True)
    data=read_file(parts)
    out=os.path.join(outdir, parts[-1])
    open(out,"wb").write(data)
    print("%s  (%d bytes)"%(out,len(data)))
