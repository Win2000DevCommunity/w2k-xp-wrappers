#!/usr/bin/env python3
"""Create a NEW 8.3-named file in the W2K FAT32 system partition (or overwrite if
it already exists). usage: fatmk.py SRC  PART...   (last PART = 8.3 filename)
   e.g.  fatmk.py build/wudfw2k.dll  WINNT system32 WUDFW2K.DLL"""
import sys, struct, math, os
IMG="/home/claude/vm/w2k.img"; PART_OFF=32256
def main(src, parts):
    f=open(IMG,"r+b")
    def rd(off,n): f.seek(PART_OFF+off); return f.read(n)
    def wr(off,d): f.seek(PART_OFF+off); f.write(d)
    bpb=rd(0,512)
    bps=struct.unpack_from("<H",bpb,11)[0]; spc=bpb[13]
    rsvd=struct.unpack_from("<H",bpb,14)[0]; nfat=bpb[16]
    fatsz=struct.unpack_from("<I",bpb,36)[0]; rootcl=struct.unpack_from("<I",bpb,44)[0]
    cb=bps*spc; fat_off=rsvd*bps; data_off=(rsvd+nfat*fatsz)*bps
    nent=fatsz*bps//4
    fatb=bytearray(rd(fat_off, fatsz*bps))
    def fget(cl): return struct.unpack_from("<I",fatb,cl*4)[0] & 0x0FFFFFFF
    def fset(cl,v):
        cur=struct.unpack_from("<I",fatb,cl*4)[0]
        struct.pack_into("<I",fatb,cl*4,(cur&0xF0000000)|(v&0x0FFFFFFF))
    def coff(cl): return data_off+(cl-2)*cb
    def chain(st):
        cl=st; out=[]
        while 2<=cl<0x0FFFFFF8: out.append(cl); cl=fget(cl)
        return out
    def alloc(n):
        out=[]
        for c in range(2,nent):
            if fget(c)==0:
                out.append(c)
                if len(out)>=n: break
        if len(out)<n: raise RuntimeError("no free clusters")
        return out
    # navigate to parent dir
    path=parts[:-1]; fname=parts[-1].upper()
    cur=rootcl
    for comp in path:
        ents=[]
        for cl in chain(cur):
            d=rd(coff(cl),cb)
            for i in range(0,len(d),32): ents.append(d[i:i+32])
        found=None
        for e in ents:
            if e[0] in (0,0xE5) or e[11]==0x0F: continue
            nm=e[0:8].rstrip(b' '); ext=e[8:11].rstrip(b' ')
            full=nm+(b'.'+ext if ext else b'')
            if full.upper()==comp.encode().upper(): found=e; break
        if not found: raise FileNotFoundError(comp)
        cur=(struct.unpack_from("<H",found,20)[0]<<16)|struct.unpack_from("<H",found,26)[0]
    dir_clusters=chain(cur)
    # 8.3 split
    if '.' in fname: base,ext=fname.rsplit('.',1)
    else: base,ext=fname,''
    assert len(base)<=8 and len(ext)<=3, "name not 8.3: %s"%fname
    nm83=base.ljust(8).encode()+ext.ljust(3).encode()
    # find existing entry (overwrite) or a free slot
    slot=None; existing=None
    for cl in dir_clusters:
        d=rd(coff(cl),cb)
        for i in range(0,len(d),32):
            e=d[i:i+32]
            if e[11]==0x0F: continue
            if e[0] in (0,0xE5):
                if slot is None: slot=(cl,i)
                continue
            if e[0:11]==nm83: existing=(cl,i,e); break
        if existing: break
    data=open(src,"rb").read(); need=max(1,math.ceil(len(data)/cb))
    if existing:
        cl_d,i_d,e=existing
        old=(struct.unpack_from("<H",e,20)[0]<<16)|struct.unpack_from("<H",e,26)[0]
        for c in chain(old): fset(c,0)
    else:
        if slot is None:
            # extend directory by one cluster
            nc=alloc(1)[0]; last=dir_clusters[-1]; fset(last,nc); fset(nc,0x0FFFFFFF)
            wr(coff(nc), b'\x00'*cb); slot=(nc,0); dir_clusters.append(nc)
        cl_d,i_d=slot
    target=alloc(need)
    pos=0
    for c in target:
        b=data[pos:pos+cb]; b=b+b'\x00'*(cb-len(b)); wr(coff(c),b); pos+=cb
    for k in range(len(target)-1): fset(target[k],target[k+1])
    fset(target[-1],0x0FFFFFFF)
    ns=target[0]
    ent=bytearray(32)
    ent[0:11]=nm83; ent[11]=0x20  # archive
    struct.pack_into("<H",ent,20,(ns>>16)&0xFFFF)
    struct.pack_into("<H",ent,26,ns&0xFFFF)
    struct.pack_into("<I",ent,28,len(data))
    # date/time: 2020-01-01 (arbitrary valid)
    struct.pack_into("<H",ent,22,0); struct.pack_into("<H",ent,24,((2020-1980)<<9)|(1<<5)|1)
    wr(coff(cl_d)+i_d, bytes(ent))
    for fi in range(nfat): wr(fat_off+fi*fatsz*bps, bytes(fatb))
    f.flush(); os.fsync(f.fileno())
    print("%s  '%s' -> %s  (%d bytes, %d clusters, start=%d)%s"%(
        "OVERWROTE" if existing else "CREATED", fname, '/'.join(parts), len(data), need, ns,
        " [dir extended]" if slot and not existing else ""))
if __name__=="__main__":
    main(sys.argv[1], sys.argv[2:])
