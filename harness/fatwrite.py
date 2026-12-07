#!/usr/bin/env python3
"""FAT32 file replacer that can GROW a file (allocate free clusters).
Replaces \\path\\to\\FILE on the W2K system partition with src bytes.
Reads the whole FAT into memory for speed; writes it back to all copies."""
import sys, struct, math, os

IMG = "/home/claude/vm/w2k.img"; PART_OFF = int(_os.environ.get("PART_OFF","32256"))

def main(path_parts, src, commit):
    f = open(IMG, "r+b")
    def rd(off,n): f.seek(PART_OFF+off); return f.read(n)
    def wr(off,d): f.seek(PART_OFF+off); f.write(d)
    bpb=rd(0,512)
    bps=struct.unpack_from("<H",bpb,11)[0]; spc=bpb[13]
    rsvd=struct.unpack_from("<H",bpb,14)[0]; nfat=bpb[16]
    fatsz=struct.unpack_from("<I",bpb,36)[0]; rootcl=struct.unpack_from("<I",bpb,44)[0]
    cb=bps*spc; fat_off=rsvd*bps; data_off=(rsvd+nfat*fatsz)*bps
    nent=fatsz*bps//4
    fatb=bytearray(rd(fat_off, fatsz*bps))         # whole FAT in memory
    def fget(cl): return struct.unpack_from("<I",fatb,cl*4)[0] & 0x0FFFFFFF
    def fset(cl,v):
        cur=struct.unpack_from("<I",fatb,cl*4)[0]
        struct.pack_into("<I",fatb,cl*4,(cur&0xF0000000)|(v&0x0FFFFFFF))
    def coff(cl): return data_off+(cl-2)*cb
    def chain(st):
        cl=st; out=[]
        while 2<=cl<0x0FFFFFF8: out.append(cl); cl=fget(cl)
        return out
    def readdir(st):
        ents=[]
        for cl in chain(st):
            d=rd(coff(cl),cb)
            for i in range(0,len(d),32): ents.append((cl,i,d[i:i+32]))
        return ents
    def find(ents,name):
        for (cl,i,e) in ents:
            if e[0] in (0,0xE5) or e[11]==0x0F: continue
            nm=e[0:8].rstrip(b' '); ext=e[8:11].rstrip(b' ')
            full=nm+(b'.'+ext if ext else b'')
            if full.upper()==name.encode().upper(): return (cl,i,e)
        return None
    cur=rootcl; ent=None
    for comp in path_parts:
        ent=find(readdir(cur),comp)
        if not ent: print("NOT FOUND:",comp); return False
        cl,i,e=ent
        cur=(struct.unpack_from("<H",e,20)[0]<<16)|struct.unpack_from("<H",e,26)[0]
    cl_dir,i_dir,e=ent
    fstart=(struct.unpack_from("<H",e,20)[0]<<16)|struct.unpack_from("<H",e,26)[0]
    fsize=struct.unpack_from("<I",e,28)[0]; fchain=chain(fstart)
    new=open(src,"rb").read(); need=max(1,math.ceil(len(new)/cb))
    print(f"{'/'.join(path_parts)}: start={fstart} size={fsize} clus={len(fchain)} newsize={len(new)} need={need}")
    if not commit: print("(dry run)"); return True
    target=list(fchain[:need])
    if need>len(fchain):
        want=need-len(fchain); free=[]
        for c in range(2,nent):
            if fget(c)==0:
                free.append(c)
                if len(free)>=want: break
        if len(free)<want: print("NOT ENOUGH FREE"); return False
        target=list(fchain)+free
        print(f"  allocated {len(free)} new clusters")
    pos=0
    for cl in target:
        b=new[pos:pos+cb]; b=b+b'\x00'*(cb-len(b)); wr(coff(cl),b); pos+=cb
    for k in range(len(target)-1): fset(target[k],target[k+1])
    fset(target[-1],0x0FFFFFFF)
    for cl in fchain[need:]:
        if cl not in target: fset(cl,0)
    # write FAT back to all copies
    for fi in range(nfat): wr(fat_off+fi*fatsz*bps, bytes(fatb))
    ns=target[0]
    wr(coff(cl_dir)+i_dir+20, struct.pack("<H",(ns>>16)&0xFFFF))
    wr(coff(cl_dir)+i_dir+26, struct.pack("<H",ns&0xFFFF))
    wr(coff(cl_dir)+i_dir+28, struct.pack("<I",len(new)))
    f.flush(); os.fsync(f.fileno())
    print(f"  COMMITTED {len(new)} bytes into {len(target)} clusters start={ns}")
    return True

if __name__=="__main__":
    # usage: fatwrite.py SRC commit  PATH...
    src=sys.argv[1]; commit=(sys.argv[2]=="commit")
    parts=sys.argv[3:]
    main(parts, src, commit)
