#!/usr/bin/env python3
# Patch W2K msvcrt.dll to add a forwarder export: _snscanf -> WUDFW2K._snscanf
# Appends a new section carrying a rebuilt export directory (old exports + the one new forwarder).
import struct, bisect, sys

SRC="/tmp/claude-0/msvcrt.dll"; OUT="/tmp/claude-0/msvcrt.patched.dll"
FWD=b"WUDFW2K._snscanf\0"; NEWNAME=b"_snscanf\0"
d=bytearray(open(SRC,"rb").read())
pe=struct.unpack_from("<I",d,0x3c)[0]; opt=pe+24
nsec=struct.unpack_from("<H",d,pe+6)[0]; soh=struct.unpack_from("<H",d,pe+20)[0]
FA=struct.unpack_from("<I",d,opt+36)[0]; SA=struct.unpack_from("<I",d,opt+32)[0]
ddir=opt+96; erva,esz=struct.unpack_from("<II",d,ddir+0)
secs=[]
for i in range(nsec):
    b=opt+soh+i*40; vsz,va,rsz,ptr=struct.unpack_from("<IIII",d,b+8)
    secs.append((va,vsz,ptr,rsz))
def r2o(rva):
    for va,vsz,ptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz): return ptr+(rva-va)
eo=r2o(erva)
echar,ets,emaj,emin,ename,base,nfun,nnam,eat,enpt,eord=struct.unpack_from("<IIHHIIIIIII",d,eo)
# read old arrays
old_eat=[struct.unpack_from("<I",d,r2o(eat)+i*4)[0] for i in range(nfun)]
old_npt=[struct.unpack_from("<I",d,r2o(enpt)+i*4)[0] for i in range(nnam)]
old_ord=[struct.unpack_from("<H",d,r2o(eord)+i*2)[0] for i in range(nnam)]
names=[]
for nr in old_npt:
    o=r2o(nr); e=d.index(b'\0',o); names.append(d[o:e])
# triples (name, name_rva, unbiased_ordinal)
triples=list(zip(names, old_npt, old_ord))

def align(x,a): return (x+a-1)&~(a-1)

# new section geometry
last_va,last_vsz,last_ptr,last_rsz=secs[-1]
new_va=align(last_va+last_vsz, SA)
new_ptr=align(len(d), FA)

# Lay out blob at RVA new_va:  [expdir 40][EAT (nfun+1)*4][ENPT (nnam+1)*4][ORD (nnam+1)*2][NEWNAME][FWD]
nfun2=nfun+1; nnam2=nnam+1
off_dir=0
off_eat=off_dir+40
off_npt=off_eat+nfun2*4
off_ord=off_npt+nnam2*4
off_newname=off_ord+nnam2*2
off_fwd=off_newname+len(NEWNAME)
blobsize=off_fwd+len(FWD)

rva_dir=new_va+off_dir; rva_eat=new_va+off_eat; rva_npt=new_va+off_npt
rva_ord=new_va+off_ord; rva_newname=new_va+off_newname; rva_fwd=new_va+off_fwd

# new EAT: copy old, append forwarder RVA at index nfun (unbiased)
new_eat=list(old_eat)+[rva_fwd]
new_func_index=nfun  # unbiased index of _snscanf in EAT

# insert _snscanf into the sorted name/ord arrays
newtrip=(NEWNAME[:-1], rva_newname, new_func_index)
ins=bisect.bisect_left([t[0] for t in triples], newtrip[0])
triples.insert(ins, newtrip)
assert [t[0] for t in triples]==sorted(t[0] for t in triples), "sort broken"
new_npt=[t[1] for t in triples]; new_ord=[t[2] for t in triples]

# build blob
blob=bytearray(blobsize)
# export dir struct (copy old, update counts + array RVAs; keep Name/Base/etc)
struct.pack_into("<IIHHIIIIIII",blob,off_dir, echar,ets,emaj,emin,ename,base,nfun2,nnam2,rva_eat,rva_npt,rva_ord)
for i,v in enumerate(new_eat): struct.pack_into("<I",blob,off_eat+i*4,v)
for i,v in enumerate(new_npt): struct.pack_into("<I",blob,off_npt+i*4,v)
for i,v in enumerate(new_ord): struct.pack_into("<H",blob,off_ord+i*2,v)
blob[off_newname:off_newname+len(NEWNAME)]=NEWNAME
blob[off_fwd:off_fwd+len(FWD)]=FWD

# add section header
shoff=opt+soh+nsec*40
assert shoff+40 <= min(p for _,_,p,r in secs if r>0), "no room for section header"
struct.pack_into("<8sIIII",d,shoff, b".w2kfix\0", blobsize, new_va, align(blobsize,FA), new_ptr)
struct.pack_into("<IIHHI",d,shoff+24, 0,0,0,0, 0x40000040)  # relocs/lines=0, Characteristics=INITDATA|READ
struct.pack_into("<H",d,pe+6, nsec+1)                        # NumberOfSections
struct.pack_into("<I",d,opt+56, align(new_va+blobsize,SA))   # SizeOfImage
struct.pack_into("<II",d,ddir+0, rva_dir, blobsize)          # DataDirectory[0] = new export dir (+size covers FWD)

# write file: pad to new_ptr, append blob, pad raw size
if len(d)<new_ptr: d += b'\0'*(new_ptr-len(d))
d[new_ptr:new_ptr]=b''   # noop
out=bytearray(d[:new_ptr])+blob
out += b'\0'*(align(len(out),FA)-len(out))
open(OUT,"wb").write(out)
print("patched -> %s  (+section .w2kfix @RVA 0x%x, %d bytes; SizeOfImage 0x%x)"%(OUT,new_va,blobsize,align(new_va+blobsize,SA)))
print("export dir now at RVA 0x%x, forwarder '_snscanf' -> %s"%(rva_dir, FWD[:-1].decode()))
