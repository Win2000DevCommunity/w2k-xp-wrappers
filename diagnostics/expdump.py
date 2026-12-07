import struct,sys
d=open(sys.argv[1],'rb').read()
pe=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]
opt=pe+24; magic=struct.unpack_from('<H',d,opt)[0]
so=opt+(240 if magic==0x20b else 224)
secs=[]
for i in range(nsec):
    b=so+i*40
    va,vs,rs,ptr=struct.unpack_from('<IIII',d,b+12)  # VirtualSize@8,VA@12,RawSize@16,RawPtr@20
    # fields: name[8], VirtualSize@+8, VirtualAddress@+12, SizeOfRawData@+16, PointerToRawData@+20
    vsize=struct.unpack_from('<I',d,b+8)[0]
    vaddr=struct.unpack_from('<I',d,b+12)[0]
    rsize=struct.unpack_from('<I',d,b+16)[0]
    rptr =struct.unpack_from('<I',d,b+20)[0]
    secs.append((vaddr,vsize,rptr,rsize))
def r2o(rva):
    for vaddr,vsize,rptr,rsize in secs:
        if vaddr<=rva<vaddr+max(vsize,rsize): return rptr+(rva-vaddr)
    return None
dd=opt+96
exprva,expsz=struct.unpack_from('<II',d,dd)
if not exprva: print("NO EXPORTS"); sys.exit()
o=r2o(exprva)
nfun,nname=struct.unpack_from('<II',d,o+20)
anames=struct.unpack_from('<I',d,o+32)[0]
on=r2o(anames); names=[]
for i in range(nname):
    nrva=struct.unpack_from('<I',d,on+i*4)[0]
    p=r2o(nrva); s=b''
    while d[p]!=0: s+=d[p:p+1]; p+=1
    names.append(s.decode('latin1'))
nameset={n.lower() for n in names}
print("total exports:",len(names))
for t in sys.argv[2:]:
    print("  %-42s %s"%(t,"PRESENT" if t.lower() in nameset else ">>> MISSING <<<"))
