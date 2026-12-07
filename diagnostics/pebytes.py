import sys, struct
sys.path.insert(0,'/tmp/claude-0')
from peexp import parse, rva2off
path=sys.argv[1]; names=sys.argv[2:]
d=open(path,'rb').read()
e=struct.unpack_from('<I',d,0x3c)[0]; coff=e+4; nsec=struct.unpack_from('<H',d,coff+2)[0]
opt=coff+20; soff=opt+struct.unpack_from('<H',d,coff+16)[0]
secs=[]
for i in range(nsec):
    so=soff+i*40; vs,va,rs,ptr=struct.unpack_from('<IIII',d,so+8); secs.append((va,vs,ptr,rs))
ib,syms=parse(path)
for nm in names:
    if nm not in syms: print(nm,'(not exported)'); continue
    rva=syms[nm]; off=rva2off(secs,rva)
    print('%-28s rva=0x%06x off=0x%x bytes:'%(nm,rva,off))
    print('  '+ ' '.join('%02x'%x for x in d[off:off+48]))
