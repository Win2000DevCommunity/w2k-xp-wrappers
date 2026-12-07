import struct,sys
d=open(sys.argv[1],'rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]
optsz=struct.unpack_from('<H',d,pe+20)[0]
# export dir = data dir[0]
edir_rva,edir_sz=struct.unpack_from('<II',d,pe+24+96)
secoff=pe+24+optsz
secs=[]
for i in range(nsec):
    o=secoff+i*40
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((va,vsz,rptr,rsz))
def r(rva):
    for va,vsz,rptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz): return rptr+(rva-va)
    return None
eo=r(edir_rva)
naddr=struct.unpack_from('<I',d,eo+0x1c)[0]  # AddressOfFunctions
nname=struct.unpack_from('<I',d,eo+0x20)[0]  # AddressOfNames
nord =struct.unpack_from('<I',d,eo+0x24)[0]  # AddressOfNameOrdinals
nfun =struct.unpack_from('<I',d,eo+0x14)[0]
nnm  =struct.unpack_from('<I',d,eo+0x18)[0]
fo=r(naddr); no=r(nname); oo=r(nord)
pat=sys.argv[2].lower() if len(sys.argv)>2 else ""
out=[]
for i in range(nnm):
    nrva=struct.unpack_from('<I',d,no+i*4)[0]
    s=r(nrva); e=d.index(b'\0',s); nm=d[s:e].decode('latin1')
    ordn=struct.unpack_from('<H',d,oo+i*2)[0]
    frva=struct.unpack_from('<I',d,fo+ordn*4)[0]
    if pat in nm.lower():
        out.append((base+frva,nm))
for va,nm in sorted(out):
    print(f"0x{va:08x}  {nm}")
