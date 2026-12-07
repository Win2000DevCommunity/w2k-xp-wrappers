import struct,sys
d=open(sys.argv[1],'rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]; optsz=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]; secoff=pe+24+optsz
imp_rva,imp_sz=struct.unpack_from("<II",d,pe+24+96+1*8)  # data dir[1]=import
secs=[]
for i in range(nsec):
    o=secoff+i*40
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((va,vsz,rptr,rsz))
def r2o(rva):
    for va,vsz,rptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz): return rptr+(rva-va)
    return None
o=r2o(imp_rva)
while True:
    nm_rva=struct.unpack_from('<I',d,o+12)[0]
    if nm_rva==0: break
    no=r2o(nm_rva); e=d.index(b'\0',no); print("  "+d[no:e].decode('latin1'))
    o+=20
