import struct,sys
d=open('uwdf_deployed.exe','rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]
optsz=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]
secoff=pe+24+optsz
secs=[]
for i in range(nsec):
    o=secoff+i*40
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((va,vsz,rptr,rsz))
def off(va):
    rva=va-base
    for sva,vsz,rptr,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return rptr+(rva-sva)
    return None
for va in [int(x,16) for x in sys.argv[1:]]:
    o=off(va)
    print(f"0x{va:08x}: "+' '.join(f'{b:02x}' for b in d[o:o+16]))
