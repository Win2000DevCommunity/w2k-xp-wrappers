import struct,sys
d=open('WpdMtpDr.dll','rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]; optsz=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]; secoff=pe+24+optsz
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
    g=d[o:o+16]
    d1=struct.unpack_from('<I',g,0)[0]; d2=struct.unpack_from('<H',g,4)[0]; d3=struct.unpack_from('<H',g,6)[0]
    print(f"0x{va:08x}: {{{d1:08X}-{d2:04X}-{d3:04X}-{g[8]:02X}{g[9]:02X}-{g[10]:02X}{g[11]:02X}{g[12]:02X}{g[13]:02X}{g[14]:02X}{g[15]:02X}}}")
