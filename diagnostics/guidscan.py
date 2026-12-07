import struct,sys
d=open(sys.argv[1],'rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]
optsz=struct.unpack_from('<H',d,pe+20)[0]
secoff=pe+24+optsz
secs=[]
for i in range(nsec):
    o=secoff+i*40
    nm=d[o:o+8].rstrip(b'\0').decode('latin1')
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((nm,va,vsz,rptr,rsz))
# scan .rdata/.data for 16-byte aligned GUID-like constants:
# heuristic: Data1(u32) nonzero, Data2/Data3 u16, Data4[8]; and the 'C000..46' COM tail OR plausible.
def guidstr(b):
    d1,d2,d3=struct.unpack_from('<IHH',b,0)
    d4=b[8:16]
    return "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X"%(d1,d2,d3,d4[0],d4[1],d4[2],d4[3],d4[4],d4[5],d4[6],d4[7])
seen=set()
for nm,va,vsz,rptr,rsz in secs:
    if nm not in ('.rdata','.data','.text'): continue
    body=d[rptr:rptr+rsz]
    for off in range(0,len(body)-16,4):
        g=body[off:off+16]
        d1=struct.unpack_from('<I',g,0)[0]
        # skip all-zero / trivial
        if d1==0: continue
        # plausible version field (bits): Data3 high nibble 1-5 typical for these IIDs
        d3=struct.unpack_from('<H',g,6)[0]
        ver=(d3>>12)&0xf
        if ver not in (1,2,3,4,5): continue
        s=guidstr(g)
        if s in seen: continue
        seen.add(s)
        print(f"{nm}+0x{off:06x} va=0x{va+off:08x}  {s}")
