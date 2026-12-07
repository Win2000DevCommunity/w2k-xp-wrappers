import struct,sys
def le(gs):
    # "AD368EBE-4139-43e3-A875-69B266A9139C" -> 16 LE bytes
    h=gs.replace('-','')
    b=bytes.fromhex(h)
    d1=b[0:4][::-1]; d2=b[4:6][::-1]; d3=b[6:8][::-1]; d4=b[8:16]
    return d1+d2+d3+d4
known={
 'IWDFObject':'64275C66-2E71-4060-B5F4-3A76DF96ED3C',
 'IWDFDriver':'AD368EBE-4139-43E3-A875-69B266A9139C',
 'IWDFDeviceInitialize':'74CC381C-0871-43C1-878B-3F7C9D16933D',
 'IWDFDevice':'D657FE45-460A-49C3-8219-766AE8032A80',
 'IWDFIoQueue':'AE1162B9-8B11-4714-993D-93DC48CC9E8A',
 'IWDFIoRequest':'896DF312-22B4-4A9D-95DD-A364AAF59769',
 'IWDFFile':'CC8FE04B-FE8B-4245-AFD6-C31BC830C791',
}
d=open(sys.argv[1],'rb').read()
# map file offset -> rva via sections
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]; optsz=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]; secoff=pe+24+optsz
secs=[]
for i in range(nsec):
    o=secoff+i*40
    nm=d[o:o+8].rstrip(b'\0').decode('latin1')
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((nm,va,vsz,rptr,rsz))
def off2va(off):
    for nm,va,vsz,rptr,rsz in secs:
        if rptr<=off<rptr+rsz: return va+(off-rptr), nm
    return None,None
hits={}
for name,g in known.items():
    pat=le(g)
    i=d.find(pat)
    if i>=0:
        va,sec=off2va(i)
        hits[name]=(i,va,sec)
        print(f"{name:24s} fileoff=0x{i:06x} va=0x{va:08x} ({sec})")
    else:
        print(f"{name:24s} NOT FOUND")
# find min/max file offset to bound the table
offs=[v[0] for v in hits.values()]
if offs:
    lo=min(offs)-0x40; hi=max(offs)+0x50
    print(f"\n=== 16-byte GUID dump of .rdata window fileoff 0x{lo:06x}..0x{hi:06x} ===")
    def guidstr(b):
        d1,d2,d3=struct.unpack_from('<IHH',b,0); d4=b[8:16]
        return "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X"%(d1,d2,d3,*d4)
    o=lo & ~0xf
    while o<hi:
        g=d[o:o+16]
        va,sec=off2va(o)
        nм=''
        print(f"off=0x{o:06x} va=0x{va:08x}  {guidstr(g)}")
        o+=16
