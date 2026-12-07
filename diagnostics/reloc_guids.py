import struct,sys
d=open(sys.argv[1],'rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]; optsz=struct.unpack_from('<H',d,pe+20)[0]
secoff=pe+24+optsz
secs=[]
for i in range(nsec):
    o=secoff+i*40
    nm=d[o:o+8].rstrip(b'\0').decode('latin1')
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((nm,va,vsz,rptr,rsz))
def rva2off(rva):
    for nm,va,vsz,rptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz): return rptr+(rva-va)
    return None
def rd(rva,n):
    o=rva2off(rva)
    return d[o:o+n] if o is not None else None
reloc_rva,reloc_sz=struct.unpack_from('<II',d,pe+24+96+5*8)
ro=rva2off(reloc_rva)
def guidstr(b):
    d1,d2,d3=struct.unpack_from('<IHH',b,0); d4=b[8:16]
    return "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X"%(d1,d2,d3,*d4)
# collect reloc operand sites and their stored target VA
refs=[]  # (operand_code_rva, target_rva, guidbytes)
end=ro+reloc_sz; p=ro
while p<end-8:
    pagerva,blksz=struct.unpack_from('<II',d,p)
    if blksz<8 or blksz>0x10000: break
    nent=(blksz-8)//2
    for i in range(nent):
        e=struct.unpack_from('<H',d,p+8+i*2)[0]
        typ=e>>12; off=e&0xfff
        if typ!=3: continue
        opsite=pagerva+off
        oo=rva2off(opsite)
        if oo is None: continue
        val=struct.unpack_from('<I',d,oo)[0]
        trva=val-base
        g=rd(trva,16)
        if g is None or len(g)<16: continue
        refs.append((opsite,trva,g))
    p+=blksz
# filter targets that are "GUID-like": appear as isolated constants. We'll just keep all, dedup by target.
known={
 '64275C66-2E71-4060-B5F4-3A76DF96ED3C':'IWDFObject',
 'AD368EBE-4139-43E3-A875-69B266A9139C':'IWDFDriver',
 '74CC381C-0871-43C1-878B-3F7C9D16933D':'IWDFDeviceInitialize',
 'D657FE45-460A-49C3-8219-766AE8032A80':'IWDFDevice',
 'AE1162B9-8B11-4714-993D-93DC48CC9E8A':'IWDFIoQueue',
 '896DF312-22B4-4A9D-95DD-A364AAF59769':'IWDFIoRequest',
 'CC8FE04B-FE8B-4245-AFD6-C31BC830C791':'IWDFFile',
 '00000000-0000-0000-C000-000000000046':'IUnknown',
 '00000001-0000-0000-C000-000000000046':'IClassFactory',
}
# Find the operand site(s) referencing IID_IClassFactory, then list all GUID refs whose operand site is nearby
cf=[r for r in refs if guidstr(r[2])=='00000001-0000-0000-C000-000000000046']
print("IClassFactory referenced at code RVAs:", [hex(r[0]) for r in cf])
for site,trva,g in cf:
    lo,hi=site-0x120, site+0x120
    print(f"\n--- GUID operands near code RVA 0x{site:x} (func window) ---")
    near=sorted({(r[0],r[1],guidstr(r[2])) for r in refs if lo<=r[0]<=hi}, key=lambda x:x[0])
    for s2,t2,gs in near:
        nm=known.get(gs,'?')
        print(f"  codeRVA=0x{s2:06x} -> GUID@0x{t2:06x} {gs}  [{nm}]")
