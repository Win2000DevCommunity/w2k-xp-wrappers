import struct,sys
d=open(sys.argv[1],'rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]; optsz=struct.unpack_from('<H',d,pe+20)[0]
rsrc_rva,rsrc_sz=struct.unpack_from('<II',d,pe+24+96+2*8)
secoff=pe+24+optsz; secs=[]
for i in range(nsec):
    o=secoff+i*40
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((va,vsz,rptr,rsz))
def r2o(rva):
    for va,vsz,rptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz): return rptr+(rva-va)
    return None
ro=r2o(rsrc_rva)
def walk(off, path):
    nname=struct.unpack_from('<H',d,off+12)[0]; nid=struct.unpack_from('<H',d,off+14)[0]
    ent=off+16
    for k in range(nname+nid):
        nameoff,dataoff=struct.unpack_from('<II',d,ent); ent+=8
        if nameoff & 0x80000000:
            no=ro+(nameoff&0x7fffffff); ln=struct.unpack_from('<H',d,no)[0]
            name=d[no+2:no+2+ln*2].decode('utf-16le','replace')
        else: name=str(nameoff)
        if dataoff & 0x80000000: walk(ro+(dataoff&0x7fffffff), path+[name])
        else:
            de=ro+dataoff; da_rva,da_sz=struct.unpack_from('<II',d,de)
            do=r2o(da_rva); txt=d[do:do+da_sz]
            s=txt.decode('latin1','replace')
            print(f"=== RSRC {'/'.join(path+[name])} sz={da_sz} ===")
            if '{' in s or 'CLSID' in s or 'HKCR' in s: print(s[:2000])
walk(ro,[])
