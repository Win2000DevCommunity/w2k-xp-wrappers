import struct,sys
d=open(sys.argv[1],'rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]; optsz=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]; secoff=pe+24+optsz
# resource dir = data dir[2]
rsrc_rva,rsrc_sz=struct.unpack_from('<II',d,pe+24+16+2*8)
secs=[]
for i in range(nsec):
    o=secoff+i*40
    nm=d[o:o+8].rstrip(b'\0').decode('latin1')
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((va,vsz,rptr,rsz))
def r2o(rva):
    for va,vsz,rptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz): return rptr+(rva-va)
    return None
ro=r2o(rsrc_rva)
def walk(off, level, path):
    nname=struct.unpack_from('<H',d,off+12)[0]; nid=struct.unpack_from('<H',d,off+14)[0]
    ent=off+16
    for k in range(nname+nid):
        nameoff,dataoff=struct.unpack_from('<II',d,ent); ent+=8
        if nameoff & 0x80000000:
            no=ro+(nameoff&0x7fffffff); ln=struct.unpack_from('<H',d,no)[0]
            name=d[no+2:no+2+ln*2].decode('utf-16le','replace')
        else:
            name=str(nameoff)
        if dataoff & 0x80000000:
            walk(ro+(dataoff&0x7fffffff), level+1, path+[name])
        else:
            de=ro+dataoff
            da_rva,da_sz=struct.unpack_from('<II',d,de)
            do=r2o(da_rva)
            txt=d[do:do+da_sz]
            # print only textual (RGS) resources
            try: s=txt.decode('latin1')
            except: s=''
            if 'HKCR' in s or 'ForceRemove' in s or 'CLSID' in s or 'NoRemove' in s:
                print(f"--- resource {'/'.join(path+[name])} ({da_sz} bytes) ---")
                print(s[:1600])
walk(ro,0,[])
