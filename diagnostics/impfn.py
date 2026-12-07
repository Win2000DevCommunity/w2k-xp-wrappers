import struct,sys
d=open(sys.argv[1],'rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]; optsz=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]; secoff=pe+24+optsz
imp_rva,_=struct.unpack_from('<II',d,pe+24+96+1*8)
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
want=sys.argv[2].lower() if len(sys.argv)>2 else ""
while True:
    oft,_,_,nm_rva,fthunk=struct.unpack_from('<IIIII',d,o)
    if nm_rva==0: break
    no=r2o(nm_rva); e=d.index(b'\0',no); dll=d[no:e].decode('latin1')
    o+=20
    if want and want not in dll.lower(): continue
    print(f"[{dll}]")
    t=r2o(oft if oft else fthunk); 
    while True:
        v=struct.unpack_from('<I',d,t)[0]
        if v==0: break
        if not (v&0x80000000):
            fo=r2o(v); fn=d[fo+2:d.index(b'\0',fo+2)].decode('latin1')
            print("   "+fn)
        t+=4
