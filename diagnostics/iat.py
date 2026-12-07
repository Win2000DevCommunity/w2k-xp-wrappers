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
tgt=sys.argv[2]
while True:
    oft,_,_,nm_rva,fthunk=struct.unpack_from('<IIIII',d,o)
    if nm_rva==0: break
    no=r2o(nm_rva); dll=d[no:d.index(b'\0',no)].decode('latin1'); o+=20
    oftt=r2o(oft if oft else fthunk); iat=fthunk; idx=0
    while True:
        v=struct.unpack_from('<I',d,oftt+idx*4)[0]
        if v==0: break
        if not (v&0x80000000):
            fo=r2o(v); fn=d[fo+2:d.index(b'\0',fo+2)].decode('latin1')
            if fn==tgt:
                print(f"{dll}!{fn}: IAT slot RVA=0x{iat+idx*4:x}  (VA=base+0x{iat+idx*4:x})")
                # also show the bound value currently in the file's IAT (if pre-bound)
                io=r2o(iat+idx*4); bv=struct.unpack_from('<I',d,io)[0]
                print(f"   file IAT value=0x{bv:08x}  (name-thunk RVA=0x{v:x} if unbound)")
        idx+=1
    o+=0
