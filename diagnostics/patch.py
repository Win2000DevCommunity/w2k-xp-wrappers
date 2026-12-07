import struct,sys
path=sys.argv[1]
f=bytearray(open(path,'rb').read())
e=struct.unpack_from('<I',f,0x3c)[0]; optsz=struct.unpack_from('<H',f,e+20)[0]; opt=e+24
nsec=struct.unpack_from('<H',f,e+6)[0]; sect=opt+optsz; secs=[]
for i in range(nsec):
    o=sect+i*40; va,=struct.unpack_from('<I',f,o+12); vsz,=struct.unpack_from('<I',f,o+8); ptr,=struct.unpack_from('<I',f,o+20); rsz,=struct.unpack_from('<I',f,o+16); secs.append((va,vsz,ptr,rsz))
def off(r):
    for va,vsz,ptr,rsz in secs:
        if va<=r<va+max(vsz,rsz): return ptr+(r-va)
# patches: list of (rva, expected_bytes_hex, new_bytes_hex)
patches=eval(sys.argv[2])
for rva,exp,new in patches:
    o=off(rva); cur=bytes(f[o:o+len(bytes.fromhex(exp))])
    if cur!=bytes.fromhex(exp):
        print("MISMATCH at 0x%x: have %s expected %s"%(rva,cur.hex(),exp)); sys.exit(1)
    nb=bytes.fromhex(new); f[o:o+len(nb)]=nb
    print("patched 0x%x: %s -> %s"%(rva,exp,new))
open(path,'wb').write(f)
print("wrote",path)
