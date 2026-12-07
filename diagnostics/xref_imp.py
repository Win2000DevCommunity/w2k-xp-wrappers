import sys,struct
# find call sites to an imported function (by name) via its IAT slot (ff15 <iat>)
f=open(sys.argv[1],'rb').read(); target=sys.argv[2]
e=struct.unpack_from('<I',f,0x3c)[0]; optsz=struct.unpack_from('<H',f,e+20)[0]; opt=e+24
imgbase=struct.unpack_from('<I',f,opt+28)[0]
nsec=struct.unpack_from('<H',f,e+6)[0]; sect=opt+optsz; secs=[]
for i in range(nsec):
    o=sect+i*40; name=f[o:o+8].rstrip(b'\0').decode('latin1')
    va,=struct.unpack_from('<I',f,o+12); vsz,=struct.unpack_from('<I',f,o+8); ptr,=struct.unpack_from('<I',f,o+20); rsz,=struct.unpack_from('<I',f,o+16)
    secs.append((name,va,vsz,ptr,rsz))
def off(r):
    for n,va,vsz,ptr,rsz in secs:
        if va<=r<va+max(vsz,rsz): return ptr+(r-va)
# locate IAT slot for target name
impva,=struct.unpack_from('<I',f,opt+104); io=off(impva); iatslot=None
while True:
    oft,tm,fw,nameR,ft=struct.unpack_from('<IIIII',f,io)
    if nameR==0: break
    thunk_r=oft if oft else ft; t=off(thunk_r); ir=ft  # IAT at ft
    k=0
    while True:
        v,=struct.unpack_from('<I',f,off(oft if oft else ft)+k*4)
        if v==0: break
        if not (v&0x80000000):
            ns=off(v)+2; nm=f[ns:f.index(b'\0',ns)].decode('latin1')
            if nm==target: iatslot=imgbase+ft+k*4
        k+=1
    io+=20
if iatslot is None: print("IAT slot not found"); sys.exit()
print("IAT slot for %s = 0x%08x"%(target,iatslot))
needle=b'\xff\x15'+struct.pack('<I',iatslot)
for n,va,vsz,ptr,rsz in secs:
    if n!='.text': continue
    data=f[ptr:ptr+rsz]; st=0
    while True:
        j=data.find(needle,st)
        if j<0: break
        print('  call site rva 0x%06x'%(va+j)); st=j+1
