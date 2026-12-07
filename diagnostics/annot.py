import struct,sys,subprocess,re
path=sys.argv[1]
f=open(path,'rb').read()
pe=struct.unpack_from('<I',f,0x3c)[0]
opt=pe+24
img_base=struct.unpack_from('<I',f,opt+28)[0]
nsec=struct.unpack_from('<H',f,pe+6)[0]
imp_rva,imp_sz=struct.unpack_from('<II',f,opt+96+1*8)
secs=[]
sh=opt+struct.unpack_from('<H',f,pe+20)[0]
for i in range(nsec):
    o=sh+i*40
    vsz,va,rsz,ptr=struct.unpack_from('<IIII',f,o+8)
    secs.append((va,vsz,ptr,rsz))
def r2o(rva):
    for va,vsz,ptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz): return ptr+(rva-va)
    return None
iat={}  # VA(absolute) -> name
o=r2o(imp_rva)
while True:
    oft,ts,fwd,nameRVA,fthunk=struct.unpack_from('<IIIII',f,o)
    if nameRVA==0: break
    dll=f[r2o(nameRVA):f.index(b'\0',r2o(nameRVA))].decode('latin1')
    oftt=r2o(oft) if oft else None
    ft=fthunk
    tt=r2o(oft or fthunk)
    slot=ft
    while True:
        v=struct.unpack_from('<I',f,tt)[0]
        if v==0: break
        if v&0x80000000: nm='%s:#%d'%(dll,v&0xffff)
        else:
            no=r2o(v); nm=f[no+2:f.index(b'\0',no+2)].decode('latin1')
        iat[img_base+slot]=nm
        slot+=4; tt+=4
    o+=20
# also export names map (for uwdf.exe)
exports={}
exp_rva,exp_sz=struct.unpack_from('<II',f,opt+96+0*8)
if exp_rva:
    eo=r2o(exp_rva)
    nfun,=struct.unpack_from('<I',f,eo+20)
    nname,=struct.unpack_from('<I',f,eo+24)
    afun,aname,aord=struct.unpack_from('<III',f,eo+28)
    for i in range(nname):
        nrva=struct.unpack_from('<I',f,r2o(aname)+i*4)[0]
        nm=f[r2o(nrva):f.index(b'\0',r2o(nrva))].decode('latin1')
        ordi=struct.unpack_from('<H',f,r2o(aord)+i*2)[0]
        frva=struct.unpack_from('<I',f,r2o(afun)+ordi*4)[0]
        exports[img_base+frva]=nm

dis=subprocess.run(['objdump','-d','-M','intel',path],capture_output=True,text=True).stdout
out=[]
for line in dis.splitlines():
    m=re.search(r'ds:0x([0-9a-f]+)',line)
    if m:
        addr=int(m.group(1),16)
        if addr in iat:
            line=line.rstrip()+'   ; <'+iat[addr]+'>'
    # annotate direct call targets that are exports
    m2=re.match(r'\s+[0-9a-f]+:\s+.*(call|jmp)\s+0x([0-9a-f]+)',line)
    if m2:
        tgt=int(m2.group(2),16)
        if tgt in exports: line=line.rstrip()+'   ; EXPORT '+exports[tgt]
    out.append(line)
open(sys.argv[2],'w').write('\n'.join(out))
print("wrote",sys.argv[2],"IAT entries:",len(iat),"exports:",len(exports))
