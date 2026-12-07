import sys,struct,subprocess,os
# minimal PE: map RVA->file offset, dump N bytes at given RVA, disassemble via objdump
f=open(sys.argv[1],'rb').read()
rva=int(sys.argv[2],16)
n=int(sys.argv[3]) if len(sys.argv)>3 else 220
e=struct.unpack_from('<I',f,0x3c)[0]
assert f[e:e+4]==b'PE\0\0'
nsec=struct.unpack_from('<H',f,e+6)[0]
opt=e+24
optsz=struct.unpack_from('<H',f,e+20)[0]
imgbase=struct.unpack_from('<I',f,opt+28)[0]
sect=opt+optsz
secs=[]
for i in range(nsec):
    o=sect+i*40
    name=f[o:o+8].rstrip(b'\0').decode('latin1')
    vsz,va,rsz,ptr=struct.unpack_from('<IIII',f,o+8)
    secs.append((name,va,vsz,ptr,rsz))
def off(rva):
    for name,va,vsz,ptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz):
            return ptr+(rva-va)
    return None
fo=off(rva)
data=f[fo:fo+n]
open('/tmp/claude-0/_f.bin','wb').write(data)
va=imgbase+rva
out=subprocess.run(['objdump','-D','-b','binary','-m','i386','-M','intel',
    '--adjust-vma=0x%x'%va,'/tmp/claude-0/_f.bin'],capture_output=True,text=True)
# print only the instruction lines
for line in out.stdout.splitlines():
    if ':\t' in line:
        print(line)
