import struct
f=open('build-wlset/wlset.sys','rb').read()
pe=struct.unpack_from('<I',f,0x3c)[0]
opt=pe+24
nsec=struct.unpack_from('<H',f,pe+6)[0]
sh=opt+struct.unpack_from('<H',f,pe+20)[0]
secs=[]
for i in range(nsec):
    o=sh+i*40; va,=struct.unpack_from('<I',f,o+12); rsz,ptr=struct.unpack_from('<II',f,o+16)
    vsz,=struct.unpack_from('<I',f,o+8)
    secs.append((va,max(vsz,rsz),ptr))
def r2o(rva):
    for va,sz,ptr in secs:
        if va<=rva<va+sz: return ptr+(rva-va)
    return None
impva,impsz=struct.unpack_from('<II',f,opt+96+8)  # data dir 1 = import
io=r2o(impva)
while True:
    oft,ts,fw,namerva,fthunk=struct.unpack_from('<IIIII',f,io)
    if namerva==0: break
    no=r2o(namerva); nm=b''
    while f[no]!=0: nm+=bytes([f[no]]); no+=1
    print("DLL:",nm.decode())
    t=r2o(oft or fthunk); 
    while True:
        v,=struct.unpack_from('<I',f,t)
        if v==0: break
        if v & 0x80000000: print("   ord",v&0xffff)
        else:
            po=r2o(v); hint,=struct.unpack_from('<H',f,po); s=po+2; fn=b''
            while f[s]!=0: fn+=bytes([f[s]]); s+=1
            print("   ",fn.decode())
        t+=4
    io+=20
