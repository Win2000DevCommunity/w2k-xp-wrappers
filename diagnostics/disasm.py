import struct
f=open('/tmp/claude-0/live_ndis.sys','rb').read()
pe=struct.unpack_from('<I',f,0x3c)[0]
opt=pe+24; nsec=struct.unpack_from('<H',f,pe+6)[0]
imgbase=struct.unpack_from('<I',f,opt+28)[0]
sh=opt+struct.unpack_from('<H',f,pe+20)[0]
secs=[]
for i in range(nsec):
    o=sh+i*40; vsz,va,rsz,ptr=struct.unpack_from('<IIII',f,o+8); secs.append((va,max(vsz,rsz),ptr))
def r2o(rva):
    for va,sz,ptr in secs:
        if va<=rva<va+sz: return ptr+(rva-va)
# export by name
eo=r2o(struct.unpack_from('<I',f,opt+96)[0])
chara,ts,mj,mn,namerva,base,naddr,nname,addrva,namprva,ordrva=struct.unpack_from('<IIHHIIIIIII',f,eo)
no=r2o(namprva); oo=r2o(ordrva); ao=r2o(addrva)
def find(name):
    for i in range(nname):
        nrva=struct.unpack_from('<I',f,no+i*4)[0]; off=r2o(nrva); nm=b''
        while f[off]!=0: nm+=bytes([f[off]]); off+=1
        if nm.decode()==name:
            ordi=struct.unpack_from('<H',f,oo+i*2)[0]
            return struct.unpack_from('<I',f,ao+ordi*4)[0]
    return None
for nm in ['NdisAllocateBufferPool','NdisAllocatePacketPool','NdisAllocateBuffer']:
    rva=find(nm); off=r2o(rva)
    print("=== %s rva=%#x ==="%(nm,rva))
    b=f[off:off+96]
    # crude: print hex and find 'ret N' (c2 xx xx)
    print(' '.join('%02x'%x for x in b[:64]))
    for j in range(len(b)-2):
        if b[j]==0xc2: print("  ret 0x%02x%02x at +%d"%(b[j+2],b[j+1],j)); break
        if b[j]==0xc3: print("  ret (0 args / cdecl) at +%d"%j); break
