import struct, sys
f=open('/tmp/claude-0/live_ndis.sys','rb').read()
# PE parse
pe=struct.unpack_from('<I',f,0x3c)[0]
assert f[pe:pe+4]==b'PE\0\0'
nsec=struct.unpack_from('<H',f,pe+6)[0]
opt=pe+24
magic=struct.unpack_from('<H',f,opt)[0]
# data dir 0 = export
dd=opt+96
expva,expsz=struct.unpack_from('<II',f,dd)
secs=[]
sh=opt+struct.unpack_from('<H',f,pe+20)[0]
for i in range(nsec):
    o=sh+i*40
    name=f[o:o+8].rstrip(b'\0')
    vsz,va,rsz,ptr=struct.unpack_from('<IIII',f,o+8)
    secs.append((va,vsz,ptr,rsz))
def rva2off(rva):
    for va,vsz,ptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz): return ptr+(rva-va)
    return None
eo=rva2off(expva)
nfunc,nname=struct.unpack_from('<II',f,eo+20-4)[:2] if False else (0,0)
# standard export dir
chara,ts,mj,mn,namerva,base,naddr,nname2,addrva,namprva,ordrva=struct.unpack_from('<IIHHIIIIIII',f,eo)
want=set(['NdisTransferData','NdisGetFirstBufferFromPacket','NdisAllocatePacketPool','NdisFreePacketPool','NdisAllocateBufferPool','NdisFreeBufferPool','NdisAllocatePacket','NdisFreePacket','NdisAllocateBuffer','NdisFreeBuffer','NdisSend','NdisUnchainBufferAtFront','NdisAllocateMemoryWithTag','NdisFreeMemory','NdisGetFirstBufferFromPacketSafe','NdisMIndicateReceivePacket','NdisReturnPackets','NdisQueryBufferSafe','NdisQueryBuffer','NdisCopyFromPacketToPacket'])
no=rva2off(namprva); oo=rva2off(ordrva); ao=rva2off(addrva)
found={}
alln=[]
for i in range(nname2):
    nrva=struct.unpack_from('<I',f,no+i*4)[0]
    off=rva2off(nrva)
    nm=b''
    while f[off]!=0: nm+=bytes([f[off]]); off+=1
    nm=nm.decode()
    alln.append(nm)
    if nm in want:
        ordi=struct.unpack_from('<H',f,oo+i*2)[0]
        frva=struct.unpack_from('<I',f,ao+ordi*4)[0]
        found[nm]=frva
for w in sorted(want):
    print(f"{w:35s} {'RVA '+hex(found[w]) if w in found else 'NOT EXPORTED'}")
