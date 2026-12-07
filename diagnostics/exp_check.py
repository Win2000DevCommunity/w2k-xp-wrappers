import struct
def exports(path):
    f=open(path,'rb').read()
    pe=struct.unpack_from('<I',f,0x3c)[0]
    opt=pe+24; nsec=struct.unpack_from('<H',f,pe+6)[0]
    sh=opt+struct.unpack_from('<H',f,pe+20)[0]
    secs=[]
    for i in range(nsec):
        o=sh+i*40; vsz,va,rsz,ptr=struct.unpack_from('<IIII',f,o+8); secs.append((va,max(vsz,rsz),ptr))
    def r2o(rva):
        for va,sz,ptr in secs:
            if va<=rva<va+sz: return ptr+(rva-va)
    eo=r2o(struct.unpack_from('<I',f,opt+96)[0])
    chara,ts,mj,mn,namerva,base,naddr,nname,addrva,namprva,ordrva=struct.unpack_from('<IIHHIIIIIII',f,eo)
    no=r2o(namprva); names=set()
    for i in range(nname):
        nrva=struct.unpack_from('<I',f,no+i*4)[0]; off=r2o(nrva); nm=b''
        while f[off]!=0: nm+=bytes([f[off]]); off+=1
        names.add(nm.decode())
    return names
nt=exports('/tmp/claude-0/live_ntoskrnl.exe')
nd=exports('/tmp/claude-0/live_ndis.sys')
for n in ['KeGetCurrentIrql','IoAllocateWorkItem','IoQueueWorkItem','IoFreeWorkItem','ExQueueWorkItem','ExInitializeWorkItem','KeInitializeDpc','KeInsertQueueDpc']:
    print("NT  ",n, "YES" if n in nt else "no")
for n in ['NdisScheduleWorkItem','NdisInitializeWorkItem','NdisGetCurrentProcessorCpuUsage','NdisQueryBuffer','NdisMInitializeTimer','NdisInitializeTimer','NdisSetTimer']:
    print("NDIS",n, "YES" if n in nd else "no")
