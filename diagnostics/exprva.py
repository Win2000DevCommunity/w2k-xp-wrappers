import struct,sys
def parse(fn, wants):
    d=open(fn,'rb').read()
    pe=struct.unpack_from('<I',d,0x3c)[0]
    assert d[pe:pe+4]==b'PE\0\0'
    opt=pe+24; magic=struct.unpack_from('<H',d,opt)[0]
    base=struct.unpack_from('<I',d,opt+28)[0]
    numdir_off=opt+(92 if magic==0x10b else 108)
    expdir_rva,expdir_sz=struct.unpack_from('<II',d,numdir_off)
    nsec=struct.unpack_from('<H',d,pe+6)[0]
    sec=pe+24+struct.unpack_from('<H',d,pe+20)[0]
    secs=[]
    for i in range(nsec):
        o=sec+i*40
        vrva=struct.unpack_from('<I',d,o+12)[0]; vsz=struct.unpack_from('<I',d,o+8)[0]
        praw=struct.unpack_from('<I',d,o+20)[0]
        secs.append((vrva,vsz,praw))
    def r2o(rva):
        for vrva,vsz,praw in secs:
            if vrva<=rva<vrva+max(vsz,0x1000)+0x2000: return praw+(rva-vrva)
        return None
    eo=r2o(expdir_rva)
    naddr,nname,nord = struct.unpack_from('<III',d,eo+20)
    addrs=r2o(struct.unpack_from('<I',d,eo+28)[0])
    names=r2o(struct.unpack_from('<I',d,eo+32)[0])
    ords =r2o(struct.unpack_from('<I',d,eo+36)[0])
    out={}
    for i in range(nname):
        nrva=struct.unpack_from('<I',d,names+i*4)[0]
        no=r2o(nrva); nm=d[no:d.index(b'\0',no)].decode('latin1')
        oi=struct.unpack_from('<H',d,ords+i*2)[0]
        frva=struct.unpack_from('<I',d,addrs+oi*4)[0]
        out[nm]=frva
    print('=== %s base=0x%08x ==='%(fn,base))
    for w in wants:
        print('  %-28s RVA=0x%06x  (base+rva=0x%08x)'%(w,out[w],base+out[w]) if w in out else '  %-28s <none>'%w)
    return base,out
parse('/tmp/claude-0/live_ndis.sys',
      ['NdisRegisterProtocol','NdisOpenAdapter','NdisCloseAdapter','NdisRequest',
       'NdisCompleteBindAdapter','NdisDeregisterProtocol','NdisAllocatePacket',
       'NdisAllocateBuffer','NdisSendPackets','NdisSend'])
parse('/tmp/claude-0/live_ntoskrnl.exe',
      ['KeBugCheckEx','KeBugCheck','PsLoadedModuleList','DbgPrint','PsActiveProcessHead'])
