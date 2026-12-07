import struct, sys
# Minimal PE export-table parser (32-bit), no deps.
def rva2off(secs, rva):
    for va,vs,ptr,rs in secs:
        if va <= rva < va+max(vs,rs):
            return ptr + (rva-va)
    return None
def parse(path, imagebase_override=None):
    d=open(path,'rb').read()
    e_lfanew=struct.unpack_from('<I', d, 0x3c)[0]
    assert d[e_lfanew:e_lfanew+4]==b'PE\0\0', 'not PE'
    coff=e_lfanew+4
    nsec=struct.unpack_from('<H', d, coff+2)[0]
    opt=coff+20
    magic=struct.unpack_from('<H', d, opt)[0]  # 0x10b PE32
    imagebase=struct.unpack_from('<I', d, opt+28)[0]
    # data dir 0 = export
    ddir=opt+96
    exp_rva, exp_sz=struct.unpack_from('<II', d, ddir)
    secs=[]
    soff=opt+ struct.unpack_from('<H', d, coff+16)[0]  # opt header size -> section table
    for i in range(nsec):
        so=soff+i*40
        name=d[so:so+8].rstrip(b'\0')
        vs,va,rs,ptr=struct.unpack_from('<IIII', d, so+8)
        secs.append((va,vs,ptr,rs))
    eo=rva2off(secs, exp_rva)
    nfuncs,=struct.unpack_from('<I', d, eo+20)
    nnames,=struct.unpack_from('<I', d, eo+24)
    af_rva,=struct.unpack_from('<I', d, eo+28)
    an_rva,=struct.unpack_from('<I', d, eo+32)
    ao_rva,=struct.unpack_from('<I', d, eo+36)
    af=rva2off(secs, af_rva); an=rva2off(secs, an_rva); ao=rva2off(secs, ao_rva)
    syms={}
    for i in range(nnames):
        nrva,=struct.unpack_from('<I', d, an+i*4)
        noff=rva2off(secs, nrva)
        nend=d.index(b'\0', noff)
        nm=d[noff:nend].decode('latin1')
        ordi,=struct.unpack_from('<H', d, ao+i*2)
        frva,=struct.unpack_from('<I', d, af+ordi*4)
        syms[nm]=frva
    return imagebase, syms
if __name__=='__main__':
    path=sys.argv[1]
    ib, syms=parse(path)
    print('imagebase_in_file=0x%08x  nexports=%d'%(ib, len(syms)))
    want=['NtSetInformationProcess','NtCreateProcess','NtCreateProcessEx','KeWaitForSingleObject',
          'KeWaitForMultipleObjects','NtCreateThread','PsAssignImpersonationToken',
          'SeAssignPrimaryToken','NtOpenProcessToken','KeBugCheckEx','NtSetInformationToken',
          'ObReferenceObjectByHandle','PsLookupProcessByProcessId','KiDispatchException']
    for w in want:
        if w in syms: print('  %-28s rva=0x%06x  va@0x80400000=0x%08x'%(w, syms[w], 0x80400000+syms[w]))
        else: print('  %-28s (not exported)'%w)
