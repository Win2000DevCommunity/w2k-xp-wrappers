import struct
data=open('/home/claude/vm/ram.bin','rb').read()
VALID=set([1,2,3,4,5,10,11,12,13,14,15,16,17,18,26,27,28,29,30])
off=0; live=None
while True:
    j=data.find(b'WKLOGBUF',off)
    if j<0: break
    if data[j+16] in VALID|{19,20,21,22,23,24,25,26,27,28,29,30}: live=j
    off=j+1
print('live log @ 0x%x'%(live or -1))
names={1:'IoCreateDevice',2:'IoDeleteDevice',3:'ObOpenObjectByPointer',4:'IoCreateSymbolicLink',
       5:'IoGetDeviceObjectPointer',10:'SeCreateClientSecFromSubjCtx',11:'SeCreateClientSecurity',
       12:'ZwOpenKey',13:'ZwCreateKey',14:'ZwOpenProcessTokenEx',15:'ZwQueryInformationToken',
       16:'SeImpersonateClientEx',17:'RtlEqualSid-MISMATCH',18:'SeCaptureSubjectContext',
       19:'ZwSetSecurityObject',20:'IRP_MJ_CREATE-complete',21:'IRP_MJ_DEVICE_CONTROL',22:'PsGetProcessId',23:'IoGetLowerDeviceObject',24:'IoAcquireRemoveLockEx',25:'ERROR-complete',
       26:'KeWaitForMultipleObjects',27:'KeReadStateEvent',28:'ObReferenceObjectByHandle',29:'IoWMIRegistrationControl',30:'IoRegisterPlugPlayNotification',31:'IofCallDriver-DEVCTL',32:'IoAttachDeviceToDeviceStack',34:'wudfrd-dispatch-addrs',35:'wudfrd-FDO-dispatcher-vtbl'}
recs=[]
if live:
    buf=data[live:live+0x8000]; pos=16
    while pos<len(buf)-2:
        idb=buf[pos]; ln=buf[pos+1]
        if idb not in names or pos+2+ln>len(buf): break
        pl=buf[pos+2:pos+2+ln]; pos+=2+ln
        st=struct.unpack_from('<i',pl,0)[0]&0xffffffff; obj=struct.unpack_from('<I',pl,4)[0]
        caller=struct.unpack_from('<I',pl,8)[0]
        nl=struct.unpack_from('<H',pl,12)[0] if ln>=14 else 0
        rawnm=pl[14:14+nl]
        def decsid(b):
            if len(b)<8: return '?'
            rev=b[0]; cnt=b[1]; auth=int.from_bytes(b[2:8],'big')
            subs=[struct.unpack_from('<I',b,8+4*i)[0] for i in range(min(cnt,(len(b)-8)//4))]
            return 'S-%d-%d'%(rev,auth)+''.join('-%d'%s for s in subs)
        if idb==17 and nl>=1:
            # format: [lenA][sidA][lenB][sidB]
            la=rawnm[0]; sidA=rawnm[1:1+la]; off2=1+la; lb=rawnm[off2] if off2<len(rawnm) else 0
            sidB=rawnm[off2+1:off2+1+lb]
            nm='caller=%s  target=%s'%(decsid(sidA),decsid(sidB))
        else:
            nm=rawnm.decode('utf-16le','replace') if nl else ''
        recs.append((idb,st,obj,caller,nm))
        extra=''
        if idb in (10,11): extra=' impLevel=%d'%obj
        elif idb in (12,13): extra=' root=0x%08x'%obj
        elif idb==15: extra=' tokenClass=%d'%obj
        elif idb==14: extra=' access=0x%x'%obj
        elif idb==17: extra=''
        elif idb==20: extra=' foFlags=0x%x'%obj
        elif idb==25: extra=' mj=%d'%obj
        elif idb==26:
            e0=struct.unpack_from('<i',rawnm,0)[0] if nl>=4 else -1
            e1=struct.unpack_from('<i',rawnm,4)[0] if nl>=8 else -1
            tid=struct.unpack_from('<I',rawnm,8)[0] if nl>=12 else 0
            extra=' pid=0x%x tid=0x%x waitret=0x%08x entryState[A=%d,cancel=%d]'%(obj,tid,st,e0,e1)
        elif idb==27: extra=' event=0x%08x state=%d'%(obj,st)
        elif idb==29: extra=' obj=0x%08x(%s) action=%d'%(obj,'NULL' if obj==0 else 'devobj/drvobj',st)
        elif idb==28:
            o4=struct.unpack_from('<I',rawnm,0)[0] if nl>=4 else 0
            p4=struct.unpack_from('<I',rawnm,4)[0] if nl>=8 else 0
            m4=struct.unpack_from('<I',rawnm,8)[0] if nl>=12 else 0
            extra=' handle=0x%x -> obj=0x%08x pid=0x%x mode=%d'%(obj,o4,p4,m4)
        else: extra=' obj=0x%08x'%obj
        disp=('L"%s"'%nm) if (nm and idb not in (17,26,28)) else (nm if idb==17 else '')
        print('  %-28s status=0x%08x caller=0x%08x%s %s'%(names[idb],st,caller,extra,disp))
# derive driver bases
pf_base=rd_base=None
for idb,st,obj,caller,nm in recs:
    if idb==1: pf_base=caller-0x1977
for idb,st,obj,caller,nm in recs:
    # rd calls registry fns during its DriverEntry; use a ZwOpenKey/ZwCreateKey caller
    # that is NOT inside pf's range as a wudfrd base hint (printed for context only)
    pass
print('\nderived: wudfpf_base=0x%s'%(('%x'%pf_base) if pf_base else '?'))
for idb,st,obj,caller,nm in recs:
    tag='?'
    if pf_base and pf_base<=caller<pf_base+0x30000: tag='wudfpf+0x%x'%(caller-pf_base)
    print('  %-28s %-34s caller=0x%08x %-16s status=0x%08x'%(
        names[idb], ('L"%s"'%nm) if nm else '', caller, tag, st))
