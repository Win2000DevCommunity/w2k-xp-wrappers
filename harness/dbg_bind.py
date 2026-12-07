#!/usr/bin/env python3
"""
dbg_bind.py - live trace of wlset.sys's NDIS binding using the GDB stub.

Flow: attach -> continue -> catch wlset's DriverEntry int3 (DBGBRK tag in ecx,
value in eax) -> from DriverObject (eax) walk PsLoadedModuleList to get the live
bases of ntoskrnl/ndis/wlset -> set a breakpoint on KeBugCheckEx (catch crashes)
-> continue and report every subsequent stop (which int3 tag, or a bugcheck),
answering: does NDIS call PrBindAdapter on a demand-started protocol?

Run it AFTER launching wlsetup in the VM (during its 45s sleep).
"""
import sys, time
from w2kdbg import Dbg, REGS

# export RVAs (from /tmp/claude-0 extraction of the live binaries)
NDIS_RVA = {'NdisRegisterProtocol':0x10410,'NdisOpenAdapter':0xfeb6,'NdisRequest':0x1aa2e,
            'NdisCompleteBindAdapter':0x5d85,'NdisCloseAdapter':0x17e69}
NTOS_RVA = {'KeBugCheckEx':0x2ac72,'KeBugCheck':0x2a882}
TAGNAME={1:'DriverEntry',2:'PrBindAdapter',3:'do_oid/NdisRequest',4:'after NdisOpenAdapter'}

def walk_modules(d, drvobj):
    sect = d.u32(drvobj+0x14)            # DRIVER_OBJECT.DriverSection -> LDR entry
    mods={}
    e=sect; first=sect; n=0
    while n<64:
        try:
            base=d.u32(e+0x18);
            nlen=d.u16(e+0x2c); nbuf=d.u32(e+0x30)
            name=''
            if nbuf and nlen and nlen<520:
                raw=d.read_mem(nbuf,nlen)
                name=''.join(chr(raw[i]|(raw[i+1]<<8)) for i in range(0,len(raw),2))
            if base: mods[name.lower()]=base
        except Exception as ex:
            pass
        e=d.u32(e)                        # InLoadOrderLinks.Flink
        n+=1
        if e==first or e==0: break
    return mods

def stop_info(d):
    r=d.read_regs()
    tag=r['ecx']; eip=r['eip']
    return r, tag, eip

def main():
    d=Dbg(timeout=120)
    print('[*] attached; guest halted at eip=%08x'%d.read_regs()['eip'])
    print('[*] continuing, waiting for wlset DriverEntry int3 (may take up to ~45s)...')
    body=d.cont();
    r,tag,eip=stop_info(d)
    print('[*] STOP: eip=%08x ecx(tag)=%d eax=%08x  %s'%(eip,tag,r['eax'],body.decode(errors="replace")[:30]))
    # verify it's an int3 stop in our driver (tag 1..4)
    if tag not in TAGNAME:
        print('[!] unexpected first stop (tag %d). bytes@eip-1:'%tag, d.read_mem(eip-1,8).hex())
    drvobj=r['eax']
    print('[*] DriverObject=%08x'%drvobj)
    mods=walk_modules(d,drvobj)
    ntos=None;ndis=None;wlset=None
    for nm,base in mods.items():
        if 'ntoskrnl' in nm or 'ntkrnl' in nm: ntos=base
        if nm=='ndis.sys': ndis=base
        if nm=='wlset.sys': wlset=base
    print('[*] live bases: ntoskrnl=%s ndis=%s wlset=%s'%(
          hex(ntos) if ntos else '?', hex(ndis) if ndis else '?', hex(wlset) if wlset else '?'))
    print('    (modules found: %d)'%len(mods))
    # set KeBugCheckEx breakpoint to catch crashes with a readable report
    if ntos:
        kbc=ntos+NTOS_RVA['KeBugCheckEx']
        d.set_hwbp(kbc); print('[*] bp KeBugCheckEx @%08x'%kbc)
    # also breakpoint NdisRegisterProtocol RETURN is hard without stack; instead
    # just continue and watch for the next DBGBRK tag or a bugcheck.
    import socket as _sock
    d.set_timeout(12)      # loop stops come fast; 12s with none => no more stops
    for step in range(8):
        print('[*] continue #%d ...'%step, flush=True)
        try:
            body=d.cont()
        except (_sock.timeout, TimeoutError):
            print('[=] no further stop within timeout -> DriverEntry returned without a')
            print('    PrBindAdapter call and without a crash. NDIS did NOT bind on')
            print('    demand-start registration. (This is the key result.)')
            break
        r,tag,eip=stop_info(d)
        if ntos and abs(eip-(ntos+NTOS_RVA['KeBugCheckEx']))<16:
            # bugcheck: args in the 5 stack dwords
            esp=r['esp']; args=[d.u32(esp+4+4*i) for i in range(5)]
            print('[X] *** KeBugCheckEx hit *** code=%08x args=%s'%(args[0],['%08x'%a for a in args[1:]]))
            print('    eip=%08x esp=%08x'%(eip,esp))
            break
        if tag in TAGNAME:
            print('[*] DBGBRK tag=%d (%s) eax=%08x eip=%08x'%(tag,TAGNAME[tag],r['eax'],eip))
            if tag==2:
                print('    >>> NDIS CALLED PrBindAdapter! DeviceName(UNICODE_STRING*)=%08x'%r['eax'])
                try:
                    u=r['eax']; ln=d.u16(u); buf=d.u32(u+4)
                    nm=d.read_mem(buf,ln); print('    DeviceName=',''.join(chr(nm[i]|(nm[i+1]<<8)) for i in range(0,len(nm),2)))
                except Exception as ex: print('    (name read failed: %s)'%ex)
            if tag==4:
                print('    after NdisOpenAdapter: eax(hBind)=%08x'%r['eax'])
            if tag==3:
                print('    do_oid: about to NdisRequest with binding=%08x'%r['eax'])
        else:
            print('[*] stop at eip=%08x (not a known tag); bytes:',d.read_mem(eip-1,8).hex())
    print('[*] leaving guest halted for further inspection (no resume).')
    # intentionally do NOT resume here so we can poke further with other scripts

if __name__=='__main__':
    main()
