#!/usr/bin/env python3
"""
dbg_crash.py -- catch services.exe (the W2K SCM) dying during the NetworkService
service start, and report exactly where and why.

The SCM terminates ("status code 128") while starting our account service, before
the token is even assigned to a process. To see the fault we watch three points,
all filtered to the services.exe process:

  * KiUserExceptionDispatcher (ntdll, user mode) -- entered when a thread takes an
    exception (e.g. an access violation). We read the EXCEPTION_RECORD off the
    user stack: exception code + faulting instruction + faulting data address.
  * NtTerminateProcess (kernel) -- the actual exit; we read the exit status.
  * class-9 handler (ProcessAccessToken) -- in case it does reach CreateProcessAsUser.

Boot the Office image under launch-office-dbg.sh, run this, then log on; the
Startup controller drives the NetworkService start and we catch the death live.
"""
import sys, struct
sys.path.insert(0, '/home/claude/vm')
from w2kdbg import Dbg, MemError
import dbg_svcacct as X

NTDLL_BASE = 0x77f80000
KUED_VA    = 0x77fa15f8    # KiUserExceptionDispatcher in THIS guest's ntdll (build 0x3ef274dc)
H9         = 0x804e1167

EXC_NAMES = {
    0xC0000005: 'ACCESS_VIOLATION', 0xC0000008: 'INVALID_HANDLE',
    0xC000001D: 'ILLEGAL_INSTRUCTION', 0xC0000025: 'NONCONTINUABLE',
    0xC0000026: 'INVALID_DISPOSITION', 0x80000003: 'BREAKPOINT',
    0xC00000FD: 'STACK_OVERFLOW', 0xC0000094: 'INTEGER_DIVIDE_BY_ZERO',
    0xC0000096: 'PRIV_INSTRUCTION', 0xC0000409: 'STACK_BUFFER_OVERRUN',
    0xC0000374: 'HEAP_CORRUPTION', 0xC000001E: 'INVALID_ACCESS',
}

def parse_guest_pe_exports(d, base):
    if d.read_mem(base,2)!=b'MZ': raise RuntimeError('no MZ @%08x'%base)
    e=struct.unpack('<I',d.read_mem(base+0x3c,4))[0]; pe=base+e
    opt=pe+24
    exp_rva,_=struct.unpack('<II',d.read_mem(opt+96,8)); ed=base+exp_rva
    nf,nn=struct.unpack('<II',d.read_mem(ed+20,8))
    af,an,ao=struct.unpack('<III',d.read_mem(ed+28,12))
    af+=base; an+=base; ao+=base
    nt=d.read_mem(an,4*nn); ot=d.read_mem(ao,2*nn); ft=d.read_mem(af,4*nf)
    syms={}
    for i in range(nn):
        nrva=struct.unpack_from('<I',nt,i*4)[0]
        nm=d.cstr(base+nrva,64).decode('latin1')
        oi=struct.unpack_from('<H',ot,i*2)[0]
        syms[nm]=base+struct.unpack_from('<I',ft,oi*4)[0]
    return syms

def find_exc_record(d, esp):
    """Scan the user stack near esp for an EXCEPTION_RECORD (known code dword)."""
    blob=d.read_mem(esp, 0x80)
    for off in range(0, 0x60, 4):
        code=struct.unpack_from('<I',blob,off)[0]
        if code in EXC_NAMES or (0xC0000000<=code<=0xC0000FFF and code&0xffff):
            addr=esp+off
            flags=struct.unpack_from('<I',blob,off+4)[0]
            excaddr=struct.unpack_from('<I',blob,off+12)[0]
            nparm=struct.unpack_from('<I',blob,off+16)[0]
            info=[struct.unpack_from('<I',blob,off+20+i*4)[0] for i in range(min(nparm,4)) if off+20+i*4+4<=len(blob)]
            return dict(code=code, flags=flags, excaddr=excaddr, nparm=nparm, info=info, at=addr)
    return None

def main():
    d=Dbg(timeout=900)
    ksyms=X.parse_guest_exports(d); sl=X.build_symlist(ksyms)
    # ntdll pages can be paged out, so we cannot parse its exports live; the VA
    # was taken from the image's own ntdll.dll (fatread) for this exact build.
    kued = KUED_VA
    print('[*] KiUserExceptionDispatcher(hwbp)=%08x  class9=%08x'%(kued, H9))

    bps={}
    bps[kued]='KiUserExceptionDispatcher'
    bps[H9]='class9'
    for a in bps: d.set_hwbp(a)
    print('[*] bps armed:', ', '.join('%s@%08x'%(n,a) for a,n in bps.items()))
    print('[*] continuing; waiting for services.exe events ...')

    nonsvc=[0]
    while True:
        d.cont(wait=False); d.wait_stop()
        r=d.read_regs(); eip=r['eip']
        if eip not in bps:
            print('[!] stop @%08x (%s)'%(eip, X.sym(sl,eip))); continue
        which=bps[eip]
        try: kt,ep,pid,name=X.cur_proc(d)
        except MemError: name='?';pid=-1
        is_svc = name.lower().startswith('services')
        if not is_svc:
            nonsvc[0]+=1
            if nonsvc[0]%40==0:
                sys.stderr.write('  ...%d non-services %s events stepped (last proc=%r)\n'%(nonsvc[0],which,name)); sys.stderr.flush()
            d.del_hwbp(eip); d.step(); d.set_hwbp(eip); continue

        print('\n########## services.exe (pid %d) -> %s ##########'%(pid, which))
        if which=='NtTerminateProcess':
            esp=r['esp']; hproc=d.u32(esp+4); status=d.u32(esp+8)
            print('  NtTerminateProcess(hProc=%08x, ExitStatus=0x%08x = %d)'%(hproc,status,status))
            # report esp-chain return addresses (kernel side caller is KiSystemService; not useful)
            # we are done -- this is the death.
            break
        elif which=='KiUserExceptionDispatcher':
            esp=r['esp']
            exrec=d.u32(esp); ctxp=d.u32(esp+4)
            code=d.u32(exrec); flags=d.u32(exrec+4)
            excaddr=d.u32(exrec+12); nparm=d.u32(exrec+16)
            info=[d.u32(exrec+20+i*4) for i in range(min(max(nparm,0),8))]
            nm=EXC_NAMES.get(code,'0x%08x'%code)
            print('  EXCEPTION %s (0x%08x)  faulting EIP=%08x  flags=0x%x nparm=%d'%(nm,code,excaddr,flags,nparm))
            if code==0xC0000005 and len(info)>=2:
                acc={0:'read',1:'write',8:'execute'}.get(info[0],str(info[0]))
                print('    >>> ACCESS VIOLATION: %s of address %08x'%(acc,info[1]))
            if excaddr>=0x80000000: loc='kernel '+X.sym(sl,excaddr)
            elif NTDLL_BASE<=excaddr<NTDLL_BASE+0x100000: loc='ntdll+0x%x'%(excaddr-NTDLL_BASE)
            else: loc='usermode 0x%08x (services.exe image or a loaded dll)'%excaddr
            print('    faulting module: %s'%loc)
            try:
                cb=d.read_mem(excaddr,16); print('    bytes@faultEIP:',' '.join('%02x'%b for b in cb))
            except MemError: print('    (cannot read faulting EIP memory)')
            print('    exrec=%08x context=%08x  (user stack for walk)'%(exrec,ctxp))
            break
        elif which=='class9':
            ebp=r['ebp']
            try: hProc=d.u32(ebp+0x8); pInfo=d.u32(ebp+0x10); tok=d.u32(pInfo)
            except MemError: hProc=pInfo=tok=0
            print('  class9 token assignment: hProc=%08x tokenHandle=%08x'%(hProc,tok))
            print('  (reached CreateProcessAsUser token-assign -- crash is AFTER this point)')
            break
    d.close(resume=False)

if __name__=='__main__':
    main()
