#!/usr/bin/env python3
"""
dbg_svcacct2.py -- catch the SCM applying our minted NetworkService token, using
a COLD breakpoint so boot runs at full speed and timing is reliable.

NtSetInformationProcess(class=9, ProcessAccessToken) is the only path that
reaches the class-9 case handler at 0x804e1167 (this build). That handler reads
the token handle from *ProcessInformation and calls the primary-token assignment
routine at 0x80454bd0(ProcessHandle, TokenHandle, 0). Only CreateProcessAsUser
style launches hit this, so the breakpoint is quiet during boot.

We filter to the call made by services.exe (the SCM starting our account
service), then single-step-trace the assignment and report whether it returns a
status (and which), blocks, or faults -- symbolising against the kernel exports.
"""
import sys, time, struct
sys.path.insert(0, '/home/claude/vm')
from w2kdbg import Dbg, MemError
import dbg_svcacct as X

H9        = 0x804e1167     # class-9 (ProcessAccessToken) case handler
POSTCALL  = 0x804e1188     # instruction right after the assign call -> eax = assign NTSTATUS
EPILOGUE  = 0x804e170d     # common function epilogue (SEH unwind + return)
ASSIGN_FN = 0x80454bd0     # primary-token assignment routine

NTSTATUS_NAMES = {
    0x00000000: 'STATUS_SUCCESS',
    0xC0000022: 'STATUS_ACCESS_DENIED',
    0xC0000061: 'STATUS_PRIVILEGE_NOT_HELD',
    0xC000005A: 'STATUS_BAD_VALIDATION_CLASS',
    0xC00000A5: 'STATUS_BAD_IMPERSONATION_LEVEL',
    0xC0000008: 'STATUS_INVALID_HANDLE',
    0xC000000D: 'STATUS_INVALID_PARAMETER',
    0xC0000017: 'STATUS_NO_MEMORY',
    0xC0000060: 'STATUS_SERVER_DISABLED',
    0xC000006D: 'STATUS_LOGON_FAILURE',
    0xC0000073: 'STATUS_NONE_MAPPED',
    0xC00000DF: 'STATUS_NO_SUCH_LOGON_SESSION',
    0xC0000234: 'STATUS_ACCOUNT_LOCKED_OUT',
    0xC0000199: 'STATUS_LOGON_SESSION_COLLISION',
    0xC000010A: 'STATUS_PROCESS_IS_TERMINATING',
    0x8000000D: 'STATUS_PARTIAL_COPY',
}
def nstat(v):
    return NTSTATUS_NAMES.get(v & 0xffffffff, '0x%08x' % (v & 0xffffffff))

def step_past(d, addr):
    d.del_hwbp(addr); d.step(); d.set_hwbp(addr)

def main():
    d = Dbg(timeout=600)
    syms = X.parse_guest_exports(d); sl = X.build_symlist(syms)
    print('[*] exports=%d  class9=%08x assign_fn=%08x (%s)' %
          (len(syms), H9, ASSIGN_FN, X.sym(sl, ASSIGN_FN)))
    sig = d.read_mem(H9, 3)
    if sig != b'\x6a\x08\x58':
        print('[!] handler signature mismatch at %08x: %s -- aborting' % (H9, sig.hex()))
        d.close(resume=True); return
    d.set_hwbp(H9)
    print('[*] cold bp armed at class-9 handler; continuing. Waiting for services.exe ...')

    while True:
        d.cont(wait=False)
        d.wait_stop()
        r = d.read_regs(); eip = r['eip']
        if eip != H9:
            print('[!] unexpected stop @%08x (%s)' % (eip, X.sym(sl, eip)))
            continue
        try:
            kt, ep, pid, name = X.cur_proc(d)
        except MemError:
            name='?'; pid=-1; kt=0
        ebp = r['ebp']; esi = r['esi']; edi = r['edi']
        try:
            hProc = d.u32(ebp+0x8); pInfo = d.u32(ebp+0x10); clen = d.u32(ebp+0x14)
            tok = d.u32(pInfo) if pInfo else 0
        except MemError:
            hProc=pInfo=clen=tok=0
        print('[class9] caller=%-14r pid=%-4d hProc=%08x tokenHandle=%08x len=%d' %
              (name, pid, hProc, tok, clen))
        if not name.lower().startswith('services'):
            step_past(d, H9)
            continue

        # ---- The SCM assigning our account-service token. Trace it. ----
        print('\n==== SCM primary-token assignment (NetworkService) ====')
        d.del_hwbp(H9)
        entry_kt = kt
        last=[]; MAX=8000; outcome=None
        for i in range(MAX):
            d.step()
            rr=d.read_regs(); ip=rr['eip']; last.append((ip, rr['eax']))
            if ip==POSTCALL:
                outcome=('assign_returned', rr['eax']); break
            if ip==EPILOGUE:
                outcome=('epilogue', rr['eax']); break
            if ip < 0x80000000:
                outcome=('usermode', ip, rr['eax']); break
            if i%300==299:
                try: nkt=d.u32(X.KPCR_SELF_THREAD)
                except MemError: nkt=entry_kt
                if nkt!=entry_kt:
                    outcome=('blocked_switch', ip, nkt); break
        else:
            outcome=('cap', last[-1][0])

        # compress trail by symbol region
        trail=[]
        for ip,_ in last:
            s=X.sym(sl,ip).split('+')[0]
            if not trail or trail[-1][0]!=s: trail.append([s,ip,1])
            else: trail[-1][2]+=1
        print('  trace: %d steps, %d regions (last 50):'%(len(last),len(trail)))
        for s,ip0,cnt in trail[-50:]:
            print('     %-34s first=%08x  x%d'%(s,ip0,cnt))
        print('  OUTCOME =', outcome[0])
        if outcome[0]=='assign_returned':
            print('  >>> assign routine (0x80454bd0) returned NTSTATUS = %s' % nstat(outcome[1]))
        elif outcome[0]=='epilogue':
            print('  >>> reached epilogue, eax = %s' % nstat(outcome[1]))
        elif outcome[0]=='usermode':
            print('  >>> dropped to usermode eip=%08x eax=%s (fault unwound?)' % (outcome[1], nstat(outcome[2])))
        elif outcome[0]=='blocked_switch':
            print('  >>> BLOCKED: thread switched away while at %s (%08x)' % (X.sym(sl,outcome[1]), outcome[1]))
        elif outcome[0]=='cap':
            print('  >>> step cap; last eip=%08x (%s)'%(outcome[1], X.sym(sl,outcome[1])))
        break
    d.close(resume=False)

if __name__=='__main__':
    main()
