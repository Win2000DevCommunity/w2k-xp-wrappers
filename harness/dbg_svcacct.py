#!/usr/bin/env python3
"""
dbg_svcacct.py -- catch the Windows 2000 SCM applying our minted NetworkService
token to the service process, live, and see exactly what happens.

On W2K, CreateProcessAsUser assigns the supplied primary token to the freshly
created (thread-less) process via NtSetInformationProcess(ProcessAccessToken=9).
That is the single point at which our minted token is consumed by the kernel's
SeAssignPrimaryToken path -- which references the token's logon session. If that
is where the service launch dies (the process never starts), this is where we
will see it.

Method:
  * parse the running kernel's export table from guest memory (version-safe),
  * plant a breakpoint at NtSetInformationProcess,
  * on each hit, read arg2 (the info class) and the calling process name,
  * when it is class 9 from services.exe (the SCM starting an account service),
    single-step-trace the call and report whether it returns (with what status),
    blocks, or faults -- symbolising each address against the kernel exports.
"""
import sys, time, struct
sys.path.insert(0, '/home/claude/vm')
from w2kdbg import Dbg, MemError

KPCR_SELF_THREAD = 0xffdff124      # fs:[0x124] -> current KTHREAD (verified via IoGetCurrentProcess)
KTHREAD_PROCESS  = 0x44            # KTHREAD+0x44 -> EPROCESS      (verified via IoGetCurrentProcess)
EPROC_PID        = 0x9c            # EPROCESS+0x9c -> UniqueProcessId (verified via PsGetProcessId)
EPROC_IMAGENAME  = 0x1fc           # EPROCESS+0x1fc -> ImageFileName[16] (classic W2K; verified live below)
KBASE            = 0x80400000

def parse_guest_exports(d, base=KBASE):
    """Read the PE export directory straight out of guest kernel memory."""
    mz = d.read_mem(base, 2)
    if mz != b'MZ':
        raise RuntimeError('no MZ at %08x (kernel not mapped yet?)' % base)
    e_lfanew = struct.unpack('<I', d.read_mem(base+0x3c, 4))[0]
    pe = base + e_lfanew
    if d.read_mem(pe, 4) != b'PE\0\0':
        raise RuntimeError('no PE at %08x' % pe)
    opt = pe + 24
    # export dir is data directory 0, at opt+96 (PE32)
    exp_rva, exp_sz = struct.unpack('<II', d.read_mem(opt+96, 8))
    ed = base + exp_rva
    nfuncs, nnames = struct.unpack('<II', d.read_mem(ed+20, 8))
    af_rva, an_rva, ao_rva = struct.unpack('<III', d.read_mem(ed+28, 12))
    af = base + af_rva; an = base + an_rva; ao = base + ao_rva
    names_tbl = d.read_mem(an, 4*nnames)
    ord_tbl   = d.read_mem(ao, 2*nnames)
    func_tbl  = d.read_mem(af, 4*nfuncs)
    syms = {}
    for i in range(nnames):
        nrva = struct.unpack_from('<I', names_tbl, i*4)[0]
        nm = d.cstr(base+nrva, 64).decode('latin1')
        oi = struct.unpack_from('<H', ord_tbl, i*2)[0]
        frva = struct.unpack_from('<I', func_tbl, oi*4)[0]
        syms[nm] = base + frva
    return syms

def build_symlist(syms):
    return sorted((va, nm) for nm, va in syms.items())

def sym(symlist, addr):
    if addr < KBASE or addr >= KBASE+0x400000:
        return '%08x' % addr
    lo, hi = 0, len(symlist)
    while lo < hi:
        mid = (lo+hi)//2
        if symlist[mid][0] <= addr: lo = mid+1
        else: hi = mid
    if lo == 0: return '%08x' % addr
    va, nm = symlist[lo-1]
    return '%s+0x%x' % (nm, addr-va)

def cur_proc(d):
    kt = d.u32(KPCR_SELF_THREAD)
    ep = d.u32(kt + KTHREAD_PROCESS)
    pid = d.u32(ep + EPROC_PID)
    name = d.read_mem(ep + EPROC_IMAGENAME, 16)
    name = name.split(b'\0')[0].decode('latin1', 'replace')
    return kt, ep, pid, name

def main():
    d = Dbg()                      # connects; guest halts
    print('[*] connected; guest halted for setup')
    syms = parse_guest_exports(d)
    symlist = build_symlist(syms)
    nsip = syms.get('NtSetInformationProcess')
    print('[*] kernel exports: %d   NtSetInformationProcess=%08x' % (len(syms), nsip or 0))
    # sanity: current process name at this halt
    try:
        kt, ep, pid, name = cur_proc(d)
        print('[*] current proc @halt: kthread=%08x eproc=%08x pid=%d name=%r' % (kt, ep, pid, name))
    except MemError as e:
        print('[!] cur_proc failed:', e)

    # Arm a hardware breakpoint at the Nt entry.
    d.set_hwbp(nsip)
    print('[*] hw bp armed at NtSetInformationProcess; continuing, waiting for class==9 from services.exe ...')
    d.set_timeout(600)

    seen = 0
    while True:
        d.cont(wait=False)
        body = d.wait_stop()
        r = d.read_regs()
        eip = r['eip']; esp = r['esp']
        if eip != nsip:
            print('[!] unexpected stop @%08x (%s): %s' % (eip, sym(symlist, eip), body.decode('latin1','replace')[:40]))
            # keep going
            continue
        cls = d.u32(esp+8)
        try:
            kt, ep, pid, name = cur_proc(d)
        except MemError:
            name = '?'; pid = -1
        seen += 1
        if cls == 9:
            print('[HIT] NtSetInformationProcess class=9 caller=%r pid=%d esp=%08x' % (name, pid, esp))
        if not (cls == 9 and name.lower().startswith('services')):
            # not our call; step over the breakpoint and continue
            # (single-step once past the bp site so cont doesn't immediately re-trap)
            d.del_hwbp(nsip); d.step(); d.set_hwbp(nsip)
            continue

        # ---- This is the SCM applying an account-service token. Dissect it. ----
        print('\n==== SCM token assignment caught ====')
        retaddr = d.u32(esp)
        hProc  = d.u32(esp+4)
        pInfo  = d.u32(esp+0xc)
        cbInfo = d.u32(esp+0x10)
        print('  retaddr=%08x (%s)  hProc=%08x  pInfo=%08x  cb=%d' %
              (retaddr, sym(symlist, retaddr), hProc, pInfo, cbInfo))
        try:
            tok = d.u32(pInfo); thr = d.u32(pInfo+4)
            print('  PROCESS_ACCESS_TOKEN: Token=%08x Thread=%08x' % (tok, thr))
        except MemError as e:
            print('  (could not read PROCESS_ACCESS_TOKEN: %s)' % e)

        # single-step trace
        print('  --- single-step trace (sym, eip) ---')
        d.del_hwbp(nsip)
        entry_kt = kt
        last = []
        MAX = 6000
        outcome = None
        for i in range(MAX):
            d.step()
            rr = d.read_regs()
            ip = rr['eip']
            last.append(ip)
            # returned to caller?
            if ip == retaddr:
                outcome = ('return', rr['eax'])
                break
            # dropped to user mode (fault unwound to usermode, or sysexit)?
            if ip < 0x80000000:
                outcome = ('usermode', ip, rr['eax'])
                break
            # thread switched away (blocked)? current thread changed
            if i % 200 == 199:
                try:
                    nkt = d.u32(KPCR_SELF_THREAD)
                except MemError:
                    nkt = entry_kt
                if nkt != entry_kt:
                    outcome = ('switched', ip, nkt)
                    break
        else:
            outcome = ('cap', last[-1])

        # print a compressed trail: collapse runs within the same symbol
        trail = []
        for ip in last:
            s = sym(symlist, ip).split('+')[0]
            if not trail or trail[-1][0] != s:
                trail.append([s, ip, 1])
            else:
                trail[-1][2] += 1
        print('  trail (%d steps, %d regions):' % (len(last), len(trail)))
        for s, ip0, cnt in trail[-40:]:
            print('      %-32s first=%08x x%d' % (s, ip0, cnt))
        print('  OUTCOME:', outcome[0], ' '.join('%08x'%x if isinstance(x,int) else str(x) for x in outcome[1:]))
        if outcome[0] == 'return':
            st = outcome[1]
            print('  >>> NtSetInformationProcess returned NTSTATUS=0x%08x' % st)
        elif outcome[0] == 'switched':
            print('  >>> thread blocked/switched at %s (%08x) -- inspecting wait' % (sym(symlist, outcome[1]), outcome[1]))
        elif outcome[0] == 'cap':
            print('  >>> step cap hit; last eip=%08x (%s)' % (outcome[1], sym(symlist, outcome[1])))
        break

    d.close(resume=False)

if __name__ == '__main__':
    main()
