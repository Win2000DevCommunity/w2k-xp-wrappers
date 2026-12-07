#!/usr/bin/env python3
# Clean capture of the wudfpf 0xA crash. BP only KeBugCheckEx (cold). On the
# 0xA hit, locate the KiTrap0E KTRAP_FRAME, read the faulting Eax (the bad chain
# node), HardwareEsp (faulting stack), then: (a) the original device object arg,
# (b) IoGetAttachedDevice's caller, (c) a module-labelled return-address chain.
import sys, time, struct
from w2kdbg import Dbg

KeBugCheckEx = 0x8042AC72
IGAD         = 0x8041E7D6        # IoGetAttachedDevice entry
FAULT_EIP    = 0x8041E7DA        # +4 the faulting mov
NTOS_LO, NTOS_HI = 0x80400000, 0x804D0000
# KTRAP_FRAME offsets (W2K x86)
TF={'Edx':0x3c,'Ecx':0x40,'Eax':0x44,'Edi':0x54,'Esi':0x58,'Ebx':0x5c,'Ebp':0x60,
    'ErrCode':0x64,'Eip':0x68,'SegCs':0x6c,'EFlags':0x70,'HwEsp':0x74}

_mz={}
def modinfo(d, addr):
    key=addr>>12
    base=addr & 0xFFFFF000
    for _ in range(0x80):
        try:
            if d.read_mem(base,2)==b'MZ':
                name=modname(d,base)
                return base,name
        except Exception: pass
        base-=0x1000
    return None,None
def modname(d, base):
    try:
        e=struct.unpack_from('<I',d.read_mem(base+0x3c,4),0)[0]
        opt=base+e+24
        exprva=struct.unpack_from('<I',d.read_mem(opt+96,4),0)[0]
        if not exprva: return '?'
        nmrva=struct.unpack_from('<I',d.read_mem(base+exprva+12,4),0)[0]
        return d.cstr(base+nmrva,32).decode('latin1','replace')
    except Exception: return '?'

def main():
    out=open('/home/claude/vm/dbg_umdf3.out','w')
    def P(*a):
        s=' '.join(str(x) for x in a); print(s); out.write(s+'\n'); out.flush()
    d=Dbg(timeout=300)
    P('[*] attached eip=%08x'%d.read_regs()['eip'])
    d.del_swbp(IGAD)                      # ensure no stale hot bp
    d.set_hwbp(KeBugCheckEx)
    P('[*] bp KeBugCheckEx only; run `drvload pf`')
    d.cont(wait=False)
    d.wait_stop()
    r=d.read_regs(); esp=r['esp']
    args=[d.u32(esp+4+4*k) for k in range(5)]
    P('\n[X] KeBugCheckEx code=%08x args=[%08x %08x %08x %08x]'%(args[0],args[1],args[2],args[3],args[4]))
    code=args[0]
    if code!=0x0A:
        P('    (not 0xA — got 0x%X; dumping stack and stopping)'%code)
        out.close(); return
    refaddr,irql,access,feip=args[1],args[2],args[3],args[4]
    P('    0xA IRQL_NOT_LESS_OR_EQUAL refAddr=%08x irql=%d access=%s faultEIP=%08x'%(refaddr,irql,'write' if access else 'read',feip))
    # find KTRAP_FRAME: scan kernel stack for a dword == faultEIP at TF Eip slot
    stack=d.read_mem(esp,0xA00)
    tfbase=None
    for i in range(0,len(stack)-4,4):
        if struct.unpack_from('<I',stack,i)[0]==feip:
            cand=esp+i-TF['Eip']
            # sanity: SegCs at cand+0x6c should be 0x8 (kernel CS)
            try:
                if d.u32(cand+TF['SegCs'])&0xffff==0x08:
                    tfbase=cand; break
            except Exception: pass
    if not tfbase:
        P('    [!] trap frame not found'); out.close(); return
    reg={k:d.u32(tfbase+off) for k,off in TF.items()}
    P('    TRAP FRAME @%08x'%tfbase)
    P('      eax=%08x ecx=%08x edx=%08x ebx=%08x esi=%08x edi=%08x ebp=%08x HwEsp=%08x'%(
        reg['Eax'],reg['Ecx'],reg['Edx'],reg['Ebx'],reg['Esi'],reg['Edi'],reg['Ebp'],reg['HwEsp']))
    hwesp=reg['HwEsp']
    caller=d.u32(hwesp)          # return addr -> IoGetAttachedDevice's caller
    origdev=d.u32(hwesp+4)       # IoGetAttachedDevice's PDEVICE_OBJECT arg
    cb,cn=modinfo(d,caller)
    P('    faulting eax (bad chain node being deref)=%08x'%reg['Eax'])
    P('    IoGetAttachedDevice caller=%08x (%s+%x)'%(caller, cn or '?', (caller-cb) if cb else 0))
    P('    original deviceObject arg=%08x'%origdev)
    # walk original device AttachedDevice chain (offset 0x10)
    P('    AttachedDevice chain from original device:')
    cur=origdev; seen=[]
    for _ in range(16):
        seen.append(cur)
        mb,mn=modinfo(d,cur) if cur<0x80000000 else (None,None)
        try: nxt=d.u32(cur+0x10)
        except Exception: P('      %08x -> [UNREADABLE +0x10]'%cur); break
        tag=''
        if cur<0x80000000: tag=' <<< BAD (user/bogus ptr!)'
        P('      dev %08x  AttachedDevice=%08x%s'%(cur,nxt,tag))
        if nxt==0 or cur<0x80000000: break
        cur=nxt
    # dump the original device object + the bad node
    def hexd(addr,n,lbl):
        try: b=d.read_mem(addr,n)
        except Exception as ex: P('    %s @%08x unreadable %s'%(lbl,addr,ex)); return
        P('    %s @%08x:'%(lbl,addr))
        for i in range(0,len(b),16): P('      +%02x %s'%(i,' '.join('%02x'%x for x in b[i:i+16])))
    hexd(origdev,0x50,'original deviceObject')
    # the bad node value
    P('    >>> faulting node = %08x ; its +0x10 = refAddr %08x'%(reg['Eax'],refaddr))
    # faulting-stack return chain, module-labelled
    P('    call stack from faulting HardwareEsp=%08x:'%hwesp)
    fstk=d.read_mem(hwesp,0x120)
    for i in range(0,len(fstk)-4,4):
        v=struct.unpack_from('<I',fstk,i)[0]
        if 0x80400000<=v<0xA0000000:
            if NTOS_LO<=v<NTOS_HI: lab='ntoskrnl+%x'%(v-0x80400000)
            else:
                mb,mn=modinfo(d,v); lab='%s+%x'%(mn or '?',(v-mb) if mb else 0)
            P('      [+%03x] %08x  %s'%(i,v,lab))
    P('[*] done; guest halted.')
    out.close()

if __name__=='__main__': main()
