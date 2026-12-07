#!/usr/bin/env python3
# Catch the wudfpf bug-3 crash by breakpointing ONLY KeBugCheckEx (cold -> guest
# runs full speed, keyboard works). At the crash: read args, find the KiTrap0E
# trap frame (by locating faulting EIP 0x8041e7da on the stack), extract the
# faulting registers + stack, and map every return address to its module by
# scanning memory down to the 'MZ' header. Leaves the guest halted.
import sys, time, struct
from w2kdbg import Dbg

KeBugCheckEx = 0x8042AC72
FAULT_EIP    = 0x8041E7DA   # IoGetAttachedDevice+4 (mov ecx,[eax+0x10])
NTOS_LO, NTOS_HI = 0x80400000, 0x804D0000

def modbase(d, addr):
    """scan down from addr to find an 'MZ' PE header; return (base, name) or (None,None)"""
    page = addr & 0xFFFFF000
    for _ in range(0x60):   # up to ~384KB back
        try:
            if d.read_mem(page,2)==b'MZ':
                # read export name or just return base
                return page
        except Exception: pass
        page -= 0x1000
    return None

def main():
    out=open('/home/claude/vm/dbg_umdf2.out','w')
    def P(*a):
        s=' '.join(str(x) for x in a); print(s); out.write(s+'\n'); out.flush()
    d=Dbg(timeout=300)
    P('[*] attached eip=%08x'%d.read_regs()['eip'])
    # make sure stale bp is gone, set only KeBugCheckEx
    d.del_swbp(FAULT_EIP-4); d.del_swbp(0x8041E7D6)
    d.set_swbp(KeBugCheckEx)
    P('[*] bp KeBugCheckEx @%08x only; resuming. Run `drvload pf` now.'%KeBugCheckEx)
    d.cont(wait=False)
    body=d.wait_stop()
    r=d.read_regs(); esp=r['esp']
    P('\n[X] STOP eip=%08x esp=%08x'%(r['eip'],esp))
    args=[d.u32(esp+4+4*k) for k in range(5)]
    P('    KeBugCheckEx(code=%08x, %08x, %08x, %08x, %08x)'%tuple(args))
    P('    => 0x%X IRQL_NOT_LESS_OR_EQUAL: refAddr=%08x irql=%d access=%s faultEIP=%08x'%(
        args[0],args[1],args[2],'write' if args[3] else 'read',args[4]))
    # scan the kernel stack for the trap frame (Eip field == faultEIP)
    P('[*] scanning stack for KiTrap0E trap frame (Eip==%08x)...'%args[4])
    stack=d.read_mem(esp, 0x800)
    tf=None
    for i in range(0,len(stack)-4,4):
        if struct.unpack_from('<I',stack,i)[0]==args[4]:
            tf=esp+i; P('    found faultEIP on stack at %08x'%tf)
            # KTRAP_FRAME on W2K: ...Eip@0x68, SegCs@0x6C, EFlags@0x70, HardwareEsp@0x74, HardwareSegSs@0x78
            # but we matched the Eip slot directly; dump the trapframe region around it
            base=tf-0x68
            P('    KTRAP_FRAME guess base=%08x'%base)
            try:
                eax=d.u32(base+0x5C); ecx=d.u32(base+0x60); edx=d.u32(base+0x58)
                ebx=d.u32(base+0x54); esi=d.u32(base+0x4C); edi=d.u32(base+0x48)
                ebp=d.u32(base+0x64); hesp=d.u32(tf+0xC);
                P('    trap regs: eax=%08x ebx=%08x ecx=%08x edx=%08x esi=%08x edi=%08x ebp=%08x'%(eax,ebx,ecx,edx,esi,edi,ebp))
                P('    faulting eax(deviceObject being walked)=%08x  HardwareEsp=%08x'%(eax,hesp))
            except Exception as e: P('    tf read err',e)
            break
    if tf is None: P('    (faultEIP not found on stack)')
    # dump return-address chain from the raw stack, mapping modules
    P('[*] stack return-address scan (kernel code ptrs) with module mapping:')
    seen_bases={}
    for i in range(0,len(stack)-4,4):
        v=struct.unpack_from('<I',stack,i)[0]
        if 0x80400000<=v<0xA0000000:
            tag='ntoskrnl' if NTOS_LO<=v<NTOS_HI else None
            if tag is None:
                b=seen_bases.get(v>>16)
                if b is None:
                    b=modbase(d,v); seen_bases[v>>16]=b
                tag='mod@%08x+%x'%(b, v-b) if b else 'mod?'
            if tag!='ntoskrnl' or True:
                P('      [esp+%03x]=%08x  %s'%(i,v,tag))
    P('[*] leaving guest halted for follow-up reads.')
    out.close()

if __name__=='__main__': main()
