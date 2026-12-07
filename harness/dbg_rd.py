#!/usr/bin/env python3
# Catch wudfrd's crash. BP KeBugCheckEx; on a 0x50/0xA/0x1E dump the trap frame
# (faulting regs) + a module-mapped call stack to find the wudfrd frame & the NULL.
import struct
from w2kdbg import Dbg
KeBugCheckEx=0x8042AC72
TF={'Edi':0x54,'Esi':0x58,'Ebx':0x5c,'Ebp':0x60,'Eax':0x44,'Ecx':0x40,'Edx':0x3c,
    'Eip':0x68,'SegCs':0x6c,'HwEsp':0x74}
def modinfo(d,a):
    base=a&0xFFFFF000
    for _ in range(0x160):
        try:
            if d.read_mem(base,2)==b'MZ':
                e=struct.unpack_from('<I',d.read_mem(base+0x3c,4),0)[0]
                xr=struct.unpack_from('<I',d.read_mem(base+e+24+96,4),0)[0]
                nm='?'
                if xr:
                    nr=struct.unpack_from('<I',d.read_mem(base+xr+12,4),0)[0]; nm=d.cstr(base+nr,32).decode('latin1','replace')
                return base,nm
        except Exception: pass
        base-=0x1000
    return None,None
def main():
    out=open('/home/claude/vm/dbg_rd.out','w')
    def P(*a):
        s=' '.join(str(x) for x in a); print(s); out.write(s+'\n'); out.flush()
    d=Dbg(timeout=320); P('[*] attached %08x'%d.read_regs()['eip'])
    d.set_hwbp(KeBugCheckEx); P('[*] bp KeBugCheckEx; load wk, pf, rd'); d.cont(wait=False)
    while True:
        d.wait_stop(); r=d.read_regs(); esp=r['esp']
        args=[d.u32(esp+4+4*k) for k in range(5)]
        P('\n[X] bugcheck %08x args=[%08x %08x %08x %08x]'%tuple(args))
        code=args[0]
        feip = args[3] if code in (0x50,) else (args[4] if code==0x0A else args[2] if code==0x1E else 0)
        P('    faultEIP guess=%08x'%feip)
        # trap frame
        stk=d.read_mem(esp,0xB00); tf=None
        if feip:
            for i in range(0,len(stk)-4,4):
                if struct.unpack_from('<I',stk,i)[0]==feip:
                    cand=esp+i-TF['Eip']
                    try:
                        if d.u32(cand+TF['SegCs'])&0xffff==8: tf=cand; break
                    except Exception: pass
        if tf:
            reg={k:d.u32(tf+o) for k,o in TF.items()}
            P('    TRAP eax=%08x ecx=%08x edx=%08x ebx=%08x esi=%08x edi=%08x ebp=%08x HwEsp=%08x'%(
                reg['Eax'],reg['Ecx'],reg['Edx'],reg['Ebx'],reg['Esi'],reg['Edi'],reg['Ebp'],reg['HwEsp']))
            hwesp=reg['HwEsp']
            P('    faulting-stack return chain (modules):')
            try: fs=d.read_mem(hwesp,0x180)
            except Exception: fs=b''
            seen={}
            for i in range(0,len(fs)-4,4):
                v=struct.unpack_from('<I',fs,i)[0]
                if 0x80000000<=v<0xff000000:
                    if 0x80400000<=v<0x804d0000: lab='ntoskrnl+%x'%(v-0x80400000)
                    else:
                        k=v&0xff0000
                        if k not in seen: seen[k]=modinfo(d,v)
                        mb,mn=seen[k]; lab='%s+%x'%(mn or '?',(v-mb) if mb else 0)
                    if 'ntoskrnl' not in lab or i<0x40:
                        P('      [+%03x] %08x %s'%(i,v,lab))
        else:
            P('    (no trap frame; raw stack modules:)')
            seen={}
            for i in range(0,len(stk)-4,4):
                v=struct.unpack_from('<I',stk,i)[0]
                if 0x80000000<=v<0xff000000 and not(0x80400000<=v<0x804d0000):
                    k=v&0xff0000
                    if k not in seen: seen[k]=modinfo(d,v)
                    mb,mn=seen[k]
                    if mn and mn.lower() not in ('?','hal.dll'): P('      [+%03x] %08x %s+%x'%(i,v,mn,(v-mb) if mb else 0))
        break
    P('[*] halted.'); out.close()
if __name__=='__main__': main()
