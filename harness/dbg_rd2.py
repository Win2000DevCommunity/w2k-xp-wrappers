#!/usr/bin/env python3
# Clean capture of wudfrd's 0x50 (NULL object -> ntoskrnl 0x8044f6ed). Find trap
# frame, dump faulting registers + the faulting-stack return chain, and locate the
# wudfrd frame. Minimal module scans (cached) to avoid hangs.
import struct
from w2kdbg import Dbg
KeBugCheckEx=0x8042AC72
_cache={}
def modinfo(d,a):
    k=a&0xFFF00000
    if k in _cache:
        b,n=_cache[k]
        if b and b<=a: return b,n
    base=a&0xFFFFF000
    for _ in range(0x40):
        try:
            if d.read_mem(base,2)==b'MZ':
                e=struct.unpack_from('<I',d.read_mem(base+0x3c,4),0)[0]
                if d.read_mem(base+e,2)==b'PE':
                    xr=struct.unpack_from('<I',d.read_mem(base+e+24+96,4),0)[0]; nm='?'
                    if xr:
                        try: nr=struct.unpack_from('<I',d.read_mem(base+xr+12,4),0)[0]; nm=d.cstr(base+nr,24).decode('latin1','replace')
                        except Exception: pass
                    _cache[k]=(base,nm); return base,nm
        except Exception: pass
        base-=0x1000
    _cache[k]=(None,None); return None,None
def main():
    out=open('/home/claude/vm/dbg_rd2.out','w')
    def P(*a):
        s=' '.join(str(x) for x in a); print(s); out.write(s+'\n'); out.flush()
    d=Dbg(timeout=320); P('[*] attached %08x'%d.read_regs()['eip'])
    d.set_hwbp(KeBugCheckEx); P('[*] bp KeBugCheckEx; load wk,pf,rd'); d.cont(wait=False)
    d.wait_stop(); esp=d.read_regs()['esp']
    code=d.u32(esp+4); P1=d.u32(esp+8); P2=d.u32(esp+0xc); P3=d.u32(esp+0x10)
    P('[X] bugcheck=%08x ref=%08x rw=%d faultEIP=%08x'%(code,P1,P2,P3))
    feip=P3
    # trap frame
    stk=d.read_mem(esp,0x380); tf=None
    for i in range(0,len(stk)-4,4):
        if struct.unpack_from('<I',stk,i)[0]==feip:
            cand=esp+i-0x68
            try:
                if d.u32(cand+0x6c)&0xffff==8: tf=cand; break
            except Exception: pass
    if not tf: P('[!] no trap frame'); out.close(); return
    eax=d.u32(tf+0x44); ecx=d.u32(tf+0x40); edx=d.u32(tf+0x3c); ebx=d.u32(tf+0x5c)
    esi=d.u32(tf+0x58); edi=d.u32(tf+0x54); ebp=d.u32(tf+0x60); hwesp=d.u32(tf+0x74)
    P('    FAULT eax=%08x ecx=%08x edx=%08x ebx=%08x esi=%08x edi=%08x ebp=%08x hwesp=%08x'%(eax,ecx,edx,ebx,esi,edi,ebp,hwesp))
    P('    (object arg that is NULL -> reads [obj-0x10]=%08x)'%P1)
    # follow ebp chain for a clean backtrace
    P('    EBP-chain backtrace:')
    fp=ebp
    for _ in range(14):
        if fp<0x80000000 or fp>0xff000000: break
        try:
            nf=d.u32(fp); ra=d.u32(fp+4)
        except Exception: break
        if 0x80400000<=ra<0x804d0000: lab='ntoskrnl+%x'%(ra-0x80400000)
        else:
            mb,mn=modinfo(d,ra); lab='%s+%x'%(mn or '?',(ra-mb) if mb else 0)
        P('      fp=%08x ret=%08x  %s'%(fp,ra,lab))
        if nf<=fp: break
        fp=nf
    P('[*] halted.'); out.close()
if __name__=='__main__': main()
