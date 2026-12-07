#!/usr/bin/env python3
# Catch wk.sys's guard bugcheck 0x00DEAD01 and inspect: the device object being
# walked (Type/name/fields), its AttachedDevice chain, and the call stack (to find
# the wudfpf/wudfrd frame that triggered it). BP only KeBugCheckEx (cold).
import struct
from w2kdbg import Dbg
KeBugCheckEx=0x8042AC72
def modinfo(d,addr):
    base=addr & 0xFFFFF000
    for _ in range(0x140):
        try:
            if d.read_mem(base,2)==b'MZ':
                e=struct.unpack_from('<I',d.read_mem(base+0x3c,4),0)[0]
                exprva=struct.unpack_from('<I',d.read_mem(base+e+24+96,4),0)[0]
                nm='?'
                if exprva:
                    nr=struct.unpack_from('<I',d.read_mem(base+exprva+12,4),0)[0]
                    nm=d.cstr(base+nr,32).decode('latin1','replace')
                return base,nm
        except Exception: pass
        base-=0x1000
    return None,None
def main():
    out=open('/home/claude/vm/dbg_dead.out','w')
    def P(*a):
        s=' '.join(str(x) for x in a); print(s); out.write(s+'\n'); out.flush()
    d=Dbg(timeout=300)
    P('[*] attached eip=%08x'%d.read_regs()['eip'])
    d.set_hwbp(KeBugCheckEx)
    P('[*] bp KeBugCheckEx; run drvload wk then drvload pf')
    d.cont(wait=False)
    while True:
        d.wait_stop(); r=d.read_regs(); esp=r['esp']
        args=[d.u32(esp+4+4*k) for k in range(5)]
        if args[0]!=0x00DEAD01:
            P('[.] bugcheck %08x (not ours) - continue'%args[0]); d.cont(wait=False); continue
        badnode,origdev,caller=args[1],args[2],args[3]
        P('\n[X] 0x00DEAD01 badNode=%08x device=%08x caller=%08x'%(badnode,origdev,caller))
        cb,cn=modinfo(d,caller); P('    caller = %s+%x'%(cn or '?',(caller-cb) if cb else 0))
        # inspect device object
        try:
            b=d.read_mem(origdev,0x60)
            typ=struct.unpack_from('<H',b,0)[0]; sz=struct.unpack_from('<H',b,2)[0]
            P('    device Type=%d (3=DEVICE,5=FILE) Size=%d'%(typ,sz))
            P('      +00 %s'%b[:0x20].hex())
            P('      +20 %s'%b[0x20:0x40].hex())
            P('      +40 %s'%b[0x40:0x60].hex())
            drvobj=struct.unpack_from('<I',b,4)[0]   # DEVICE_OBJECT.DriverObject @ +4
            P('    DriverObject @+4 = %08x'%drvobj)
            if drvobj>0x80000000:
                db=d.read_mem(drvobj,0x40)
                # DRIVER_OBJECT.DriverName UNICODE_STRING @ +0x38? and DriverStart@+0x18
                dstart=struct.unpack_from('<I',db,0x18)[0]
                mb,mn=modinfo(d,dstart) if dstart>0x80000000 else (None,None)
                P('    DriverObject.DriverStart=%08x module=%s'%(dstart,mn))
        except Exception as e: P('    device read err',e)
        # walk chain
        P('    AttachedDevice chain:')
        cur=origdev
        for _ in range(12):
            try: nxt=d.u32(cur+0x10)
            except Exception: P('      %08x +0x10 UNREADABLE'%cur); break
            P('      %08x -> %08x%s'%(cur,nxt,'  <<< BAD' if nxt and nxt<0x80000000 else ''))
            if nxt==0 or nxt<0x80000000: break
            cur=nxt
        # stack scan for module-mapped return addresses (find wudfpf/wudfrd caller)
        P('    stack return-address scan (non-ntoskrnl modules):')
        try: stk=d.read_mem(esp,0x200)
        except Exception:
            stk=b''
            for o in range(0,0x200,0x40):
                try: stk+=d.read_mem(esp+o,0x40)
                except Exception: break
        seen={}
        for i in range(0,len(stk)-4,4):
            v=struct.unpack_from('<I',stk,i)[0]
            if 0x80400000<=v<0xff000000 and not (0x80400000<=v<0x804d0000):
                k=v&0xff0000
                if k not in seen: seen[k]=modinfo(d,v)
                mb,mn=seen[k]
                if mn and mn.lower() not in ('?','hal.dll'):
                    P('      [esp+%03x]=%08x  %s+%x'%(i,v,mn,(v-mb) if mb else 0))
        P('[*] done; halted.'); break
    out.close()
if __name__=='__main__': main()
