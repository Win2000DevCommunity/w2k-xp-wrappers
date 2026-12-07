#!/usr/bin/env python3
# Catch the wudfpf bug-3 crash live: breakpoint IoGetAttachedDevice + KeBugCheckEx,
# walk each device's AttachedDevice chain, and when it hits the bad node (~0x16700)
# dump the caller, the device object, the whole chain, and a stack slice.
import sys, time
from w2kdbg import Dbg, REGS

IoGetAttachedDevice = 0x8041E7D6
KeBugCheckEx        = 0x8042AC72
ADEV = 0x10          # DEVICE_OBJECT.AttachedDevice offset (W2K x86)

def walk_chain(d, dev, maxhops=20):
    chain=[dev]; cur=dev
    for _ in range(maxhops):
        try: nxt=d.u32(cur+ADEV)
        except Exception: chain.append(('UNREADABLE', cur+ADEV)); return chain, True
        if nxt==0: return chain, False
        chain.append(nxt)
        if nxt < 0x80000000:   # user-space / bogus kernel ptr => the bad node
            return chain, True
        cur=nxt
    return chain, True   # cycle / too long

def dump_mem(d, addr, n, label):
    try: b=d.read_mem(addr,n)
    except Exception as ex:
        print("    %s @%08x UNREADABLE (%s)"%(label,addr,ex)); return
    print("    %s @%08x:"%(label,addr))
    for i in range(0,len(b),16):
        row=b[i:i+16]
        print("      +%02x %s"%(i,' '.join('%02x'%x for x in row)))

def main():
    log=open('/home/claude/vm/dbg_umdf.out','w')
    def P(*a):
        s=' '.join(str(x) for x in a); print(s); log.write(s+'\n'); log.flush()
    d=Dbg(timeout=240)
    P('[*] attached, eip=%08x'%d.read_regs()['eip'])
    d.set_swbp(IoGetAttachedDevice)
    d.set_swbp(KeBugCheckEx)
    P('[*] bp IoGetAttachedDevice @%08x, KeBugCheckEx @%08x'%(IoGetAttachedDevice,KeBugCheckEx))
    d.cont(wait=False)
    P('[*] resumed; now run `drvload pf` in the VM...')
    hits=0
    while True:
        try: body=d.wait_stop()
        except Exception as ex: P('[!] wait err/timeout:',ex); break
        r=d.read_regs(); eip=r['eip']; esp=r['esp']
        if abs(eip-KeBugCheckEx)<2:
            a=[d.u32(esp+4+4*k) for k in range(5)]
            P('\n[X] KeBugCheckEx code=%08x args=[%08x %08x %08x %08x]'%(a[0],a[1],a[2],a[3],a[4]))
            dump_mem(d,esp,0x80,'stack@KeBugCheckEx')
            break
        # IoGetAttachedDevice hit
        caller=d.u32(esp); dev=d.u32(esp+4)
        chain,bad=walk_chain(d,dev)
        if not bad:
            hits+=1
            d.cont(wait=False); continue
        P('\n[!!] BAD IoGetAttachedDevice call #%d'%hits)
        P('   caller(retaddr)=%08x  deviceObject(arg)=%08x'%(caller,dev))
        P('   AttachedDevice chain: '+' -> '.join('%08x'%c if isinstance(c,int) else str(c) for c in chain))
        dump_mem(d,dev,0x60,'deviceObject[arg]')
        # the bad node
        badnode=None
        for c in chain:
            if isinstance(c,int) and c<0x80000000: badnode=c; break
        if badnode is not None:
            P('   >>> bad AttachedDevice value = %08x (user/bogus)'%badnode)
        dump_mem(d,esp,0xC0,'stack@IoGetAttachedDevice')
        # scan stack for non-ntoskrnl kernel return addrs (likely wudfpf / wk.sys)
        P('   stack return-address scan (addrs >=0x80000000 not in ntoskrnl .text):')
        sb=d.read_mem(esp,0x200)
        import struct
        for i in range(0,len(sb)-3,4):
            v=struct.unpack_from('<I',sb,i)[0]
            if 0x80000000<=v<0xA0000000 and not (0x80400000<=v<0x804d0000):
                P('      [esp+%03x]=%08x'%(i,v))
        break
    P('[*] done; guest left halted.')
    log.close()

if __name__=='__main__': main()
