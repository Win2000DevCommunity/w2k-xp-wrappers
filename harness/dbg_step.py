#!/usr/bin/env python3
"""Single-step wlset's NdisRequest call to see the exact dispatch + hang/crash."""
import sys, re
from w2kdbg import Dbg

def read_ndis_base(d):
    data=open('/home/claude/vm/serial.log','rb').read().decode('latin1')
    data=''.join(c for c in data if 32<=ord(c)<127 or c=='\n')
    for c in [int(x,16) for x in re.findall(r'ndisbase=0x([0-9a-fA-F]+)',data)]:
        try:
            if d.read_mem(c+0x1aa2e,4)==bytes.fromhex('8b442408'): return c
        except: pass
    return None

def modname(a):
    if 0x80400000<=a<0x80600000: return 'ntos'
    if 0xbff24000<=a<0xbff80000: return 'ndis'
    if 0xf23e0000<=a<0xf2400000: return 'wlset'
    if 0xf0000000<=a<0xff000000: return 'drv'
    return '?'

def main():
    d=Dbg(timeout=180)
    ndis=read_ndis_base(d)
    print('[*] ndis base=%s'%(hex(ndis) if ndis else '?'), flush=True)
    nreq=ndis+0x1aa2e
    d.set_swbp(nreq)
    print('[*] bp NdisRequest @%08x; resuming -- click OK now'%nreq, flush=True)
    d.cont(wait=False)
    # catch wlset's call
    for _ in range(20):
        try: d.wait_stop()
        except Exception as e: print('[!] timeout waiting for wlset call:',e); return
        r=d.read_regs(); esp=r['esp']; ret=d.u32(esp)
        if 0xf23e0000<=ret<0xf2400000:
            print('[*] caught wlset NdisRequest: ret=%08x a1=%08x a2=%08x'%(ret,d.u32(esp+4),d.u32(esp+8)), flush=True)
            break
        d.cont(wait=False)
    else:
        print('[!] never caught a wlset call'); return
    # now single-step and log
    d.del_swbp(nreq)   # remove so stepping isn't confused
    print('[*] single-stepping NdisRequest:', flush=True)
    for i in range(80):
        r=d.read_regs(); eip=r['eip']
        bytestr=d.read_mem(eip,6).hex()
        print('  %2d %08x [%-4s] eax=%08x ecx=%08x edx=%08x esp=%08x  %s'%(
            i,eip,modname(eip),r['eax'],r['ecx'],r['edx'],r['esp'],bytestr), flush=True)
        try:
            d.step()
        except Exception as e:
            print('  [!] step failed (likely fault/block): %s'%e); break
    print('[*] done.', flush=True)
    d.close(resume=False)

if __name__=='__main__':
    main()
