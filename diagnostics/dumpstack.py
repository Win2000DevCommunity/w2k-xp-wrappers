#!/usr/bin/env python3
# dumpstack.py -- raw dump of the deepest part of LOADTEST's user stack, with
# every 4-byte value classified, to reveal the system-DLL (ntdll/kernel32) wait
# frame below the osetup frames. Reuses the CR3 found earlier (hard-coded here
# but re-derived to be safe). Read-only via QMP pmemsave.
import socket, json, os, struct
SOCK="/home/claude/vm/mon-fresh.sock"; TMP="/tmp/claude-0/ds.bin"; TOTAL=0x40000000; WIN=0x08000000
def conn():
    s=socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(120)
    f=s.makefile('rwb',buffering=0); f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline(); return f
f=conn()
def pmemsave(addr,size,path):
    f.write(json.dumps({"execute":"pmemsave","arguments":{"val":addr,"size":size,"filename":path}}).encode()+b"\n")
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: return m
def pr(addr,n):
    if "error" in pmemsave(addr,n,TMP): return b""
    d=open(TMP,'rb').read()
    try: os.remove(TMP)
    except: pass
    return d
# find EPROCESS/CR3
cands=[]; base=0
while base<TOTAL:
    sz=min(WIN,TOTAL-base)
    if "error" not in pmemsave(base,sz,TMP):
        data=open(TMP,'rb').read(); st=0
        while True:
            i=data.find(b"LOADTEST.EXE",st)
            if i<0: break
            cands.append(base+i-0x1FC); st=i+1
        os.remove(TMP)
    base+=sz
cr3=None; ep=None
for c in cands:
    hdr=pr(c,4); cc=pr(c+0x18,4)
    if len(hdr)>=4 and len(cc)>=4:
        v=struct.unpack_from("<I",cc,0)[0]
        if hdr[0]==3 and v and (v&0xFFF)==0 and v<TOTAL: cr3=v; ep=c; break
print("EPROCESS=0x%x CR3=0x%x"%(ep,cr3))
def v2p(va):
    d=pr((cr3&0xFFFFF000)+((va>>22)&0x3FF)*4,4)
    if len(d)<4: return None
    pde=struct.unpack_from("<I",d,0)[0]
    if not(pde&1): return None
    if pde&0x80: return (pde&0xFFC00000)|(va&0x3FFFFF)
    d=pr((pde&0xFFFFF000)+((va>>12)&0x3FF)*4,4)
    if len(d)<4: return None
    pte=struct.unpack_from("<I",d,0)[0]
    if not(pte&1): return None
    return (pte&0xFFFFF000)|(va&0xFFF)
def vr(va,n):
    out=b""
    while n>0:
        p=v2p(va)
        if p is None: break
        k=min(n,0x1000-(va&0xFFF)); out+=pr(p,k); va+=k; n-=k
    return out
def cls(v):
    if 0x10000000<=v<0x10600000: return "OSETUP +0x%x"%(v-0x10000000)
    if 0x77e00000<=v<0x78000000: return "kernel32?"
    if 0x77f00000<=v<0x78100000: return "ntdll?"
    if 0x7c800000<=v<0x7ca00000: return "kernel32/ntdll?"
    if 0x77000000<=v<0x7fff0000: return "sysdll 0x%08x"%v
    if 0x00100000<=v<0x00140000: return "stack-ptr"
    return ""
# dump 0x12f850..0x12fa10
lo=0x12f850; hi=0x12fa10
data=vr(lo,hi-lo)
print("=== raw stack 0x%x..0x%x ==="%(lo,hi))
for o in range(0,len(data)-3,4):
    v=struct.unpack_from("<I",data,o)[0]; c=cls(v)
    if c: print("  @0x%08x  0x%08x  %s"%(lo+o,v,c))
