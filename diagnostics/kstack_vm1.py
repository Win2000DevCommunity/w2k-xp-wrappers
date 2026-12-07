#!/usr/bin/env python3
# kstack.py -- recover the osetup.dll call chain of the blocked LOADTEST thread
# by reading guest physical RAM (QMP pmemsave), finding the LOADTEST EPROCESS,
# reading its CR3, walking its page tables and scanning the main-thread user
# stack for return addresses inside osetup (0x10000000-0x10600000). Read-only.
import socket, json, os, struct, sys
SEARCH=b'setup.ex'  # EPROCESS.ImageFileName (base, as launched)
EP_OFF=0x1FC

SOCK="/home/claude/vm/mon-fresh.sock"
TOTAL=0x40000000; WIN=0x08000000
TMP="/tmp/claude-0/ks_chunk.bin"; TMP2="/tmp/claude-0/ks_small.bin"
EP_IMAGENAME_OFF=EP_OFF; EP_CR3_OFF=0x18

def conn():
    s=socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(120)
    f=s.makefile('rwb',buffering=0); f.readline()
    f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline(); return f
def pmemsave(f,addr,size,path):
    f.write(json.dumps({"execute":"pmemsave","arguments":{"val":addr,"size":size,"filename":path}}).encode()+b"\n")
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: return m

f=conn()
def phys_read(addr,n):
    if "error" in pmemsave(f,addr,n,TMP2): return b""
    d=open(TMP2,'rb').read()
    try: os.remove(TMP2)
    except: pass
    return d

def find_eproc():
    cands=[]; base=0
    while base<TOTAL:
        sz=min(WIN,TOTAL-base)
        if "error" in pmemsave(f,base,sz,TMP): base+=sz; continue
        data=open(TMP,'rb').read(); start=0
        while True:
            i=data.find(SEARCH,start)
            if i<0: break
            cands.append(base+i-EP_IMAGENAME_OFF); start=i+1
        os.remove(TMP); base+=sz
    print("candidate matches:",len(cands))
    best=None
    for ep in cands:
        if ep<=0 or ep+0x300>TOTAL: continue
        hdr=phys_read(ep,4)
        c=phys_read(ep+EP_CR3_OFF,4)
        if len(hdr)<4 or len(c)<4: continue
        cr3=struct.unpack_from("<I",c,0)[0]
        if cr3 and (cr3&0xFFF)==0 and cr3<TOTAL:
            print("  ep=0x%x hdr0=0x%02x cr3=0x%x"%(ep,hdr[0],cr3))
            if hdr[0]==3: return ep,cr3
            if best is None: best=(ep,cr3)
    return best if best else (None,None)

ep,cr3=find_eproc()
if ep is None: print("not found"); sys.exit(1)
print("USING EPROCESS=0x%x CR3=0x%x"%(ep,cr3))

def v2p(va):
    pdb=cr3&0xFFFFF000
    d=phys_read(pdb+((va>>22)&0x3FF)*4,4)
    if len(d)<4: return None
    pde=struct.unpack_from("<I",d,0)[0]
    if not(pde&1): return None
    if pde&0x80: return (pde&0xFFC00000)|(va&0x3FFFFF)
    d=phys_read((pde&0xFFFFF000)+((va>>12)&0x3FF)*4,4)
    if len(d)<4: return None
    pte=struct.unpack_from("<I",d,0)[0]
    if not(pte&1): return None
    return (pte&0xFFFFF000)|(va&0xFFF)

def vread(va,n):
    out=b""
    while n>0:
        p=v2p(va)
        if p is None: break
        k=min(n,0x1000-(va&0xFFF))
        out+=phys_read(p,k); va+=k; n-=k
    return out

stack=None
for teb in (0x7FFDE000,0x7FFDD000,0x7FFDC000,0x7FFDB000,0x7FFDA000):
    t=vread(teb,12)
    if len(t)<12: continue
    sb=struct.unpack_from("<I",t,4)[0]; sl=struct.unpack_from("<I",t,8)[0]
    if 0x10000<sl<sb<0x80000000 and sb-sl<0x400000:
        print("TEB=0x%x StackBase=0x%x StackLimit=0x%x"%(teb,sb,sl)); stack=(sl,sb); break
if not stack: print("no stack"); sys.exit(1)

print("=== osetup/msi return addresses on the user stack (low->high) ===")
sl,sb=stack; va=sl&~0xFFF; n=0
while va<sb:
    page=vread(va,0x1000)
    if page:
        for o in range(0,len(page)-3,4):
            v=struct.unpack_from("<I",page,o)[0]
            if 0x10000000<=v<0x10600000: print("  @0x%08x OSETUP 0x%08x"%(va+o,v)); n+=1
            elif 0x745e0000<=v<0x74900000: print("  @0x%08x MSI    0x%08x"%(va+o,v))
    va+=0x1000
print("osetup hits:",n)
