#!/usr/bin/env python3
# ramscan2.py -- targeted: how far did setup.exe get? Search RAM (ASCII+UTF16LE)
# for setup-specific needles only, with context, to locate the exact phase.
import socket, json, os, re

SOCK="/home/claude/vm/mon-fresh.sock"
TOTAL=0x40000000; WIN=0x08000000
TMP="/tmp/claude-0/ram_chunk2.bin"

NEEDLES=[b"osetup", b"Office", b"OIC.XML", b"\\OFF\\setup", b"OFF\\setup",
         b"setup.exe", b"Prereq", b"prereq", b"Catalog.xml", b"ValidateMedia",
         b"SetupExe", b"OSETUP.DLL", b"Setup.dll", b"Bootstrapper", b"chainer",
         b"MINT", b"Branch", b"Package.xml", b"x-none", b"ProPlusWW", b"AcceptEula",
         b"INSTALLLOCATION", b"MSOCache", b"Delivery", b"Global.xml"]

def conn():
    s=socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(120)
    f=s.makefile('rwb',buffering=0); f.readline()
    f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline(); return f
def pmemsave(f,addr,size,path):
    f.write(json.dumps({"execute":"pmemsave","arguments":{"val":addr,"size":size,"filename":path}}).encode()+b"\n")
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: return m
def ctx_ascii(data,i,ctx=90):
    a=max(0,i-ctx); b=min(len(data),i+ctx)
    return bytes(c if 32<=c<127 else 46 for c in data[a:b]).decode('ascii','replace')
def ctx_u16(data,i,ctx=70):
    a=max(0,i-ctx*2); b=min(len(data),i+ctx*2)
    s=data[a:b].decode('utf-16-le','replace')
    return "".join(ch if 32<=ord(ch)<127 else "." for ch in s)

f=conn(); seen=set(); base=0
while base<TOTAL:
    sz=min(WIN,TOTAL-base)
    m=pmemsave(f,base,sz,TMP)
    if "error" in m: print("err",m); base+=sz; continue
    data=open(TMP,'rb').read()
    for n in NEEDLES:
        for mo in re.finditer(re.escape(n),data):
            s=ctx_ascii(data,mo.start()); h=hash(("A",n,s))
            if h not in seen: seen.add(h); print("[A %08x %-14s] %s"%(base,n.decode('latin1'),s.strip()))
        n16=b"".join(bytes([c,0]) for c in n)
        for mo in re.finditer(re.escape(n16),data):
            s=ctx_u16(data,mo.start()); h=hash(("U",n,s))
            if h not in seen: seen.add(h); print("[U %08x %-14s] %s"%(base,n.decode('latin1'),s.strip()))
    os.remove(TMP); base+=sz
print("=== done ===")
