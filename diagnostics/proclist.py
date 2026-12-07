#!/usr/bin/env python3
# proclist.py -- fast: scan guest RAM once (overlapping chunks) and print the
# process table only (name/EPROCESS/CR3), to confirm which processes exist.
import socket, json, os, struct, time
SOCK="/home/claude/vm/mon-fresh.sock"; GUEST_RAM=0x40000000; WIN=0x08000000
NAME_OFF=0x1FC; CR3_OFF=0x18; SIG=b"\x03\x00\x1b\x00"; CHUNK="/tmp/claude-0/pl_scan.bin"
def conn():
    s=socket.socket(socket.AF_UNIX); s.settimeout(240); s.connect(SOCK)
    f=s.makefile("rwb",buffering=0); f.readline()
    f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline(); return s,f
s,f=conn()
def pmem(addr,size,path):
    global s,f
    for _ in range(6):
        try:
            f.write(json.dumps({"execute":"pmemsave","arguments":{"val":addr,"size":size,"filename":path}}).encode()+b"\n")
            while True:
                m=json.loads(f.readline())
                if "return" in m: return True
                if "error" in m: return False
        except Exception:
            time.sleep(1.0)
            try: s,f=conn()
            except Exception: time.sleep(2.0)
    return False
procs={}; base=0
while base<GUEST_RAM:
    size=min(WIN,GUEST_RAM-base)
    if pmem(base,size,CHUNK):
        d=open(CHUNK,"rb").read(); n=len(d); st=0
        while True:
            i=d.find(SIG,st)
            if i<0: break
            st=i+1
            if i+0x300>=n: continue
            cr3=struct.unpack_from("<I",d,i+CR3_OFF)[0]
            if cr3 and (cr3&0xFFF)==0 and cr3<GUEST_RAM:
                nm=d[i+NAME_OFF:i+NAME_OFF+16].split(b"\x00")[0]
                if nm and all(0x20<=c<0x7f for c in nm):
                    procs[(cr3,nm.decode("latin1"))]=base+i
    base+=size-0x1000
try: os.remove(CHUNK)
except: pass
print("processes: %d"%len(procs))
for (cr3,nm),ep in sorted(procs.items(),key=lambda x:x[0][1].lower()):
    print("  %-16s CR3=0x%08x EPROCESS=0x%08x"%(nm,cr3,ep))
hit=[nm for (cr3,nm) in procs if any(k in nm.lower() for k in ("setup","ose","ospp","msiexec","office"))]
print("INSTALL-RELATED:", hit if hit else "NONE")
