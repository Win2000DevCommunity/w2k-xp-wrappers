#!/usr/bin/env python3
# ramscan.py -- dump guest physical RAM in windows via QMP pmemsave and scan each
# for setup's in-memory log lines + wait/RPC/service markers, in ASCII and UTF-16LE.
import socket, json, os, re, sys

SOCK="/home/claude/vm/mon-fresh.sock"
TOTAL=0x40000000              # 1 GiB
WIN   =0x08000000            # 128 MiB windows
TMP="/tmp/claude-0/ram_chunk.bin"

KEYS=[b"osetup", b"Prerequisite", b"prerequisite", b"requires", b"ose.exe",
      b"Source Engine", b"MSIServer", b"Windows Installer", b"Wbem", b"winmgmt",
      b"Catalog", b"OIC.XML", b"config.xml", b"Operating System", b"PERF:",
      b"Waiting", b"waiting", b"Blocked", b"ValidateOS", b"RunSetup",
      b"SetupMain", b"Error:", b"error ", b"failed", b"CreateProcess",
      b"ServiceStart", b"StartService", b"rpc", b"RPC", b"timeout", b"Timeout"]

def conn():
    s=socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(120)
    f=s.makefile('rwb',buffering=0); f.readline()
    f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline(); return f

def pmemsave(f, addr, size, path):
    f.write(json.dumps({"execute":"pmemsave","arguments":{"val":addr,"size":size,"filename":path}}).encode()+b"\n")
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: return m

def ascii_strings_with(data, key, ctx=100):
    out=[]
    for mobj in re.finditer(re.escape(key), data):
        i=mobj.start()
        a=max(0,i-ctx); b=min(len(data),i+ctx)
        seg=data[a:b]
        s=bytes(c if 32<=c<127 else 46 for c in seg).decode('ascii','replace')
        out.append(s)
    return out

def utf16_strings_with(data, key, ctx=80):
    k16=b"".join(bytes([c,0]) for c in key)
    out=[]
    for mobj in re.finditer(re.escape(k16), data):
        i=mobj.start()
        a=max(0,i-ctx*2); b=min(len(data),i+ctx*2)
        seg=data[a:b]
        try:
            s=seg.decode('utf-16-le','replace')
        except Exception:
            s=""
        s="".join(ch if 32<=ord(ch)<127 else "." for ch in s)
        out.append(s)
    return out

def main():
    f=conn()
    seen=set()
    base=0
    while base<TOTAL:
        sz=min(WIN, TOTAL-base)
        m=pmemsave(f, base, sz, TMP)
        if "error" in m:
            print("pmemsave err @%08x: %s"%(base,m)); base+=sz; continue
        with open(TMP,'rb') as fh: data=fh.read()
        for key in KEYS:
            for s in ascii_strings_with(data,key):
                t=("A",key,s.strip())
                h=hash((key,s.strip()))
                if h not in seen:
                    seen.add(h); print("[A %08x] %-14s | %s"%(base,key.decode('latin1'),s.strip()))
            for s in utf16_strings_with(data,key):
                h=hash(("U",key,s.strip()))
                if h not in seen:
                    seen.add(h); print("[U %08x] %-14s | %s"%(base,key.decode('latin1'),s.strip()))
        os.remove(TMP)
        base+=sz
    print("=== scan done ===")

main()
