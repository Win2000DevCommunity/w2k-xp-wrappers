#!/usr/bin/env python3
# Deploy vanq+wzx and GO over one connection, draining fileport chatter, then close
# so com2 is free for a later dumplog.py.
import socket, struct, time, sys
SOCK='/home/claude/vm/com2.sock'
s=socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(2)
def drain():
    end=time.time()+2;
    while time.time()<end:
        try: c=s.recv(4096)
        except socket.timeout: continue
        if not c: break
def push(cmd, path):
    data=open(path,'rb').read()
    s.sendall(cmd.encode()+struct.pack('<I',len(data)))
    i=0
    while i<len(data):
        s.sendall(data[i:i+512]); i+=512; time.sleep(0.003)
    print("pushed %s (%d)"%(path,len(data)))
s.sendall(b'K'); drain()
push('V','/home/claude/project/port/vanq.exe'); drain()
push('W','/home/claude/project/port/wzx.dll'); drain()
s.sendall(b'G'); print("GO"); drain()
s.close()
