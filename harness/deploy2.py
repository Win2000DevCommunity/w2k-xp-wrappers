#!/usr/bin/env python3
# Single-connection deploy only (kill + push vanq/wzx + go), draining status. No dump.
import socket, struct, time, sys
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/com2.sock'); s.settimeout(3)
def drain(secs):
    end=time.time()+secs; buf=b''
    while time.time()<end:
        try: c=s.recv(4096)
        except socket.timeout: continue
        if c: buf+=c
        else: break
    return buf.decode('latin1').strip()
def push(cmd,path):
    d=open(path,'rb').read(); s.sendall(cmd.encode()+struct.pack('<I',len(d)))
    i=0
    while i<len(d): s.sendall(d[i:i+512]); i+=512; time.sleep(0.003)
s.sendall(b'K'); print("K:", drain(3))
push('V','/home/claude/project/port/vanq.exe'); print("V:", drain(3))
push('W','/home/claude/project/port/wzx.dll'); print("W:", drain(3))
s.sendall(b'G'); print("G:", drain(3))
s.close()
