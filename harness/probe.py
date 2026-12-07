#!/usr/bin/env python3
# Deploy over one connection, then DRAIN all guest output (fileport status + the
# 'D' dump of wzx.log) and print it as text. fileport's status appears on com2.sock,
# so we just read everything and show it; the dump_rows lines are inside the wzx.log text.
import socket, struct, time, sys
SOCK='/home/claude/vm/com2.sock'
s=socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(2)
def drain(label, secs):
    end=time.time()+secs; buf=b''
    while time.time()<end:
        try: c=s.recv(4096)
        except socket.timeout: continue
        if c: buf+=c
        else: break
    txt=buf.decode('latin1')
    print("---- %s (%d bytes) ----"%(label,len(buf))); print(txt); sys.stdout.flush()
    return buf
def push(cmd, path):
    data=open(path,'rb').read()
    s.sendall(cmd.encode()+struct.pack('<I',len(data)))
    i=0
    while i<len(data):
        s.sendall(data[i:i+512]); i+=512; time.sleep(0.003)
waitsec = int(sys.argv[1]) if len(sys.argv)>1 else 30
s.sendall(b'K'); drain("after K", 2)
push('V','/home/claude/project/port/vanq.exe'); drain("after V(vanq)", 3)
push('W','/home/claude/project/port/wzx.dll'); drain("after W(wzx)", 3)
s.sendall(b'G'); print(">>> GO sent, waiting %ds"%waitsec); sys.stdout.flush()
drain("after G (vanq launching)", waitsec)
s.sendall(b'D'); drain("after D (dump of wzx.log)", 8)
s.close()
