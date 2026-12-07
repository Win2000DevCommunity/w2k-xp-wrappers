#!/usr/bin/env python3
# Deploy + launch + dump over a SINGLE persistent com2 connection, so QEMU never
# drops the guest's response across reconnections (the per-command com2.py pattern
# reconnects each time, which loses fileport's dump reply and can truncate pushes).
import socket, struct, time, sys
SOCK='/home/claude/vm/com2.sock'
s=socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(20)
def push(cmd, path):
    data=open(path,'rb').read()
    s.sendall(cmd.encode()+struct.pack('<I',len(data)))
    i=0
    while i<len(data):
        s.sendall(data[i:i+512]); i+=512; time.sleep(0.003)
    print("pushed %s (%d bytes)"%(path,len(data))); sys.stdout.flush()
def recvn(n):
    b=b''
    while len(b)<n:
        try: c=s.recv(n-len(b))
        except socket.timeout: break
        if not c: break
        b+=c
    return b
waitsec = int(sys.argv[1]) if len(sys.argv)>1 else 25
s.sendall(b'K'); time.sleep(1.5)
push('V','/home/claude/project/port/vanq.exe'); time.sleep(1.2)
push('W','/home/claude/project/port/wzx.dll'); time.sleep(1.2)
s.sendall(b'G'); print("GO sent; waiting %ds for VAN+dump_rows"%waitsec); sys.stdout.flush()
time.sleep(waitsec)
s.sendall(b'D'); time.sleep(0.5)
hdr=recvn(5)
if len(hdr)==5 and hdr[0:1]==b'L':
    n=hdr[1]|(hdr[2]<<8)|(hdr[3]<<16)|(hdr[4]<<24)
    data=recvn(n)
    open('/home/claude/vm/wzxlog.txt','wb').write(data)
    print("DUMP OK: %d bytes -> wzxlog.txt"%len(data))
else:
    print("DUMP bad hdr:", hdr[:8])
s.close()
