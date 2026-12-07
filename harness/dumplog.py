#!/usr/bin/env python3
# Robust log dump: drain fileport's status chatter ("no vanq"/"ran vanq") off the
# shared com2 channel FIRST, then send 'D' and read the clean 'L'+u32len+bytes.
import socket, time, sys
SOCK='/home/claude/vm/com2.sock'
s=socket.socket(socket.AF_UNIX); s.connect(SOCK)
# 1) drain any pending status text
s.settimeout(1.0); drained=b''
while True:
    try: c=s.recv(4096)
    except socket.timeout: break
    if not c: break
    drained+=c
if drained: sys.stderr.write("drained %d bytes of chatter: %r\n"%(len(drained),drained[:40]))
# 2) send D, read response; tolerate a little stray leading text by skipping to 'L'
s.settimeout(8); s.sendall(b'D'); time.sleep(0.4)
def recvn(n):
    b=b''
    while len(b)<n:
        try: c=s.recv(n-len(b))
        except socket.timeout: break
        if not c: break
        b+=c
    return b
first=recvn(1)
# skip stray bytes until we hit the 'L' marker
guard=0
while first and first!=b'L' and guard<4096:
    first=recvn(1); guard+=1
if first!=b'L':
    print("dump: never found L marker"); s.close(); sys.exit(1)
lenb=recvn(4)
n=lenb[0]|(lenb[1]<<8)|(lenb[2]<<16)|(lenb[3]<<24)
data=recvn(n) if n else b''
out=sys.argv[1] if len(sys.argv)>1 else '/home/claude/vm/wzxlog.txt'
open(out,'wb').write(data)
print("dumped %d bytes -> %s"%(len(data),out))
s.close()
