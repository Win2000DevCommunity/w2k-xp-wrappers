import socket,sys,struct,time
SOCK='/home/claude/vm/com2.sock'
def conn():
    for _ in range(40):
        try:
            s=socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(10); return s
        except Exception: time.sleep(0.5)
    raise SystemExit("com2.sock not connectable")
def push_file(s, cmd, path):
    data=open(path,'rb').read()
    s.sendall(cmd.encode()+struct.pack('<I',len(data)))
    i=0; CH=512
    while i<len(data):
        s.sendall(data[i:i+CH]); i+=CH; time.sleep(0.004)
    print("pushed %s (%d bytes) as %s"%(path,len(data),cmd))
def recvn(s,n):
    b=b''
    while len(b)<n:
        try: c=s.recv(n-len(b))
        except socket.timeout: break
        if not c: break
        b+=c
    return b
def dump(s, out='/home/claude/vm/wzxlog.txt'):
    s.sendall(b'D'); time.sleep(0.3)
    # response: 'L' + u32 len + bytes
    hdr=recvn(s,5)
    if len(hdr)<5 or hdr[0:1]!=b'L': print("dump: bad hdr",hdr[:8]); return
    n=hdr[1]|(hdr[2]<<8)|(hdr[3]<<16)|(hdr[4]<<24)
    data=recvn(s,n) if n else b''
    open(out,'wb').write(data)
    print("dumped %d bytes -> %s"%(len(data),out))
if __name__=="__main__":
    s=conn(); act=sys.argv[1]
    if act=='wzx': push_file(s,'W',sys.argv[2])
    elif act=='vanq': push_file(s,'V',sys.argv[2])
    elif act=='go': s.sendall(b'G'); print("GO")
    elif act=='kill': s.sendall(b'K'); print("KILL")
    elif act=='dump': dump(s)
    elif act=='wzxgo': push_file(s,'W',sys.argv[2]); time.sleep(0.5); s.sendall(b'G'); print("GO")
    elif act=='wzxrun': s.sendall(b'K'); time.sleep(0.6); push_file(s,'W',sys.argv[2]); time.sleep(0.4); s.sendall(b'G'); print("KILL+GO")
    time.sleep(0.5); s.close()
