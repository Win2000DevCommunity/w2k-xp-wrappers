#!/usr/bin/env python3
# Reliable paced push to fileport over COM2, reading the acks so truncation is
# visible ("rtimeout"/"readerr" vs clean "wrote <path> <len>").
import socket, struct, time, sys
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/com2.sock')
def readresp(timeout):
    s.settimeout(timeout); buf=b''; end=time.time()+timeout
    while time.time()<end:
        try: c=s.recv(4096)
        except socket.timeout: break
        if not c: break
        buf+=c
    return buf.decode('latin1','replace').strip()
def push(cmd, path, chunk=1024, dly=0.025):
    data=open(path,'rb').read()
    s.sendall(cmd.encode()+struct.pack('<I',len(data)))
    i=0
    while i<len(data):
        s.sendall(data[i:i+chunk]); i+=chunk; time.sleep(dly)
    print("sent %s (%d bytes)"%(path,len(data)))
    print("  ack:", readresp(8))
s.settimeout(3)
s.sendall(b'K'); print("K ack:", readresp(3))
push('V','/home/claude/project/port/vanq.exe')
push('W','/home/claude/project/port/wzx.dll')
s.sendall(b'G'); print("GO ack:", readresp(10))
s.close()
