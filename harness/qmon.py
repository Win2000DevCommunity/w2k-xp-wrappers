import socket,sys,time
sock=sys.argv[1]; cmd=sys.argv[2]
s=socket.socket(socket.AF_UNIX); s.connect(sock); s.settimeout(3)
time.sleep(0.2)
try:
  while True: s.recv(4096)
except: pass
s.sendall((cmd+"\n").encode())
time.sleep(0.6); out=b""
try:
  while True:
    d=s.recv(4096)
    if not d: break
    out+=d
except: pass
print(out.decode('latin-1')[:600])
