import socket,json,sys
sock='/home/claude/vm/mon-fresh.sock'
s=socket.socket(socket.AF_UNIX); s.connect(sock); s.settimeout(8)
f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
cmd=sys.argv[1] if len(sys.argv)>1 else "system_powerdown"
f.write((json.dumps({"execute":cmd})+"\n").encode())
print(f.readline().decode().strip())
