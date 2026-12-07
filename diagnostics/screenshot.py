import socket,json,sys
out=sys.argv[1] if len(sys.argv)>1 else "/tmp/claude-0/off.ppm"
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); s.settimeout(10)
f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
f.write((json.dumps({"execute":"screendump","arguments":{"filename":out}})+"\n").encode())
print(f.readline().decode().strip())
