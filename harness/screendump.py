import socket,json,sys
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); s.settimeout(30)
f=s.makefile('rwb',buffering=0); f.readline()
f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
out=sys.argv[1] if len(sys.argv)>1 else '/home/claude/vm/screen.ppm'
f.write((json.dumps({"execute":"screendump","arguments":{"filename":out}})+"\n").encode())
print(f.readline().decode().strip())
