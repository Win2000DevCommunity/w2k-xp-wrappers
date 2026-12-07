import socket, json, time, sys
sock='/home/claude/vm/mon.sock'
s=socket.socket(socket.AF_UNIX); s.connect(sock); s.settimeout(600)
f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def cmd(ex,**a):
    o={"execute":ex}
    if a:o["arguments"]=a
    f.write((json.dumps(o)+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: return m
print("stop:", cmd("stop"))
SIZE=768*1024*1024
t=time.time()
print("pmemsave %d MB ..."%(SIZE//1024//1024))
r=cmd("pmemsave", val=0, size=SIZE, filename="/home/claude/vm/ram.bin")
print("pmemsave:", r, "in %.1fs"%(time.time()-t))
