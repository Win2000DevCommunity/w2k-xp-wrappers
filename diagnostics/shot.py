import socket,json,sys,subprocess,os
sock='/home/claude/vm/mon.sock'
s=socket.socket(socket.AF_UNIX); s.connect(sock); f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def c(ex,**a):
    o={"execute":ex}
    if a:o["arguments"]=a
    f.write((json.dumps(o)+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m:return m
out=sys.argv[1] if len(sys.argv)>1 else '/tmp/claude-0/screen.ppm'
r=c("screendump",filename=out)
print("screendump",'ok' if 'return' in r else r)
png=out.replace('.ppm','.png')
subprocess.run(['python3','-c',f'''
from PIL import Image
Image.open("{out}").save("{png}")
'''],capture_output=True)
print(png if os.path.exists(png) else "no-png")
