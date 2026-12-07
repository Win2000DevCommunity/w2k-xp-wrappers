import socket,json,sys,time,os
sock="/home/claude/vm/mon.sock"; out=sys.argv[1]
s=socket.socket(socket.AF_UNIX); s.connect(sock); f=s.makefile('rw')
def cmd(o): f.write(json.dumps(o)+"\n"); f.flush()
f.readline(); cmd({"execute":"qmp_capabilities"}); f.readline()
ppm="/tmp/claude-0/_shot.ppm"
try: os.remove(ppm)
except: pass
cmd({"execute":"screendump","arguments":{"filename":ppm}})
for _ in range(50):
    line=f.readline()
    if '"return"' in line or '"error"' in line: break
time.sleep(0.4)
os.system(f"python3 -c \"from PIL import Image; Image.open('{ppm}').save('{out}')\" 2>/dev/null || convert {ppm} {out} 2>/dev/null")
print("shot ->", out, os.path.getsize(out) if os.path.exists(out) else "FAILED")
