import sys, json, socket
from PIL import Image
name = sys.argv[1]
scale = int(sys.argv[2]) if len(sys.argv) > 2 else 1
s = socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon-fresh.sock')
f = s.makefile('rwb', buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
ppm = '/home/claude/vm/%s.ppm' % name
f.write((json.dumps({"execute": "screendump", "arguments": {"filename": ppm}}) + "\n").encode())
while True:
    m = json.loads(f.readline())
    if "return" in m or "error" in m: break
img = Image.open(ppm)
if scale != 1:
    img = img.resize((img.width*scale, img.height*scale), Image.NEAREST)
img.save('/home/claude/vm/%s.png' % name)
print("shot", name, img.size, m)
