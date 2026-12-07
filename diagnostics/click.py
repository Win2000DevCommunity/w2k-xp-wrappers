#!/usr/bin/env python3
# click.py X Y   -- absolute left-click at screen pixel (X,Y) on the fresh VM via
# usb-tablet (abs 0..32767 over 640x480). Also: 'move X Y', 'screitem' helpers.
import socket, json, sys
W, H = 640, 480
def conn():
    s = socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon-fresh.sock'); s.settimeout(15)
    f = s.makefile('rwb', buffering=0); f.readline()
    f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline(); return f
def ev(f, events):
    f.write(json.dumps({"execute":"input-send-event","arguments":{"events":events}}).encode()+b"\n")
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: return m
x=int(sys.argv[1]); y=int(sys.argv[2])
ax=int(x/W*32767); ay=int(y/H*32767)
f=conn()
ev(f,[{"type":"abs","data":{"axis":"x","value":ax}},{"type":"abs","data":{"axis":"y","value":ay}}])
ev(f,[{"type":"btn","data":{"button":"left","down":True}}])
ev(f,[{"type":"btn","data":{"button":"left","down":False}}])
print("clicked", x, y, "->abs", ax, ay)
