#!/usr/bin/env python3
# Type a command into the VM console then press Enter. usage: cmd1.py "command text"
import socket,json,sys,time
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); f=s.makefile('rwb',0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def keys(ks):
    f.write((json.dumps({"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":k} for k in ks]}})+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: break
# qcode map incl shifted symbols
M={':':('shift','semicolon'),'\\':('backslash',),'.':('dot',),'-':('minus',),
   ' ':('spc',),'_':('shift','minus'),'/':('slash',),'"':('shift','apostrophe'),
   '|':('shift','backslash'),'>':('shift','dot'),'<':('shift','comma'),
   '=':('equal',),'+':('shift','equal'),'&':('shift','7'),'%':('shift','5'),
   '*':('shift','8'),'(':('shift','9'),')':('shift','0'),',':('comma',),';':('semicolon',)}
txt=sys.argv[1]
for ch in txt:
    cl=ch.lower()
    if cl.isalpha(): keys((cl,))
    elif ch.isdigit(): keys((ch,))
    elif ch in M: keys(M[ch])
    else: continue
    time.sleep(0.09)
if len(sys.argv)<3 or sys.argv[2]!='noenter':
    time.sleep(0.2); keys(('ret',))
print("typed:",txt)
