#!/usr/bin/env python3
# Type a command into the VM console PRESERVING CASE, then Enter. usage: cmdc.py "text" [noenter]
import socket,json,sys,time
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); f=s.makefile('rwb',0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def keys(ks):
    f.write((json.dumps({"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":k} for k in ks]}})+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: break
# unshifted symbol qcodes
SYM={'\\':'backslash','.':'dot','-':'minus','/':'slash',' ':'spc',';':'semicolon',
     '[':'bracket_left',']':'bracket_right','=':'equal','`':'grave_accent',"'":'apostrophe',
     ',':'comma'}
# shifted symbol qcodes: char -> base qcode (with shift)
SH={':':'semicolon','>':'dot','<':'comma','|':'backslash','_':'minus','"':'apostrophe',
    '+':'equal','?':'slash','{':'bracket_left','}':'bracket_right','~':'grave_accent',
    '!':'1','@':'2','#':'3','$':'4','%':'5','^':'6','&':'7','*':'8','(':'9',')':'0'}
txt=sys.argv[1]
for ch in txt:
    if ch.isalpha():
        if ch.isupper(): keys(('shift',ch.lower()))
        else: keys((ch,))
    elif ch.isdigit(): keys((ch,))
    elif ch in SYM: keys((SYM[ch],))
    elif ch in SH: keys(('shift',SH[ch]))
    else: continue
    time.sleep(0.05)
if len(sys.argv)<3 or sys.argv[2]!='noenter':
    time.sleep(0.2); keys(('ret',))
print("typed:",txt)
