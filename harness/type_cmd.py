import socket,json,sys,time
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); f=s.makefile('rwb',0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def keys(ks):
    f.write((json.dumps({"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":k} for k in ks]}})+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: break
M={':':('shift','semicolon'),'\\':('backslash',),'.':('dot',),'-':('minus',),' ':('spc',),'_':('shift','minus'),'/':('slash',),'"':('shift','apostrophe'),'|':('shift','backslash')}
for ch in sys.argv[1]:
    cl=ch.lower()
    if cl.isalpha(): keys((cl,))
    elif ch.isdigit(): keys((ch,))
    elif ch in M: keys(M[ch])
    else: continue
    time.sleep(0.11)
print("typed:",sys.argv[1])
