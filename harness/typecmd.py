import socket,json,sys,time
sock='/home/claude/vm/mon.sock'
s=socket.socket(socket.AF_UNIX); s.connect(sock); f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def keys(klist):
    f.write((json.dumps({"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":k} for k in klist]}})+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: break
# qcode map; tuple => chord (with shift)
m={'\\':['backslash'], '.':['dot'], ':':['shift','semicolon'], '/':['slash'],
   '-':['minus'], '_':['shift','minus'], ' ':['spc']}
for ch in sys.argv[1]:
    cl=ch.lower()
    if cl.isalpha(): keys([cl])
    elif ch.isdigit(): keys([ch])
    elif ch in m: keys(m[ch])
    else: continue
    time.sleep(0.1)
print("typed:",sys.argv[1])
