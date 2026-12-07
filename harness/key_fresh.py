import socket,json,sys,time
sock='/home/claude/vm/mon-fresh.sock'
s=socket.socket(socket.AF_UNIX); s.connect(sock); s.settimeout(8)
f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def send(keys, hold=None):
    arg={"keys":[{"type":"qcode","data":k} for k in keys]}
    if hold is not None: arg["hold-time"]=hold
    f.write((json.dumps({"execute":"send-key","arguments":arg})+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: return m
# args: each arg is a chord like "ret" or "alt+n" or "lwin+r"
for a in sys.argv[1:]:
    chord=a.split('+')
    print(a, send(chord, hold=60))
    time.sleep(0.4)
time.sleep(0.5)
