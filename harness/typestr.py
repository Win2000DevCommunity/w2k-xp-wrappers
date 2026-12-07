import socket,json,sys,time
sock='/home/claude/vm/mon.sock'
s=socket.socket(socket.AF_UNIX); s.connect(sock); f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def sendkey(q):
    f.write((json.dumps({"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":q}]}})+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: break
dig={'0':'0','1':'1','2':'2','3':'3','4':'4','5':'5','6':'6','7':'7','8':'8','9':'9'}
for ch in sys.argv[1]:
    cl=ch.lower()
    if cl.isalpha(): q=cl
    elif ch in dig: q=dig[ch]
    elif ch=='-': q='minus'
    elif ch==' ': q='spc'
    else: continue
    sendkey(q); time.sleep(0.12)
print("typed",len(sys.argv[1]),"chars")
