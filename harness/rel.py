import socket, json, sys, time
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock')
f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def q(ex,**a):
    o={"execute":ex}
    if a:o["arguments"]=a
    f.write((json.dumps(o)+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: return m
def rel(dx,dy):
    # split into <=120 steps so the PS/2 mouse tracks cleanly
    def steps(v):
        out=[]; s=1 if v>=0 else -1; v=abs(v)
        while v>0: c=min(120,v); out.append(s*c); v-=c
        return out
    xs=steps(dx); ys=steps(dy); n=max(len(xs),len(ys))
    for i in range(n):
        ev=[]
        if i<len(xs): ev.append({"type":"rel","data":{"axis":"x","value":xs[i]}})
        if i<len(ys): ev.append({"type":"rel","data":{"axis":"y","value":ys[i]}})
        if ev: q("input-send-event",events=ev)
        time.sleep(0.01)
def slam():
    # pin to top-left (0,0): big negative moves
    for _ in range(12): q("input-send-event",events=[{"type":"rel","data":{"axis":"x","value":-120}},{"type":"rel","data":{"axis":"y","value":-120}}])
    time.sleep(0.1)
def click(btn="left"):
    q("input-send-event",events=[{"type":"btn","data":{"down":True,"button":btn}}])
    time.sleep(0.05)
    q("input-send-event",events=[{"type":"btn","data":{"down":False,"button":btn}}])
if __name__=="__main__":
    cmd=sys.argv[1]
    if cmd=="slam": slam()
    elif cmd=="moveto":   # slam to corner then move to absolute x,y
        slam(); rel(int(sys.argv[2]),int(sys.argv[3]))
    elif cmd=="click":    # moveto x y then click
        slam(); rel(int(sys.argv[2]),int(sys.argv[3])); time.sleep(0.2); click()
    elif cmd=="dblclick":
        slam(); rel(int(sys.argv[2]),int(sys.argv[3])); time.sleep(0.2); click(); time.sleep(0.1); click()
    print("ok",cmd,sys.argv[2:])
