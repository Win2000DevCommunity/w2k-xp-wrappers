import socket, json, sys, time
s = socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon-fresh.sock'); s.settimeout(8)
f = s.makefile('rwb', buffering=0); f.readline()
f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def q(ex, **a):
    o = {"execute": ex}
    if a: o["arguments"] = a
    f.write((json.dumps(o)+"\n").encode())
    while True:
        m = json.loads(f.readline())
        if "return" in m or "error" in m: return m
W, H = 800, 600
def amove(x, y):
    ax = int(x*32767/W); ay = int(y*32767/H)
    q("input-send-event", events=[{"type":"abs","data":{"axis":"x","value":ax}},
                                  {"type":"abs","data":{"axis":"y","value":ay}}])
def click(x, y, btn="left", dbl=False):
    amove(x, y); time.sleep(0.2)
    for _ in range(2 if dbl else 1):
        q("input-send-event", events=[{"type":"btn","data":{"down":True,"button":btn}}])
        q("input-send-event", events=[{"type":"btn","data":{"down":False,"button":btn}}])
        if dbl: time.sleep(0.08)
if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "move": amove(int(sys.argv[2]), int(sys.argv[3]))
    elif cmd == "click": click(int(sys.argv[2]), int(sys.argv[3]))
    elif cmd == "dbl": click(int(sys.argv[2]), int(sys.argv[3]), dbl=True)
    elif cmd == "right": click(int(sys.argv[2]), int(sys.argv[3]), btn="right")
    print("ok", cmd, sys.argv[2:])
