import socket,json,sys,time
sock="/home/claude/vm/mon.sock"
x=int(sys.argv[1]); y=int(sys.argv[2])
W,H=640,480
ax=int(x/W*32767); ay=int(y/H*32767)
s=socket.socket(socket.AF_UNIX); s.connect(sock); f=s.makefile('rw')
def cmd(o): f.write(json.dumps(o)+"\n"); f.flush()
def wait():
    for _ in range(50):
        l=f.readline()
        if '"return"' in l or '"error"' in l: return
f.readline(); cmd({"execute":"qmp_capabilities"}); wait()
# move + left click (press/release) via input-send-event, absolute
cmd({"execute":"input-send-event","arguments":{"events":[{"type":"abs","data":{"axis":"x","value":ax}},{"type":"abs","data":{"axis":"y","value":ay}}]}}); wait()
time.sleep(0.2)
cmd({"execute":"input-send-event","arguments":{"events":[{"type":"btn","data":{"button":"left","down":True}}]}}); wait()
time.sleep(0.1)
cmd({"execute":"input-send-event","arguments":{"events":[{"type":"btn","data":{"button":"left","down":False}}]}}); wait()
print("clicked",x,y)
