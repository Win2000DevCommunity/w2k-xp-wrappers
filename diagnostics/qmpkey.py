import socket,json,sys,time
sock="/home/claude/vm/mon.sock"
s=socket.socket(socket.AF_UNIX); s.connect(sock); f=s.makefile('rw')
def cmd(o): f.write(json.dumps(o)+"\n"); f.flush(); 
def wait():
    for _ in range(50):
        l=f.readline()
        if '"return"' in l or '"error"' in l: return l
f.readline(); cmd({"execute":"qmp_capabilities"}); f.readline()
# args: space-separated qcodes
for k in sys.argv[1:]:
    cmd({"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":k}]}}); wait()
    time.sleep(0.2)
print("sent:", sys.argv[1:])
