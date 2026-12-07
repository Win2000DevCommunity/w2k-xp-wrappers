import socket,json,sys,time
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); s.settimeout(12)
def r(): 
    try: return s.recv(65536)
    except: return b''
r(); s.sendall(b'{"execute":"qmp_capabilities"}\n'); time.sleep(0.3); r()
for _ in range(2):
    s.sendall(b'{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"ret"}]}}\n'); time.sleep(0.3); r()
print("enter sent to mon.sock")
