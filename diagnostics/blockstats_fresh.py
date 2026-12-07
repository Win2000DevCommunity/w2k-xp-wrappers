import socket,json,sys
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon-fresh.sock'); s.settimeout(8)
f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
f.write(b'{"execute":"query-blockstats"}\n')
import json as J
while True:
    m=J.loads(f.readline())
    if "return" in m or "error" in m: break
for dev in m.get("return",[]):
    st=dev.get("stats",{})
    print("%s rd=%dMB wr=%dMB" % (dev.get("device","?"), st.get("rd_bytes",0)//1048576, st.get("wr_bytes",0)//1048576))
