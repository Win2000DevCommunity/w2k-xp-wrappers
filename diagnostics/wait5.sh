#!/bin/bash
cd /home/claude/vm
# wait, polling writes every 30s; detect robust plateau (stable 6 checks ~3min) or ~10min cap
prev=-1; stable=0
for i in $(seq 1 20); do
  sleep 30
  s=$(python3 - <<'PY'
import json,socket
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); s.settimeout(8)
f=s.makefile('rwb',buffering=0); f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
f.write(b'{"execute":"query-blockstats"}\n')
import json as J
while True:
    m=J.loads(f.readline())
    if "return" in m or "error" in m: break
c=e=0
for d in m.get("return",[]):
    st=d.get("stats",{})
    if d.get("device")=='ide0-hd0': c=st.get("wr_bytes",0)//1048576
    if d.get("device")=='ide0-hd1': e=st.get("wr_bytes",0)//1048576
print("%d %d"%(c,e))
PY
)
  tot=$(echo $s | awk '{print $1+$2}')
  echo "[$(date +%H:%M:%S)] i=$i C+E wr=${tot}MB ($s)"
  if [ "$tot" = "$prev" ]; then stable=$((stable+1)); else stable=0; fi
  prev=$tot
  if [ "$stable" -ge 6 ]; then echo "ROBUST-PLATEAU at ${tot}MB"; break; fi
done
python3 shot.py waitend >/dev/null 2>&1
echo "WAIT5-DONE"
