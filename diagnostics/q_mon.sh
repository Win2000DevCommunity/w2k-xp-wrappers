#!/bin/bash
cd /home/claude/vm
LOG=/tmp/claude-0/q_inst.log; : > "$LOG"
QPID=$(pgrep -f "qemu-system-i386.*w2koffice" | head -1)
bstat(){ python3 - <<'PY'
import socket,json
try:
 s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); f=s.makefile('rwb',buffering=0); f.readline()
 f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
 f.write(b'{"execute":"query-blockstats"}\n'); m=json.loads(f.readline())
 o={}
 for d in m['return']:
  if d.get('qdev'): st=d['stats']; o[d['qdev'].split('/')[-1]]=(st['rd_bytes'],st['wr_bytes'])
 print("C:r%d/w%d E:r%d/w%d CD:r%d/w%d"%(o['device[5]'][0],o['device[5]'][1],o['device[6]'][0],o['device[6]'][1],o['device[7]'][0],o['device[7]'][1]))
except Exception as e: print("ERR",e)
PY
}
for i in $(seq 1 22); do
  cpu=$(ps -o %cpu= -p $QPID 2>/dev/null | tr -d ' ')
  echo "t+$((i*2))m cpu=${cpu}% $(bstat)" >> "$LOG"
  if [ $((i%3)) -eq 1 ]; then python3 shot.py qinst_$i >/dev/null 2>&1; fi
  sleep 120
done
echo "=== MON END ===" >> "$LOG"
