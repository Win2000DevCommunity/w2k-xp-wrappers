#!/bin/bash
# Monitor the Office 2010 silent install: sample disk I/O + qemu CPU every 120s,
# screenshot every 3rd sample. Detect the E: copy phase starting and settling.
cd /home/claude/vm
LOG=/tmp/claude-0/inst2.log
: > "$LOG"
QPID=788
base6=774600192          # E: write bytes at end of staging (install adds beyond this)
flat=0; peaked=0
bstat(){ python3 - <<'PY'
import socket,json
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); f=s.makefile('rwb',buffering=0); f.readline()
f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
f.write(b'{"execute":"query-blockstats"}\n'); m=json.loads(f.readline())
o={}
for d in m['return']:
    if d.get('qdev'):
        st=d['stats']; o[d['qdev'].split('/')[-1]]=(st['rd_bytes'],st['wr_bytes'])
print("C:r%d/w%d E:r%d/w%d CD:r%d/w%d"%(o['device[5]'][0],o['device[5]'][1],o['device[6]'][0],o['device[6]'][1],o['device[7]'][0],o['device[7]'][1]))
print("E_W=%d"%o['device[6]'][1])
PY
}
prevE=$base6
for i in $(seq 1 30); do
  cpu=$(ps -o %cpu= -p $QPID 2>/dev/null | tr -d ' ')
  out=$(bstat); line=$(echo "$out"|head -1); ew=$(echo "$out"|grep E_W=|cut -d= -f2)
  echo "t+$((i*2))m cpu=${cpu}% $line" >> "$LOG"
  # screenshot every 3rd sample
  if [ $((i%3)) -eq 1 ]; then python3 shot.py inst2_$i >/dev/null 2>&1; echo "   (shot inst2_$i.png)" >> "$LOG"; fi
  # detect copy phase: E write grew >50MB past staging
  if [ "$ew" -gt $((base6+52428800)) ]; then peaked=1; fi
  # detect settle: once peaked, E write unchanged for 4 samples
  if [ "$peaked" -eq 1 ]; then
    if [ "$ew" -eq "$prevE" ]; then flat=$((flat+1)); else flat=0; fi
    if [ "$flat" -ge 4 ]; then echo "SETTLED after copy phase (E flat 4x)" >> "$LOG"; python3 shot.py inst2_final >/dev/null 2>&1; break; fi
  fi
  prevE=$ew
  sleep 120
done
echo "=== MONITOR END ===" >> "$LOG"
