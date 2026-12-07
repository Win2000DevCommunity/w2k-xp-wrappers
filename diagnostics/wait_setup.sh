#!/bin/bash
cd /home/claude/vm
prev=0; stable=0
for i in $(seq 1 60); do
  wr=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $3}' | tr -d 'wr=MB')
  wr=${wr:-0}
  TS=$(date +%H:%M:%S)
  echo "[$TS] i=$i wr=${wr}MB (prev=${prev}MB stable=$stable)"
  python3 shot.py waitstep >/dev/null 2>&1
  # consider "started" once writes exceed 5MB; "done" once writes stop growing for 4 checks after starting
  if [ "$wr" -gt 5 ]; then
     if [ "$wr" -eq "$prev" ]; then stable=$((stable+1)); else stable=0; fi
     if [ "$stable" -ge 4 ]; then echo "SETUP-PLATEAU at ${wr}MB"; break; fi
  fi
  prev=$wr
  sleep 25
done
echo "WAIT-DONE"
