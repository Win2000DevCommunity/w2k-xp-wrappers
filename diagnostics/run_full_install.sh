#!/bin/bash
cd /home/claude/vm
# 1) wait for boot to reach login screen (reads plateau), then log in (blank pw)
prevr=0; loggedin=0
for i in $(seq 1 10); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB')
  rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] boot-wait i=$i rd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then
     echo "login screen likely; sending blank-password login"
     python3 key.py ret >/dev/null 2>&1
     sleep 8; python3 shot.py li >/dev/null 2>&1
     loggedin=1; break
  fi
  prevr=$rd
  sleep 20
done
[ "$loggedin" = 0 ] && { python3 key.py ret >/dev/null 2>&1; echo "forced login attempt"; }
# 2) monitor install writes
prev=0; stable=0
for i in $(seq 1 90); do
  wr=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $3}' | tr -d 'wr=MB')
  wr=${wr:-0}
  wre=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd1/{print $3}' | tr -d 'wr=MB')
  wre=${wre:-0}
  echo "[$(date +%H:%M:%S)] inst i=$i C:wr=${wr}MB E:wr=${wre}MB (stable=$stable)"
  python3 shot.py inststep >/dev/null 2>&1
  tot=$((wr+wre))
  if [ "$tot" -gt 10 ]; then
     if [ "$tot" -eq "$prev" ]; then stable=$((stable+1)); else stable=0; fi
     if [ "$stable" -ge 5 ]; then echo "INSTALL-PLATEAU C:${wr}MB E:${wre}MB"; break; fi
  fi
  prev=$tot
  sleep 30
done
echo "RUN-DONE"
