#!/bin/bash
cd /home/claude/vm
prevr=0
for i in $(seq 1 12); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] boot i=$i rd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then
     echo "login; sending blank password"
     python3 key.py ret >/dev/null 2>&1
     break
  fi
  prevr=$rd
  sleep 20
done
sleep 75
python3 shot.py mofdone >/dev/null 2>&1
echo "MOF-WAIT-DONE"
