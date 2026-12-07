#!/bin/bash
cd /home/claude/vm
echo "=== launching full install (w2koffice C: + office_data E:) ==="
bash launch-office-data.sh >/dev/null 2>&1
# --- boot to login ---
prevr=0
for i in $(seq 1 15); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then
     echo "login; sending blank password"; python3 key.py ret >/dev/null 2>&1
     sleep 8; python3 shot.py i10_login >/dev/null 2>&1; break
  fi
  prevr=$rd; sleep 20
done
# --- monitor install writes until long stillness or timeout ---
prev=0; stable=0
for i in $(seq 1 70); do
  wr=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $3}' | tr -d 'wr=MB'); wr=${wr:-0}
  wre=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd1/{print $3}' | tr -d 'wr=MB'); wre=${wre:-0}
  tot=$((wr+wre))
  echo "[$(date +%H:%M:%S)] inst i=$i C:wr=${wr}MB E:wr=${wre}MB tot=${tot} stable=${stable}"
  python3 shot.py i10_step >/dev/null 2>&1
  if [ "$tot" -gt 30 ]; then
     if [ "$tot" -eq "$prev" ]; then stable=$((stable+1)); else stable=0; fi
     if [ "$stable" -ge 8 ]; then echo "INSTALL-PLATEAU tot=${tot}MB"; break; fi
  fi
  prev=$tot
  sleep 30
done
echo "=== settle 20s, final shot, powerdown to flush ==="
sleep 20; python3 shot.py i10_final >/dev/null 2>&1
python3 qmp_cmd.py system_powerdown 2>/dev/null
for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || { echo "qemu exited"; break; }; sleep 2; done
pgrep -f qemu-system-i386 >/dev/null && { echo "forcing"; pkill -9 -f qemu-system-i386; sleep 3; }
echo "INSTALL10-DONE"
