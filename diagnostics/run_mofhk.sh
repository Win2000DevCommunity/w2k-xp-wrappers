#!/bin/bash
cd /home/claude/vm
bash launch-office.sh >/dev/null 2>&1
prevr=0
for i in $(seq 1 15); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] boot i=$i rd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then
     echo "login; sending blank password"; python3 key.py ret >/dev/null 2>&1; break
  fi
  prevr=$rd; sleep 20
done
echo "waiting 120s for winmgmt + 2 mofcomp runs"
sleep 120
python3 shot.py mofhk >/dev/null 2>&1
echo "powerdown to flush"
python3 qmp_cmd.py system_powerdown 2>/dev/null
for i in $(seq 1 60); do pgrep -f qemu-system-i386 >/dev/null || { echo "qemu exited"; break; }; sleep 2; done
pgrep -f qemu-system-i386 >/dev/null && { echo "forcing"; pkill -9 -f qemu-system-i386; sleep 3; }
echo "MOFHK-DONE"
