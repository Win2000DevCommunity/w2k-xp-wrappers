#!/bin/bash
# purge boot (clear any marked-for-delete osppsvc) then OTR27 probe boot
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT
ensure_off(){ python3 qmp_cmd.py system_powerdown 2>/dev/null; for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done; pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3; }
echo "=== [A] clear guards ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
for f in OTR27.DON ORPCLOG.TXT PURGE.DON; do python3 fatdel.py --commit $f >/dev/null 2>&1; done
echo "=== [B] purge boot (svcdel osppsvc + reboot clears marked-for-delete) ==="
python3 fatput.py /tmp/claude-0/PURGE.crlf.bat "$STARTUP" >/dev/null
bash launch-office.sh >/dev/null 2>&1
prevr=0
for i in $(seq 1 15); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] purge boot i=$i rd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "  login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done
sleep 45; ensure_off
echo "=== [C] OTR27 probe boot ==="
python3 fatput.py /tmp/claude-0/OTR27.crlf.bat "$STARTUP" >/dev/null
bash launch-office.sh >/dev/null 2>&1
prevr=0
for i in $(seq 1 15); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] otr boot i=$i rd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "  login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done
sleep 150; python3 shot.py otr27 >/dev/null 2>&1; ensure_off
echo OTR27-DONE
