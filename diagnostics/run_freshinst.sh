#!/bin/bash
# Clean minimal Office install on pristine w2kfresh (shims+MSI3.1), source=office_data READ-ONLY.
set +e
cd /home/claude/vm
SER=/home/claude/vm/serial-fresh.log
crd(){ python3 /tmp/claude-0/blockstats_fresh.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }
ensure_off(){ python3 qmp_fresh.py system_powerdown 2>/dev/null; for i in $(seq 1 60); do pgrep -f 'w2kfresh.img' >/dev/null || return 0; sleep 2; done; pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2; }
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
rm -f "$SER"
echo "=== boot fresh installer (w2kfresh C: + office_data E: READ-ONLY) ==="
bash launch-fresh.sh >/dev/null 2>&1
sleep 8
prevr=0
for i in $(seq 1 25); do rd=$(crd); rd=${rd:-0}; echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 30 ] && [ "$rd" -eq "$prevr" ]; then echo "   login (Enter)"; python3 key_fresh.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 15; done
echo "=== wait for FRESH-INST-DONE (<=60min); monitor disk ==="
for i in $(seq 1 360); do
  grep -qa "FRESH-INST-DONE" "$SER" 2>/dev/null && { echo "   DONE at i=$i"; break; }
  pgrep -f 'w2kfresh.img' >/dev/null || { echo "   qemu gone at i=$i"; break; }
  if [ $((i%6)) -eq 0 ]; then df=$(df -m /home/claude 2>/dev/null|awk 'END{print $4}'); echo "[$(date +%H:%M:%S)] i=$i freeMB=$df tail: $(tr -d '\r' <"$SER"|tail -c 90|tr '\n' ' ')"; fi
  sleep 10
done
sleep 3; ensure_off
echo "===== SERIAL-FRESH (installer) ====="; tr -d '\r' < "$SER" 2>/dev/null | awk '/FRESH-INST-START/{f=1} f'
echo "FRESH-INST-RUN-COMPLETE"
