#!/bin/bash
# Clean-wrappers validation on a pristine W2K (w2kfresh.img) + our shim layer. No Office source.
set +e
cd /home/claude/vm
SER=/home/claude/vm/serial-fresh.log
crd(){ python3 /tmp/claude-0/blockstats_fresh.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }
ensure_off(){ python3 qmp_fresh.py system_powerdown 2>/dev/null; for i in $(seq 1 60); do pgrep -f 'w2kfresh.img' >/dev/null || return 0; sleep 2; done; pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2; }
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
rm -f "$SER"
echo "=== boot fresh (w2kfresh only, no office_data) ==="
bash launch-fresh.sh >/dev/null 2>&1
sleep 8
prevr=0
for i in $(seq 1 25); do rd=$(crd); rd=${rd:-0}; echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 30 ] && [ "$rd" -eq "$prevr" ]; then echo "   login (Enter)"; python3 key_fresh.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 15; done
echo "=== wait for FRESH-WRAP-DONE (<=12min) ==="
for i in $(seq 1 72); do
  grep -qa "FRESH-WRAP-DONE" "$SER" 2>/dev/null && { echo "   DONE at i=$i"; break; }
  pgrep -f 'w2kfresh.img' >/dev/null || { echo "   qemu gone at i=$i"; break; }
  sleep 10
done
sleep 3; ensure_off
echo "===== SERIAL-FRESH ====="; tr -d '\r' < "$SER" 2>/dev/null | awk '/FRESH-WRAP-START/{f=1} f'
echo "FRESH-WRAP-RUN-COMPLETE"
