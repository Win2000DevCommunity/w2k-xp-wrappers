#!/bin/bash
# Fast re-run of Office setup on the now-consistent 3.1 MSI stack, minimal bringup.
# Setup fast-forwards through installed packages and configures only the missing 006E.
set +e
cd /home/claude/vm
SERIAL=/home/claude/vm/serial.log
crd(){ python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }
ensure_off(){ python3 qmp_cmd.py system_powerdown 2>/dev/null; for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done; pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3; }

pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
rm -f "$SERIAL"
echo "=== boot (C: + E:) ==="
bash launch-office-data.sh >/dev/null 2>&1
sleep 8
prevr=0
for i in $(seq 1 25); do rd=$(crd); rd=${rd:-0}; echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login (Enter)"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 15; done

echo "=== wait for INSTTEST-DONE (<=30min) ==="
done=0
for i in $(seq 1 180); do
  if grep -qa "INSTTEST-DONE" "$SERIAL" 2>/dev/null; then echo "   DONE at i=$i"; done=1; break; fi
  pgrep -f qemu-system-i386 >/dev/null || { echo "   qemu gone at i=$i"; break; }
  if [ $((i%6)) -eq 0 ]; then echo "[$(date +%H:%M:%S)] waiting i=$i tail: $(tr -d '\r' <"$SERIAL" 2>/dev/null|tail -c 140|tr '\n' ' ')"; fi
  sleep 10
done
sleep 5
ensure_off
echo "===================== SERIAL (INSTTEST) ====================="
tr -d '\r' < "$SERIAL" 2>/dev/null | awk '/INSTTEST-START/{f=1} f'
echo "INSTTEST-RUN-COMPLETE done=$done"
