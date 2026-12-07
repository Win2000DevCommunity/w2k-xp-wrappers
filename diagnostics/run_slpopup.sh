#!/bin/bash
# Test the HKU\S-1-5-20 hive-mount hypothesis: bring osppsvc up via the canonical SPPUP
# (which mounts the NetworkService hive), then run slpop (installs plugin manifest + pkeyconfig
# from E:, then the pkey calls). Boots office_data.img as E: so slpop can read the pkeyconfig.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
STARTUP="/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT"
SERIAL=/home/claude/vm/serial.log
crd(){ python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }
ensure_off(){ python3 qmp_cmd.py system_powerdown 2>/dev/null; for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done; pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3; }
echo "=== deploy SLPOPUP ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit SLPOPUP.DON >/dev/null 2>&1 && echo "  cleared guard" || echo "  (no guard)"
python3 fatput.py /tmp/claude-0/SLPOPUP.crlf.bat "$STARTUP" >/dev/null && echo "  deployed SLPOPUP"
rm -f "$SERIAL"
echo "=== boot with E: (office source) ==="
bash launch-office-data.sh >/dev/null 2>&1; sleep 8; prevr=0
for i in $(seq 1 20); do rd=$(crd); rd=${rd:-0}; echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "  login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20; done
echo "=== wait SLPOPUP-DONE ==="
for i in $(seq 1 54); do grep -qa "SLPOPUP-DONE" "$SERIAL" 2>/dev/null && { echo "  done at i=$i"; break; }
  pgrep -f qemu-system-i386 >/dev/null || { echo "  qemu gone at i=$i"; break; }; sleep 10; done
sleep 5; ensure_off
echo "===== serial (SPPUP + slpop) ====="
tr -d '\r' < "$SERIAL" 2>/dev/null | sed -n '/SPPUP-START/,/SLPOPUP-DONE/p'
