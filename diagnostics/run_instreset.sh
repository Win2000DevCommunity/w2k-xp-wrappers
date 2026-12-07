#!/bin/bash
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
STARTUP="/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT"
SERIAL=/home/claude/vm/serial.log
crd(){ python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }
ensure_off(){ python3 qmp_cmd.py system_powerdown 2>/dev/null; for i in $(seq 1 120); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done; pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3; }
echo "=== deploy OICUNINS.XML + INSTRESET ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatput.py /tmp/claude-0/OICUNINS.XML /OICUNINS.XML >/dev/null && echo "  +OICUNINS.XML"
python3 fatdel.py --commit INSTR.DON >/dev/null 2>&1 && echo "  cleared guard" || echo "  (no guard)"
python3 fatput.py /tmp/claude-0/INSTRESET.crlf.bat "$STARTUP" >/dev/null && echo "  deployed INSTRESET"
rm -f "$SERIAL"
echo "=== boot with E: (office source) ==="
bash launch-office-data.sh >/dev/null 2>&1; sleep 8; prevr=0
for i in $(seq 1 20); do rd=$(crd); rd=${rd:-0}; echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "  login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20; done
echo "=== wait INSTRESET-DONE (<=60min) ==="
for i in $(seq 1 180); do
  grep -qa "INSTRESET-DONE" "$SERIAL" 2>/dev/null && { echo "  DONE at i=$i"; break; }
  pgrep -f qemu-system-i386 >/dev/null || { echo "  qemu gone at i=$i"; break; }
  if [ $((i%6)) -eq 0 ]; then echo "[$(date +%H:%M:%S)] i=$i tail: $(tail -c 130 "$SERIAL" 2>/dev/null|tr '\r\n' '  ')"; fi
  sleep 20
done
sleep 5; ensure_off
echo "===== serial ====="
tr -d '\r' < "$SERIAL" 2>/dev/null | grep -aE "INSTRESET|uninstall-|install-|setup-" | tail -30
