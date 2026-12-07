#!/bin/bash
# run_install.sh -- full-speed (no gdb) clean Office install run after removing
# the stray PROPLUS file. Boots w2koffice.img + office_data.img (Office source
# on E:), runs INSTALLCLEAN.bat from STARTUP, watches COM1 (serial.log) for the
# RPCRUNCLEAN-DONE marker, then powers down and extracts the resulting setup log.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
export PART_OFF=32256
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT
SERIAL=/home/claude/vm/serial.log

ensure_off() {
  python3 qmp_cmd.py system_powerdown 2>/dev/null
  for i in $(seq 1 120); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done
  pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
}
cwr() { python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $3}' | tr -d 'wr=MB'; }
crd() { python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }

echo "=== [A] stop qemu, clear guard, deploy batch ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit RPCDONE.FLG >/dev/null 2>&1 && echo "   deleted old RPCDONE.FLG guard" || echo "   (no prior guard)"
python3 fatput.py /tmp/claude-0/INSTALLCLEAN.crlf.bat "$STARTUP" >/dev/null && echo "   deployed INSTALLCLEAN batch to STARTUP"
rm -f "$SERIAL"

echo "=== [B] boot full-speed with Office source disk ==="
bash launch-office-data.sh >/dev/null 2>&1
sleep 8
prevr=0
for i in $(seq 1 20); do
  rd=$(crd); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done

echo "=== [C] wait for RPCRUNCLEAN-DONE on COM1 (<=46min) ==="
done=0
for i in $(seq 1 92); do
  if grep -q "RPCRUNCLEAN-DONE" "$SERIAL" 2>/dev/null; then echo "   install batch done at i=$i"; done=1; sleep 5; break; fi
  # progress echo every ~2.5 min
  if [ $((i % 5)) -eq 0 ]; then
    echo "[$(date +%H:%M:%S)] waiting i=$i  Cwr=$(cwr)MB  serial-tail: $(tail -c 120 "$SERIAL" 2>/dev/null | tr '\r\n' '  ')"
  fi
  sleep 30
done
[ "$done" = 0 ] && echo "   (timed out waiting for DONE marker)"

echo "=== [D] powerdown + extract result ==="
ensure_off
echo "INSTALL-RUN-COMPLETE"
echo "===== serial.log (COM1 markers) ====="
cat "$SERIAL" 2>/dev/null | tr -d '\r'
