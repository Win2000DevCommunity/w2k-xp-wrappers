#!/bin/bash
# run_slpop2.sh -- enhanced standalone SPP run that ALSO verifies the service accounts and
# tests the "restart osppsvc to reload mid-session license installs" hypothesis.
# Sequence (SLPOPRUN2.crlf.bat): bring up osppsvc as NetworkService -> svcprobe (prove BOTH
# S-1-5-20 NetworkService and S-1-5-19 LocalService log a service on end-to-end) -> svctok
# (running osppsvc token SID) -> slpop #1 (install plugin manifest + pkeyconfig, pkey calls)
# -> RESTART osppsvc -> svctok again -> slpop #2 (pkey calls after reload). Fast, boots E:.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT
SERIAL=/home/claude/vm/serial.log
ensure_off(){ python3 qmp_cmd.py system_powerdown 2>/dev/null; for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done; pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3; }
crd(){ python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }

echo "=== [A] stop qemu, clear guard, deploy tools + SLPOPRUN2 ==="
# (Do NOT pkill -f run_slpop here: the pattern matches this script's own cmdline -> self-kill.)
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit SLPR2.DON >/dev/null 2>&1 && echo "   deleted old SLPR2.DON" || echo "   (no guard)"
python3 fatput.py /home/claude/w2k-shim/build/svctok.exe   /SVCTOK.EXE   >/dev/null && echo "   deployed SVCTOK.EXE"
python3 fatput.py /home/claude/w2k-shim/build/svcprobe.exe /SVCPROBE.EXE >/dev/null && echo "   deployed SVCPROBE.EXE"
python3 fatput.py /tmp/claude-0/SLPOPRUN2.crlf.bat "$STARTUP" >/dev/null && echo "   deployed SLPOPRUN2 batch"
rm -f "$SERIAL"

echo "=== [B] boot with Office source as E: (full speed) ==="
bash launch-office-data.sh >/dev/null 2>&1
sleep 8
prevr=0
for i in $(seq 1 20); do rd=$(crd); rd=${rd:-0}; echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20; done

echo "=== [C] wait for SLPOPRUN2-DONE (<=18min) ==="
for i in $(seq 1 108); do
  grep -qa "SLPOPRUN2-DONE" "$SERIAL" 2>/dev/null && { echo "   done at i=$i"; break; }
  pgrep -f qemu-system-i386 >/dev/null || { echo "   qemu gone at i=$i"; break; }
  if [ $((i%6)) -eq 0 ]; then echo "[$(date +%H:%M:%S)] waiting i=$i tail: $(tail -c 120 "$SERIAL" 2>/dev/null|tr '\r\n' '  ')"; fi
  sleep 10
done
sleep 5
ensure_off
echo "SLPOP2-RUN-COMPLETE"
echo "===== serial.log ====="
tr -d '\r' < "$SERIAL" 2>/dev/null | tail -90
