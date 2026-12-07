#!/bin/bash
# run_pidkey8.sh -- run the REAL Office install under the qemu gdb stub (PROPLUS
# cruft already removed, so the install now reaches "Installing PIDKEY") and
# capture the OSPPOBJS proof-of-purchase handler via pidkey8.gdb. OIC.XML installs
# a minimal ProPlus (big apps Absent), so InstallFiles is small and PIDKEY is
# reached even under the debugger's slowdown.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
export PART_OFF=32256
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT
SERIAL=/home/claude/vm/serial.log
GDBOUT=/tmp/claude-0/gdb_pidkey8.out

ensure_off() {
  python3 qmp_cmd.py system_powerdown 2>/dev/null
  for i in $(seq 1 120); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done
  pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
}
crd() { python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }
cwr() { python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $3}' | tr -d 'wr=MB'; }

echo "=== [A] stop qemu, clear guard, (re)deploy batch ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit RPCRUNCLEAN.DON >/dev/null 2>&1 && echo "   deleted old guard" || echo "   (no prior guard)"
python3 fatput.py /tmp/claude-0/INSTALLCLEAN.crlf.bat "$STARTUP" >/dev/null && echo "   deployed INSTALLCLEAN"
rm -f "$SERIAL" "$GDBOUT"

echo "=== [B] boot under gdb stub (with Office source disk) ==="
bash launch-office-gdb.sh >/dev/null 2>&1
sleep 8
echo "   starting gdb capture against :1234"
timeout 4200 gdb -batch -x /tmp/claude-0/pidkey8.gdb > "$GDBOUT" 2>&1 &
GDBPID=$!
prevr=0
for i in $(seq 1 20); do
  rd=$(crd); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB (gdb=$(kill -0 $GDBPID 2>/dev/null && echo y || echo n))"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done

echo "=== [C] wait for pidkey8 capture (<=66min) ==="
for i in $(seq 1 132); do
  kill -0 $GDBPID 2>/dev/null || { echo "   gdb exited at i=$i"; break; }
  grep -q "pidkey8 capture done" "$GDBOUT" 2>/dev/null && { echo "   capture done at i=$i"; break; }
  grep -q "RPCRUNCLEAN-DONE" "$SERIAL" 2>/dev/null && { echo "   install finished (serial) at i=$i"; sleep 5; break; }
  if [ $((i % 5)) -eq 0 ]; then echo "[$(date +%H:%M:%S)] waiting i=$i Cwr=$(cwr)MB serial-tail: $(tail -c 90 "$SERIAL" 2>/dev/null | tr '\r\n' '  ')"; fi
  sleep 30
done
sleep 5

echo "=== [D] powerdown + dump ==="
kill $GDBPID 2>/dev/null
ensure_off
echo "PIDKEY8-RUN-COMPLETE"
echo "===== gdb_pidkey8.out ====="
cat "$GDBOUT" 2>/dev/null
echo "===== serial.log tail ====="
tail -c 1200 "$SERIAL" 2>/dev/null | tr -d '\r'
