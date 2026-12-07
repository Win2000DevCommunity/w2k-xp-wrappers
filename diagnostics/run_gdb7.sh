#!/bin/bash
# run_gdb6.sh -- purge clean SPP, boot under QEMU gdb stub, run install.
# pidkey7.gdb (Python-driven, synchronous continue) captures hint lookup + descriptor.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
export PART_OFF=32256
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT
ensure_off() {
  python3 qmp_cmd.py system_powerdown 2>/dev/null
  for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done
  pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
}
echo "=== [A] clean guards + old trace ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit PURGE.DON     >/dev/null 2>&1 && echo "   deleted PURGE.DON"
python3 fatdel.py --commit RPCRUNGD7.DON >/dev/null 2>&1 && echo "   deleted RPCRUNGD7.DON"
python3 fatdel.py --commit ORPCLOG.TXT   >/dev/null 2>&1 && echo "   deleted ORPCLOG.TXT"
W2KIMG=/home/claude/vm/w2koffice.img PART_OFF=32256 python3 fatdel.py --commit WINNT EXBLOG.TXT >/dev/null 2>&1 && echo "   deleted EXBLOG.TXT"
echo "=== [B] purge boot (C: only) ==="
python3 fatput.py /tmp/claude-0/PURGE.crlf.bat "$STARTUP" >/dev/null
bash launch-office.sh >/dev/null 2>&1
prevr=0
for i in $(seq 1 15); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] purge boot i=$i rd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done
sleep 70
ensure_off
echo "=== [C] boot under gdb stub + run install ==="
python3 fatput.py /tmp/claude-0/INSTALLGD7.crlf.bat "$STARTUP" >/dev/null
rm -f /tmp/claude-0/gdb_pidkey7.out
bash launch-office-gdb.sh >/dev/null 2>&1
sleep 8
echo "   starting gdb (python batch) against :1234"
timeout 3300 gdb -batch -x /tmp/claude-0/pidkey7.gdb > /tmp/claude-0/gdb_pidkey7.out 2>&1 &
GDBPID=$!
prevr=0
for i in $(seq 1 18); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] gdb-run boot i=$i Crd=${rd}MB (gdb=$(kill -0 $GDBPID 2>/dev/null && echo y || echo n))"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done
echo "   waiting for PIDKEY capture (<=52min)..."
for i in $(seq 1 104); do
  kill -0 $GDBPID 2>/dev/null || { echo "   gdb exited at i=$i"; break; }
  if grep -q "capture done" /tmp/claude-0/gdb_pidkey7.out 2>/dev/null; then echo "   capture done at i=$i"; break; fi
  sleep 30
done
sleep 5
echo "=== [D] powerdown ==="
kill $GDBPID 2>/dev/null
ensure_off
echo "GDBRUN6-DONE"
echo "========== gdb_pidkey7.out =========="
cat /tmp/claude-0/gdb_pidkey7.out 2>/dev/null
