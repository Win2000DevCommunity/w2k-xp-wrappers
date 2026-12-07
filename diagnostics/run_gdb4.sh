#!/bin/bash
#============================================================================
# run_gdb.sh -- purge to clean SPP state, then boot under the QEMU gdb stub and
# run the Office install. A gdb batch script breakpoints the PIDKEY validation
# chain in OSPPOBJS (get-context 0x8241f, do-work 0x7c056, and the handler site)
# to capture which sub-call returns the internal error mapped to
# SL_E_INVALID_PRODUCT_KEY. Output: /tmp/claude-0/gdb_pidkey4.out
#============================================================================
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT

ensure_off() {
  python3 qmp_cmd.py system_powerdown 2>/dev/null
  for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done
  pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
}

echo "=== [A] clean guards + old trace ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit PURGE.DON    >/dev/null 2>&1 && echo "   deleted PURGE.DON"
python3 fatdel.py --commit RPCRUNGD4.DON >/dev/null 2>&1 && echo "   deleted RPCRUNGD4.DON"
python3 fatdel.py --commit ORPCLOG.TXT  >/dev/null 2>&1 && echo "   deleted ORPCLOG.TXT"

echo "=== [B] purge boot (C: only) -> clean SPP ==="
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

echo "=== [C] boot under gdb stub + run install; gdb captures PIDKEY chain ==="
python3 fatput.py /tmp/claude-0/INSTALLGD4.crlf.bat "$STARTUP" >/dev/null
rm -f /tmp/claude-0/gdb_pidkey4.out
bash launch-office-gdb.sh >/dev/null 2>&1
sleep 8                               # let qemu open the :1234 gdb stub
echo "   starting gdb (batch) against :1234"
timeout 2400 gdb -batch -x /tmp/claude-0/pidkey4.gdb > /tmp/claude-0/gdb_pidkey4.out 2>&1 &
GDBPID=$!
# boot + login detection (VM runs under gdb 'continue'; QMP still works)
prevr=0
for i in $(seq 1 18); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] gdb-run boot i=$i Crd=${rd}MB  (gdb alive=$(kill -0 $GDBPID 2>/dev/null && echo y || echo n))"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login; blank password"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done
echo "   waiting for gdb to hit the PIDKEY breakpoint (<=40min)..."
for i in $(seq 1 80); do
  kill -0 $GDBPID 2>/dev/null || { echo "   gdb exited (breakpoint captured or detached) at i=$i"; break; }
  if grep -q "0x7c066 PoP-descriptor" /tmp/claude-0/gdb_pidkey4.out 2>/dev/null; then echo "   PIDKEY dump captured at i=$i"; break; fi
  sleep 30
done
sleep 5
echo "=== [D] powerdown ==="
kill $GDBPID 2>/dev/null
ensure_off
echo "GDBRUN-DONE"
echo "========== gdb_pidkey4.out =========="
cat /tmp/claude-0/gdb_pidkey4.out 2>/dev/null
