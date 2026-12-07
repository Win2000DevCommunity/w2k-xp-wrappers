#!/bin/bash
#============================================================================
# run_install26.sh -- purge osppsvc to a clean state, then run the Office 2010
# install with the port-SD (absolute + explicit DACL) rpcrt4 fix deployed.
# One background task: purge boot -> install boot -> powerdown. Logs are read
# from the image afterwards (RPCLOG13.TXT, the MSI verbose log, ORPCLOG.TXT).
#============================================================================
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT

ensure_off() {
  python3 qmp_cmd.py system_powerdown 2>/dev/null
  for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done
  pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
}

echo "=== [A] ensure image unlocked, clear stale guards + old trace ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit PURGE.DON   >/dev/null 2>&1 && echo "   deleted PURGE.DON"
python3 fatdel.py --commit ORPCLOG.TXT >/dev/null 2>&1 && echo "   deleted ORPCLOG.TXT"
W2KIMG=/home/claude/vm/w2koffice.img PART_OFF=32256 python3 fatdel.py --commit WINNT EXBLOG.TXT >/dev/null 2>&1 && echo "   deleted EXBLOG.TXT"

echo "=== [B] deploy PURGE batch, boot (C: only), run svcdel, powerdown ==="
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
python3 shot.py i26_purge >/dev/null 2>&1
ensure_off

echo "=== [C] deploy INSTALL26 batch, boot (C:+E:), run setup, monitor ==="
python3 fatput.py /tmp/claude-0/INSTALL26.crlf.bat "$STARTUP" >/dev/null
bash launch-office-data.sh >/dev/null 2>&1
prevr=0
for i in $(seq 1 15); do
  rd=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] inst boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login; blank password"; python3 key.py ret >/dev/null 2>&1; sleep 8; python3 shot.py i26_login >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done
prev=0; stable=0
for i in $(seq 1 75); do
  wr=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $3}' | tr -d 'wr=MB'); wr=${wr:-0}
  wre=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd1/{print $3}' | tr -d 'wr=MB'); wre=${wre:-0}
  tot=$((wr+wre))
  echo "[$(date +%H:%M:%S)] inst i=$i C:wr=${wr}MB E:wr=${wre}MB tot=${tot} stable=${stable}"
  python3 shot.py i26_step >/dev/null 2>&1
  if [ "$tot" -gt 30 ]; then
     if [ "$tot" -eq "$prev" ]; then stable=$((stable+1)); else stable=0; fi
     if [ "$stable" -ge 8 ]; then echo "INSTALL-PLATEAU tot=${tot}MB"; break; fi
  fi
  prev=$tot; sleep 30
done
echo "=== [D] settle 20s, final shot, powerdown to flush ==="
sleep 20; python3 shot.py i26_final >/dev/null 2>&1
ensure_off
echo "INSTALL26-DONE"
