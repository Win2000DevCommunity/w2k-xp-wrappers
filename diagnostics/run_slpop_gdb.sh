#!/bin/bash
# run_slpop_gdb.sh -- capture the OSPPOBJS config-match (pidkey11.gdb) on the FAST, NON-
# destructive standalone slpop path. Boots w2koffice.img + office_data.img (E:) under the
# qemu gdb stub with NO client connected (full TCG speed). SLPOPRUN brings osppsvc up as
# NetworkService and runs SLPOP.EXE, which (built with -DSLPOP_PKEY_PAUSE) installs the
# plugin manifest + pkeyconfig, emits "SLPOP-PKEY-READY" to COM1, then idles ~40s. By then
# osppsvc has loaded OSPPOBJS (0x6f000000), so this script attaches gdb the instant the
# marker appears and pidkey11.gdb arms HW breakpoints on the match handler before slpop's
# SLInstallProofOfPurchase call fires them. Only the handler runs under the bp slowdown.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT
SERIAL=/home/claude/vm/serial.log
GDBSCRIPT="${1:-/tmp/claude-0/pidkey11.gdb}"
GDBOUT=/tmp/claude-0/gdb_slpop.out

ensure_off() {
  python3 qmp_cmd.py system_powerdown 2>/dev/null
  for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done
  pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
}
crd() { python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }

echo "=== [A] stop qemu, clear guard, deploy SLPOPRUN ==="
pkill -9 -f "run_slpop" 2>/dev/null
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit SLPR.DON >/dev/null 2>&1 && echo "   deleted old SLPR.DON" || echo "   (no guard)"
python3 fatput.py /tmp/claude-0/SLPOPRUN.crlf.bat "$STARTUP" >/dev/null && echo "   deployed SLPOPRUN batch"
rm -f "$SERIAL" "$GDBOUT"

echo "=== [B] boot under gdb stub (no client yet), E: attached ==="
bash launch-office-gdb.sh >/dev/null 2>&1
sleep 8
prevr=0
for i in $(seq 1 20); do
  rd=$(crd); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done

echo "=== [C] poll serial for SLPOP-PKEY-READY (every 2s), attach gdb on marker ==="
attached=0
for i in $(seq 1 300); do           # up to ~10 min (standalone path is fast)
  if grep -qa "SLPOP-PKEY-READY" "$SERIAL" 2>/dev/null; then
    echo "[$(date +%H:%M:%S)] MARKER seen at i=$i -> attaching gdb"
    timeout 300 gdb -batch -x "$GDBSCRIPT" > "$GDBOUT" 2>&1
    echo "   gdb capture returned"
    attached=1; break
  fi
  if grep -qa "SLPOPRUN-DONE" "$SERIAL" 2>/dev/null; then echo "   slpop finished before marker (unexpected) at i=$i"; break; fi
  if [ $((i % 30)) -eq 0 ]; then echo "[$(date +%H:%M:%S)] polling i=$i tail: $(tail -c 90 "$SERIAL" 2>/dev/null | tr '\r\n' '  ')"; fi
  sleep 2
done
[ "$attached" = 0 ] && echo "   (marker never appeared)"

echo "=== [D] wait for SLPOPRUN-DONE, then clean powerdown ==="
for i in $(seq 1 30); do
  grep -qa "SLPOPRUN-DONE" "$SERIAL" 2>/dev/null && { echo "   slpop finished at i=$i"; break; }
  pgrep -f qemu-system-i386 >/dev/null || { echo "   qemu already gone at i=$i"; break; }
  sleep 10
done
sleep 5
ensure_off
echo "SLPOP-GDB-COMPLETE attached=$attached"
echo "===== gdb_slpop.out ====="
cat "$GDBOUT" 2>/dev/null
echo "===== serial.log ====="
tr -d '\r' < "$SERIAL" 2>/dev/null | tail -40
