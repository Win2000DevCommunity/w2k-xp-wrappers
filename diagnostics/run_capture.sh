#!/bin/bash
# run_capture.sh -- capture the OSPPOBJS proof-of-purchase handler (hint lookup +
# method@0x80) WITHOUT slowing the whole install. The install runs full-speed under the
# qemu gdb stub with NO gdb client connected (the stub just listens). ExRpcrt4 (built with
# -DEXRPC_HANDLER_PAUSE) emits "EXRPC-PAUSE-READY" to COM1 right after it patches OSPPOBJS,
# then idles ~40s on the handler thread. This script polls the serial log every 2s; the
# instant the marker appears it attaches gdb (pidkey8.gdb: 4 HW breakpoints on the handler)
# so only the handler runs under the breakpoint TB-chaining slowdown.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
export PART_OFF=32256
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT
SERIAL=/home/claude/vm/serial.log
GDBSCRIPT="${1:-/tmp/claude-0/pidkey8.gdb}"
GDBOUT=/tmp/claude-0/gdb_capture.out

ensure_off() {
  python3 qmp_cmd.py system_powerdown 2>/dev/null
  for i in $(seq 1 120); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done
  pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
}
crd() { python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }
cwr() { python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $3}' | tr -d 'wr=MB'; }

echo "=== [A] stop qemu, clear guard, deploy batch ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit RPCDONE.FLG >/dev/null 2>&1 && echo "   deleted old RPCDONE.FLG guard" || echo "   (no prior guard)"
python3 fatput.py /tmp/claude-0/INSTALLCLEAN.crlf.bat "$STARTUP" >/dev/null && echo "   deployed INSTALLCLEAN batch"
rm -f "$SERIAL" "$GDBOUT"

echo "=== [B] boot full-speed under gdb stub (no client yet) ==="
bash launch-office-gdb.sh >/dev/null 2>&1
sleep 8
prevr=0
for i in $(seq 1 20); do
  rd=$(crd); rd=${rd:-0}
  echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20
done

echo "=== [C] poll serial for EXRPC-PAUSE-READY (every 2s), attach gdb on marker ==="
attached=0
for i in $(seq 1 1500); do          # up to ~50 min
  if grep -qa "EXRPC-PAUSE-READY" "$SERIAL" 2>/dev/null; then
    echo "[$(date +%H:%M:%S)] MARKER seen at i=$i -> attaching gdb"
    timeout 300 gdb -batch -x "$GDBSCRIPT" > "$GDBOUT" 2>&1
    echo "   gdb capture returned"
    attached=1; break
  fi
  if grep -qa "RPCRUNCLEAN-DONE" "$SERIAL" 2>/dev/null; then echo "   install finished before marker (unexpected) at i=$i"; break; fi
  if [ $((i % 60)) -eq 0 ]; then echo "[$(date +%H:%M:%S)] polling i=$i Cwr=$(cwr)MB tail: $(tail -c 80 "$SERIAL" 2>/dev/null | tr '\r\n' '  ')"; fi
  sleep 2
done
[ "$attached" = 0 ] && echo "   (marker never appeared)"

echo "=== [D] wait for install to FULLY finish (RPCRUNCLEAN-DONE) before clean powerdown ==="
# Powering down while setup is still mid-write is what corrupts the FAT (cross-linked
# Config.Msi, FOUND.00x). After gdb detaches the install continues to its result + retry +
# RPCRUNCLEAN-DONE; wait for that (and a flush pause) so the shutdown is clean.
for i in $(seq 1 60); do        # up to ~30 min
  grep -qa "RPCRUNCLEAN-DONE" "$SERIAL" 2>/dev/null && { echo "   install finished cleanly at i=$i"; break; }
  pgrep -f qemu-system-i386 >/dev/null || { echo "   qemu already gone at i=$i"; break; }
  sleep 30
done
sleep 15   # let W2K flush buffers to disk before ACPI shutdown
ensure_off
echo "CAPTURE-RUN-COMPLETE attached=$attached"
echo "===== gdb_capture.out ====="
cat "$GDBOUT" 2>/dev/null
echo "===== serial.log (EXB + EXRPC + markers) ====="
tr -d '\r' < "$SERIAL" 2>/dev/null | grep -aE "RPCRUNCLEAN|setup-|EXRPC-PAUSE|PATCHED|OSPPOBJS|DllMain|EXB\[|LoadLibraryW: C" | tail -60
