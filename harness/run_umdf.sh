#!/bin/bash
# Persistent UMDF VM run with CLEAN shutdown so guest disk writes flush.
# Env: IMG, DONE (marker regex), MTP (1=usb-mtp), MAXS (max sec to DONE, def 420), SHUT (max sec for shutdown, def 180)
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
IMG="${IMG:-/home/claude/vm/w2kdiag.img}"; DONE="${DONE:-CLEAN:DONE}"; MAXS="${MAXS:-420}"; SHUT="${SHUT:-180}"
rm -f mon.sock serial.log
MTPARGS=""; [ "${MTP:-0}" = "1" ] && MTPARGS="-usb -device usb-tablet -device usb-mtp,rootdir=/home/claude/vm/mtproot,readonly=on,id=mtp0"
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium2 -smp 1 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=$IMG,if=ide,index=0,format=raw -boot c -display none -vga cirrus $MTPARGS \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -serial file:/home/claude/vm/serial.log > /home/claude/vm/qemu-umdf.log 2>&1 &
QPID=$!
echo "qemu pid $QPID  img=$IMG  done='$DONE'  mtp=${MTP:-0}"
for i in $(seq 1 30); do [ -S mon.sock ] && break; sleep 1; done
sent=0; done_seen=0
for t in $(seq 1 $((MAXS/5))); do
  sleep 5; el=$((t*5)); sz=$(stat -c%s serial.log 2>/dev/null || echo 0)
  if grep -qa "$DONE" serial.log 2>/dev/null; then echo "[${el}s] sz=$sz  <== DONE"; done_seen=1; break; fi
  if [ "$el" -ge 80 ] && [ "$sent" -eq 0 ]; then
    python3 key.py backspace backspace backspace backspace >/dev/null 2>&1; sleep 0.5; python3 key.py ret >/dev/null 2>&1
    sent=1; echo "[${el}s] sz=$sz  <-- logon poke"
  else echo "[${el}s] sz=$sz"; fi
done
echo "=== requesting clean ACPI shutdown (flush to disk) ==="
python3 qmp_cmd.py system_powerdown 2>/dev/null
clean=0
for s in $(seq 1 $((SHUT/3))); do
  sleep 3; if ! kill -0 $QPID 2>/dev/null; then echo "qemu exited cleanly after $((s*3))s (disk flushed)"; clean=1; break; fi
done
if [ "$clean" -eq 0 ]; then echo "!! qemu did NOT power off in ${SHUT}s; forcing kill (IMAGE MAY BE INCONSISTENT)"; kill $QPID 2>/dev/null; sleep 2; pkill -f "qemu-system-i386.*$IMG" 2>/dev/null; fi
echo "done_seen=$done_seen clean_shutdown=$clean"
echo "=== serial.log (nulls stripped) ==="
tr -d '\r' < serial.log | sed 's/\x00//g'
