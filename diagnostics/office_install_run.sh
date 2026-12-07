#!/bin/bash
# office_install_run.sh -- boot the reconstructed Office base (w2koffice.img) with
# the Office 2010 source disk (office_data.img) attached as the 2nd HD (= D:), let
# the first-boot OFFINST batch run the minimal SPP-focused Office install, and wait
# (generously -- Office setup is long under TCG) for OFF-INSTALL-DONE. Captures
# serial.log. Powers down at the end.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
SERIAL=/home/claude/vm/serial.log
log(){ echo "[$(date +%H:%M:%S)] $*"; }
pkill -9 -f 'w2koffice.img' 2>/dev/null; sleep 2
rm -f mon.sock serial.log qemu-office.log
$QEMU -machine pc,accel=tcg -m 2048 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2koffice.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=1,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -serial file:/home/claude/vm/serial.log > /home/claude/vm/qemu-office.log 2>&1 &
QPID=$!; log "VM pid $QPID (w2koffice + office_data)"
sleep 80
# press Enter a couple times to dismiss autologon / any boot prompt
python3 key.py ret >/dev/null 2>&1; sleep 5; python3 key.py ret >/dev/null 2>&1
log "waiting for OFF-INSTALL-START"
for i in $(seq 1 30); do
  tr -d '\r' < "$SERIAL" 2>/dev/null | grep -q 'OFF-INSTALL-START' && { log "install started (i=$i)"; break; }
  kill -0 "$QPID" 2>/dev/null || { log "VM exited early"; break; }
  sleep 10
done
log "waiting for OFF-INSTALL-DONE (up to ~45 min)"
for i in $(seq 1 135); do
  sleep 20
  if tr -d '\r' < "$SERIAL" 2>/dev/null | grep -q 'OFF-INSTALL-DONE'; then log "OFF-INSTALL-DONE (i=$i)"; break; fi
  kill -0 "$QPID" 2>/dev/null || { log "VM exited (i=$i)"; break; }
  if [ $((i%9)) -eq 0 ]; then log "  still installing i=$i tail: $(tr -d '\r' < "$SERIAL" 2>/dev/null | grep -vE '^$' | tail -1)"; fi
done
log "=== serial tail ==="; tr -d '\000\r' < "$SERIAL" 2>/dev/null | grep -vE '^$' | tail -20
OFX=$(tr -d '\000\r' < "$SERIAL" 2>/dev/null | sed -n 's/^office-exit=//p' | tail -1)
log "VERDICT office-exit=$OFX"
python3 qmp_cmd.py system_powerdown >/dev/null 2>&1; sleep 10
pkill -9 -f 'w2koffice.img' 2>/dev/null
log "office install run ended"
