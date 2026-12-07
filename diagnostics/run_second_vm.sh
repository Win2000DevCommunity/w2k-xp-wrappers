#!/bin/bash
# run_second_vm.sh -- boot a SECOND, independent Windows 2000 VM in parallel with
# the running Office-install VM, to demonstrate parallel operation. Uses the
# pristine base image w2kclean.img with snapshot=on (writes go to a discarded
# overlay, so the base stays untouched and shares nothing with the install VM),
# its own QMP socket (mon2.sock) and serial log (serial2.log), a single vCPU and
# less RAM to stay light on the 2-core host. Runs as this managed task's child so
# it stays alive while the task runs.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/second_vm.log; : > "$LOG"
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }

rm -f mon2.sock serial2.log qemu2.log
$QEMU -machine pc -accel tcg,thread=multi -m 768 -cpu pentium3 -smp 1 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kclean.img,if=ide,index=0,format=raw,snapshot=on \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon2.sock,server,nowait \
  -serial file:/home/claude/vm/serial2.log > /home/claude/vm/qemu2.log 2>&1 &
QPID=$!
log "second VM (w2kclean, pristine) launched pid $QPID"

# keep the VM alive for up to ~110 min of this managed task
for i in $(seq 1 110); do
  sleep 60
  if ! kill -0 "$QPID" 2>/dev/null; then log "second VM exited"; break; fi
done
log "second VM task ending"
