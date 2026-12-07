#!/bin/bash
# run_vm2_msi45.sh -- boot the MSI 4.5 test image as VM2 (single vCPU to stay
# light on the 2-core host while VM1's Office install keeps priority), log in,
# let the Startup batch run the Installer 4.5 load tests, and monitor serial2.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/msi45_run.log; : > "$LOG"
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }

pkill -9 -f 'w2kmsi45.img' 2>/dev/null; sleep 1
rm -f mon2.sock serial2.log qemu2.log
$QEMU -machine pc -accel tcg,thread=multi -m 768 -cpu pentium3 -smp 1 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kmsi45.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon2.sock,server,nowait \
  -serial file:/home/claude/vm/serial2.log > /home/claude/vm/qemu2.log 2>&1 &
QPID=$!
log "msi45 VM launched pid $QPID"

# wait for the logon dialog (disk-read plateau)
sleep 70
prev=-1
for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf2.py stats 2>/dev/null | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ] && [ "$rd" = "$prev" ] && [ "$i" -ge 2 ] && break
  prev="$rd"; sleep 10
done
log "logon reached; sending blank-password login"
# W2K logon dialog: Administrator preselected, empty password -> Enter submits
python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1; sleep 4
python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1; sleep 4

# monitor the MSI 4.5 test run for up to ~60 min
for i in $(seq 1 60); do
  sleep 30
  if ! kill -0 "$QPID" 2>/dev/null; then log "VM exited"; break; fi
  ser=$(cat serial2.log 2>/dev/null | tr -d '\r' | tr '\n' ' ' | tail -c 110)
  st=$(python3 /tmp/claude-0/qf2.py stats 2>/dev/null | tr '\n' ' ')
  log "i=$i $st | serial:...$ser"
  if cat serial2.log 2>/dev/null | tr -d '\r' | grep -q 'MSI45-DONE'; then log "=== MSI45 TEST BATCH DONE ==="; break; fi
done
log "---- serial2 final ----"
cat serial2.log 2>/dev/null | tr -d '\r' | tee -a "$LOG"
log "msi45 VM task ending (pid $QPID)"
