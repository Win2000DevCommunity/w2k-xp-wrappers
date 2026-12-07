#!/bin/bash
# run_vm2_ui.sh -- boot VM2 and run a FULL-UI (client-side) msiexec install,
# driving the wizard blindly with periodic Enter (the default button on each
# MSI wizard page is Next/Install/Finish/OK). The point is not a pixel-perfect
# click-through but to see, in the verbose log, whether the 4.5 engine processes
# the package CLIENT-SIDE (CostInitialize/actions) instead of bailing to the
# server-handoff 1603. Screenshots are captured for a visual check.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/ui_run.log; : > "$LOG"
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
log "VM pid $QPID"
sleep 70
prev=-1
for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf2.py stats 2>/dev/null | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ] && [ "$rd" = "$prev" ] && [ "$i" -ge 2 ] && break
  prev="$rd"; sleep 10
done
log "login"; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1; sleep 4; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1
# wait for the install UI to start
for i in $(seq 1 40); do
  sleep 6
  tr -d '\r' < serial2.log 2>/dev/null | grep -q 'UI-START' && { log "UI-START seen"; break; }
done
# drive the wizard: Enter (default button) every ~15s; screenshot a few times
for i in $(seq 1 24); do
  python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1
  sleep 15
  if tr -d '\r' < serial2.log 2>/dev/null | grep -q 'ui-exit='; then log "ui-exit seen (iter $i)"; break; fi
  kill -0 "$QPID" 2>/dev/null || { log "VM exited"; break; }
done
sleep 3
python3 /tmp/claude-0/qf2.py powerdown >/dev/null 2>&1; sleep 6
pkill -9 -f 'w2kmsi45.img' 2>/dev/null
log "---- final serial ----"; tr -d '\r' < serial2.log 2>/dev/null | grep -vE '^$' | tail -12 | tee -a "$LOG"
