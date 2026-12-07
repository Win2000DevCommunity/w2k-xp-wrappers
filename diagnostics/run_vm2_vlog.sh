#!/bin/bash
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/msi45_vlog.log; : > "$LOG"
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
log "vlog VM pid $QPID"
sleep 70
prev=-1
for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf2.py stats 2>/dev/null | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ] && [ "$rd" = "$prev" ] && [ "$i" -ge 2 ] && break
  prev="$rd"; sleep 10
done
log "login"; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1; sleep 4; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1
for i in $(seq 1 70); do
  sleep 30
  if ! kill -0 "$QPID" 2>/dev/null; then log "VM exited"; break; fi
  ser=$(cat serial2.log 2>/dev/null | tr -d '\r' | tr '\n' ' ' | tail -c 90)
  log "i=$i serial:...$ser"
  if cat serial2.log 2>/dev/null | tr -d '\r' | grep -q 'MSI45-VLOG-DONE'; then
    log "=== VLOG DONE, powering down to read logs ==="
    python3 /tmp/claude-0/qf2.py powerdown >/dev/null 2>&1; sleep 8; break
  fi
done
log "final serial:"; cat serial2.log 2>/dev/null | tr -d '\r' | tail -12 | tee -a "$LOG"
