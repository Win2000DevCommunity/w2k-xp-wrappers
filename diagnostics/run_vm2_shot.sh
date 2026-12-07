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
log "shot VM pid $QPID"; sleep 70
prev=-1
for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf2.py stats 2>/dev/null | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ] && [ "$rd" = "$prev" ] && [ "$i" -ge 2 ] && break
  prev="$rd"; sleep 10
done
log "login"; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1; sleep 4; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1
for i in $(seq 1 80); do
  sleep 30
  kill -0 "$QPID" 2>/dev/null || { log "VM exited"; break; }
  ser=$(cat serial2.log 2>/dev/null | tr -d '\r' | tr '\n' ' ' | tail -c 80)
  log "i=$i ...$ser"
  if cat serial2.log 2>/dev/null | tr -d '\r' | grep -q 'BATCH-COMPLETE'; then
    log "batch done; waiting 90s for /? dialog then screenshot"; sleep 90
    python3 - <<'PY'
import socket,json
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon2.sock'); s.settimeout(20)
f=s.makefile('rwb',buffering=0); f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
f.write(json.dumps({"execute":"screendump","arguments":{"filename":"/tmp/claude-0/msimsg_shot.ppm"}}).encode()+b"\n")
while True:
    m=json.loads(f.readline())
    if "return" in m or "error" in m: break
PY
    log "screenshot taken; powering down"; python3 /tmp/claude-0/qf2.py powerdown >/dev/null 2>&1; sleep 8; break
  fi
done
log "final serial:"; cat serial2.log 2>/dev/null | tr -d '\r' | tail -10 | tee -a "$LOG"
