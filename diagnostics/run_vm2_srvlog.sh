#!/bin/bash
# Boot VM2, run the policy-logging /qn batch, power down, extract C:\SRVLOG.TXT
# (the server-side MSI log concatenated from the LocalSystem temp dirs).
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
export W2KIMG=/home/claude/vm/w2kmsi45.img PART_OFF=32256
log(){ echo "[$(date +%H:%M:%S)] $*"; }
pkill -9 -f 'w2kmsi45.img' 2>/dev/null; sleep 1
rm -f mon2.sock serial2.log qemu2.log
$QEMU -machine pc -accel tcg,thread=multi -m 768 -cpu pentium3 -smp 1 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kmsi45.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon2.sock,server,nowait \
  -serial file:/home/claude/vm/serial2.log > /home/claude/vm/qemu2.log 2>&1 &
QPID=$!; log "VM pid $QPID"
sleep 70
prev=-1
for i in $(seq 1 16); do
  rd=$(python3 /tmp/claude-0/qf2.py stats 2>/dev/null | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ] && [ "$rd" = "$prev" ] && [ "$i" -ge 2 ] && break
  prev="$rd"; sleep 10
done
log "login"; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1; sleep 4; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1
for i in $(seq 1 60); do
  sleep 8
  tr -d '\r' < serial2.log 2>/dev/null | grep -q 'MSI45-DONE' && { log "MSI45-DONE (iter $i)"; break; }
  kill -0 "$QPID" 2>/dev/null || { log "VM exited"; break; }
done
log "serial tail:"; tr -d '\000\r' < serial2.log 2>/dev/null | grep -iE 'qn-exit|SRVTEMP|MSI.*LOG|MSI45-DONE|File Not Found' | tail
python3 /tmp/claude-0/qf2.py powerdown >/dev/null 2>&1; sleep 8
pkill -9 -f 'w2kmsi45.img' 2>/dev/null; sleep 2
rm -rf /tmp/claude-0/srvlog; python3 fatread.py /tmp/claude-0/srvlog SRVLOG.TXT >/dev/null 2>&1
if [ -f /tmp/claude-0/srvlog/SRVLOG.TXT ]; then
  echo "=== SRVLOG.TXT size: $(stat -c%s /tmp/claude-0/srvlog/SRVLOG.TXT) ==="
else echo "=== NO SRVLOG.TXT extracted ==="; fi
log "done"
