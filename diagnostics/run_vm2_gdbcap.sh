#!/bin/bash
# run_vm2_gdbcap.sh -- boot the MSI 4.5 test image (VM2) with a qemu gdbstub,
# wait until the MSIServer service is up and the guest is idle (SRV-READY), then
# attach gdb with capture_ndr.py to log every NdrClientCall2 return across the
# install. Powers down after the install reports its exit code.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/gdbcap.log; : > "$LOG"
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }

pkill -9 -f 'w2kmsi45.img' 2>/dev/null; sleep 1
rm -f mon2.sock serial2.log qemu2.log /tmp/claude-0/gdb_out.txt
$QEMU -machine pc -accel tcg,thread=multi -m 768 -cpu pentium3 -smp 1 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kmsi45.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon2.sock,server,nowait \
  -serial file:/home/claude/vm/serial2.log \
  -gdb tcp::1234 > /home/claude/vm/qemu2.log 2>&1 &
QPID=$!
log "VM pid $QPID (gdbstub :1234)"

sleep 70
prev=-1
for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf2.py stats 2>/dev/null | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ] && [ "$rd" = "$prev" ] && [ "$i" -ge 2 ] && break
  prev="$rd"; sleep 10
done
log "login"; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1; sleep 4; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1

# wait for the service to be up and the guest idle
for i in $(seq 1 50); do
  sleep 6
  if tr -d '\r' < serial2.log 2>/dev/null | grep -q 'SRV-READY'; then log "SRV-READY seen"; break; fi
done

GDBPY="${GDBPY:-/tmp/claude-0/capture_ndr.py}"
log "attaching gdb ($GDBPY)"
timeout 260 gdb -q -batch -ex "source $GDBPY" > /tmp/claude-0/gdb_out.txt 2>&1 &
GPID=$!

# run until the install reports its exit code (or the VM/gdb ends)
for i in $(seq 1 70); do
  sleep 10
  if tr -d '\r' < serial2.log 2>/dev/null | grep -q 'exit='; then log "install exit seen"; break; fi
  kill -0 "$QPID" 2>/dev/null || { log "VM exited"; break; }
done
sleep 4
kill "$GPID" 2>/dev/null; sleep 1; kill -9 "$GPID" 2>/dev/null
log "gdb capture ended"
python3 /tmp/claude-0/qf2.py powerdown >/dev/null 2>&1; sleep 6
pkill -9 -f 'w2kmsi45.img' 2>/dev/null
log "---- final serial ----"; tr -d '\r' < serial2.log 2>/dev/null | grep -vE '^$' | tail -14 | tee -a "$LOG"
log "---- gdb connect/arm + captures ----"; grep -E 'CONNECTED|NDRBYTES|ARMED|HANDOFF|hb-err|MSI-NDR|NDR-RET|NDR-ERR|OTHER-ERR|PRIV|GTI|ERR' /tmp/claude-0/gdb_out.txt 2>/dev/null | tee -a "$LOG"
