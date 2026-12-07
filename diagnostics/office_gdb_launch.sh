#!/bin/bash
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
log(){ echo "[$(date +%H:%M:%S)] $*"; }
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
python3 - <<'PY'
f=open("/home/claude/vm/w2kfresh.img","r+b"); f.seek(32256+0x41); f.write(b'\x00'); f.close()
f=open("/home/claude/vm/cache.img","r+b"); f.seek(1048576+0x41); f.write(b'\x00'); f.close()
PY
rm -f mon-fresh.sock serial-fresh.log qemu-fresh.log /tmp/claude-0/gdb_hang.txt
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/cache.img,if=ide,index=1,format=raw \
  -drive file=$ISO,if=ide,index=2,media=cdrom \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait -gdb tcp::1234 \
  -serial file:/home/claude/vm/serial-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
log "qemu pid $! (-gdb tcp::1234)"
sleep 80
prev=-1; for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null|awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ]&&[ "$rd" = "$prev" ]&&[ "$i" -ge 2 ]&&break; prev="$rd"; sleep 12; done
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; arming gdb probe BEFORE setup launches"
timeout 400 gdb --batch -ex "source /tmp/claude-0/capture_hang.py" > /tmp/claude-0/gdb_hang.txt 2>&1 &
GDBPID=$!
log "gdb probe pid $GDBPID; running ~6.5min (setup launches + hangs)"
# meanwhile confirm INSTALL-START appeared
for i in $(seq 1 30); do tr -d '\r' < serial-fresh.log 2>/dev/null|grep -q 'INSTALL-START' && { log "INSTALL-START seen"; break; }; sleep 6; done
wait $GDBPID 2>/dev/null
log "gdb probe ended; serial tail: $(tr -d '\000\r' < serial-fresh.log 2>/dev/null|grep -vE '^$'|tail -1)"
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1; sleep 6; pkill -9 -f 'w2kfresh.img' 2>/dev/null
log "done"
