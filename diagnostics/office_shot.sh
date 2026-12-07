#!/bin/bash
# One attempt + screenshot at the hang, to reveal a blocking GUI modal (if any).
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
log(){ echo "[$(date +%H:%M:%S)] $*"; }
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
python3 - <<'PY'
import struct
f=open("/home/claude/vm/w2kfresh.img","r+b"); f.seek(32256+0x41); f.write(b'\x00'); f.close()
f=open("/home/claude/vm/cache.img","r+b"); f.seek(1048576+0x41); f.write(b'\x00'); f.close()
PY
rm -f mon-fresh.sock serial-fresh.log qemu-fresh.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/cache.img,if=ide,index=1,format=raw \
  -drive file=$ISO,if=ide,index=2,media=cdrom \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
log "qemu pid $!"
sleep 80
prev=-1; for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null|awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ]&&[ "$rd" = "$prev" ]&&[ "$i" -ge 2 ]&&break; prev="$rd"; sleep 12; done
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; waiting for INSTALL-START"
for i in $(seq 1 25); do tr -d '\r' < serial-fresh.log 2>/dev/null|grep -q 'INSTALL-START' && break; sleep 6; done
log "INSTALL-START seen; letting setup reach the hang (4 min)"
sleep 240
for s in 1 2 3; do
  python3 /tmp/claude-0/screenshot.py /tmp/claude-0/hang${s}.ppm >/dev/null 2>&1
  python3 -c "from PIL import Image; Image.open('/tmp/claude-0/hang${s}.ppm').save('/tmp/claude-0/hang${s}.png')" 2>/dev/null
  log "shot $s: w2kfresh=$(du -m /home/claude/vm/w2kfresh.img|cut -f1)MB cache=$(du -m /home/claude/vm/cache.img|cut -f1)MB"
  sleep 60
done
log "screenshots captured; keeping VM alive 5 more min for inspection"
sleep 300
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1; sleep 6; pkill -9 -f 'w2kfresh.img' 2>/dev/null
log "done"
