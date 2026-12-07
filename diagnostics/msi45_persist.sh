#!/bin/bash
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/msi45_persist.progress
echo "[$(date +%H:%M:%S)] start" > $LOG
pkill -9 -f 'w2kmsi45.img' 2>/dev/null; sleep 2
rm -f mon-fresh.sock msi45p-serial.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kmsi45.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/msi45p-serial.log > /home/claude/vm/qemu-msi45p.log 2>&1 &
echo "[$(date +%H:%M:%S)] qemu $!" >> $LOG
sleep 95
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
echo "[$(date +%H:%M:%S)] login" >> $LOG
for i in $(seq 1 60); do
  tr -d '\000' < msi45p-serial.log 2>/dev/null | grep -qa 'MSITEST-DONE-FILE' && { echo "[$(date +%H:%M:%S)] done-file (i=$i)" >> $LOG; break; }
  sleep 8
done
sleep 5
# clean shutdown so the FAT writes (MSIRES.TXT, MSILOG.TXT) flush to the image
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1
for i in $(seq 1 30); do pgrep -f 'w2kmsi45.img' >/dev/null || break; sleep 3; done
pkill -9 -f 'w2kmsi45.img' 2>/dev/null
echo "[$(date +%H:%M:%S)] vm down" >> $LOG
