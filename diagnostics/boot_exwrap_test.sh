#!/bin/bash
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
rm -f mon-fresh.sock exwrap-serial.log qemu-exwrap.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw,snapshot=on \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/exwrap-serial.log > /home/claude/vm/qemu-exwrap.log 2>&1 &
echo "qemu pid $!"
