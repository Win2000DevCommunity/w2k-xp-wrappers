#!/bin/bash
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium2 -smp 1 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus \
  -usb -device usb-tablet \
  -device usb-mtp,rootdir=/home/claude/vm/mtproot,readonly=on,id=mtp0 \
  -serial file:/home/claude/vm/serial-mtp.log \
  -qmp unix:/home/claude/vm/mon-mtp.sock,server,nowait \
  > /home/claude/vm/qemu-mtp.log 2>&1 &
echo "qemu pid $!"
