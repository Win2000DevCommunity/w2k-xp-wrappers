#!/bin/bash
# Boot the installed W2K system (snapshot: base image untouched) to run the
# ProcessManagement / wudfrd scenario (C:\RDFULL.BAT) and capture wk.sys's
# WKLOGBUF diagnostic log from RAM. USB tablet enables GUI Start>Run triggering.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
rm -f mon.sock serial.log
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium2 -smp 1 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus \
  -usb -device usb-tablet \
  -serial file:/home/claude/vm/serial.log \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  > /home/claude/vm/qemu-rd.log 2>&1 &
echo "qemu pid $!"
