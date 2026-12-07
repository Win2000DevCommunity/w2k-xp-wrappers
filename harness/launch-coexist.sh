#!/bin/bash
# Boot W2K (snapshot) WITH the usb-mtp device attached, so the coexistence test can
# bring up both UMDF 1.9 (drv19) and UMDF 1.0 (MTP file read) in one boot.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
rm -f mon.sock serial.log
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium2 -smp 1 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus \
  -usb -device usb-tablet \
  -device usb-mtp,rootdir=/home/claude/vm/mtproot,readonly=on,id=mtp0 \
  -serial file:/home/claude/vm/serial.log \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  > /home/claude/vm/qemu-rd.log 2>&1 &
echo "qemu pid $!"
