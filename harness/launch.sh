#!/bin/bash
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
BOOT="${1:-once=d}"
rm -f /home/claude/vm/mon.sock /home/claude/vm/serial.log
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -drive file=/mnt/user-data/uploads/EN_WIN2000_PRO_SP4.ISO,if=ide,index=2,media=cdrom,format=raw \
  -drive file=/home/claude/vm/unattend.flp,if=floppy,index=0,format=raw \
  -boot $BOOT -display none -vga cirrus \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -serial file:/home/claude/vm/serial.log > /home/claude/vm/qemu.log 2>&1 &
echo "qemu pid $!"
