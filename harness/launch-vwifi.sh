#!/bin/bash
# Boot installed W2K with -snapshot (base image w2k.img is NEVER modified;
# all writes go to a temp overlay discarded on quit) + the vwifi test CD as D:.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
rm -f /home/claude/vm/mon.sock /home/claude/vm/serial.log
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium2 -smp 2 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/project/qemu/virtual-wifi/vwifi2.iso,if=ide,index=2,media=cdrom,format=raw \
  -boot c -display none -vga cirrus \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -serial file:/home/claude/vm/serial.log > /home/claude/vm/qemu-vwifi.log 2>&1 &
echo "qemu pid $!"
