#!/bin/bash
# run-diag.sh -- relaunch the clean-W2K VM (C:=w2kclean NTFS, E:=payload FAT,
# D:=office_data FAT) exactly as the prior session, plus -s (gdbstub :1234) as a
# debugging fallback. COM1 -> w2krun-serial.log; QMP on mon-fresh.sock.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
rm -f mon-fresh.sock
: > w2krun-serial.log
exec "$QEMU" -machine pc,accel=tcg -m 2048 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kinstall/w2kclean.img,if=ide,index=0,media=disk,format=raw \
  -drive file=/home/claude/vm/w2kinstall/payload.img,if=ide,index=1,media=disk,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=2,media=disk,format=raw \
  -boot order=c -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet -s \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/w2krun-serial.log
