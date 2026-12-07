#!/bin/bash
#============================================================================
# run-ru1.sh -- boot the clean W2K (C:, NTFS) with the Rollup 1 (KB891861)
# package disk attached as D: so update.exe can install it. Single-thread TCG,
# usb-tablet for GUI driving, COM1 -> serial log, boot order=c (HD only).
#============================================================================
cd /home/claude/vm
IMG=/home/claude/vm/w2kinstall/w2kclean.img
RU1=/home/claude/vm/w2kinstall/ru1.img
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
SERIAL=/home/claude/vm/w2kinstall/w2kru1-serial.log
rm -f /home/claude/vm/mon-fresh.sock
exec "$QEMU" -machine pc -accel tcg -m 1024 -cpu pentium3 \
  -drive file="$IMG",if=ide,index=0,media=disk,format=raw \
  -drive file="$RU1",if=ide,index=1,media=disk,format=raw \
  -boot order=c \
  -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:"$SERIAL"
