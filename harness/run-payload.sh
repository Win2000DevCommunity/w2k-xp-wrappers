#!/bin/bash
#============================================================================
# run-payload.sh -- boot the installed clean W2K (C:, NTFS) with the FAT32
# payload disk attached as D: (Rollup 1, ExWrapper package, verification
# tools) and a usb-tablet so drive.py can click the GUI. Loop-proof flags:
# single-threaded -accel tcg, -boot order=c (HD only, no CD). COM1 -> log so
# comptest/msiver output can be read back on the host.
#============================================================================
cd /home/claude/vm
IMG=/home/claude/vm/w2kinstall/w2kclean.img
PAY=/home/claude/vm/w2kinstall/payload.img
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
SERIAL=/home/claude/vm/w2kinstall/w2krun-serial.log
rm -f /home/claude/vm/mon-fresh.sock
exec "$QEMU" -machine pc -accel tcg -m 1024 -cpu pentium3 \
  -drive file="$IMG",if=ide,index=0,media=disk,format=raw \
  -drive file="$PAY",if=ide,index=1,media=disk,format=raw \
  -boot order=c \
  -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:"$SERIAL"
