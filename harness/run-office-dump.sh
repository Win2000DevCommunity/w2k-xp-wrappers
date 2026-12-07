#!/bin/bash
#============================================================================
# run-office-dump.sh -- boot the clean RU1+shims+MSXML6 image to run the
# Office 2010 install under observation, sized for RAM-dump capture:
#   * -m 1024  : 1 GiB guest so a full physical dump-guest-memory is ~1 GiB
#                (fits the host's free space), while still ample for Office.
#   * -s       : gdbstub on tcp:1234 for live (real-time) inspection.
#   * QMP on mon-fresh.sock for screenshots, dump-guest-memory, block stats.
#   * COM1 -> w2krun-serial.log for the driver/tool markers.
# C:=clean RU1 image, D:=payload, E:=office_data (Office source + driver).
#============================================================================
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
rm -f mon-fresh.sock
: > w2krun-serial.log
exec "$QEMU" -machine pc,accel=tcg -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kinstall/w2kclean.img,if=ide,index=0,media=disk,format=raw \
  -drive file=/home/claude/vm/w2kinstall/payload.img,if=ide,index=1,media=disk,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=2,media=disk,format=raw \
  -boot order=c -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet -s \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/w2krun-serial.log
