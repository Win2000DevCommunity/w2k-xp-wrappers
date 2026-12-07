#!/bin/bash
#============================================================================
# run-25004-test.sh -- boot the clean RU1+shims+MSXML6 image and let the baked
# All-Users Startup entry run E:\GOFF4.BAT, which now also issues
# "ExCompatCfg /set osppsvc.exe xpsp3" before launching Office setup. Goal:
# see whether giving the Office Software Protection service (osppsvc) the XP
# version it expects clears the "Installing PIDKEY" failure (error 25004).
#
#   C: = w2kinstall/w2kclean.img   (clean RU1 + all Ex* shims + MSXML6)
#   D: = w2kinstall/payload.img    (installer payload / tools)
#   E: = office_data.img           (Office 2010 source + GOFF4.BAT driver)
#
#   -accel tcg,thread=multi,tb-size=512 : per-vCPU host translation threads and
#        a large translation-block cache -- the fastest pure-software-emulation
#        throughput available here (no KVM in this environment).
#   -s   : gdbstub on tcp:1234 for live inspection if 25004 persists.
#   QMP  : mon-fresh.sock (screenshots, block stats, graceful powerdown).
#   COM1 : -> w2krun-serial.log (GOFF4 markers + ExCompatCfg /status output).
#============================================================================
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
rm -f mon-fresh.sock
: > w2krun-serial.log
exec "$QEMU" -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kinstall/w2kclean.img,if=ide,index=0,media=disk,format=raw \
  -drive file=/home/claude/vm/w2kinstall/payload.img,if=ide,index=1,media=disk,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=2,media=disk,format=raw \
  -boot order=c -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet -s \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/w2krun-serial.log
