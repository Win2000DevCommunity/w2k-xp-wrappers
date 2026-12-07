#!/bin/bash
# Non-destructive (-snapshot) boot of the Office image with a live GDB stub,
# single CPU to keep kernel breakpoints/stepping simple. The on-disk autorun
# (SVCPROBE.EXE in the All Users Startup folder) runs the service-account probe
# at logon; we arm a kernel breakpoint before that to catch the SCM live.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
rm -f mon.sock serial.log gdb.sock
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium3 -smp 1 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2koffice.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -serial file:/home/claude/vm/serial.log \
  -gdb unix:/home/claude/vm/gdb.sock,server=on,wait=off \
  > /home/claude/vm/qemu-office-dbg.log 2>&1 &
echo "qemu pid $!  (gdb stub at /home/claude/vm/gdb.sock)"
