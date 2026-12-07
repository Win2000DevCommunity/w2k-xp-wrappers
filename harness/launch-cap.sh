#!/bin/bash
# Non-perturbing capture boot: QMP only (NO gdb stub), snapshot overlay so the
# crash can't corrupt the base image, -no-reboot/-no-shutdown so the VM stays
# halted at the bugcheck for pmemsave.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
rm -f mon.sock serial.log
nohup $QEMU -machine pc,accel=tcg -m 768 -cpu pentium2 -smp 1 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus \
  -usb -device usb-tablet \
  -no-reboot -no-shutdown \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -serial file:/home/claude/vm/serial.log \
  > /home/claude/vm/qemu-cap.log 2>&1 &
echo "qemu pid $!"
