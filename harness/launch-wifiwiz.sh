#!/bin/bash
# Boot W2K (ephemeral -snapshot) with the WiFi Wizard installer CD mounted at ide1-cd0.
# Run D:\WIFIWIZ.EXE from Start>Run to test the installer + uninstaller.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
rm -f /home/claude/vm/mon.sock /home/claude/vm/serial.log /home/claude/vm/com2.sock
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium2 -smp 2 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/project/port/wifiwiz.iso,if=ide,index=2,media=cdrom,format=raw \
  -boot c -display none -vga cirrus \
  -usb -device usb-tablet \
  -serial file:/home/claude/vm/serial.log \
  -chardev socket,id=c2,path=/home/claude/vm/com2.sock,server=on,wait=off -serial chardev:c2 \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  > /home/claude/vm/qemu-wifiwiz.log 2>&1 &
echo "qemu pid $!"
