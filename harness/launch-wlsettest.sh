#!/bin/bash
# Boot W2K (ephemeral -snapshot) with the wlset test CD (WLSET.SYS + WLSETUP.EXE)
# at D:. Run D:\WLSETUP.EXE -> installs+loads wlset, binds to vwifi, runs the
# WPA2 4-way handshake test. Evidence: serial.log (driver trace) + MessageBox.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
rm -f mon.sock serial.log com2.sock
nohup $QEMU -machine pc,accel=tcg -m 512 -cpu pentium2 -smp 1 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/project/qemu/virtual-wifi/wlset.iso,if=ide,index=2,media=cdrom,format=raw \
  -boot c -display none -vga cirrus \
  -usb -device usb-tablet \
  -serial file:/home/claude/vm/serial.log \
  -chardev socket,id=c2,path=/home/claude/vm/com2.sock,server=on,wait=off -serial chardev:c2 \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  > /home/claude/vm/qemu-wlsettest.log 2>&1 &
echo "qemu pid $!"
