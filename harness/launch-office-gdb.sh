#!/bin/bash
# Boot w2koffice.img with the Office data disk (office_data.img) as a 2nd HD and
# an optional ISO as CD. Arg1 = ISO path.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
rm -f mon.sock serial.log
ISO=""
[ -n "$1" ] && ISO="-drive file=$1,if=ide,index=2,media=cdrom"
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2koffice.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=1,format=raw \
  $ISO -boot c -display none -vga cirrus -usb -device usb-tablet \
  -gdb tcp::1234 \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -serial file:/home/claude/vm/serial.log > /home/claude/vm/qemu-office.log 2>&1 &
echo "qemu pid $!"
