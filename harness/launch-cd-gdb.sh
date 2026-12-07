#!/bin/bash
# launch-cd.sh -- boot the pristine clean-install test VM:
#   index0 (IDE pm) : w2kfresh.img  -> C:  (W2K system + shim layer + MSI 3.1)
#   index1 (IDE ps) : cache.img     -> D:  (empty FAT32 "OCACHE", Office local-cache target)
#   index2 (IDE sm) : Office ISO    -> E:  (read-only CD, pristine ProPlus source)
# office_data.img is deliberately NOT attached: its prior polluted \MSOCache/\MSOffice
# tree (invalid FAT allocation units) is what wedged Office setup. A clean read-only CD
# source + an empty dedicated cache drive removes both failure causes.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
cd /home/claude/vm
rm -f mon-fresh.sock serial-fresh.log
nohup $QEMU -machine pc,accel=tcg -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/cache.img,if=ide,index=1,format=raw \
  -drive file=$ISO,if=ide,index=2,media=cdrom \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait -gdb tcp::1234 \
  -serial file:/home/claude/vm/serial-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
echo "cd-install qemu pid $!"
