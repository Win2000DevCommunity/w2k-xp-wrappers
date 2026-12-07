#!/bin/bash
# launch-cd-fast.sh -- clean-install VM with multi-threaded TCG for throughput:
#   each vCPU gets its own host translation thread (thread=multi) and a large
#   512 MiB translation-block cache, which materially speeds the long Office
#   install under pure software emulation (no KVM in this environment).
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
cd /home/claude/vm
rm -f mon-fresh.sock serial-fresh.log
nohup $QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/cache.img,if=ide,index=1,format=raw \
  -drive file=$ISO,if=ide,index=2,media=cdrom \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
echo "fast cd-install qemu pid $!"
