#!/bin/bash
# Boot the persisted UMDF image (w2kboot.img) with a live GDB stub + snapshot,
# so we can breakpoint KeBugCheckEx and inspect the boot-time crash stack live.
# -snapshot: the image is not modified. gdb stub does not pause boot (wait=off).
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
rm -f mon.sock serial.log gdb.sock
nohup $QEMU -machine pc,accel=tcg -m 768 -cpu pentium2 -smp 1 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kboot.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -no-reboot -no-shutdown \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -gdb unix:/home/claude/vm/gdb.sock,server=on,wait=off \
  -serial file:/home/claude/vm/serial.log > /home/claude/vm/qemu-umdf-debug.log 2>&1 &
echo "qemu pid $!  (gdb stub at /home/claude/vm/gdb.sock)"
