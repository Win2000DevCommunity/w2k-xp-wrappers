#!/bin/bash
# Boot the comptest W2K image headless as a 2-processor ACPI multiprocessor
# system (-cpu pentium3 -smp 2), matching the XP VM, so the run exercises the
# real multi-CPU NUMA topology. (The image is a multiprocessor W2K install; it
# needs pentium3's local APICs for QEMU SMP -- a strict P5 will not bring up the
# second CPU.) P5/CMOV-cleanliness of the i586 codegen is confirmed separately by
# a one-off -cpu pentium -smp 1 run before release.
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
rm -f mon.sock serial.log
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2ktest.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -serial file:/home/claude/vm/serial.log > /home/claude/vm/qemu-ct.log 2>&1 &
echo "qemu pid $!"
