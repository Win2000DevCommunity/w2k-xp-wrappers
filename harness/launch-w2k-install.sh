#!/bin/bash
# Unattended clean W2K SP4 install -- matches the documented-working launcher
# (-cpu pentium -m 2048, ACPI S3/S4 disabled, cdrom format=raw), winnt.sif on A:.
cd /home/claude/vm/w2kinstall
IMG=/home/claude/vm/w2kinstall/w2kclean.img
ISO=/mnt/user-data/uploads/EN_WIN2000_PRO_SP4.ISO
FLP=/home/claude/vm/w2kinstall/unattend.flp
SOCK=/home/claude/vm/mon-fresh.sock
SERIAL=/home/claude/vm/w2kinstall/w2kinstall-serial.log
rm -f "$SOCK"
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS
exec qemu-system-i386 -machine pc -accel tcg -m 2048 -cpu pentium \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file="$IMG",if=ide,index=0,media=disk,format=raw \
  -drive file="$ISO",if=ide,index=2,media=cdrom,format=raw \
  -drive file="$FLP",if=floppy,index=0,format=raw \
  -boot once=d -vga cirrus -display none -rtc base=localtime \
  -qmp unix:"$SOCK",server,nowait \
  -serial file:"$SERIAL" > /home/claude/vm/w2kinstall/qemu-w2k.log 2>&1
