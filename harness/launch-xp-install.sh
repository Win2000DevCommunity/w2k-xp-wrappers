#!/bin/bash
cd /home/claude/vm/xpinstall
IMG=/home/claude/vm/xpinstall/xpclean.img
ISO=/home/claude/vm/xpinstall/en_windows_xp_professional_with_service_pack_3_x86_cd_vl_x14-73974.iso
FLP=/home/claude/vm/xpinstall/unattend.flp
SOCK=/home/claude/vm/mon-xp.sock
SERIAL=/home/claude/vm/xpinstall/xpinstall-serial.log
rm -f "$SOCK"
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS
exec qemu-system-i386 -machine pc -accel tcg -m 2048 -cpu pentium \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file="$IMG",if=ide,index=0,media=disk,format=raw \
  -drive file="$ISO",if=ide,index=2,media=cdrom,format=raw \
  -drive file="$FLP",if=floppy,index=0,format=raw \
  -boot once=d -vga cirrus -display none -rtc base=localtime \
  -qmp unix:"$SOCK",server,nowait \
  -serial file:"$SERIAL" > /home/claude/vm/xpinstall/qemu-xp.log 2>&1
