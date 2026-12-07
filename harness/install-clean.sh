#!/bin/bash
#============================================================================
# install-clean.sh -- unattended clean W2K install with the loop-proof config:
#   * -accel tcg  (SINGLE-threaded)  -- no MTTCG device-enumeration race.
#   * NO -device usb-tablet          -- hands-off install needs no mouse, and
#                                       avoids USB re-detection during PnP.
#   * corrected winnt.sif (ProductID, not ProductKey) on the A: floppy, so
#     FullUnattended runs with ZERO prompts -> device detection happens ONCE.
#   * -boot order=d : boot the CD. On the FIRST boot press a key at
#     "Press any key to boot from CD"; on later reboots let it time out so it
#     falls through to the HD for the GUI phase.
#============================================================================
cd /home/claude/vm
IMG=/home/claude/vm/w2kinstall/w2kclean.img
ISO=/mnt/user-data/uploads/EN_WIN2000_PRO_SP4.ISO
FLP=/home/claude/vm/w2kinstall/unattend.flp
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
SERIAL=/home/claude/vm/w2kinstall/w2kinstall-serial.log
rm -f /home/claude/vm/mon-fresh.sock
exec "$QEMU" -machine pc -accel tcg -m 1024 -cpu pentium3 \
  -drive file="$IMG",if=ide,index=0,media=disk,format=raw \
  -drive file="$ISO",if=ide,index=2,media=cdrom \
  -drive file="$FLP",if=floppy,index=0,format=raw \
  -boot order=d \
  -vga cirrus -display none -rtc base=localtime \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:"$SERIAL"
