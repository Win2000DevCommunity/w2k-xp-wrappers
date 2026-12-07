#!/bin/bash
#============================================================================
# resume-install.sh -- resume the W2K GUI setup under STABLE single-threaded
# TCG after the MTTCG loop. Key changes vs the original install command:
#   * -accel tcg  (SINGLE-threaded, no thread=multi/tb-size) -- stops the
#     device-enumeration race that crash-restarted GUI setup.
#   * -boot order=c  -- boot the HD to RESUME GUI setup; the CD stays attached
#     only as a file source and never boots (no loop back into CD setup).
# CD + unattend floppy stay attached; usb-tablet kept so drive.py can click.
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
  -boot order=c \
  -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:"$SERIAL"
