#!/bin/bash
#============================================================================
# boot-clean.sh -- boot the INSTALLED clean W2K image with the proven,
# loop-proof flags. Differences from the install command that stop the
# "Installing Devices" reboot loop:
#   * -accel tcg  (SINGLE-threaded)  -- NOT thread=multi. MTTCG races W2K's
#     single-CPU device enumeration and makes setup/detection restart.
#   * -boot order=c  and NO CD-ROM drive -- with no bootable CD attached,
#     the guest can never reboot back into CD setup and loop. The i386
#     source was already copied to the HD during text-mode setup.
#   * no -device usb-tablet -- avoids W2K re-popping "found new hardware".
# Keyboard/mouse still work via PS/2 (default). QMP on mon-fresh.sock so the
# existing drive.py / monitor keep working unchanged.
#============================================================================
cd /home/claude/vm
IMG=/home/claude/vm/w2kinstall/w2kclean.img
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
SERIAL=/home/claude/vm/w2kinstall/w2krun-serial.log
rm -f /home/claude/vm/mon-fresh.sock
exec "$QEMU" -machine pc -accel tcg -m 1024 -cpu pentium3 \
  -drive file="$IMG",if=ide,index=0,media=disk,format=raw \
  -boot order=c \
  -vga cirrus -display none -rtc base=localtime \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:"$SERIAL"
