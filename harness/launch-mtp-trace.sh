#!/bin/bash
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
nohup $QEMU -machine pc,accel=tcg -m 2048 -cpu pentium2 -smp 1 -snapshot \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus \
  -usb -device usb-tablet \
  -device usb-mtp,rootdir=/home/claude/vm/mtproot,readonly=on,id=mtp0 \
  -serial file:/home/claude/vm/serial-mtp.log -serial file:/home/claude/vm/serial2-mtp.log \
  -qmp unix:/home/claude/vm/mon-mtp.sock,server,nowait \
  -D /home/claude/vm/qtrace.log -trace enable=usb_mtp_command -trace enable=usb_mtp_op_get_device_info \
  -trace enable=usb_mtp_op_open_session -trace enable=usb_mtp_op_get_storage_ids \
  -trace enable=usb_mtp_op_get_object_handles -trace enable=usb_mtp_op_get_object_info \
  -trace enable=usb_mtp_op_get_object -trace enable=usb_mtp_op_get_partial_object \
  -trace enable=usb_mtp_xfer -trace enable=usb_mtp_data_in \
  > /home/claude/vm/qemu-mtp.log 2>&1 &
echo "qemu pid $!"
