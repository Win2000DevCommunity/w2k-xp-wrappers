QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
cd /home/claude/vm
rm -f mon-fresh.sock serial-fresh.log
nohup $QEMU -machine pc,accel=tcg -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=1,format=raw,snapshot=on \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
echo "fresh qemu pid $!"
