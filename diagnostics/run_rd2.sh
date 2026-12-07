#!/bin/bash
cd /home/claude/vm
pkill -f dbg_ 2>/dev/null; pkill -f qemu-system-i386 2>/dev/null; sleep 3
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
rm -f mon.sock serial.log gdb.sock qemu-umdf.log dbg_rd2.out
nohup $QEMU -machine pc,accel=tcg -m 768 -cpu pentium2 -smp 1 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 -no-reboot -no-shutdown \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/umdf-port/umdftest.iso,if=ide,index=2,media=cdrom,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -gdb unix:/home/claude/vm/gdb.sock,server=on,wait=off \
  -serial file:/home/claude/vm/serial.log > qemu-umdf.log 2>&1 &
sleep 4
nohup python3 dbg_rd2.py > /home/claude/vm/dbg_rd2.log 2>&1 &
sleep 80
python3 click.py click 319 241; sleep 0.5; python3 key.py ret
sleep 32
python3 click.py click 529 377; sleep 1
python3 key.py 'ctrl+esc'; sleep 1.2; python3 key.py 'r'; sleep 1.2
python3 typecmd.py 'cmd'; sleep 0.4; python3 key.py 'ret'; sleep 2.5
python3 click.py click 200 12; sleep 0.8    # focus cmd title bar
python3 typecmd.py 'd:\copy.bat'; sleep 0.4; python3 key.py 'ret'; sleep 3
python3 typecmd.py 'drvload wk'; sleep 0.4; python3 key.py 'ret'; sleep 4
python3 typecmd.py 'drvload pf'; sleep 0.4; python3 key.py 'ret'; sleep 4
python3 typecmd.py 'drvload rd'; sleep 0.4; python3 key.py 'ret'; sleep 15
echo "SEQDONE"
