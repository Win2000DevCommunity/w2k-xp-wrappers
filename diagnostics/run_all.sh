#!/bin/bash
cd /home/claude/vm
pkill -f dbg_ 2>/dev/null; pkill -f qemu-system-i386 2>/dev/null; sleep 3
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
rm -f mon.sock serial.log gdb.sock qemu-umdf.log
nohup $QEMU -machine pc,accel=tcg -m 768 -cpu pentium2 -smp 1 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 -no-reboot -no-shutdown \
  -drive file=/home/claude/vm/w2k.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/umdf-port/umdftest.iso,if=ide,index=2,media=cdrom,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon.sock,server,nowait \
  -serial file:/home/claude/vm/serial.log > qemu-umdf.log 2>&1 &
sleep 82
python3 click.py click 319 241; sleep 0.5; python3 key.py ret
sleep 32
python3 click.py click 529 377; sleep 1
python3 key.py 'ctrl+esc'; sleep 1.2; python3 key.py 'r'; sleep 1.2
python3 typecmd.py 'cmd'; sleep 0.4; python3 key.py 'ret'; sleep 2.5
python3 typecmd.py 'd:\copy.bat'; sleep 0.4; python3 key.py 'ret'; sleep 3
python3 typecmd.py 'drvload wk'; sleep 0.4; python3 key.py 'ret'; sleep 4
python3 typecmd.py 'drvload pf'; sleep 0.4; python3 key.py 'ret'; sleep 5
# screenshot after pf
python3 -c "
import socket,json
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock')
f=s.makefile('rw'); f.readline(); f.write(json.dumps({'execute':'qmp_capabilities'})+chr(10)); f.flush(); f.readline()
f.write(json.dumps({'execute':'query-status'})+chr(10)); f.flush()
for _ in range(6):
    m=json.loads(f.readline())
    if 'return' in m: print('STATUS after pf:',m['return']); break
f.write(json.dumps({'execute':'screendump','arguments':{'filename':'/home/claude/vm/q_pf.ppm'}})+chr(10)); f.flush()
for _ in range(6):
    m=json.loads(f.readline())
    if 'return' in m: break
"
python3 typecmd.py 'drvload rd'; sleep 0.4; python3 key.py 'ret'; sleep 12
python3 -c "
import socket,json
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock')
f=s.makefile('rw'); f.readline(); f.write(json.dumps({'execute':'qmp_capabilities'})+chr(10)); f.flush(); f.readline()
f.write(json.dumps({'execute':'query-status'})+chr(10)); f.flush()
for _ in range(6):
    m=json.loads(f.readline())
    if 'return' in m: print('STATUS after rd:',m['return']); break
f.write(json.dumps({'execute':'screendump','arguments':{'filename':'/home/claude/vm/q_rd.ppm'}})+chr(10)); f.flush()
for _ in range(6):
    m=json.loads(f.readline())
    if 'return' in m: break
"
python3 -c "from PIL import Image; Image.open('/home/claude/vm/q_pf.ppm').save('/home/claude/vm/q_pf.png'); Image.open('/home/claude/vm/q_rd.ppm').save('/home/claude/vm/q_rd.png')" 2>/dev/null
echo "ALLDONE"
