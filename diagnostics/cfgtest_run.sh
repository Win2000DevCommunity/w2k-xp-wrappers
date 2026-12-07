cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
pkill -9 -f 'w2kmypal.img' 2>/dev/null; sleep 2
python3 - <<'PY'
f=open("/home/claude/vm/w2kmypal.img","r+b"); f.seek(32256+0x41); f.write(b'\x00'); f.close()
PY
rm -f mon-fresh.sock serial-fresh.log serial2-fresh.log qemu-fresh.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kmypal.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log \
  -serial file:/home/claude/vm/serial2-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
echo "booting pid $!"
sleep 85
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
for i in $(seq 1 30); do tr -d '\r' < serial2-fresh.log 2>/dev/null | grep -q 'CFGTEST-DONE' && break; sleep 5; done
echo "===== COM2 (EXCCFG output) ====="
tr -d '\000\r' < serial2-fresh.log 2>/dev/null
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1; for i in $(seq 1 20); do pgrep -f 'w2kmypal.img' >/dev/null || break; sleep 2; done; pkill -9 -f 'w2kmypal.img' 2>/dev/null
echo "cfgtest done"
