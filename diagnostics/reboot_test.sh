#!/bin/bash
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/reboot_test.progress
echo "[$(date +%H:%M:%S)] starting" > $LOG
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
rm -f mon-fresh.sock exwrap-serial.log qemu-exwrap.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw,snapshot=on \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/exwrap-serial.log > /home/claude/vm/qemu-exwrap.log 2>&1 &
echo "[$(date +%H:%M:%S)] qemu pid $!" >> $LOG
sleep 95
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
echo "[$(date +%H:%M:%S)] phase1 login sent" >> $LOG
# wait for PH1 done (install schedules the system-DLL swaps)
for i in $(seq 1 30); do
  tr -d '\000' < exwrap-serial.log 2>/dev/null | grep -qa 'PH1-DONE-REBOOT-PENDING' && { echo "[$(date +%H:%M:%S)] PH1 done (i=$i)" >> $LOG; break; }
  sleep 6
done
sleep 4
# reboot the guest so smss applies PendingFileRenameOperations (the KnownDLL swaps)
python3 - <<'PY' >> $LOG 2>&1
import socket,time
s=socket.socket(socket.AF_UNIX); s.connect("/home/claude/vm/mon-fresh.sock")
s.recv(65536); s.sendall(b'{"execute":"qmp_capabilities"}\n'); time.sleep(0.2); s.recv(65536)
s.sendall(b'{"execute":"system_reset"}\n'); time.sleep(0.5); print("system_reset:",s.recv(65536))
s.close()
PY
echo "[$(date +%H:%M:%S)] guest reset -> rebooting with augmented DLLs" >> $LOG
sleep 95
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
echo "[$(date +%H:%M:%S)] phase2 login sent" >> $LOG
for i in $(seq 1 30); do
  tr -d '\000' < exwrap-serial.log 2>/dev/null | grep -qa 'PH2-DONE' && { echo "[$(date +%H:%M:%S)] PH2 done (i=$i)" >> $LOG; break; }
  sleep 6
done
echo "[$(date +%H:%M:%S)] test complete" >> $LOG
