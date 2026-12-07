#!/bin/bash
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/exwrap_final.progress
echo "[$(date +%H:%M:%S)] start" > $LOG
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
rm -f mon-fresh.sock exwrap-serial.log qemu-exwrap.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/exwrap-serial.log > /home/claude/vm/qemu-exwrap.log 2>&1 &
echo "[$(date +%H:%M:%S)] boot1 $!" >> $LOG
sleep 95; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
echo "[$(date +%H:%M:%S)] phase1 login (install + self clean-reboot)" >> $LOG
# the installer reboots the guest cleanly; keep sending login and watch for PH2-DONE
for i in $(seq 1 60); do
  tr -d '\000' < exwrap-serial.log 2>/dev/null | grep -qa 'PH2-DONE' && { echo "[$(date +%H:%M:%S)] PH2-DONE (i=$i)" >> $LOG; break; }
  # periodically send Enter twice (covers the post-reboot login screen)
  [ $((i % 3)) -eq 0 ] && { python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 2; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; }
  sleep 8
done
sleep 6
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1
for i in $(seq 1 40); do pgrep -f 'w2kfresh.img' >/dev/null || break; sleep 3; done
pkill -9 -f 'w2kfresh.img' 2>/dev/null
echo "[$(date +%H:%M:%S)] done" >> $LOG
