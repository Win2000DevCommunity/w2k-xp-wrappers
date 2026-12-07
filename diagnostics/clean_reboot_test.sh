#!/bin/bash
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/clean_reboot.progress
echo "[$(date +%H:%M:%S)] start" > $LOG
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
rm -f mon-fresh.sock exwrap-serial.log qemu-exwrap.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw,snapshot=on \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/exwrap-serial.log > /home/claude/vm/qemu-exwrap.log 2>&1 &
echo "[$(date +%H:%M:%S)] qemu $!" >> $LOG
sleep 95
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
echo "[$(date +%H:%M:%S)] phase1 login" >> $LOG
# wait until install starts then self-reboots: watch for a SECOND winlogon attach
for i in $(seq 1 40); do
  n=$(tr -d '\000' < exwrap-serial.log 2>/dev/null | grep -ac 'winlogon.exe: DLL_PROCESS_ATTACH')
  [ "$n" -ge 2 ] && { echo "[$(date +%H:%M:%S)] reboot detected (winlogon x$n, i=$i)" >> $LOG; break; }
  sleep 6
done
sleep 70
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
echo "[$(date +%H:%M:%S)] phase2 login" >> $LOG
for i in $(seq 1 30); do
  tr -d '\000' < exwrap-serial.log 2>/dev/null | grep -qa 'PH2-DONE' && { echo "[$(date +%H:%M:%S)] PH2-DONE (i=$i)" >> $LOG; break; }
  sleep 6
done
echo "[$(date +%H:%M:%S)] done" >> $LOG
