#!/bin/bash
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/exwrap_2boot.progress
boot(){ 
  pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
  $QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
    -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
    -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
    -boot c -display none -vga cirrus -usb -device usb-tablet \
    -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
    -serial file:/home/claude/vm/exwrap-serial.log >> /home/claude/vm/qemu-exwrap.log 2>&1 &
}
echo "[$(date +%H:%M:%S)] start" > $LOG
rm -f mon-fresh.sock exwrap-serial.log qemu-exwrap.log
# ---- BOOT 1: install ----
boot; echo "[$(date +%H:%M:%S)] boot1" >> $LOG
sleep 95; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
echo "[$(date +%H:%M:%S)] boot1 login" >> $LOG
for i in $(seq 1 30); do tr -d '\000' < exwrap-serial.log 2>/dev/null | grep -qa 'PH1-DONE-FILE' && { echo "[$(date +%H:%M:%S)] PH1 done (i=$i)" >> $LOG; break; }; sleep 6; done
sleep 4
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1
for i in $(seq 1 40); do pgrep -f 'w2kfresh.img' >/dev/null || break; sleep 3; done
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
echo "[$(date +%H:%M:%S)] boot1 clean powerdown (pending renames flushed)" >> $LOG
# ---- BOOT 2: smss applies swaps; verify + /i ----
boot; echo "[$(date +%H:%M:%S)] boot2 (shims+4.5 should now be active)" >> $LOG
sleep 95; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
echo "[$(date +%H:%M:%S)] boot2 login" >> $LOG
for i in $(seq 1 50); do tr -d '\000' < exwrap-serial.log 2>/dev/null | grep -qa 'PH2-DONE-FILE' && { echo "[$(date +%H:%M:%S)] PH2 done (i=$i)" >> $LOG; break; }; sleep 7; done
sleep 4
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1
for i in $(seq 1 40); do pgrep -f 'w2kfresh.img' >/dev/null || break; sleep 3; done
pkill -9 -f 'w2kfresh.img' 2>/dev/null
echo "[$(date +%H:%M:%S)] done" >> $LOG
