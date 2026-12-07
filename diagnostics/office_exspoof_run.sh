#!/bin/bash
# office_exspoof_run.sh -- test launching Office setup.exe via ExSpoof (PEB version
# pre-spoofed before setup's first instruction), with the COM1-trace ExCompat still
# enabled. COM1 = ExCompat trace + batch markers; COM2 = ExSpoof output. If ExSpoof
# fixes the early (pre-user32) hang, setup will load user32 -> ExCompat traces appear
# for setup.exe (and then ose.exe), and the install proceeds.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
log(){ echo "[$(date +%H:%M:%S)] $*"; }
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
rm -f mon-fresh.sock serial-fresh.log serial2-fresh.log qemu-fresh.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/cache.img,if=ide,index=1,format=raw \
  -drive file=$ISO,if=ide,index=2,media=cdrom \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log \
  -serial file:/home/claude/vm/serial2-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
log "qemu pid $! (COM1=trace, COM2=exspoof)"
sleep 80
prev=-1; for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null|awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ]&&[ "$rd" = "$prev" ]&&[ "$i" -ge 2 ]&&break; prev="$rd"; sleep 12; done
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; waiting for INSTALL-START-EXSPOOF"
for i in $(seq 1 40); do tr -d '\r' < serial-fresh.log 2>/dev/null|grep -q 'INSTALL-START-EXSPOOF' && { log "INSTALL-START-EXSPOOF (i=$i)"; break; }; sleep 6; done
log "ExSpoof launched setup; waiting ~5min for progress/hang"
sleep 300
log "=== COM2: ExSpoof output ==="
tr -d '\000\r' < serial2-fresh.log 2>/dev/null | tail -30
log "=== COM1: ExCompat trace for the chain (setup/ose/msiexec/mofcomp) ==="
tr -d '\000\r' < serial-fresh.log 2>/dev/null | grep -aE 'setup\.exe:|setupe\.exe:|ose[^:]*\.exe:|ose:|msiexec\.exe:|mofcomp\.exe:|osppsvc\.exe:|inject:|cpw|gate:|attach:' | head -80
log "=== COM1: batch markers ==="
tr -d '\000\r' < serial-fresh.log 2>/dev/null | grep -aE 'FULL-INSTALL|cd-source|INSTALL-START|install-exit|BATCH|DONE' | tail
log "=== host-side disk growth (did setup write anything?) ==="
ls -l --block-size=M w2kfresh.img cache.img 2>/dev/null | awk '{print $5, $NF}'
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1; sleep 5; pkill -9 -f 'w2kfresh.img' 2>/dev/null
log "exspoof run done"
