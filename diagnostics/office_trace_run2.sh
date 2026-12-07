#!/bin/bash
# office_trace_run2.sh -- full-speed Office install with the COM1-sink EXCOMPAT_TRACE
# build. ExCompat's per-decision trace is mirrored to COM1, which qemu writes to
# serial-fresh.log live, so it is captured even though setup hangs (no disk flush in
# the path). Boot, log in, let setup run/hang, then dump the ExCompat trace lines.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
log(){ echo "[$(date +%H:%M:%S)] $*"; }
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
rm -f mon-fresh.sock serial-fresh.log qemu-fresh.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/cache.img,if=ide,index=1,format=raw \
  -drive file=$ISO,if=ide,index=2,media=cdrom \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
log "qemu pid $!"
sleep 80
prev=-1; for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null|awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ]&&[ "$rd" = "$prev" ]&&[ "$i" -ge 2 ]&&break; prev="$rd"; sleep 12; done
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; waiting for INSTALL-START"
for i in $(seq 1 40); do tr -d '\r' < serial-fresh.log 2>/dev/null|grep -q 'INSTALL-START' && { log "INSTALL-START (i=$i)"; break; }; sleep 6; done
log "setup launched; letting it run/hang ~4min while ExCompat traces to COM1"
sleep 240
log "=== ExCompat COM1 trace (setup/ose/msiexec/mofcomp chain) ==="
tr -d '\000\r' < serial-fresh.log 2>/dev/null | grep -aE 'DLL_PROCESS_ATTACH|attach:|gate:|cpw|inject:|mofcomp' | head -120
log "=== full serial tail (context) ==="
tr -d '\000\r' < serial-fresh.log 2>/dev/null | tail -20
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1; sleep 5; pkill -9 -f 'w2kfresh.img' 2>/dev/null
log "trace run2 done"
