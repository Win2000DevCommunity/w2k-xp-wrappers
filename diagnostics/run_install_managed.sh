#!/bin/bash
# run_install_managed.sh -- owns the Office-install VM for the life of this
# (managed, long-running) task: launches qemu as a child, logs in, then the
# Startup batch runs setup.exe from the CD. Monitors slow progress for up to
# ~115 min and records completion. Keeping qemu as this script's child means it
# stays alive while this background task runs.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
LOG=/tmp/claude-0/install_progress.log; : > "$LOG"
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }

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
QPID=$!
log "qemu launched pid $QPID"

# wait for login prompt: disk-read plateau
sleep 75
prev=-1
for i in $(seq 1 12); do
  rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ] && [ "$rd" = "$prev" ] && [ "$i" -ge 2 ] && break
  prev="$rd"; sleep 12
done
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; install batch running (ide0=C: ide0-hd1=cache E: ide1-cd0=CD)"

done=0
for i in $(seq 1 38); do
  sleep 180
  st=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null | tr '\n' ' ')
  free=$(df -m /home/claude 2>/dev/null | awk 'NR==2{print $4}')
  tailser=$(cat serial-fresh.log 2>/dev/null | tr -d '\r' | tr '\n' ' ' | tail -c 90)
  log "i=$i $st | hostFree=${free}MB | ...$tailser"
  if cat serial-fresh.log 2>/dev/null | tr -d '\r' | grep -q 'FULL-INSTALL-DONE\|install-exit='; then
    log "=== INSTALL FINISHED ==="; done=1; break
  fi
  if [ -n "$free" ] && [ "$free" -lt 220 ]; then log "=== HOST DISK LOW ${free}MB -- halting ==="; break; fi
done

log "---- final serial ----"
cat serial-fresh.log 2>/dev/null | tr -d '\r' | tail -30 | tee -a "$LOG"
if [ "$done" = "1" ]; then
  log "powering down for inspection"
  python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1
fi
log "monitor done (qemu pid $QPID still child of this task)"
# keep qemu alive a little so a follow-up can inspect, unless finished
[ "$done" = "1" ] || sleep 5
