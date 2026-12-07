#!/bin/bash
#============================================================================
# run-diag25.sh -- drive E:\DIAG25.BAT (silent Office setup that fails at 25004,
# then captures the verbose OSetup log + the SPP registry tree + the SPP store
# listing to E:\DIAG), then gracefully power down so those FAT writes flush and
# can be read offline. Goal: see, at the moment of 25004, whether osppsvc had any
# SPP product-config registered (registration vs parse), and what the setup log
# says around "Installing PIDKEY".
#============================================================================
set -u
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
SOCK=/home/claude/vm/mon-fresh.sock
SERIAL=/home/claude/vm/w2krun-serial.log
DRIVE=/home/claude/vm/drive.py
QF=/tmp/claude-0/qf.py
LOG=/tmp/claude-0/diag25.log
DEADLINE=$(( $(date +%s) + 105*60 ))
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
creadMB(){ python3 -I "$QF" stats 2>/dev/null \
    | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}'; }

: > "$LOG"; : > "$SERIAL"; rm -f "$SOCK"
"$QEMU" -machine pc -accel tcg -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kinstall/w2kclean.img,if=ide,index=0,media=disk,format=raw \
  -drive file=/home/claude/vm/w2kinstall/payload.img,if=ide,index=1,media=disk,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=2,media=disk,format=raw \
  -boot order=c -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet -s \
  -qmp unix:"$SOCK",server,nowait \
  -serial file:"$SERIAL" > /home/claude/vm/qemu-diag25.log 2>&1 &
QPID=$!
log "qemu launched pid $QPID; waiting for QMP socket"
for i in $(seq 1 30); do [ -S "$SOCK" ] && break; sleep 1; done

log "waiting for boot to settle"
prev=-1; stable=0
for i in $(seq 1 70); do
  sleep 12
  cur=$(creadMB); [ -z "$cur" ] && cur=0
  if [ "$cur" = "$prev" ]; then stable=$((stable+1)); else stable=0; fi
  [ "$stable" -ge 2 ] && [ "$i" -ge 3 ] && break
  prev="$cur"
done
log "boot settled (C:rd=$(creadMB)MB); driving logon + E:\\DIAG25.BAT"

launched=0
for attempt in 1 2 3 4 5 6; do
  log "  logon+launch attempt $attempt"
  python3 -I "$DRIVE" key "ctrl+alt+delete" >/dev/null 2>&1; sleep 6
  python3 -I "$DRIVE" click 395 318        >/dev/null 2>&1; sleep 45
  python3 -I "$DRIVE" click 24 591         >/dev/null 2>&1; sleep 3
  python3 -I "$DRIVE" click 83 518         >/dev/null 2>&1; sleep 3
  python3 -I "$DRIVE" type 'E:\DIAG25.BAT' >/dev/null 2>&1; sleep 1
  python3 -I "$DRIVE" key ret              >/dev/null 2>&1
  for w in $(seq 1 12); do
    sleep 5
    grep -qa GOFFICE-START "$SERIAL" && { launched=1; break; }
  done
  [ "$launched" = 1 ] && { log "  DIAG25 running"; break; }
done
[ "$launched" = 1 ] || log "WARNING: GOFFICE-START not seen; watching anyway"

log "waiting for setup to fail 25004 and diagnostics to be captured"
done=0
while :; do
  sleep 30
  last=$(tr -d '\r' < "$SERIAL" | grep -vE '^GPA ' | tail -1)
  log "  last=[$last]"
  if grep -qa 'GOFFICE-EXTRACT-DONE' "$SERIAL"; then done=1; break; fi
  if [ "$(date +%s)" -ge "$DEADLINE" ]; then log "deadline reached"; break; fi
done
log "=== extraction done=$done ==="
grep -aE 'GOFFICE-SETUP-RETURNED|GOFFICE-EXTRACT' "$SERIAL" | tr -d '\r' | tee -a "$LOG"

log "graceful powerdown (flush E: writes)"
python3 -I "$QF" powerdown >/dev/null 2>&1
for i in $(seq 1 45); do kill -0 "$QPID" 2>/dev/null || break; sleep 2; done
kill -0 "$QPID" 2>/dev/null && { log "powerdown slow; SIGTERM"; kill -TERM "$QPID" 2>/dev/null; sleep 8; }
kill -0 "$QPID" 2>/dev/null && kill -9 "$QPID" 2>/dev/null
log "qemu stopped; done=$done"
