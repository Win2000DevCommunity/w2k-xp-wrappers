#!/bin/bash
#============================================================================
# run-vertest-freeze.sh -- bring osppsvc up (E:\VERTEST.BAT) with the
# /set osppsvc.exe xpsp3 compat entry applied, then FREEZE the VM (QMP stop) the
# instant osppsvc reports "started", so its PEB is still mapped and the process
# cannot idle-exit. A separate reader (osppsvc_pebver.py) then reads osppsvc's PEB
# OS-version from the frozen RAM to learn whether ExCompat actually stamped it to
# Windows XP (5.1) or left it at Windows 2000 (5.0) -- the decisive test of
# whether the version spoof reaches the SCM-launched SPP service.
#
# Single-threaded TCG (stable). gdbstub -s stays available as a fallback.
#============================================================================
set -u
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
SOCK=/home/claude/vm/mon-fresh.sock
SERIAL=/home/claude/vm/w2krun-serial.log
DRIVE=/home/claude/vm/drive.py
QF=/tmp/claude-0/qf.py
LOG=/tmp/claude-0/vertest.log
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
  -serial file:"$SERIAL" > /home/claude/vm/qemu-vertest.log 2>&1 &
QPID=$!
log "qemu launched pid $QPID; waiting for QMP socket"
for i in $(seq 1 30); do [ -S "$SOCK" ] && break; sleep 1; done

# boot-settle (C: read plateau; covers autochk from the prior dirty shutdown)
log "waiting for boot to settle"
prev=-1; stable=0
for i in $(seq 1 70); do
  sleep 12
  cur=$(creadMB); [ -z "$cur" ] && cur=0
  if [ "$cur" = "$prev" ]; then stable=$((stable+1)); else stable=0; fi
  log "  boot i=$i C:rd=${cur}MB stable=$stable"
  [ "$stable" -ge 2 ] && [ "$i" -ge 3 ] && break
  prev="$cur"
done
log "boot settled; driving logon + E:\\VERTEST.BAT"

# logon + launch VERTEST.BAT, retry until VERTEST-START appears on COM1
launched=0
for attempt in 1 2 3 4 5 6; do
  log "  logon+launch attempt $attempt"
  python3 -I "$DRIVE" key "ctrl+alt+delete" >/dev/null 2>&1; sleep 6
  python3 -I "$DRIVE" click 395 318        >/dev/null 2>&1; sleep 45
  python3 -I "$DRIVE" click 24 591         >/dev/null 2>&1; sleep 3
  python3 -I "$DRIVE" click 83 518         >/dev/null 2>&1; sleep 3
  python3 -I "$DRIVE" type 'E:\VERTEST.BAT' >/dev/null 2>&1; sleep 1
  python3 -I "$DRIVE" key ret              >/dev/null 2>&1
  for w in $(seq 1 12); do
    sleep 5
    grep -qa VERTEST-START "$SERIAL" && { launched=1; break; }
  done
  [ "$launched" = 1 ] && { log "  VERTEST running"; break; }
done
[ "$launched" = 1 ] || { log "WARNING: VERTEST-START not seen; holding anyway"; }

# wait for osppsvc to report started, then FREEZE immediately
log "waiting for osppsvc to start (then freeze)"
frozen=0
for i in $(seq 1 120); do          # up to ~10 min
  sleep 5
  if grep -qa 'VERTEST-OSPPSVC-rc=0' "$SERIAL"; then
    python3 -I "$QF" hmp stop >/dev/null 2>&1
    log "=== osppsvc started (rc=0) -> VM FROZEN (QMP stop). Ready for PEB read. ==="
    frozen=1; break
  fi
  if grep -qaE 'VERTEST-OSPPSVC-rc=[1-9]' "$SERIAL"; then
    log "=== osppsvc net start FAILED: $(grep -a VERTEST-OSPPSVC-rc= "$SERIAL" | tr -d '\r' | tail -1) ==="
    break
  fi
done
[ "$frozen" = 1 ] || log "osppsvc did not start cleanly; VM left running for inspection"
log "holding qemu (pid $QPID) for inspection; frozen=$frozen"
wait "$QPID"
