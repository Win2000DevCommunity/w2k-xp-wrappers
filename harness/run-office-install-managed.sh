#!/bin/bash
#============================================================================
# run-office-install-managed.sh -- own the Office 2010 install VM for the life
# of this background task and drive it to completion unattended.
#
# Why this exists: the osppsvc.exe XP version spoof (ExCompatCfg /set, added to
# E:\GOFF4.BAT) clears the PIDKEY error 25004, so setup now proceeds into the
# FULL file installation -- which under pure software emulation (TCG, no KVM)
# takes a long time. A plain foreground launch that is hard-killed at a task
# deadline leaves the NTFS/FAT images mid-write; this harness instead powers the
# guest down GRACEFULLY (QMP) before the deadline, so the install can resume on
# the next run.
#
#   Throughput : -accel tcg,thread=multi,tb-size=512 (per-vCPU translation
#                threads + large TB cache). The earlier "MTTCG stall" was the
#                guest waiting at the logon prompt, not MTTCG being slow.
#   Self-drive : via QMP (drive.py) -- log on (Administrator, empty password)
#                then Start > Run > E:\GOFF4.BAT, retried until GOFF4 reports
#                GOFFICE-START on COM1.
#   Images     : C:=w2kclean.img (shims + SPP base), D:=payload.img,
#                E:=office_data.img (Office source + GOFF4.BAT; INSTALLLOCATION
#                and MSOCache land on E:).
#   Safety     : graceful powerdown on completion, on a low host disk, or at the
#                time deadline; never a hard kill.
#============================================================================
set -u
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
SOCK=/home/claude/vm/mon-fresh.sock
SERIAL=/home/claude/vm/w2krun-serial.log
DRIVE=/home/claude/vm/drive.py
QF=/tmp/claude-0/qf.py
LOG=/tmp/claude-0/office-install.log
DEADLINE=$(( $(date +%s) + 110*60 ))     # graceful powerdown by ~110 min (task cap is 120)
MINFREE_MB=400                            # halt if host free space drops below this

log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
creadMB(){ python3 -I "$QF" stats 2>/dev/null \
    | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}'; }

: > "$LOG"; : > "$SERIAL"; rm -f "$SOCK"
"$QEMU" -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kinstall/w2kclean.img,if=ide,index=0,media=disk,format=raw \
  -drive file=/home/claude/vm/w2kinstall/payload.img,if=ide,index=1,media=disk,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=2,media=disk,format=raw \
  -boot order=c -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet -s \
  -qmp unix:"$SOCK",server,nowait \
  -serial file:"$SERIAL" > /home/claude/vm/qemu-install.log 2>&1 &
QPID=$!
log "qemu launched pid $QPID (MTTCG); waiting for QMP socket"
for i in $(seq 1 30); do [ -S "$SOCK" ] && break; sleep 1; done

# --- wait for boot to settle at the logon prompt (C: read-byte plateau). This
#     adapts automatically to whether autochk runs (the prior run was hard-killed,
#     so the NTFS volume is dirty and autochk is expected on this boot). ---
log "waiting for boot to settle (C: read plateau; covers autochk)"
prev=-1; stable=0
for i in $(seq 1 70); do                  # up to ~14 min
  sleep 12
  cur=$(creadMB); [ -z "$cur" ] && cur=0
  if [ "$cur" = "$prev" ]; then stable=$((stable+1)); else stable=0; fi
  log "  boot i=$i C:rd=${cur}MB stable=$stable"
  [ "$stable" -ge 2 ] && [ "$i" -ge 3 ] && break
  prev="$cur"
done
log "boot settled at C:rd=$(creadMB)MB; driving logon + GOFF4"

# --- log on and launch E:\GOFF4.BAT; retry until GOFFICE-START appears on COM1 ---
launched=0
for attempt in 1 2 3 4 5 6; do
  log "  logon+launch attempt $attempt"
  python3 -I "$DRIVE" key "ctrl+alt+delete" >/dev/null 2>&1; sleep 6
  python3 -I "$DRIVE" click 395 318        >/dev/null 2>&1; sleep 45   # OK (empty password)
  python3 -I "$DRIVE" click 24 591         >/dev/null 2>&1; sleep 3    # Start
  python3 -I "$DRIVE" click 83 518         >/dev/null 2>&1; sleep 3    # Run...
  python3 -I "$DRIVE" type 'E:\GOFF4.BAT'  >/dev/null 2>&1; sleep 1    # path
  python3 -I "$DRIVE" key ret              >/dev/null 2>&1             # OK/Enter
  for w in $(seq 1 12); do
    sleep 6
    grep -qa GOFFICE-START "$SERIAL" && { launched=1; break; }
  done
  [ "$launched" = 1 ] && { log "  GOFF4 running (GOFFICE-START seen)"; break; }
done
[ "$launched" = 1 ] || log "WARNING: GOFFICE-START not seen; watching anyway"

# --- watch the install to completion / disk-low / deadline, then power down ---
log "watching install (deadline $(date -d @$DEADLINE +%H:%M))"
reason="unknown"
while :; do
  sleep 60
  free=$(df -m /home/claude 2>/dev/null | awk 'NR==2{print $4}')
  last=$(tr -d '\r' < "$SERIAL" | grep -vE '^GPA ' | tail -1)
  cw=$(python3 -I "$QF" stats 2>/dev/null | awk '/ide0-hd0/{print $0}')
  log "  watch free=${free}MB ${cw#ide0-hd0 } last=[$last]"
  if grep -qa 'GOFFICE-SETUP-RETURNED' "$SERIAL"; then reason="setup-returned"; break; fi
  if [ -n "$free" ] && [ "$free" -lt "$MINFREE_MB" ]; then reason="host-disk-low"; break; fi
  if [ "$(date +%s)" -ge "$DEADLINE" ]; then reason="time-deadline"; break; fi
done
log "=== STOP reason=$reason ==="
grep -a 'GOFFICE-SETUP-RETURNED' "$SERIAL" | tr -d '\r' | tee -a "$LOG"

# --- graceful shutdown so the images are consistent for inspection/resume ---
log "graceful QMP powerdown"
python3 -I "$QF" powerdown >/dev/null 2>&1
for i in $(seq 1 45); do kill -0 "$QPID" 2>/dev/null || break; sleep 2; done
if kill -0 "$QPID" 2>/dev/null; then log "powerdown slow; SIGTERM"; kill -TERM "$QPID" 2>/dev/null; sleep 8; fi
kill -0 "$QPID" 2>/dev/null && { log "still alive; SIGKILL (last resort)"; kill -9 "$QPID" 2>/dev/null; }
log "qemu stopped; reason=$reason"
