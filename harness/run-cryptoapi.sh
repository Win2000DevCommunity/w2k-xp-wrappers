#!/bin/bash
#============================================================================
# run-gdiagtest.sh -- authoritative diagnostic for where the Office 2010 SPP
# licensing chain breaks on Windows 2000 (error 25004 / empty product-config
# collection).
#
# Boots the clean-test image copy, runs E:\CLEANUP.BAT (fresh state), then
# E:\GOFFDIAG.BAT which installs ProPlus SILENTLY (Display=none, so setup
# RETURNS an exit code instead of hanging on the modal 25004 dialog), logs
# verbosely to E:\LOGS (FAT -- readable offline), and after setup returns dumps
# the SPP registration + store to E:\LOGS. No GDB (nothing to halt); we read the
# evidence offline afterwards.
#
# Reads produced on E: for offline mining:
#   E:\LOGS\OSETUP(*).txt  -- Office setup chainer/MSI verbose log
#   E:\LOGS\SPPREG.TXT     -- HKLM\...\OfficeSoftwareProtectionPlatform (Plugins?)
#   E:\LOGS\OFF14REG.TXT   -- HKLM\...\Office\14.0\Registration
#   E:\LOGS\SPPSTORE.TXT   -- token/config store file listing
#============================================================================
set -u
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
IMG=/home/claude/vm/w2kinstall/w2kclean-cleantest.img
SOCK=/home/claude/vm/mon-fresh.sock
SERIAL=/home/claude/vm/cryptoapi-serial.log
DRIVE=/home/claude/vm/drive.py
QF=/tmp/claude-0/qf.py
RUNLOG=/tmp/claude-0/cryptoapi-run.log
SHOT=/tmp/claude-0/cryptoapi-last.png
START=$(date +%s)
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$RUNLOG"; }
elapsed(){ echo $(( ($(date +%s) - START) / 60 )); }
creadMB(){ python3 -I "$QF" stats 2>/dev/null \
    | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}'; }

: > "$RUNLOG"; : > "$SERIAL"; rm -f "$SOCK"
log "boot: $IMG  (RAM dump at the PoP validator during a SILENT install: setup returns + rolls back cleanly)"
"$QEMU" -machine pc -accel tcg -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file="$IMG",if=ide,index=0,media=disk,format=raw \
  -drive file=/home/claude/vm/w2kinstall/payload.img,if=ide,index=1,media=disk,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=2,media=disk,format=raw \
  -boot order=c -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet -s \
  -qmp unix:"$SOCK",server,nowait \
  -serial file:"$SERIAL" > /home/claude/vm/qemu-cryptoapi.log 2>&1 &
QPID=$!
log "qemu launched pid $QPID; waiting for QMP socket"
for i in $(seq 1 30); do [ -S "$SOCK" ] && break; sleep 1; done

# --- boot-settle ---
log "waiting for boot to settle"
prev=-1; stable=0
for i in $(seq 1 70); do
  sleep 12; cur=$(creadMB); [ -z "$cur" ] && cur=0
  if [ "$cur" = "$prev" ]; then stable=$((stable+1)); else stable=0; fi
  # Ready = C: reads stable AND past the boot-loader stage (~12 MB while the boot
  # menu waits); a logged-on-ready W2K has read ~70 MB. Without the floor, a flat
  # boot-menu wait was mistaken for "settled" and logon was attempted too early.
  [ "$stable" -ge 2 ] && [ "$i" -ge 3 ] && [ "${cur%.*}" -ge 50 ] && break; prev="$cur"
done
log "boot settled (C:rd=$(creadMB)MB, +$(elapsed)min)"

drv(){ python3 -I "$DRIVE" "$@" >/dev/null 2>&1; }
login_once(){ drv key "ctrl+alt+delete"; sleep 6; drv click 395 318; sleep 45; }
run_cmd(){ drv click 24 591; sleep 3; drv click 83 518; sleep 3; drv type "$1"; sleep 1; drv key ret; }
wait_serial(){ local m="$1" max="$2" w=0; while [ "$w" -lt "$max" ]; do sleep 5; w=$((w+5)); grep -qa "$m" "$SERIAL" && return 0; done; return 1; }

log "logging on"; login_once; drv shot "$SHOT"

log "running E:\\CLEANUP.BAT"
cleaned=0
for a in 1 2; do run_cmd 'E:\CLEANUP.BAT'; if wait_serial 'CLEANUP-DONE' 180; then cleaned=1; break; fi; done
[ "$cleaned" = 1 ] && log "CLEANUP done (+$(elapsed)min)" || log "WARNING: CLEANUP-DONE not seen (+$(elapsed)min)"

log "running E:\\GOFFDIAG.BAT (silent install + dump)"
launched=0
for a in 1 2 3; do run_cmd 'E:\GOFFDIAG.BAT'; if wait_serial 'GDIAG-LAUNCH-SETUP' 150; then launched=1; break; fi; done
[ "$launched" = 1 ] && log "setup launched (+$(elapsed)min)" || log "WARNING: GDIAG-LAUNCH-SETUP not seen (+$(elapsed)min)"

# --- trace Warbird's anti-debug probes inside osppsvc while setup runs licensing.
#     GDB detaches at the proof-of-purchase validator; the SILENT setup then returns
#     25004 and completes its own rollback, so no suspended MSI transaction is left
#     behind to block the next run with Error 1704. ---
CAP=/tmp/claude-0/cryptocap.log; : > "$CAP"
log "attaching GDB: CryptoAPI trace of osppsvc + RAM dump at the PoP validator (capture_cryptoapi.py)"
timeout 3000 gdb -q -batch -x /home/claude/vm/capture_cryptoapi.py >> "$CAP" 2>&1
log "GDB capture ended (rc=$?, +$(elapsed)min); see $CAP"

# Silent setup runs to completion/failure and RETURNS, then the batch dumps the
# registry and prints GDIAG-DONE. Wait for that (bounded well under the task cap).
log "waiting for GDIAG-DONE (setup return + registry dump)"
if wait_serial 'GDIAG-DONE' 1500; then
  log "GDIAG-DONE seen (+$(elapsed)min)"
else
  log "WARNING: GDIAG-DONE not seen within window (+$(elapsed)min)"
fi
drv shot "$SHOT" || true
log "serial tail:"; tail -12 "$SERIAL" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUNLOG"

log "graceful powerdown (+$(elapsed)min)"
python3 -I "$QF" powerdown >/dev/null 2>&1
for i in $(seq 1 45); do kill -0 "$QPID" 2>/dev/null || break; sleep 2; done
kill -0 "$QPID" 2>/dev/null && { kill -TERM "$QPID" 2>/dev/null; sleep 8; }
kill -0 "$QPID" 2>/dev/null && kill -9 "$QPID" 2>/dev/null
log "done (+$(elapsed)min)"
