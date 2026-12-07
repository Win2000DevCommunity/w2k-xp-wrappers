#!/bin/bash
#============================================================================
# run-aesprov2.sh -- PROV_RSA_AES provider validation, run #2: find the cause
# of the Windows Installer 1603 that replaced Error 25004 once osppsvc.exe had
# the provider.
#
# Boots a FRESH copy of the clean master image (w2kclean.img), logs on, runs
# E:\CLEANUP.BAT (fresh SPP state), then E:\GOFFAES2.BAT, which deploys the
# trace build of ExAdvapi.dll (provider events and every refused CryptoAPI
# request on COM1 as "EXAES[pid] ..."), runs the on-target known-answer test
# E:\AESTEST.EXE ("AESPROV: ..." lines), sets the Windows Installer logging
# policy, runs the silent install WITHOUT the GPA-trace ExRpcrt4 (which held
# COM1 inside osppsvc in run #1), and copies the Installer logs, SPP state and
# event logs to E:\LOGS. No debugger is attached: full emulation speed.
#============================================================================
set -u
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
IMG=/home/claude/vm/w2kinstall/w2kclean-cleantest.img
SOCK=/home/claude/vm/mon-fresh.sock
SERIAL=/home/claude/vm/aesprov2-serial.log
DRIVE=/home/claude/vm/drive.py
QF=/tmp/claude-0/qf.py
RUNLOG=/tmp/claude-0/aesprov2-run.log
SHOT=aesprov2-last
START=$(date +%s)
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$RUNLOG"; }
elapsed(){ echo $(( ($(date +%s) - START) / 60 )); }
creadMB(){ python3 -I "$QF" stats 2>/dev/null \
    | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}'; }

: > "$RUNLOG"; : > "$SERIAL"; rm -f "$SOCK"
# Fresh test image from the clean master every run (the master is never booted).
rm -f "$IMG"
cp --sparse=always /home/claude/vm/w2kinstall/w2kclean.img "$IMG" || { log "image copy failed"; exit 1; }
log "boot: $IMG  (PROV_RSA_AES run #2: silent Office install + Installer logs)"
"$QEMU" -machine pc -accel tcg -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file="$IMG",if=ide,index=0,media=disk,format=raw \
  -drive file=/home/claude/vm/w2kinstall/payload.img,if=ide,index=1,media=disk,format=raw \
  -drive file=/home/claude/vm/office_data.img,if=ide,index=2,media=disk,format=raw \
  -boot order=c -vga cirrus -display none -rtc base=localtime \
  -usb -device usb-tablet -s \
  -qmp unix:"$SOCK",server,nowait \
  -serial file:"$SERIAL" > /home/claude/vm/qemu-aesprov2.log 2>&1 &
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

log "running E:\\GOFFAES2.BAT (deploy provider, self-test, logged silent install, post-mortem)"
launched=0
for a in 1 2 3; do run_cmd 'E:\GOFFAES2.BAT'; if wait_serial 'GAES2-START' 120; then launched=1; break; fi; done
[ "$launched" = 1 ] && log "GOFFAES2 started (+$(elapsed)min)" || log "WARNING: GAES2-START not seen (+$(elapsed)min)"
if wait_serial 'GAES2-SELFTEST-RC' 600; then
  log "provider self-test finished (+$(elapsed)min):"
  grep -a 'AESPROV:\|GAES2-' "$SERIAL" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUNLOG"
else
  log "WARNING: self-test did not report (+$(elapsed)min)"
fi
wait_serial 'GAES2-LAUNCH-SETUP' 300 && log "setup launched (+$(elapsed)min)" || log "WARNING: GAES2-LAUNCH-SETUP not seen (+$(elapsed)min)"
log "waiting for GAES2-SETUP-RETURNED"
if wait_serial 'GAES2-SETUP-RETURNED' 5400; then
  log "setup returned (+$(elapsed)min): $(grep -a 'GAES2-SETUP-RETURNED' "$SERIAL" | tr -d '\r')"
else
  log "WARNING: setup did not return within window (+$(elapsed)min)"
fi
wait_serial 'GAES2-DONE' 900 && log "post-mortem collected (+$(elapsed)min)" || log "WARNING: GAES2-DONE not seen (+$(elapsed)min)"
drv shot "$SHOT" || true
log "serial tail:"; tail -12 "$SERIAL" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUNLOG"

log "graceful powerdown (+$(elapsed)min)"
python3 -I "$QF" powerdown >/dev/null 2>&1
for i in $(seq 1 45); do kill -0 "$QPID" 2>/dev/null || break; sleep 2; done
kill -0 "$QPID" 2>/dev/null && { kill -TERM "$QPID" 2>/dev/null; sleep 8; }
kill -0 "$QPID" 2>/dev/null && kill -9 "$QPID" 2>/dev/null
log "done (+$(elapsed)min)"
