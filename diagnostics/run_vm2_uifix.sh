#!/bin/bash
# run_vm2_uifix.sh -- boot VM2, run the FULL-UI (client-side) WEBFLDRS install
# (the path where the SRP/GetTokenInformation error was confirmed), drive the
# wizard with periodic Enter, then power down and extract LOGUI.TXT to check
# whether the Software Restriction Policy / error-87 lines are now GONE.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/uifix_run.log; : > "$LOG"
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
export W2KIMG=/home/claude/vm/w2kmsi45.img PART_OFF=32256

pkill -9 -f 'w2kmsi45.img' 2>/dev/null; sleep 1
rm -f mon2.sock serial2.log qemu2.log
$QEMU -machine pc -accel tcg,thread=multi -m 768 -cpu pentium3 -smp 1 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kmsi45.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon2.sock,server,nowait \
  -serial file:/home/claude/vm/serial2.log > /home/claude/vm/qemu2.log 2>&1 &
QPID=$!
log "VM pid $QPID"
sleep 70
prev=-1
for i in $(seq 1 16); do
  rd=$(python3 /tmp/claude-0/qf2.py stats 2>/dev/null | awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ] && [ "$rd" = "$prev" ] && [ "$i" -ge 2 ] && break
  prev="$rd"; sleep 10
done
log "login"; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1; sleep 4; python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1
# wait for UI-START
for i in $(seq 1 40); do
  sleep 6
  tr -d '\r' < serial2.log 2>/dev/null | grep -q 'UI-START' && { log "UI-START seen"; break; }
done
# drive the wizard: Enter (default button) every ~15s; stop when ui-exit appears
for i in $(seq 1 28); do
  python3 /tmp/claude-0/qf2.py key ret >/dev/null 2>&1
  sleep 15
  if tr -d '\r' < serial2.log 2>/dev/null | grep -q 'ui-exit='; then log "ui-exit seen (iter $i)"; break; fi
  kill -0 "$QPID" 2>/dev/null || { log "VM exited"; break; }
done
log "---- serial ----"; tr -d '\r' < serial2.log 2>/dev/null | grep -vE '^$' | tee -a "$LOG"
UIEXIT=$(tr -d '\r' < serial2.log 2>/dev/null | sed -n 's/^ui-exit=//p' | tail -1)
log "VERDICT ui-exit=$UIEXIT"
python3 /tmp/claude-0/qf2.py powerdown >/dev/null 2>&1; sleep 8
pkill -9 -f 'w2kmsi45.img' 2>/dev/null; sleep 2
rm -rf /tmp/claude-0/uilog
python3 fatread.py /tmp/claude-0/uilog LOGUI.TXT >/dev/null 2>&1 || true
# LOGUI.TXT is UTF-16; strip NULs for grepping.
log "---- SRP / trust lines in LOGUI.TXT (should be GONE if fixed) ----"
tr -d '\000\r' < /tmp/claude-0/uilog/LOGUI.TXT 2>/dev/null | grep -iE 'restriction|not permitted|gettokeninformation|error 87|not .*trusted|is trusted|SOFTWARE RESTRICTION' | tee -a "$LOG"
log "---- progression markers (present if SRP passed) ----"
tr -d '\000\r' < /tmp/claude-0/uilog/LOGUI.TXT 2>/dev/null | grep -iE 'returning [0-9]+|Doing action|Action start|Action ended|INSTALL\.|InstallValidate|InstallFiles|Dialog created|CostInitialize' | tail -25 | tee -a "$LOG"
log "uifix run ended"
