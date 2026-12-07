#!/bin/bash
# run_vm2_fix.sh -- boot the MSI 4.5 image (VM2) and let the Startup batch run the
# quiet /qn WEBFLDRS install with the new GetTokenInformation SRP shim deployed.
# Captures the qn exit code + the verbose log, powers down, prints the verdict.
# (VM2 = the MSI test image; the Office VM is a different image and is untouched.)
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
LOG=/tmp/claude-0/fix_run.log; : > "$LOG"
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

for i in $(seq 1 78); do
  sleep 10
  if tr -d '\r' < serial2.log 2>/dev/null | grep -q 'MSI45-DONE'; then log "MSI45-DONE seen (iter $i)"; break; fi
  kill -0 "$QPID" 2>/dev/null || { log "VM exited early"; break; }
done

log "---- serial ----"; tr -d '\r' < serial2.log 2>/dev/null | grep -vE '^$' | tee -a "$LOG"
QN=$(tr -d '\r' < serial2.log 2>/dev/null | sed -n 's/^qn-exit=//p' | tail -1)
log "VERDICT qn-exit=$QN"

python3 /tmp/claude-0/qf2.py powerdown >/dev/null 2>&1; sleep 8
pkill -9 -f 'w2kmsi45.img' 2>/dev/null; sleep 2

rm -rf /tmp/claude-0/qnlog
python3 fatread.py /tmp/claude-0/qnlog LOGQN.TXT >/dev/null 2>&1 || true
log "---- LOGQN.TXT key lines ----"
tr -d '\r' < /tmp/claude-0/qnlog/LOGQN.TXT 2>/dev/null | grep -iE 'software restriction|not permitted|gettokeninformation|error 87|not .*trusted|is not trusted|returning [0-9]+|Product:|success|failed|Action start|Action ended|InstallValidate|InstallFiles|InstallFinalize|Note: 1:' | tail -50 | tee -a "$LOG"
log "fix run ended"
