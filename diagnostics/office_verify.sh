#!/bin/bash
# office_verify.sh -- after Office/osppsvc is installed on w2kfresh.img, establish
# osppsvc as the real NetworkService and VERIFY it runs as S-1-5-20. Deploys
# SPPBASE.bat (the proven setup+verify batch) as the Startup batch plus MKOSPPSV.EXE,
# clears the guards, boots once, and captures the SVCTOK S-1-5-20 verdict from serial.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
export W2KIMG=/home/claude/vm/w2kfresh.img PART_OFF=32256
log(){ echo "[$(date +%H:%M:%S)] $*"; }
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
# ensure osppsvc registration tool present, then swap Startup batch to SPPBASE
python3 fatput.py /home/claude/w2k-shim/build/mkosppsvc.exe /MKOSPPSV.EXE >/dev/null 2>&1 && log "deployed MKOSPPSV.EXE"
python3 fatput.py /tmp/claude-0/SPPBASE.crlf.bat "/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT" >/dev/null 2>&1 && log "deployed SPPBASE.bat to Startup"
python3 fatdel.py --commit SPPBASE.DON >/dev/null 2>&1; python3 fatdel.py --commit FINST.DON >/dev/null 2>&1
# clear dirty bits to avoid chkdsk delay
python3 - <<'PY'
import struct
for img,off in [("/home/claude/vm/w2kfresh.img",32256)]:
    f=open(img,"r+b"); f.seek(off+0x41); f.write(b'\x00'); f.close()
PY
rm -f mon-fresh.sock serial-fresh.log qemu-fresh.log
$QEMU -machine pc -accel tcg,thread=multi -m 1024 -cpu pentium3 -smp 1 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
QPID=$!; log "verify VM pid $QPID"
sleep 80
prev=-1; for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null|awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ]&&[ "$rd" = "$prev" ]&&[ "$i" -ge 2 ]&&break; prev="$rd"; sleep 12; done
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; waiting for SPPBASE-BOOT-DONE (<=12min)"
for i in $(seq 1 72); do
  sleep 10
  tr -d '\r' < serial-fresh.log 2>/dev/null|grep -q 'SPPBASE-BOOT-DONE' && { log "SPPBASE-BOOT-DONE (i=$i)"; break; }
  pgrep -f w2kfresh.img >/dev/null || { log "qemu gone"; break; }
done
sleep 4
log "=== SPPBASE serial (osppsvc setup + SVCTOK S-1-5-20 verdict) ==="
tr -d '\000\r' < serial-fresh.log 2>/dev/null | sed -n '/SPPBASE-BOOT-START/,/SPPBASE-BOOT-DONE/p'
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1; sleep 8
pkill -9 -f 'w2kfresh.img' 2>/dev/null
# also pull the SVCTOK output file from C:\ for the definitive identity
rm -rf /tmp/claude-0/svctok; python3 fatread.py /tmp/claude-0/svctok PROBENET.TXT >/dev/null 2>&1 && { echo "=== C:\\PROBENET.TXT ==="; tr -d '\r' < /tmp/claude-0/svctok/PROBENET.TXT; }
log "verify done"
