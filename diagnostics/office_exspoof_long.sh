#!/bin/bash
# office_exspoof_long.sh -- ExSpoof-launched Office install, watched for a LONG time
# (Office 2010 setup on W2K is slow, ~30 min). COM1 = ExCompat trace + batch markers,
# COM2 = ExSpoof. Periodic QMP screenshots capture setup's UI as it appears; serial is
# polled for ose/msiexec progress, disk growth, and the install-exit marker.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
SHOTDIR=/tmp/claude-0/shots; mkdir -p "$SHOTDIR"; rm -f "$SHOTDIR"/*.ppm "$SHOTDIR"/*.png
log(){ echo "[$(date +%H:%M:%S)] $*"; }
shot(){ # $1 = label
  python3 - "$1" <<'PY' 2>/dev/null
import socket,sys,time
lbl=sys.argv[1]
try:
    s=socket.socket(socket.AF_UNIX); s.connect("/home/claude/vm/mon-fresh.sock")
    s.recv(65536); s.sendall(b'{"execute":"qmp_capabilities"}\n'); time.sleep(0.2); s.recv(65536)
    fn="/tmp/claude-0/shots/shot_%s.ppm"%lbl
    s.sendall(('{"execute":"screendump","arguments":{"filename":"%s"}}\n'%fn).encode()); time.sleep(0.6); s.recv(65536)
    s.close()
except Exception as e: print("shot err",e)
PY
}
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
rm -f mon-fresh.sock serial-fresh.log serial2-fresh.log qemu-fresh.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/cache.img,if=ide,index=1,format=raw \
  -drive file=$ISO,if=ide,index=2,media=cdrom \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log \
  -serial file:/home/claude/vm/serial2-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
log "qemu pid $!"
sleep 80
prev=-1; for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null|awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ]&&[ "$rd" = "$prev" ]&&[ "$i" -ge 2 ]&&break; prev="$rd"; sleep 12; done
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; waiting for INSTALL-START-EXSPOOF"
for i in $(seq 1 40); do tr -d '\r' < serial-fresh.log 2>/dev/null|grep -q 'INSTALL-START-EXSPOOF' && { log "INSTALL-START-EXSPOOF (i=$i)"; break; }; sleep 6; done
base_w=$(stat -c %s w2kfresh.img); base_c=$(stat -c %s cache.img)
# Watch up to ~35 min, screenshot + progress every 180s.
for t in $(seq 1 12); do
  sleep 180
  shot "t$t"
  gw=$(( ($(stat -c %s w2kfresh.img)-base_w)/1048576 )); gc=$(( ($(stat -c %s cache.img)-base_c)/1048576 ))
  chain=$(tr -d '\000\r' < serial-fresh.log 2>/dev/null | grep -aE 'ose[^:]*\.exe:|msiexec\.exe:|mofcomp\.exe:|cpw: launching|inject:' | tail -3 | tr '\n' '|')
  log "t=$((t*3))min  Cgrow=${gw}MB Egrow=${gc}MB  chain:[$chain]"
  tr -d '\r' < serial-fresh.log 2>/dev/null | grep -qE 'install-exit|FULL-INSTALL-DONE' && { log "install finished marker seen"; break; }
done
log "=== COM2 ExSpoof ==="; tr -d '\000\r' < serial2-fresh.log 2>/dev/null | tail -8
log "=== COM1 chain trace ==="; tr -d '\000\r' < serial-fresh.log 2>/dev/null | grep -aE 'setup\.exe:|ose[^:]*\.exe:|msiexec\.exe:|mofcomp\.exe:|osppsvc\.exe:|inject:|cpw|gate:' | tail -40
log "=== COM1 markers ==="; tr -d '\000\r' < serial-fresh.log 2>/dev/null | grep -aE 'INSTALL-START|install-exit|FULL-INSTALL|BATCH' | tail
log "=== final screenshot ==="; shot "final"
ls -la "$SHOTDIR"/*.ppm 2>/dev/null | tail -5
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1; sleep 6; pkill -9 -f 'w2kfresh.img' 2>/dev/null
log "long run done"
