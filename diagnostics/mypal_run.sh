#!/bin/bash
# mypal_run.sh -- boot w2kmypal.img (C:) with the Mypal folder attached as a
# read-only vvfat drive (qemu presents it as FAT with long names), and let the
# Startup batch launch mypal.exe via ExSpoof. COM1 = ExCompat trace + batch
# markers; COM2 = ExSpoof + mypal output. Periodic screenshots capture the window.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
MYPALDIR=/tmp/claude-0/mypal_zip/mypal
SHOTDIR=/tmp/claude-0/mshots; mkdir -p "$SHOTDIR"; rm -f "$SHOTDIR"/*
log(){ echo "[$(date +%H:%M:%S)] $*"; }
shot(){ python3 - "$1" <<'PY' 2>/dev/null
import socket,sys,time
try:
    s=socket.socket(socket.AF_UNIX); s.connect("/home/claude/vm/mon-fresh.sock")
    s.recv(65536); s.sendall(b'{"execute":"qmp_capabilities"}\n'); time.sleep(0.2); s.recv(65536)
    s.sendall(('{"execute":"screendump","arguments":{"filename":"/tmp/claude-0/mshots/%s.ppm"}}\n'%sys.argv[1]).encode()); time.sleep(0.6); s.recv(65536)
except Exception as e: print("shot",e)
PY
}
pkill -9 -f 'w2kmypal.img' 2>/dev/null; sleep 2
python3 - <<'PY'
f=open("/home/claude/vm/w2kmypal.img","r+b"); f.seek(32256+0x41); f.write(b'\x00'); f.close()
PY
rm -f mon-fresh.sock serial-fresh.log serial2-fresh.log qemu-fresh.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kmypal.img,if=ide,index=0,format=raw \
  -drive file=fat:ro:"$MYPALDIR",if=ide,index=1 \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log \
  -serial file:/home/claude/vm/serial2-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
log "qemu pid $! (C:=w2kmypal, D:=vvfat mypal ro)"
sleep 85
prev=-1; for i in $(seq 1 16); do
  rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null|awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ]&&[ "$rd" = "$prev" ]&&[ "$i" -ge 2 ]&&break; prev="$rd"; sleep 12; done
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; waiting for MYPAL-START"
for i in $(seq 1 50); do tr -d '\r' < serial-fresh.log 2>/dev/null|grep -q 'MYPAL-START' && { log "MYPAL-START (i=$i)"; break; }; sleep 6; done
log "mypal launched; watching ~4min + screenshots"
for t in 1 2 3 4 5 6 7 8; do
  sleep 30; shot "t$t"
  tail=$(tr -d '\000\r' < serial2-fresh.log 2>/dev/null | tail -1)
  log "t=$((t*30))s  com2:[$tail]"
  tr -d '\r' < serial-fresh.log 2>/dev/null | grep -qE 'mypal-exit' && { log "mypal-exit seen"; break; }
done
log "=== COM1 ExCompat trace (mypal chain) ==="
tr -d '\000\r' < serial-fresh.log 2>/dev/null | grep -aE 'mypal|plugin|DLL_PROCESS_ATTACH|attach:|gate:|cpw|inject:|MYPAL' | head -60
log "=== COM2 ExSpoof + mypal ==="
tr -d '\000\r' < serial2-fresh.log 2>/dev/null | tail -20
log "=== final screenshot ==="; shot final
ls -la "$SHOTDIR"/*.ppm 2>/dev/null | tail -4
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1; sleep 6; pkill -9 -f 'w2kmypal.img' 2>/dev/null
log "mypal run done"
