#!/bin/bash
# office_trace_run.sh -- run the Office install at FULL guest speed (no gdb) with the
# EXCOMPAT_TRACE build of ExCompat deployed, let setup reach and hit the hang while
# ExCompat records each decision to C:\EXCTRACE.LOG (opened write-through), then quit
# qemu cleanly (flushing block caches) and print the trace.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
log(){ echo "[$(date +%H:%M:%S)] $*"; }
pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2
python3 - <<'PY'
f=open("/home/claude/vm/w2kfresh.img","r+b"); f.seek(32256+0x41); f.write(b'\x00'); f.close()
f=open("/home/claude/vm/cache.img","r+b"); f.seek(1048576+0x41); f.write(b'\x00'); f.close()
PY
rm -f mon-fresh.sock serial-fresh.log qemu-fresh.log
$QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
  -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
  -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
  -drive file=/home/claude/vm/cache.img,if=ide,index=1,format=raw \
  -drive file=$ISO,if=ide,index=2,media=cdrom \
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
log "qemu pid $!"
sleep 80
prev=-1; for i in $(seq 1 14); do
  rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null|awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
  [ -n "$rd" ]&&[ "$rd" = "$prev" ]&&[ "$i" -ge 2 ]&&break; prev="$rd"; sleep 12; done
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; waiting for INSTALL-START"
for i in $(seq 1 40); do tr -d '\r' < serial-fresh.log 2>/dev/null|grep -q 'INSTALL-START' && { log "INSTALL-START (i=$i)"; break; }; sleep 6; done
log "setup launched; letting it run/hang ~4min while ExCompat traces"
sleep 240
log "=== serial markers ==="; tr -d '\000\r' < serial-fresh.log 2>/dev/null | grep -aE 'FULL-INSTALL|cd-source|INSTALL-START|install-exit|BATCH|DONE' | tail
# Clean QMP quit so qemu flushes all block device caches to the image file.
python3 - <<'PY'
import socket,json,time
try:
    s=socket.socket(socket.AF_UNIX); s.connect("/home/claude/vm/mon-fresh.sock")
    s.recv(65536); s.sendall(b'{"execute":"qmp_capabilities"}\n'); time.sleep(0.3); s.recv(65536)
    s.sendall(b'{"execute":"quit"}\n'); time.sleep(1.0)
    print("qmp quit sent")
except Exception as e:
    print("qmp quit failed:",e)
PY
sleep 4; pkill -9 -f 'w2kfresh.img' 2>/dev/null
export W2KIMG=/home/claude/vm/w2kfresh.img PART_OFF=32256
rm -rf /tmp/claude-0/exctracelog
echo "=== C:\\EXCTRACE.LOG ==="
python3 fatread.py /tmp/claude-0/exctracelog EXCTRACE.LOG >/dev/null 2>&1 && tr -d '\000\r' < /tmp/claude-0/exctracelog/EXCTRACE.LOG || echo "(no EXCTRACE.LOG written)"
log "trace run done"
