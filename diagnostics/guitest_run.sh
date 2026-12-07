#!/bin/bash
# guitest_run.sh -- boot w2kmypal.img and let the (temporarily repointed) startup
# batch launch ExSpoofGui.exe pre-analyzing C:\MYPAL\mypal.exe; screenshot it.
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
SHOTDIR=/tmp/claude-0/mshots; mkdir -p "$SHOTDIR"
log(){ echo "[$(date +%H:%M:%S)] $*"; }
shot(){ python3 - "$1" <<'PY' 2>/dev/null
import socket,sys,time
try:
    s=socket.socket(socket.AF_UNIX); s.connect("/home/claude/vm/mon-fresh.sock")
    s.recv(65536); s.sendall(b'{"execute":"qmp_capabilities"}\n'); time.sleep(0.2); s.recv(65536)
    s.sendall(('{"execute":"screendump","arguments":{"filename":"/tmp/claude-0/mshots/%s.ppm"}}\n'%sys.argv[1]).encode()); time.sleep(0.8); s.recv(65536)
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
  -boot c -display none -vga cirrus -usb -device usb-tablet \
  -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
  -serial file:/home/claude/vm/serial-fresh.log \
  -serial file:/home/claude/vm/serial2-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
log "qemu pid $! booting"
sleep 85
python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
log "logged in; waiting for GUI-LAUNCHED"
for i in $(seq 1 40); do tr -d '\r' < serial-fresh.log 2>/dev/null | grep -q 'GUI-LAUNCHED' && { log "GUI-LAUNCHED (i=$i)"; break; }; sleep 5; done
sleep 18                      # let the dialog paint
# Dismiss the "Getting Started with Windows 2000" welcome dialog (click its Exit)
python3 - <<'PY' 2>/dev/null
import socket,time,json
def qmp(cmds):
    s=socket.socket(socket.AF_UNIX); s.connect("/home/claude/vm/mon-fresh.sock")
    s.recv(65536); s.sendall(b'{"execute":"qmp_capabilities"}\n'); time.sleep(0.2); s.recv(65536)
    for c in cmds:
        s.sendall((json.dumps(c)+"\n").encode()); time.sleep(0.25)
        try: s.recv(65536)
        except: pass
    s.close()
X=int(528/640*32767); Y=int(378/480*32767)
qmp([{"execute":"input-send-event","arguments":{"events":[
        {"type":"abs","data":{"axis":"x","value":X}},{"type":"abs","data":{"axis":"y","value":Y}}]}},
     {"execute":"input-send-event","arguments":{"events":[{"type":"btn","data":{"button":"left","down":True}}]}},
     {"execute":"input-send-event","arguments":{"events":[{"type":"btn","data":{"button":"left","down":False}}]}}])
PY
sleep 3
shot gui1; sleep 10; shot gui2
log "=== COM1 (config + markers) ==="
tr -d '\000\r' < serial-fresh.log 2>/dev/null | grep -aE 'GUI|saved|registered|loader-relax|baseline|cleared' | head -20
python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1
for i in $(seq 1 20); do pgrep -f 'w2kmypal.img' >/dev/null || break; sleep 2; done
pkill -9 -f 'w2kmypal.img' 2>/dev/null
log "guitest done"
