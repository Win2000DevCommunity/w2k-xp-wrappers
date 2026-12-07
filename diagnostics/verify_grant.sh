#!/bin/bash
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
echo "waiting ~155s for profile load + SYS/NET/LOC probe..."
sleep 155
python3 shot.py grantdesk >/dev/null 2>&1
echo "powering down..."
python3 - <<'PY'
import socket,json
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock')
f=s.makefile('rwb',buffering=0); f.readline()
f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
f.write(b'{"execute":"system_powerdown"}\n'); print(f.readline().decode().strip())
PY
for i in $(seq 1 40); do pgrep -f qemu-system-i386 >/dev/null || break; sleep 3; done
pgrep -f qemu-system-i386 >/dev/null && { echo "forcing stop"; pkill -9 -f qemu-system-i386; sleep 2; }
echo "=== SVCPROBE.TXT ==="
rm -rf /tmp/claude-0/gres; python3 fatread.py /tmp/claude-0/gres SVCPROBE.TXT >/dev/null 2>&1; cat /tmp/claude-0/gres/SVCPROBE.TXT 2>/dev/null
echo "=== PROBENTD.TXT (NetworkService) ==="; python3 fatread.py /tmp/claude-0/gres PROBENTD.TXT >/dev/null 2>&1; cat /tmp/claude-0/gres/PROBENTD.TXT 2>/dev/null
echo "=== PROBELCD.TXT (LocalService) ==="; python3 fatread.py /tmp/claude-0/gres PROBELCD.TXT >/dev/null 2>&1; cat /tmp/claude-0/gres/PROBELCD.TXT 2>/dev/null
echo "=== DONE ==="
