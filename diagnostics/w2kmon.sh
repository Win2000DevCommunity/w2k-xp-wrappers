#!/bin/bash
cd /home/claude/vm
for i in $(seq 1 20); do
  sleep 150
  python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
  python3 - "$i" <<PY 2>/dev/null
import socket,time,sys
s=socket.socket(socket.AF_UNIX); s.connect("/home/claude/vm/mon-fresh.sock")
s.recv(65536); s.sendall(b'{"execute":"qmp_capabilities"}\n'); time.sleep(0.3); s.recv(65536)
s.sendall(('{"execute":"screendump","arguments":{"filename":"/tmp/claude-0/w2kshots/mon%s.ppm"}}'%sys.argv[1]).encode()+b"\n"); time.sleep(1.2); s.recv(65536)
PY
  python3 -c "from PIL import Image; Image.open('/tmp/claude-0/w2kshots/mon$i.ppm').save('/tmp/claude-0/w2kshots/mon$i.png')" 2>/dev/null
  echo "[$(date +%H:%M:%S)] shot mon$i ; img=$(du -h w2kinstall/w2kclean.img 2>/dev/null|cut -f1)" >> /tmp/claude-0/w2kmon.log
  pgrep -f 'w2kclean.img' >/dev/null || { echo "qemu stopped at mon$i" >> /tmp/claude-0/w2kmon.log; break; }
done
