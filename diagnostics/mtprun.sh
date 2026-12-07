#!/bin/bash
# Full MTP real-host test cycle: reboot -> logon -> run ALLTEST -> device_add -> capture serial
cd /home/claude/vm
pkill -f qemu-system 2>/dev/null; sleep 2
rm -f mon.sock serial.log qemu-rd.log
bash launch-rd.sh >/dev/null 2>&1
echo "booted qemu; waiting for logon prompt"
sleep 90
python3 qmp.py key ret            # logon: blank Administrator password
echo "logon Enter sent; waiting for desktop"
sleep 42
python3 qmp.py click 529 377      # close Getting Started (Exit)
sleep 2
python3 qmp.py shot d1; python3 -c "from PIL import Image;Image.open('/home/claude/vm/d1.ppm').save('/tmp/claude-0/d1.png')" 2>/dev/null
# Start>Run
python3 startrun.py 'C:\ALLTEST.BAT' >/dev/null 2>&1
sleep 1
# clear the Open field robustly with backspaces, then retype
python3 qmp.py click 190 361; sleep 0.3; python3 qmp.py key end; sleep 0.2
python3 - <<'PY'
import subprocess,time
for _ in range(45):
    subprocess.run(['python3','qmp.py','key','backspace'],cwd='/home/claude/vm',capture_output=True); time.sleep(0.02)
PY
python3 qmp.py type 'C:\ALLTEST.BAT'; sleep 0.5
python3 qmp.py shot d2; python3 -c "from PIL import Image;Image.open('/home/claude/vm/d2.ppm').save('/tmp/claude-0/d2.png')" 2>/dev/null
python3 qmp.py key ret             # launch ALLTEST
echo "ALLTEST launched; device_add in 9s"
sleep 9
python3 mtp_dev.py add
echo "device added; waiting 120s for opendev + dump"
sleep 120
python3 qmp.py shot d3; python3 -c "from PIL import Image;Image.open('/home/claude/vm/d3.ppm').save('/tmp/claude-0/d3.png')" 2>/dev/null
echo "=== SERIAL ($(stat -c%s serial.log) bytes) ==="
