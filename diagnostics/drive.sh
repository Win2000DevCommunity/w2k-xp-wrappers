#!/bin/bash
cd /home/claude/vm
python3 startrun.py 'C:\ALLTEST.BAT'
sleep 2
python3 qmp.py shot s2
python3 -c "from PIL import Image;Image.open('/home/claude/vm/s2.ppm').save('/tmp/claude-0/s2.png')"
python3 qmp.py key ret
echo "ALLTEST launched; device_add in 9s"
sleep 9
python3 mtp_dev.py add
echo "device added; waiting 75s for opendev + log dump"
sleep 75
python3 qmp.py shot s3
python3 -c "from PIL import Image;Image.open('/home/claude/vm/s3.ppm').save('/tmp/claude-0/s3.png')"
echo "=== SERIAL.LOG ==="
cat /home/claude/vm/serial.log
echo "=== END SERIAL ==="
