#!/bin/bash
# Full comptest cycle: boot w2ktest.img, log on (blank Administrator password),
# let the Startup batch run comptest.exe, capture the COM1 serial output.
cd /home/claude/vm
pkill -f qemu-system-i386 2>/dev/null; sleep 2
bash launch-ct.sh
for i in $(seq 1 30); do [ -S mon.sock ] && break; sleep 1; done
echo "=== booting; will send logon at 80s ==="
sent=0
for t in $(seq 1 60); do
  sleep 5; el=$((t*5)); sz=$(stat -c%s serial.log 2>/dev/null || echo 0)
  if [ "$el" -ge 80 ] && [ "$sent" -eq 0 ]; then
    python3 key.py backspace backspace backspace backspace >/dev/null 2>&1
    sleep 0.5; python3 key.py ret >/dev/null 2>&1
    sent=1; echo "[${el}s] sz=$sz  <-- logon sent"
  else echo "[${el}s] sz=$sz"; fi
  if grep -q "CT:done" serial.log 2>/dev/null; then echo "CT:done at ${el}s"; sleep 2; break; fi
done
echo "=================== serial.log ==================="
tr -d '\r' < serial.log | sed 's/\x00//g' | grep -aE "CT:|ExKernel"
echo "=================== end ==================="
