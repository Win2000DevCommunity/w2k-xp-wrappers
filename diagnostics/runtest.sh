#!/bin/bash
# Boot W2K with MTP trace, drive login, wait for MTPGO.BAT (install+mgr+opendev2), poll traces.
cd /home/claude/vm
pkill -f qemu-system-i386 2>/dev/null; sleep 2
: > serial-mtp.log; : > qtrace.log; : > qemu-mtp.log
bash launch-mtp-trace.sh
echo "booting... (login enter at 55s)"
sleep 55
# send login Enter (blank admin password) a couple of times
python3 /tmp/claude-0/qmp.py key ret >/dev/null 2>&1
sleep 3
python3 /tmp/claude-0/qmp.py key ret >/dev/null 2>&1
echo "login sent; waiting for install+manager+opendev2"
for t in 20 20 20 20 20 20 20 20 20; do
  sleep $t
  qs=$(stat -c%s qtrace.log 2>/dev/null || echo 0)
  ss=$(stat -c%s serial-mtp.log 2>/dev/null || echo 0)
  now=$(date +%T)
  echo "[$now] qtrace=$qs serial=$ss"
  # if opendev2 finished (serial shows A2 END) break early
  if grep -q "A2 END" serial-mtp.log 2>/dev/null; then echo "opendev2 finished"; break; fi
done
echo "=== DONE ==="
