#!/bin/bash
# Robust MTP test: boot, log in (retry Enter until the Startup BAT runs), wait for dump.
cd /home/claude/vm
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 2
: > serial-mtp.log; : > serial2-mtp.log; : > qtrace.log; : > qemu-mtp.log
bash launch-mtp-trace.sh
# Retry login Enter until COM1 shows the Startup BAT started (serial-mtp.log grows),
# bounded. The login dialog can appear anywhere ~45-90s depending on TCG load.
echo "booting; retrying login Enter until the Startup BAT runs..."
end=$((SECONDS+160))
until [ "$(stat -c%s serial-mtp.log 2>/dev/null)" -gt 0 ] || [ $SECONDS -ge $end ]; do
  sleep 8
  python3 /tmp/claude-0/qmp.py key ret >/dev/null 2>&1
done
echo "Startup BAT running (serial=$(stat -c%s serial-mtp.log)); waiting for opendev2 + WUDFDBG dump"
end=$((SECONDS+230))
until grep -q "WUDFDBG.LOG END" serial2-mtp.log 2>/dev/null || [ $SECONDS -ge $end ]; do sleep 5; done
echo "=== qtrace=$(stat -c%s qtrace.log)  serial2=$(stat -c%s serial2-mtp.log) ==="
echo "=== DONE ==="
