#!/bin/bash
cd /home/claude/vm
pkill -f qemu-system-i386 2>/dev/null; sleep 3
bash launch-office.sh
for i in $(seq 1 30); do [ -S mon.sock ] && break; sleep 1; done
echo "booting (no ISO); waiting 85s for logon prompt..."
sleep 85
python3 key.py backspace backspace backspace backspace 2>&1 | tail -1
sleep 1; python3 key.py ret 2>&1 | tail -1
echo "logon sent; waiting 35s for desktop..."
sleep 35
python3 shot.py bootcheck 2>&1 | tail -1
echo "BOOTCHECK_DONE qemu=$(pgrep -f qemu-system-i386 | head -1)"
