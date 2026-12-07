cd /home/claude/vm
for i in $(seq 1 19); do sleep 5; done
python3 /tmp/claude-0/qmpkey.py ret >/dev/null 2>&1
for i in $(seq 1 24); do sleep 5; grep -qE "=== DONE ===" serial.log 2>/dev/null && break; done
echo DONE
