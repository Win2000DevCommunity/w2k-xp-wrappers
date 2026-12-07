cd /home/claude/vm
for i in $(seq 1 19); do sleep 5; done   # ~95s for logon screen
python3 /tmp/claude-0/qmpkey.py ret >/dev/null 2>&1
for i in $(seq 1 60); do sleep 5; grep -qE "BATCH END|SETUP_EXIT" serial.log 2>/dev/null && break; done
echo "POLL_DONE elapsed ~$((95 + i*5))s"
