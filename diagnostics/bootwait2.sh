#!/bin/bash
cd /home/claude/vm
echo "waiting more for boot..."
sleep 95
python3 shot.py boot2 2>&1 | tail -1
# send logon (blank Administrator) in case the logon dialog is up
python3 key.py backspace backspace backspace backspace 2>&1 | tail -1
sleep 1; python3 key.py ret 2>&1 | tail -1
sleep 40
python3 shot.py desktop 2>&1 | tail -1
echo "DONE qemu=$(pgrep -f qemu-system-i386|head -1)"
