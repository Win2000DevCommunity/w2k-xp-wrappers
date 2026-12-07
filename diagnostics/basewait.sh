#!/bin/bash
cd /home/claude/vm
for i in $(seq 1 30); do [ -S mon.sock ] && break; sleep 1; done
sleep 150; python3 shot.py base150 2>&1 | tail -1
python3 key.py backspace backspace backspace backspace 2>&1|tail -1; sleep 1; python3 key.py ret 2>&1|tail -1
sleep 60; python3 shot.py base210 2>&1 | tail -1
echo "DONE cpu=$(ps -o pcpu= -p $(pgrep -f qemu-system-i386|head -1) 2>/dev/null)"
