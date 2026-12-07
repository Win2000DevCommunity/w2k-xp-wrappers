#!/bin/bash
# Run ONLY after fileport is confirmed running (taskbar button present).
cd /home/claude/vm
python3 com2.py kill 2>&1 | tail -1; sleep 1.5
python3 com2.py vanq /home/claude/project/port/vanq.exe 2>&1 | tail -1; sleep 1
python3 com2.py wzx /home/claude/project/port/wzx.dll 2>&1 | tail -1; sleep 1
python3 com2.py go 2>&1 | tail -1
echo "GO sent"
