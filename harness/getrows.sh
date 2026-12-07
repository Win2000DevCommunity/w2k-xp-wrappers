#!/bin/bash
cd /home/claude/vm
python3 com2.py dump 2>&1 | tail -1
echo "=== dump_rows ==="
grep -a "rows:\|child hwnd\|row=\| type=\|name@4a0\|VANQ\|StartMain\|watcher" wzxlog.txt 2>/dev/null | tail -40
