#!/bin/bash
# sendline.sh "COMMAND"  -> types the command into the VM and presses Enter.
python3 drive.py type "$1" >/dev/null 2>&1
sleep 0.4
python3 drive.py key ret >/dev/null 2>&1
sleep 0.8
