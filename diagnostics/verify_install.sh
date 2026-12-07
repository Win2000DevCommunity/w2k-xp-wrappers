#!/bin/bash
# After the install plateaus: clean shutdown + verify Office/osppsvc installed.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
echo "== powerdown =="
python3 qmp_cmd.py system_powerdown 2>/dev/null
for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || { echo "qemu exited"; break; }; sleep 2; done
pgrep -f qemu-system-i386 >/dev/null && { echo "forcing"; pkill -9 -f qemu-system-i386; sleep 2; }
echo "== RPCLOG4.TXT (setup exit code) =="
rm -rf /tmp/claude-0/run4; mkdir -p /tmp/claude-0/run4
python3 fatread.py /tmp/claude-0/run4 RPCLOG4.TXT >/dev/null 2>&1 && cat /tmp/claude-0/run4/RPCLOG4.TXT | tr -d '\000' | sed 's/\r/\n/g'
echo "== RPCRUN4.DON? =="
python3 fatread.py /tmp/claude-0/run4 RPCRUN4.DON >/dev/null 2>&1 && echo "batch finished" || echo "batch NOT finished"
echo "== osppsvc.exe installed on C:? =="
python3 fatls.py PROGRA~1 COMMON~1 MICROS~1 OFFICE~1 2>/dev/null | head -20
echo "== E: MSOffice (installed Office)? =="
W2KIMG=/home/claude/vm/office_data.img PART_OFF=1048576 python3 fatls.py MSOffice 2>/dev/null | head -15
