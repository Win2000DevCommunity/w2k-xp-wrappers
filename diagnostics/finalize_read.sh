#!/bin/bash
# Clean-shutdown QEMU and read the dump + logs off the image.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
echo "== requesting ACPI powerdown =="
python3 qmp_cmd.py system_powerdown 2>/dev/null
# wait up to 120s for qemu to exit
for i in $(seq 1 60); do
  pgrep -f qemu-system-i386 >/dev/null || { echo "qemu exited after ${i}x2s"; break; }
  sleep 2
done
if pgrep -f qemu-system-i386 >/dev/null; then
  echo "== powerdown timed out; forcing =="
  pkill -9 -f qemu-system-i386; sleep 2
fi
echo "== reading dump + logs =="
rm -rf /tmp/claude-0/rpcout; mkdir -p /tmp/claude-0/rpcout
python3 fatread.py /tmp/claude-0/rpcout RPCDBG.BIN   >/dev/null 2>&1 && echo "got RPCDBG.BIN"   || echo "NO RPCDBG.BIN"
python3 fatread.py /tmp/claude-0/rpcout RPCLOG2.TXT  >/dev/null 2>&1 && echo "got RPCLOG2.TXT"  || echo "NO RPCLOG2.TXT"
python3 fatread.py /tmp/claude-0/rpcout RPCRUN2.DON  >/dev/null 2>&1 && echo "got RPCRUN2.DON (batch completed)" || echo "no RPCRUN2.DON (batch not finished)"
ls -la /tmp/claude-0/rpcout/
echo "== RPCLOG2.TXT =="
cat /tmp/claude-0/rpcout/RPCLOG2.TXT 2>/dev/null | tr -d '\000' | sed 's/\r/\n/g'
echo "== RPCDBG.BIN size =="
ls -la /tmp/claude-0/rpcout/RPCDBG.BIN 2>/dev/null
