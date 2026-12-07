#!/bin/bash
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
FR=/home/claude/umdf19-w2k-port/test-tools/fatread.py
echo "== ACPI powerdown =="
python3 qmp_cmd.py system_powerdown 2>/dev/null || python3 qmp_shutdown.py 2>/dev/null
for i in $(seq 1 60); do
  pgrep -f qemu-system-i386 >/dev/null || { echo "qemu exited after ${i}x2s"; break; }
  sleep 2
done
if pgrep -f qemu-system-i386 >/dev/null; then echo "== forcing =="; pkill -9 -f qemu-system-i386; sleep 3; fi
echo "== reading logs =="
rm -rf /tmp/claude-0/mofout; mkdir -p /tmp/claude-0/mofout
cd /tmp/claude-0/mofout
python3 $FR MOF4LOG.TXT  >/dev/null 2>&1 && echo "got MOF4LOG.TXT"  || echo "NO MOF4LOG.TXT"
python3 $FR MSIDIAG.BAT  >/dev/null 2>&1 && echo "got MSIDIAG.BAT"  || echo "NO MSIDIAG.BAT"
echo "---- MSIDIAG.BAT ----"; cat MSIDIAG.BAT 2>/dev/null | tr -d '\000' | sed 's/\r//g'
echo "---- MOF4LOG.TXT ----"; cat MOF4LOG.TXT 2>/dev/null | tr -d '\000' | sed 's/\r//g'
echo "---- END ----"
