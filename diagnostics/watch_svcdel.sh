#!/bin/bash
cd /home/claude/vm
for i in $(seq 1 24); do
  sleep 15
  hit=$(tr -d '\000' < serial.log 2>/dev/null | sed 's/\r/\n/g' | grep -iE "svcdel|osppsvc: Delete|ose: Delete|SVCDEL DONE")
  if [ -n "$hit" ]; then
     echo "=== svcdel output captured at $(date +%H:%M:%S) ==="
     echo "$hit"
     break
  fi
done
echo "WATCH-DONE"
