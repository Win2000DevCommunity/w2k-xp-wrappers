#!/bin/bash
# wait for the first meaningful verdict/event from the retry runner, report once
for i in $(seq 1 60); do
  sleep 20
  line=$(grep -E 'REAL GROWTH|ose.exe flake|FINISHED|exhausted|DISK LOW|installing i=9' /tmp/claude-0/retry.log 2>/dev/null | tail -1)
  [ -n "$line" ] && { echo "VERDICT: $line"; echo "--- full retry.log ---"; cat /tmp/claude-0/retry.log; exit 0; }
  pgrep -f office_install_retry >/dev/null || { echo "retry runner gone"; cat /tmp/claude-0/retry.log; exit 0; }
done
echo "no verdict after 20min; retry.log:"; cat /tmp/claude-0/retry.log
