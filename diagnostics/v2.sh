#!/bin/bash
for i in $(seq 1 75); do
  sleep 16
  line=$(grep -E 'REAL GROWTH|flake, retrying|FINISHED|exhausted|DISK LOW' /tmp/claude-0/retry.log 2>/dev/null | tail -1)
  [ -n "$line" ] && { echo "EVENT: $line"; echo "---"; cat /tmp/claude-0/retry.log; exit 0; }
  pgrep -f office_install_retry >/dev/null || { echo "runner gone"; cat /tmp/claude-0/retry.log; exit 0; }
done
echo "timeout; retry.log:"; cat /tmp/claude-0/retry.log
