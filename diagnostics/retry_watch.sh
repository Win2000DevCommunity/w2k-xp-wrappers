#!/bin/bash
# report retry runner key events as they appear in retry.log
seen=""
for i in $(seq 1 420); do
  sleep 25
  new=$(grep -E 'progressing|INSTALL FINISHED|flake, retrying|exhausted|DISK LOW|installing i=' /tmp/claude-0/retry.log 2>/dev/null | tail -4)
  if [ "$new" != "$seen" ]; then echo "--- $(date +%H:%M:%S) ---"; echo "$new"; seen="$new"; fi
  grep -qE 'INSTALL FINISHED|exhausted|DISK LOW' /tmp/claude-0/retry.log 2>/dev/null && { echo "=== retry runner ended ==="; break; }
  pgrep -f office_install_retry >/dev/null || { echo "=== retry runner process gone ==="; break; }
done
