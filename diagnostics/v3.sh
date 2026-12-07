#!/bin/bash
last=""
for i in $(seq 1 240); do
  sleep 20
  cur=$(grep -E 'REAL GROWTH|flake, retrying|FINISHED|exhausted|DISK LOW|installing i=' /tmp/claude-0/retry.log 2>/dev/null | tail -1)
  if [ "$cur" != "$last" ] && [ -n "$cur" ]; then echo "[$(date +%H:%M:%S)] $cur"; last="$cur"; fi
  grep -qE 'FINISHED|exhausted|DISK LOW' /tmp/claude-0/retry.log 2>/dev/null && { echo "=== ended ==="; break; }
  pgrep -f office_install_retry >/dev/null || { echo "=== runner gone ==="; break; }
done
