#!/bin/bash
# run_full.sh -- patient monitor for the slow Office install already running in
# the booted w2kfresh VM. Logs drive I/O (CD read = osetup/source streaming;
# cache wr = Local Installation Source copy; C: wr = install) + host free space
# every 3 min for up to ~2h, and stops when the batch signals completion.
LOG=/tmp/claude-0/install_progress.log
: > "$LOG"
echo "monitor start $(date +%H:%M:%S)" | tee -a "$LOG"
for i in $(seq 1 40); do
  sleep 180
  ts=$(date +%H:%M:%S)
  st=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null | tr '\n' ' ')
  free=$(df -m /home/claude 2>/dev/null | awk 'NR==2{print $4"MB free"}')
  tail=$(cat /home/claude/vm/serial-fresh.log 2>/dev/null | tr -d '\r' | tr '\n' ' ' | tail -c 120)
  echo "[$ts] i=$i $st | host $free | serial: ...$tail" | tee -a "$LOG"
  if cat /home/claude/vm/serial-fresh.log 2>/dev/null | tr -d '\r' | grep -q 'FULL-INSTALL-DONE\|install-exit='; then
    echo "=== INSTALL FINISHED at $ts ===" | tee -a "$LOG"
    cat /home/claude/vm/serial-fresh.log 2>/dev/null | tr -d '\r' | grep -E 'install-exit|FULL-INSTALL|cd-source' | tee -a "$LOG"
    break
  fi
  # abort if host disk critically low
  fm=$(df -m /home/claude 2>/dev/null | awk 'NR==2{print $4}')
  if [ -n "$fm" ] && [ "$fm" -lt 250 ]; then
    echo "=== HOST DISK LOW ($fm MB) at $ts -- stopping to avoid corruption ===" | tee -a "$LOG"
    break
  fi
done
echo "monitor end $(date +%H:%M:%S)" | tee -a "$LOG"
echo "---- final serial ----" | tee -a "$LOG"
cat /home/claude/vm/serial-fresh.log 2>/dev/null | tr -d '\r' | tail -25 | tee -a "$LOG"
