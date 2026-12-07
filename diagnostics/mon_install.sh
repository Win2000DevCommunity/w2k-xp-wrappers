#!/bin/bash
cd /home/claude/vm
for i in $(seq 1 30); do
  TS=$(date +%H:%M:%S)
  STATS=$(python3 /tmp/claude-0/blockstats.py 2>/dev/null | tr '\n' ' ')
  echo "[$TS] iter=$i $STATS"
  python3 shot.py monstep >/dev/null 2>&1
  sleep 30
done
