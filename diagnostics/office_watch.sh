#!/bin/bash
cd /home/claude/vm
base=$(du -m w2kfresh.img|cut -f1); cbase=$(du -m cache.img|cut -f1)
echo "start: w2kfresh=${base}MB cache=${cbase}MB free=$(df -m /home/claude|awk 'NR==2{print $4}')MB"
for i in $(seq 1 180); do
  sleep 40
  s=$(tr -d '\000\r' < serial-fresh.log 2>/dev/null)
  cur=$(du -m w2kfresh.img|cut -f1); cc=$(du -m cache.img|cut -f1); free=$(df -m /home/claude|awk 'NR==2{print $4}')
  if echo "$s" | grep -qE 'FULL-INSTALL-DONE|install-exit='; then
    echo "[$((i*40))s] *** DONE *** w2kfresh=${cur}MB cache=${cc}MB"; echo "$s" | grep -E 'install-exit=|FULL-INSTALL-DONE|BATCH-COMPLETE'; break
  fi
  pgrep -f w2kfresh.img >/dev/null || { echo "[$((i*40))s] qemu gone"; break; }
  [ "$free" -lt 300 ] && { echo "[$((i*40))s] DISK LOW ${free}MB"; break; }
  if [ $((i%6)) -eq 0 ]; then echo "[$((i*40))s] w2kfresh=${cur}MB(+$((cur-base])) cache=${cc}MB(+$((cc-cbase))) free=${free}MB last:$(echo "$s"|grep -vE '^$'|tail -1)"; fi
done
