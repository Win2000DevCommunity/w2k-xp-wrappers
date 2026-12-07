#!/bin/bash
cd /home/claude/vm
# wait up to ~22 min for growth>25MB, DONE, or qemu-gone; report once
base=$(du -m w2kfresh.img|cut -f1)
for i in $(seq 1 66); do
  sleep 20
  s=$(tr -d '\000\r' < serial-fresh.log 2>/dev/null)
  cur=$(du -m w2kfresh.img|cut -f1); cc=$(du -m cache.img|cut -f1)
  if echo "$s" | grep -qE 'FULL-INSTALL-DONE|install-exit='; then echo "DONE at $((i*20))s: $(echo "$s"|grep -E 'install-exit=|DONE')"; exit 0; fi
  pgrep -f w2kfresh.img >/dev/null || { echo "qemu gone at $((i*20))s"; exit 0; }
  if [ "$cur" -gt "$((base+25))" ] || [ "$cc" -gt 30 ]; then echo "GROWING at $((i*20))s: w2kfresh=${cur}MB(+$((cur-base))) cache=${cc}MB — install progressing"; exit 0; fi
done
echo "NO-GROWTH after 22min: w2kfresh=$(du -m w2kfresh.img|cut -f1)MB cache=$(du -m cache.img|cut -f1)MB (possible ose.exe flake -> retry)"
