#!/bin/bash
# Proven Office install with du-based flake detection (reliable, host-side) and
# -smp 2 (deterministic ose.exe start -- avoids the SMP race behind the ~30-50%
# flake). Flake = no w2kfresh/cache growth 9min after INSTALL-START -> power-cycle
# and retry (up to MAXTRY). On growth, wait for FULL-INSTALL-DONE (~120min cap).
cd /home/claude/vm
QEMU=/home/claude/src-build/qemu/build/qemu-system-i386
ISO=/home/claude/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso
LOG=/tmp/claude-0/retry.log; : > "$LOG"
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
cleardirty(){ python3 - <<'PY'
import struct
for img,off in [("/home/claude/vm/w2kfresh.img",32256),("/home/claude/vm/cache.img",1048576)]:
    try:
        f=open(img,"r+b"); f.seek(off+0x41); f.write(b'\x00')
        f.seek(off); bpb=f.read(512); rsvd=struct.unpack_from("<H",bpb,14)[0]; bps=struct.unpack_from("<H",bpb,11)[0]
        f.seek(off+rsvd*bps+4); v=struct.unpack_from("<I",f.read(4),0)[0]; f.seek(off+rsvd*bps+4); f.write(struct.pack("<I",v|0x0C000000)); f.close()
    except Exception as e: print("clr",img,e)
PY
}
MAXTRY=8
for try in $(seq 1 $MAXTRY); do
  pkill -9 -f 'w2kfresh.img' 2>/dev/null; sleep 2; cleardirty
  rm -f mon-fresh.sock serial-fresh.log qemu-fresh.log
  $QEMU -machine pc -accel tcg,thread=multi,tb-size=512 -m 1024 -cpu pentium3 -smp 2 \
    -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
    -drive file=/home/claude/vm/w2kfresh.img,if=ide,index=0,format=raw \
    -drive file=/home/claude/vm/cache.img,if=ide,index=1,format=raw \
    -drive file=$ISO,if=ide,index=2,media=cdrom \
    -boot c -display none -vga cirrus -usb -device usb-tablet \
    -qmp unix:/home/claude/vm/mon-fresh.sock,server,nowait \
    -serial file:/home/claude/vm/serial-fresh.log > /home/claude/vm/qemu-fresh.log 2>&1 &
  QPID=$!; log "try $try/$MAXTRY: qemu pid $QPID (smp=2)"
  sleep 80
  prev=-1; for i in $(seq 1 14); do
    rd=$(python3 /tmp/claude-0/qf.py stats 2>/dev/null|awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print $j}}')
    [ -n "$rd" ]&&[ "$rd" = "$prev" ]&&[ "$i" -ge 2 ]&&break; prev="$rd"; sleep 12; done
  python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1; sleep 3; python3 /tmp/claude-0/qf.py key ret >/dev/null 2>&1
  log "try $try: logged in; waiting for INSTALL-START"
  for i in $(seq 1 25); do tr -d '\r' < serial-fresh.log 2>/dev/null|grep -q 'INSTALL-START' && break; sleep 6; done
  bwf=$(du -m w2kfresh.img|cut -f1); bc=$(du -m cache.img|cut -f1); log "try $try: baseline w2kfresh=${bwf}MB cache=${bc}MB; watching ~10min for real growth"
  progressed=0
  for i in $(seq 1 39); do
    sleep 20
    tr -d '\r' < serial-fresh.log 2>/dev/null|grep -qE 'FULL-INSTALL-DONE|install-exit=' && { progressed=1; break; }
    nwf=$(du -m w2kfresh.img|cut -f1); nc=$(du -m cache.img|cut -f1)
    if [ "$nwf" -gt "$((bwf+15))" ] || [ "$nc" -gt "$((bc+10))" ]; then
      log "try $try: REAL GROWTH w2kfresh=${nwf}MB(+$((nwf-bwf))) cache=${nc}MB(+$((nc-bc))) -> installing"; progressed=1; break; fi
  done
  if [ "$progressed" = "0" ]; then log "try $try: no growth in ~13min -> ose.exe flake, retrying"; continue; fi
  log "try $try: progressing; waiting for FULL-INSTALL-DONE (up to ~120min)"
  for i in $(seq 1 360); do
    sleep 20
    s=$(tr -d '\000\r' < serial-fresh.log 2>/dev/null)
    echo "$s"|grep -qE 'FULL-INSTALL-DONE|install-exit=' && { log "try $try: *** FINISHED *** $(echo "$s"|grep -E 'install-exit=|FULL-INSTALL-DONE')"; python3 /tmp/claude-0/qf.py powerdown >/dev/null 2>&1; exit 0; }
    pgrep -f w2kfresh.img >/dev/null || { log "try $try: qemu gone"; break; }
    free=$(df -m /home/claude|awk 'NR==2{print $4}'); [ "$free" -lt 260 ] && { log "DISK LOW ${free}MB"; exit 2; }
    [ $((i%9)) -eq 0 ] && log "  installing i=$i w2kfresh=$(du -m w2kfresh.img|cut -f1)MB cache=$(du -m cache.img|cut -f1)MB free=${free}MB"
  done
done
log "exhausted $MAXTRY tries"
