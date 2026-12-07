#!/bin/bash
# run_slpop.sh -- STANDALONE reproduction of the Office SPP "install proof of purchase"
# call, WITHOUT the Office MSI install. Brings osppsvc up as NetworkService via the proven
# shim sequence (SVCDEL -> ExSvcAcctd -> mkosppsvc -> net start), then runs slpop. Fast and
# non-destructive. If OSPPOBJS loads (ExRpcrt4 emits EXRPC-PAUSE-READY) the call reached the
# server handler; the slpop HRESULTs show whether it hits the empty-match (0xC004F050).
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
STARTUP=/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT
SERIAL=/home/claude/vm/serial.log
ensure_off(){ python3 qmp_cmd.py system_powerdown 2>/dev/null; for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done; pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3; }
crd(){ python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }
echo "=== [A] stop qemu, clear guard, deploy SLPOPRUN ==="
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3
python3 fatdel.py --commit SLPR.DON >/dev/null 2>&1 && echo "  deleted old SLPR.DON" || echo "  (no guard)"
python3 fatput.py /tmp/claude-0/SLPOPRUN.crlf.bat "$STARTUP" >/dev/null && echo "  deployed SLPOPRUN batch"
rm -f "$SERIAL"
echo "=== [B] boot with Office source as E: (full speed) ==="
# launch-office-data.sh attaches office_data.img as the 2nd HD, which W2K has mapped to E:
# (the same disk/letter the full installer reads setup.exe from). slpop installs the
# pkeyconfig from E:\OFF\ProPlus.WW\ before the pkey calls; slpop only reads from E:.
bash launch-office-data.sh >/dev/null 2>&1
sleep 8
prevr=0
for i in $(seq 1 20); do rd=$(crd); rd=${rd:-0}; echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "  login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20; done
echo "=== [C] wait for SLPOPRUN-DONE (<=15min) ==="
for i in $(seq 1 90); do
  grep -qa "SLPOPRUN-DONE" "$SERIAL" 2>/dev/null && { echo "  done at i=$i"; break; }
  pgrep -f qemu-system-i386 >/dev/null || { echo "  qemu gone at i=$i"; break; }
  if [ $((i%6)) -eq 0 ]; then echo "[$(date +%H:%M:%S)] waiting i=$i tail: $(tail -c 110 "$SERIAL" 2>/dev/null|tr '\r\n' '  ')"; fi
  sleep 10
done
sleep 5
ensure_off
echo "SLPOP-RUN-COMPLETE"
echo "===== serial.log ====="
tr -d '\r' < "$SERIAL" 2>/dev/null | tail -70
