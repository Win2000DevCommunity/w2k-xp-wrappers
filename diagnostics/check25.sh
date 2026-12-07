#!/bin/bash
# Extract and summarize install-22 diagnostic logs from the image.
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img PART_OFF=32256
OUT=/tmp/claude-0/logs25; rm -rf "$OUT"; mkdir -p "$OUT"
echo "######## RPCLOG25.TXT (batch orchestration + setup exit code) ########"
python3 fatread.py "$OUT" RPCLOG25.TXT >/dev/null 2>&1 && { cat "$OUT/RPCLOG25.TXT"; } || echo "  (RPCLOG25.TXT not found)"
echo; echo "######## ORPCLOG.TXT (ExRpcrt4 osppsvc trace: Ex2 redirect, per-call) ########"
python3 fatread.py "$OUT" ORPCLOG.TXT >/dev/null 2>&1 && {
   echo "  lines: $(wc -l < "$OUT/ORPCLOG.TXT")"
   echo "  --- Ex2 redirect hits ---"; grep -i "CryptImportPublicKeyInfoEx2" "$OUT/ORPCLOG.TXT" | head
   echo "  --- loaded / port / tail ---"; grep -iE "loaded|NtCreatePort|Port status" "$OUT/ORPCLOG.TXT" | head
   echo "  --- last 25 lines ---"; tail -25 "$OUT/ORPCLOG.TXT"
} || echo "  (ORPCLOG.TXT not found)"
echo; echo "######## EXBLOG.TXT (ExBcrypt verify trace, if trace build deployed) ########"
python3 fatread.py "$OUT" WINNT EXBLOG.TXT >/dev/null 2>&1 && cat "$OUT/EXBLOG.TXT" || echo "  (EXBLOG.TXT not present -- non-trace Bcrypt build)"
echo; echo "######## OSetup verbose log: SPP / PIDKEY / error 25004 / SL_E ########"
# OSetup(NNNN).txt in C:\ root
names=$(python3 fatls.py 2>/dev/null | awk '{print $1}' | grep -iE "OSETUP")
for n in $names; do
  python3 fatread.py "$OUT" "$n" >/dev/null 2>&1
done
if ls "$OUT"/OSETUP* >/dev/null 2>&1; then
  for f in "$OUT"/OSETUP*; do
    echo "=== $(basename "$f") ($(wc -l < "$f") lines) ==="
    grep -inE "PIDKEY|proof of purchase|ProofOfPurchase|25004|SL_E_|0xC004F050|InvalidProductKey|SLInstall|OSPP|Software Protection|product key|error 24|catalyst|OSE" "$f" | tail -40
  done
else echo "  (no OSetup logs found)"; fi
echo; echo "######## success markers ########"
grep -iE "setup exit" "$OUT/RPCLOG25.TXT" 2>/dev/null
python3 fatls.py WINNT SYSTEM32 2>/dev/null | awk '{print $1}' | grep -iE "OSPPSVC|BCRYPT" >/dev/null && echo "  (osppsvc/bcrypt present)"
