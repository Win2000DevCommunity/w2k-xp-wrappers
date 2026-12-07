#!/bin/bash
#============================================================================
# extract_logs19.sh -- pull the diagnostics out of w2koffice.img after an
# INSTALL13 run: the batch log (setup exit code), the MSI verbose log(s)
# (the SPP custom-action chain / "Token Store" result), and ORPCLOG.TXT
# (osppsvc's RPC-server setup trace + interface-callback verdict).
#============================================================================
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
pkill -9 -f qemu-system-i386 2>/dev/null; sleep 2
OUT=/tmp/claude-0/logs19; rm -rf "$OUT"; mkdir -p "$OUT"

echo "========== RPCLOG19.TXT (batch steps + setup exit) =========="
python3 fatread.py "$OUT" RPCLOG19.TXT >/dev/null 2>&1
cat "$OUT/RPCLOG19.TXT" 2>/dev/null | tr -d '\000' | sed 's/\r//g'
echo "   setup exit line ->"; grep -a "setup exit" "$OUT/RPCLOG19.TXT" 2>/dev/null | tr -d '\000' | sed 's/\r//g'

echo
echo "========== MSI verbose logs in %TEMP% =========="
LOGS=$(python3 fatls.py DOCUME~1 ADMINI~1 LOCALS~1 TEMP 2>/dev/null | awk '/MSI.*LOG/{print $1}')
echo "   found: $LOGS"
for L in $LOGS; do
    python3 fatread.py "$OUT" DOCUME~1 ADMINI~1 LOCALS~1 TEMP "$L" >/dev/null 2>&1
    # MSI logs are UTF-16LE; convert, fall back to null-strip for ANSI logs
    if iconv -f UTF-16LE -t UTF-8 "$OUT/$L" -o "$OUT/$L.txt" 2>/dev/null && [ -s "$OUT/$L.txt" ]; then :; else
        tr -d '\000' < "$OUT/$L" > "$OUT/$L.txt"; fi
    n=$(grep -ac "CAInstallPlugin\|Token Store\|osppsvc\|OSPPOBJS" "$OUT/$L.txt" 2>/dev/null)
    echo "   $L -> $(wc -l < "$OUT/$L.txt") lines, SPP-markers=$n"
done

echo
echo "========== SPP custom-action chain (key lines, from whichever log has them) =========="
for L in $LOGS; do
    if grep -aqi "CAInstallPlugin\|Token Store" "$OUT/$L.txt" 2>/dev/null; then
        echo "---- from $L ----"
        grep -an "ServiceControl(,Name=osppsvc\|CAInstallPlugin\|CAInstallSppPlugin\|Token Store\|Failed to open\|InstallExecute. Return\|Action ended.*INSTALL\|Rollback\|value 3" "$OUT/$L.txt" 2>/dev/null | head -60
    fi
done

echo
echo "========== ORPCLOG.TXT (osppsvc RPC-server trace) =========="
python3 fatread.py "$OUT" ORPCLOG.TXT >/dev/null 2>&1
echo "   size: $(wc -c < "$OUT/ORPCLOG.TXT" 2>/dev/null) bytes"
echo "---- UseProtseqEp / RegisterIfEx / callback verdict / InqCallAttr ----"
cat "$OUT/ORPCLOG.TXT" 2>/dev/null | tr -d '\000' | sed 's/\r//g' | \
    grep -nE "UseProtseqEp|RegisterIfEx|flags=|ifCallback|callback|verdict|InqCallAttr|AuthLevel|AuthnSvc|loaded|pid" | head -80
echo "== extract_logs19 done =="
