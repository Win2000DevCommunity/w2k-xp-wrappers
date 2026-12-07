#!/bin/bash
# Deploy the whole ExWrapper suite + comptest.exe + a runner batch into the
# All Users Startup folder of the target image ($W2KIMG, default w2ktest.img).
# Usage: W2KIMG=/path/to.img bash deploy_ct.sh
set -e
cd /home/claude/vm
export W2KIMG="${W2KIMG:-/home/claude/vm/w2ktest.img}"
B=/home/claude/w2k-shim/build
SP=DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP
printf '@echo off\r\nC:\\DOCUME~1\\ALLUSE~1\\STARTM~1\\PROGRAMS\\STARTUP\\COMPTEST.EXE\r\n' > CTRUN.BAT
echo "== deploying to $W2KIMG =="
for dll in $B/*.dll; do
  base=$(basename "$dll" .dll)
  U=$(echo "$base" | tr a-z A-Z)
  python3 fatput.py "$dll" /$SP/$U.DLL >/dev/null 2>&1 && echo "  $U.DLL" || echo "  FAILED $U.DLL"
done
python3 fatput.py $B/comptest.exe /$SP/COMPTEST.EXE >/dev/null 2>&1 && echo "  COMPTEST.EXE"
python3 fatput.py CTRUN.BAT /$SP/MTPGO.BAT >/dev/null 2>&1 && echo "  MTPGO.BAT (runner)"
echo "== done =="
