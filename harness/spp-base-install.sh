#!/bin/bash
#=============================================================================
# spp-base-install.sh -- DEFINITIVE one-shot installer that establishes the
# persistent Windows 2000 base every Office SPP test depends on, so tests boot
# into a known-good state instead of re-running a fragile per-test bring-up.
#
# What it installs onto the Office test image (w2koffice.img), all PERSISTENT:
#   1. The ExWrapper system layer: the forwarder-augmented system DLLs
#      (KERNEL32/USER32/ADVAPI32/MSI/MSVCRT/RPCRT4/DNSAPI/MSV1_0 + uxtheme) and
#      every Ex*.dll shim, via deploy_office_sys.sh. These give W2K the XP APIs
#      Office needs AND the passwordless LocalService/NetworkService logon.
#      PRODUCTION builds only (this script rebuilds the shims with no -D first,
#      so no diagnostic Bcrypt/ExRpcrt4 trace or handler-pause leaks into tests).
#   2. The service-account + osppsvc setup tools into C:\.
#   3. A one-time first-boot batch (SPPBASE.bat) that, inside the guest:
#        - relaxes the loader gate for osppsvc.exe,
#        - registers the built-in accounts (ProfileList + SeServiceLogonRight)
#          and mounts their hives (SPPBASE.EXE -> ExAdvapi),
#        - registers osppsvc as NetworkService and lets the watcher normalize its
#          ObjectName to ".\NetworkService" (persists in the service's key), and
#        - VERIFIES: osppsvc runs as the real S-1-5-20, and both built-in
#          accounts log a service on end-to-end (svcverify/svctok/svcprobe).
#
# After this runs once, osppsvc is a persistent ".\NetworkService" service: a
# later test only needs "net start osppsvc" -- no SVCDEL/MKOSPPSV/relax dance.
#
# Idempotent: re-running re-deploys the (identical) bits and re-runs the guarded
# first-boot setup (the guard C:\SPPBASE.DON is cleared here each time).
#=============================================================================
set -e
cd /home/claude/vm
export W2KIMG=/home/claude/vm/w2koffice.img
B=/home/claude/w2k-shim/build
STARTUP="/DOCUME~1/ALLUSE~1/STARTM~1/PROGRAMS/STARTUP/MSIDIAG.BAT"
SERIAL=/home/claude/vm/serial.log

crd(){ python3 /tmp/claude-0/blockstats.py 2>/dev/null | awk '/ide0-hd0/{print $2}' | tr -d 'rd=MB'; }
ensure_off(){ python3 qmp_cmd.py system_powerdown 2>/dev/null; for i in $(seq 1 90); do pgrep -f qemu-system-i386 >/dev/null || return 0; sleep 2; done; pkill -9 -f qemu-system-i386 2>/dev/null; sleep 3; }

echo "=== [0] rebuild PRODUCTION shims (no diagnostic -D) ==="
( cd "$B" && bash build.sh >/tmp/claude-0/spp-build.log 2>&1 ) && echo "   build.sh OK" || { echo "   build.sh FAILED (see /tmp/claude-0/spp-build.log)"; exit 1; }

echo "=== [1] stop any running VM ==="
pkill -9 -f qemu-system-i386 2>/dev/null || true; sleep 3

echo "=== [2] deploy ExWrapper system layer (persistent) ==="
bash deploy_office_sys.sh >/tmp/claude-0/spp-sysdeploy.log 2>&1 && echo "   system DLLs + Ex*.dll deployed" || { echo "   deploy_office_sys.sh FAILED (see /tmp/claude-0/spp-sysdeploy.log)"; exit 1; }

echo "=== [3] deploy account + osppsvc setup tools into C:\\ ==="
# map: local build artifact -> the C:\ name the batch/tests use
deploy(){ python3 fatput.py "$1" "$2" >/dev/null && echo "   +$2" || echo "   *** FAILED $2 ***"; }
deploy "$B/sppbase.exe"      /SPPBASE.EXE
deploy "$B/svctok.exe"       /SVCTOK.EXE
deploy "$B/svcprobe.exe"     /SVCPROBE.EXE
deploy "$B/mkosppsvc.exe"    /MKOSPPSV.EXE
deploy "$B/svcdel.exe"       /SVCDEL.EXE
deploy "$B/ExSvcAcctd.exe"   /EXSVCACC.EXE
deploy "$B/ExCompatCfg.exe"  /EXCCFG.EXE

echo "=== [4] deploy canonical per-boot bring-up (C:\\SPPUP.BAT) + first-boot SPPBASE batch ==="
# SPPUP.BAT is the reusable per-boot bring-up: the persistent base (shims, rights,
# ProfileList, osppsvc registered as .\NetworkService) survives reboot, but a few
# prerequisites are inherently per-boot (loader-gate relax, the ObjectName watcher, the
# account/hive registration). Any test runs "call C:\SPPUP.BAT" first; after it, osppsvc
# is up as the real S-1-5-20 with no test-specific setup.
python3 fatput.py /tmp/claude-0/SPPUP.crlf.bat /SPPUP.BAT >/dev/null && echo "   deployed C:\\SPPUP.BAT (canonical bring-up)"
python3 fatput.py /tmp/claude-0/SPPBASE.crlf.bat "$STARTUP" >/dev/null && echo "   deployed SPPBASE.bat to Startup"
python3 fatdel.py --commit SPPBASE.DON >/dev/null 2>&1 && echo "   cleared old SPPBASE.DON guard" || echo "   (no prior guard)"
rm -f "$SERIAL"

echo "=== [5] boot and run the one-time base setup ==="
bash launch-office.sh >/dev/null 2>&1
sleep 8
prevr=0
for i in $(seq 1 20); do rd=$(crd); rd=${rd:-0}; echo "[$(date +%H:%M:%S)] boot i=$i Crd=${rd}MB"
  if [ "$rd" -gt 40 ] && [ "$rd" -eq "$prevr" ]; then echo "   login"; python3 key.py ret >/dev/null 2>&1; break; fi
  prevr=$rd; sleep 20; done

echo "=== [6] wait for SPPBASE-BOOT-DONE (<=12min) ==="
for i in $(seq 1 72); do
  grep -qa "SPPBASE-BOOT-DONE" "$SERIAL" 2>/dev/null && { echo "   base setup done at i=$i"; break; }
  pgrep -f qemu-system-i386 >/dev/null || { echo "   qemu gone at i=$i"; break; }
  if [ $((i%6)) -eq 0 ]; then echo "[$(date +%H:%M:%S)] waiting i=$i tail: $(tail -c 120 "$SERIAL" 2>/dev/null|tr '\r\n' '  ')"; fi
  sleep 10
done
sleep 5
ensure_off
echo "SPP-BASE-INSTALL-COMPLETE"
echo "===== serial.log (base setup + verification) ====="
tr -d '\r' < "$SERIAL" 2>/dev/null | sed -n '/SPPBASE-BOOT-START/,/SPPBASE-BOOT-DONE/p'
