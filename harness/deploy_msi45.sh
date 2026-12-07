#!/bin/bash
#============================================================================
# deploy_msi45.sh -- build the Windows Installer 4.5 test image (w2kmsi45.img):
# the full ExWrapper shim layer + the export-augmented ntdll (adds the one
# missing import RtlRandomEx, forwarded to ExNtdll) + the Windows Installer 4.5
# binaries extracted from KB942288. No running VM is touched (we never pkill
# qemu); the target image is a standalone clone not mounted by any VM.
#============================================================================
set -e
cd /home/claude/vm
IMG="${IMG:-/home/claude/vm/w2kmsi45.img}"
export W2KIMG="$IMG"; export PART_OFF=32256
SYS="WINNT system32"; SYS_SLASH="/WINNT/SYSTEM32"
T=/tmp/claude-0; B=/home/claude/w2k-shim/build; M=/tmp/claude-0/msi45

verify() {  # verify <imagename8.3> <localfile>
    rm -rf "$T/vck45"; python3 fatread.py "$T/vck45" $SYS "$1" >/dev/null 2>&1
    if cmp -s "$T/vck45/$1" "$2"; then echo "   ok $1"; else echo "   *** VERIFY FAIL $1 ***"; fi
}
put() { python3 fatput.py "$2" "$SYS_SLASH/$1" >/dev/null 2>&1; verify "$1" "$2"; }

echo "== augmented system DLLs (incl. RtlRandomEx-augmented ntdll) =="
put KERNEL32.DLL "$T/kernel32_ext.dll"
put USER32.DLL   "$T/user32_ext.dll"
put ADVAPI32.DLL "$T/advapi32_ext.dll"
put MSVCRT.DLL   "$T/msvcrt_ext.dll"
put RPCRT4.DLL   "$T/rpcrt4_ext.dll"
put DNSAPI.DLL   "$T/dnsapi_ext.dll"
put MSV1_0.DLL   "$T/msv1_0_ext.dll"
put NTDLL.DLL    "$T/ntdll_ext.dll"

echo "== Ex* shim modules + uxtheme =="
for dll in $B/Ex*.dll; do
    U=$(basename "$dll" .dll | tr a-z A-Z)
    python3 fatput.py "$dll" "$SYS_SLASH/$U.DLL" >/dev/null 2>&1 && echo "   +$U.DLL"
done
python3 fatput.py "$B/uxtheme.dll" "$SYS_SLASH/UXTHEME.DLL" >/dev/null 2>&1 && echo "   +UXTHEME.DLL"

echo "== Windows Installer 4.5 binaries =="
put MSI.DLL     "$M/msi.dll"
put MSIEXEC.EXE "$M/msiexec.exe"
put MSIHND.DLL  "$M/msihnd.dll"
put MSIMSG.DLL  "$M/msimsg.dll"
put MSISIP.DLL  "$M/msisip.dll"
# English message resource (MUI); placed beside the dll as a first attempt.
python3 fatput.py "$M/msimsg.dll.en-us.mui" "$SYS_SLASH/MSIMSG.DLL.MUI" >/dev/null 2>&1 && echo "   +MSIMSG.DLL.MUI (en-us)"

echo "== ExCompat config tool to C:\\ =="
python3 fatput.py "$B/ExCompatCfg.exe" "/EXCCFG.EXE" >/dev/null 2>&1 && echo "   +C:\\EXCCFG.EXE"

echo "== done building $IMG =="
