#!/bin/bash
#============================================================================
# deploy_office_sys.sh -- install the ExWrapper system-DLL forwarding layer
# into the Office test image's system32.
#
# Deploys, into $OFFIMG (default w2koffice.img):
#   * KERNEL32.DLL <- the forwarder-augmented kernel32 (adds the XP-only APIs
#     Office setup needs: GetModuleHandleExW/A, IsWow64Process, the interlocked
#     SList family, RtlCaptureStackBackTrace -> ExKernel/ExNtdll)
#   * USER32.DLL   <- the forwarder-augmented user32 (adds IsWinEventHookInstalled
#     -> ExUser)
#   * every Ex*.dll shim module, so the forwarder targets (and osetup.dll's own
#     imports from the Ex modules) resolve from system32.
#
# The image is modified only while no QEMU process holds it (otherwise QEMU's
# write-back races and clobbers the injection), and every system DLL is read
# back and compared to prove the write persisted. W2KIMG is exported so every
# fat tool here targets the Office image, never the default.
#============================================================================
set -e
cd /home/claude/vm
OFFIMG="${OFFIMG:-/home/claude/vm/w2koffice.img}"
export W2KIMG="$OFFIMG"
B=/home/claude/w2k-shim/build
SYS="WINNT system32"
SYS_SLASH="/WINNT/SYSTEM32"

echo "== ensuring no QEMU holds $OFFIMG =="
pkill -9 -f qemu-system-i386 2>/dev/null || true
for i in $(seq 1 30); do pgrep -f qemu-system-i386 >/dev/null || break; sleep 1; done
if pgrep -f qemu-system-i386 >/dev/null; then echo "ERROR: qemu still running"; exit 1; fi

verify() {  # verify <imagename8.3> <localfile>
    local name="$1" local src="$2"
    rm -rf /tmp/claude-0/vck; python3 fatread.py /tmp/claude-0/vck $SYS "$name" >/dev/null 2>&1
    if cmp -s "/tmp/claude-0/vck/$name" "$src"; then echo "   verified $name"; else echo "   *** VERIFY FAILED: $name ***"; return 1; fi
}

echo "== augmented system DLLs =="
python3 fatput.py "/tmp/claude-0/kernel32_ext.dll" "$SYS_SLASH/KERNEL32.DLL" >/dev/null 2>&1; verify KERNEL32.DLL /tmp/claude-0/kernel32_ext.dll
python3 fatput.py "/tmp/claude-0/user32_ext.dll"   "$SYS_SLASH/USER32.DLL"   >/dev/null 2>&1; verify USER32.DLL   /tmp/claude-0/user32_ext.dll
# advapi32.dll: W2K's advapi32 with LsaLookupNames redirected to ExAdvapi so the
# stock Service Control Manager resolves LocalService / NetworkService. Built by
# tools/augment_advapi32.py (ordinal-only alias keeps the export name table -- and
# every caller's import hints -- unchanged; the TimeDateStamp bump invalidates
# services.exe's stale bound-import table so it re-snaps and follows the forwarder).
python3 fatput.py "/tmp/claude-0/advapi32_ext.dll" "$SYS_SLASH/ADVAPI32.DLL" >/dev/null 2>&1; verify ADVAPI32.DLL /tmp/claude-0/advapi32_ext.dll
# msi.dll: the Windows Installer 3.1 engine (3.1.4000.2435), matching the 3.1
# msiexec.exe / msihnd.dll already on the image. A consistent 3.1 stack is
# REQUIRED: Office 2010 runs its install as the LocalSystem MSI service, which
# hosts every execute-sequence custom action in a child "CA server" process; if
# the engine (msi.dll) and the launcher/host (msiexec/msihnd) are different MSI
# generations, the service rejects its own CA-server child ("Unknown Process"),
# failing the deferred CA in the Shared-MUI package {90140000-006E} with 1603.
# (We previously deployed a 2.0 engine here only to add ordinal 264,
# MsiSourceListEnumSourcesW, that osetup.dll imports by ordinal -- but 3.1
# exports 264 natively and covers all 42 msi ordinals osetup needs, so the 2.0
# build was both unnecessary and the cause of the mismatch.) Source kept at
# build/msi_consistent_31.dll; 2.0 original at build/msi_ext_20_orig.bak.
cp -f /home/claude/w2k-shim/build/msi_consistent_31.dll /tmp/claude-0/msi_ext.dll 2>/dev/null
python3 fatput.py "/tmp/claude-0/msi_ext.dll"      "$SYS_SLASH/MSI.DLL"      >/dev/null 2>&1; verify MSI.DLL      /tmp/claude-0/msi_ext.dll
# msvcrt.dll / rpcrt4.dll / dnsapi.dll: forwarder-augmented so Office 2010's
# Software Protection Platform service (osppsvc.exe) and its licensing engine
# (osppc/osppcext/osppobjs/osppwmi) resolve the XP-era CRT, RPC and DNS entry
# points they import by name -- without which those binaries cannot load. The
# forwarders point at ExMsvcrt / ExRpcrt4 / ExDnsapi.
python3 fatput.py "/tmp/claude-0/msvcrt_ext.dll"   "$SYS_SLASH/MSVCRT.DLL"   >/dev/null 2>&1; verify MSVCRT.DLL   /tmp/claude-0/msvcrt_ext.dll
python3 fatput.py "/tmp/claude-0/rpcrt4_ext.dll"   "$SYS_SLASH/RPCRT4.DLL"   >/dev/null 2>&1; verify RPCRT4.DLL   /tmp/claude-0/rpcrt4_ext.dll
python3 fatput.py "/tmp/claude-0/dnsapi_ext.dll"   "$SYS_SLASH/DNSAPI.DLL"   >/dev/null 2>&1; verify DNSAPI.DLL   /tmp/claude-0/dnsapi_ext.dll
# msv1_0.dll: the LSA authentication package, augmented so its LsaApInitializePackage
# / LsaApLogonUserEx2 forward to ExW2kSvc, giving the stock SCM a passwordless logon
# for LocalService / NetworkService (every other logon forwards to the untouched
# original MSV1_0). This is the "start as a service account" half; registration is
# advapi32's LsaLookupNames augmentation. lsass loads this at boot.
python3 fatput.py "/tmp/claude-0/msv1_0_ext.dll"   "$SYS_SLASH/MSV1_0.DLL"   >/dev/null 2>&1; verify MSV1_0.DLL   /tmp/claude-0/msv1_0_ext.dll

echo "== Ex* shim modules into system32 =="
for dll in $B/Ex*.dll; do
    base=$(basename "$dll" .dll); U=$(echo "$base" | tr a-z A-Z)
    python3 fatput.py "$dll" "$SYS_SLASH/$U.DLL" >/dev/null 2>&1 && echo "   +$U.DLL"
done

# Drop-in replacement DLLs that use their real Windows names (not KnownDLLs, so a
# copy in system32 is picked up): uxtheme.dll is the Windows 2000 theming shim
# XP-era apps LoadLibrary at start-up.
echo "== drop-in named DLLs into system32 =="
for dll in uxtheme; do
    python3 fatput.py "$B/$dll.dll" "$SYS_SLASH/$(echo $dll|tr a-z A-Z).DLL" >/dev/null 2>&1 && echo "   +$dll.dll"
done
echo "== done =="
