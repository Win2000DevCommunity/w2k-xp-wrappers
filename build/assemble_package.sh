#!/bin/bash
#============================================================================
# assemble_package.sh -- lay out the distributable ExWrapper setup folder that
# ExWrapperSetup.exe installs from. The installer processes whatever it finds in
# the four payload sub-folders, so this script simply places the right files:
#
#   ExWrapperSetup/
#       ExWrapperSetup.exe      the GUI installer/uninstaller (one binary)
#       modules\                Ex* shim modules + new DLLs -> system32 (copied)
#       sysrepl\                forwarder-augmented system DLLs -> system32
#                               (backed up + replaced on reboot; KnownDLLs)
#       tools\                  ExSpoof / ExSpoofGui / ExCompatCfg / ExSvcAcctd /
#                               ExSvcHost -> %ProgramFiles%\ExWrapper
#       msi45\                  the Windows Installer 4.5 redistributable EXE,
#                               launched under the spoof and waited on
#
# The augmented system DLLs are the UNION of the project's two augmentation
# campaigns (Office/services + the Mypal browser), so one package supports both:
#   kernel32/user32         -- the Mypal builds (strict supersets of the Office ones)
#   advapi32                -- a union (Office GetTokenInformation/Safer*/LsaLookupNames
#                              redirects + the Mypal Cred* forwarders)
#   ntdll/ws2_32/psapi/iphlpapi/dbghelp/shell32/wtsapi32 -- the Mypal builds
#   oleaut32                -- the ordinal-327 (VarDateFromUdateEx) augmentation
#   msvcrt/rpcrt4/dnsapi/msv1_0 -- the Office/service-account builds
# Each is renamed to its real system32 name so the installer drops it in place.
#============================================================================
set -e
cd "$(dirname "$0")"
B=.                       # build output dir (Ex* modules + tools live here)
T=/tmp/claude-0           # augmented system DLLs live here
MYP=/tmp/claude-0/mypal_ext
# The forwarder-augmented system DLLs, rebased onto Update Rollup 1 (KB891861).
# Kept durably in-tree (build/sysrepl_rollup1/) so the Rollup1 wrapper set is not
# lost when /tmp is cleared; see the sysrepl step below for why Rollup1, not SP4.
SYSREPL_RU1="$B/sysrepl_rollup1"
ATT=/mnt/user-data/attachments/0920733e-0311-526b-b156-2ff3a8fc0a2a
DIST="${DIST:-../dist/ExWrapperSetup}"

echo "== clean + create layout under $DIST =="
rm -rf "$DIST"
mkdir -p "$DIST/modules" "$DIST/sysrepl" "$DIST/tools" "$DIST/msi45"

echo "== the installer itself =="
cp -f "$B/ExWrapperSetup.exe" "$DIST/ExWrapperSetup.exe"

echo "== modules\\  (Ex* shim modules + new DLLs apps load by real name) =="
# Every PRODUCTION Ex*.dll is a shim module the augmented system DLLs forward
# into. Diagnostic variants built beside them for VM test runs carry a suffix
# after a hyphen (ExRpcrt4-gpa.dll, ExRpcrt4-diag.dll, ExCompat-trace.dll, ...)
# and are never shipped: they write to COM1, pause for a debugger, or hold the
# serial port, none of which belongs on a user's machine.
for module in "$B"/Ex*.dll; do
    case "$(basename "$module")" in
        *-*) echo "   (skipping diagnostic build $(basename "$module"))" ;;
        *)   cp -f "$module" "$DIST/modules/" ;;
    esac
done
# New DLLs that do not exist on Windows 2000 and are loaded by their real name.
cp -f "$B/uxtheme.dll" "$DIST/modules/"      # XP visual-styles API
cp -f "$B/Bcrypt.dll"  "$DIST/modules/"      # CNG BCrypt* primitives
echo "   modules: $(ls "$DIST/modules" | wc -l) files"

echo "== sysrepl\\  (Rollup1-augmented system DLLs, renamed to real names) =="
# The target image is Windows 2000 SP4 + Update Rollup 1 (KB891861), so these are
# the ROLLUP 1 system DLLs with the project's XP-era forwarder augmentation applied
# on top -- NOT the bare-SP4 builds. This is what makes installing the shim layer
# PRESERVE Rollup1 instead of regressing it:
#   * The DLLs Rollup1 updates keep their Rollup1 code and gain only forwarders for
#     the APIs Rollup1 still lacks:
#        ntdll 5.0.2195.7006, kernel32 7006, advapi32 7038, rpcrt4 7020,
#        shell32 5.0.3900.7032, dnsapi 7003, msv1_0 6926.
#     (Where Rollup1 added an API natively -- e.g. kernel32!HeapSetInformation,
#      HeapQueryInformation -- no forwarder is emitted; the native export is used.)
#   * The DLLs Rollup1 does not ship stay at their SP4 base, augmented as before:
#        ws2_32, psapi, iphlpapi, dbghelp, wtsapi32, oleaut32, msvcrt.
# All 15 live in $SYSREPL_RU1 already named to their real system32 names. To
# regenerate from newer Rollup1 DLLs, re-run build/augment_system_dlls.sh with the
# Rollup1 DLLs as IN_* (and the Mypal superset campaign for kernel32/user32/ntdll/
# shell32), then refresh $SYSREPL_RU1; see DEFERRED_LOWLEVEL.md "Rollup1 rebase".
cp -f "$SYSREPL_RU1"/*.DLL "$DIST/sysrepl/"
echo "   sysrepl: $(ls "$DIST/sysrepl" | wc -l) files (Rollup1-based)"

echo "== tools\\  (-> %ProgramFiles%\\ExWrapper) =="
for t in ExSpoof.exe ExSpoofGui.exe ExCompatCfg.exe ExSvcAcctd.exe ExSvcHost.exe; do
    cp -f "$B/$t" "$DIST/tools/$t"
done
echo "   tools: $(ls "$DIST/tools" | wc -l) files"

echo "== msi45\\  (Windows Installer 4.5 binaries + language message resources) =="
# Direct-binary deploy (the proven path): the installer backs up the in-box
# Windows Installer and swaps these 4.5 binaries into system32 on restart. The
# server-side /i 1603 that this used to hit was root-caused and fixed in ExRpcrt4
# (I_RpcBindingInqLocalClientPID), which ships in modules\, so /i installs return 0.
MSISRC=/tmp/claude-0/msi45
for f in msi.dll msiexec.exe msihnd.dll msimsg.dll msisip.dll; do
    cp -f "$MSISRC/$f" "$DIST/msi45/$f" && echo "   +$f"
done
# One message resource per supported UI language (+ en-us fallback); the installer
# deploys the one matching the running Windows as system32\MSIMSG.DLL.MUI.
for loc in en-us fr-fr de-de es-es it-it pt-br nl-nl ru-ru pl-pl tr-tr ja-jp ko-kr zh-cn zh-tw ar-sa; do
    [ -f "$MSISRC/msimsg.dll.$loc.mui" ] && cp -f "$MSISRC/msimsg.dll.$loc.mui" "$DIST/msi45/msimsg.dll.$loc.mui"
done
echo "   +$(ls "$DIST/msi45"/*.mui 2>/dev/null | wc -l) language message resources"

echo
echo "== package assembled =="
du -sh "$DIST"
find "$DIST" -maxdepth 2 -type f | sed "s#$DIST/##" | sort
