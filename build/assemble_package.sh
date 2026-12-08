#!/bin/bash
#============================================================================
# assemble_package.sh -- lay out the distributable ExWrapper setup folder that
# ExWrapperSetup.exe installs from. The installer processes whatever it finds in
# the payload sub-folders, so this script simply places the right files:
#
#   ExWrapperSetup/
#       ExWrapperSetup.exe      the GUI installer/uninstaller (one binary)
#       modules\                Ex* shim modules + new DLLs -> system32 (copied)
#       wbem\                   COM servers that belong in WMI's folder (wmiutils.dll:
#                               XP's WMI path and query parsers) -> system32\wbem,
#                               registered (DllRegisterServer)
#       sysrepl\                forwarder-augmented system DLLs -> system32
#                               (backed up + replaced on reboot; KnownDLLs)
#       tools\                  ExSpoof / ExSpoofGui / ExCompatCfg / ExSvcAcctd /
#                               ExSvcHost -> %ProgramFiles%\ExWrapper
#       msi45\                  the Windows Installer 4.5 binaries (+ per-language
#                               message resources), swapped into system32 on reboot
#       winsxs\                 Windows XP SP3's own side-by-side assemblies (GDI+
#                               and the system default), in XP's WinSxS layout ->
#                               <Windows>\WinSxS (optional: user-supplied)
#       xpsys\                  Windows XP SP3's own system32 files Windows 2000
#                               does not ship (msvcp60.dll) -> system32, as a shared
#                               DLL (optional: user-supplied)
#
# Inputs that are Microsoft binaries (not in git) come from durable in-tree folders:
#   build/sysrepl_rollup1/   the 18 augmented Rollup1 system DLLs   (SYSREPL_SRC)
#   build/msi45_redist/      the Installer 4.5 redistributable files (MSI45_SRC)
#   build/xp_winsxs/         XP SP3's GDI+ + system default assemblies (XP_WINSXS_SRC),
#                            laid out by tools/xp_winsxs_payload.py from XP SP3 media
#   build/xp_system/         XP SP3's system32 files Windows 2000 lacks: msvcp60.dll
#                            (XP_SYSTEM_SRC), taken by tools/xp_system_payload.py from
#                            XP SP3 media
# Each holds a tracked PLACEHOLDER.txt explaining how to regenerate/obtain it.
#
# The augmented system DLLs are the UNION of the project's two augmentation
# campaigns (Office/services + the Mypal browser), so one package supports both:
#   kernel32/user32         -- the Mypal builds (strict supersets of the Office ones)
#   advapi32                -- a union (Office GetTokenInformation/Safer*/LsaLookupNames
#                              redirects + the Mypal Cred* forwarders)
#   ntdll/ws2_32/psapi/iphlpapi/dbghelp/shell32/wtsapi32 -- the Mypal builds
#   oleaut32                -- the ordinal-327 (VarDateFromUdateEx) augmentation
#   msvcrt/rpcrt4/dnsapi/msv1_0 -- the Office/service-account builds
#   crypt32                 -- the Office build (CryptProtectData -> ExCrypt)
# Each is renamed to its real system32 name so the installer drops it in place.
#============================================================================
set -e
cd "$(dirname "$0")"
B=.                       # build output dir (Ex* modules + tools live here)
# The forwarder-augmented system DLLs, rebased onto Update Rollup 1 (KB891861).
# Kept durably in-tree (build/sysrepl_rollup1/) so the Rollup1 wrapper set is not
# lost when /tmp is cleared; see the sysrepl step below for why Rollup1, not SP4.
SYSREPL_RU1="${SYSREPL_SRC:-$B/sysrepl_rollup1}"
# The Windows Installer 4.5 redistributable binaries. Kept durably in-tree for the
# same reason (an earlier /tmp location was lost on every build-host reset). They
# are Microsoft binaries, so git ignores them; the folder's tracked PLACEHOLDER.txt
# says how to obtain them.
MSI45_REDIST="${MSI45_SRC:-$B/msi45_redist}"
# Windows XP SP3's own GDI+ and system default side-by-side assemblies, in XP's
# store layout (tools/xp_winsxs_payload.py fills it from the user's XP SP3 media).
# Optional: without it the package is complete except that programs importing
# gdiplus.dll (Office 2010's GROOVE.EXE) cannot find GDI+.
XP_WINSXS="${XP_WINSXS_SRC:-$B/xp_winsxs}"
# Windows XP SP3's own system32 files that Windows 2000 does not ship
# (tools/xp_system_payload.py takes them from the user's XP SP3 media).
# Optional: without them the package is complete except that Office's ink
# components (OneNote's ink among them) miss msvcp60.dll.
XP_SYSTEM="${XP_SYSTEM_SRC:-$B/xp_system}"
DIST="${DIST:-../dist/ExWrapperSetup}"

# require_files DIR FILE... -- stop with a clear message when a payload input is
# missing, rather than silently assembling an installer that lacks it.
require_files() {
    local folder="$1"; shift
    local missing_count=0
    for required in "$@"; do
        if [ ! -f "$folder/$required" ]; then
            echo "ERROR: missing $folder/$required" >&2
            missing_count=$((missing_count + 1))
        fi
    done
    if [ "$missing_count" -ne 0 ]; then
        echo "ERROR: $missing_count required file(s) missing from $folder;" \
             "see $folder/PLACEHOLDER.txt" >&2
        exit 1
    fi
}

# The 18 augmented system DLLs and the five Installer 4.5 binaries the package needs.
SYSREPL_DLLS="ADVAPI32.DLL CRYPT32.DLL DBGHELP.DLL DNSAPI.DLL IPHLPAPI.DLL KERNEL32.DLL MSV1_0.DLL
              MSVCRT.DLL NTDLL.DLL OLE32.DLL OLEAUT32.DLL PSAPI.DLL RPCRT4.DLL SHELL32.DLL
              SHLWAPI.DLL USER32.DLL WS2_32.DLL WTSAPI32.DLL"
MSI45_BINARIES="msi.dll msiexec.exe msihnd.dll msimsg.dll msisip.dll"
require_files "$SYSREPL_RU1" $SYSREPL_DLLS
require_files "$MSI45_REDIST" $MSI45_BINARIES

echo "== clean + create layout under $DIST =="
rm -rf "$DIST"
mkdir -p "$DIST/modules" "$DIST/wbem" "$DIST/sysrepl" "$DIST/tools" "$DIST/msi45"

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

echo "== wbem\\  (COM servers -> system32\\wbem, registered) =="
# ExWrapper's wmiutils.dll: Windows XP's WMI object path parser (CLSID_WbemDefPath)
# and WQL query parser (CLSID_WbemQuery), which Windows 2000 never had and WMI
# providers written for XP create -- Office 2010's licensing provider (OSPPWMI,
# behind OSPP.VBS) among them. XP keeps the DLL in system32\wbem; the installer
# puts it there and registers it.
cp -f "$B/wmiutils.dll" "$DIST/wbem/"
echo "   wbem: $(ls "$DIST/wbem" | wc -l) files"

echo "== sysrepl\\  (Rollup1-augmented system DLLs, renamed to real names) =="
# The target image is Windows 2000 SP4 + Update Rollup 1 (KB891861), so these are
# the ROLLUP 1 system DLLs with the project's XP-era forwarder augmentation applied
# on top -- NOT the bare-SP4 builds. This is what makes installing the shim layer
# PRESERVE Rollup1 instead of regressing it:
#   * The DLLs Rollup1 updates keep their Rollup1 code and gain only forwarders for
#     the APIs Rollup1 still lacks:
#        ntdll 5.0.2195.7006, kernel32 7006, advapi32 7038, rpcrt4 7020,
#        shell32 5.0.3900.7032, dnsapi 7003, msv1_0 6926, crypt32 5.131.2195.6926.
#     (Where Rollup1 added an API natively -- e.g. kernel32!HeapSetInformation,
#      HeapQueryInformation -- no forwarder is emitted; the native export is used.)
#   * The DLLs Rollup1 does not ship stay at their SP4 base, augmented as before:
#        ws2_32, psapi, iphlpapi, dbghelp, wtsapi32, oleaut32, msvcrt.
#   * ole32 (Rollup1 5.0.2195.7034) and shlwapi (5.0.3900.7032) carry the forwarders
#     Office 2010's applications import (tools/augment_sysrepl_office.py, which also
#     extends kernel32/advapi32/ws2_32/rpcrt4/shell32 for them).
#   * crypt32 (Rollup1 5.131.2195.6926) redirects CryptProtectData to ExCrypt
#     (tools/augment_sysrepl_office.py --crypt32, build/augment_crypt32.sh).
# All 18 live in $SYSREPL_RU1 already named to their real system32 names. To
# regenerate from newer Rollup1 DLLs, re-run build/augment_system_dlls.sh with the
# Rollup1 DLLs as IN_* (and the Mypal superset campaign for kernel32/user32/ntdll/
# shell32), then tools/augment_sysrepl_office.py, then refresh $SYSREPL_RU1; see
# DEFERRED_LOWLEVEL.md "Rollup1 rebase".
for system_dll in $SYSREPL_DLLS; do
    cp -f "$SYSREPL_RU1/$system_dll" "$DIST/sysrepl/$system_dll"
done
# The explanatory note travels with the payload (the installer only acts on *.dll).
[ -f "$SYSREPL_RU1/PLACEHOLDER.txt" ] && cp -f "$SYSREPL_RU1/PLACEHOLDER.txt" "$DIST/sysrepl/"
echo "   sysrepl: $(ls "$DIST/sysrepl"/*.DLL | wc -l) DLLs (Rollup1-based)"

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
for msi_binary in $MSI45_BINARIES; do
    cp -f "$MSI45_REDIST/$msi_binary" "$DIST/msi45/$msi_binary" && echo "   +$msi_binary"
done
# One message resource per supported UI language (+ en-us fallback); the installer
# deploys the one matching the running Windows as system32\MSIMSG.DLL.MUI.
for ui_locale in en-us fr-fr de-de es-es it-it pt-br nl-nl ru-ru pl-pl tr-tr ja-jp ko-kr zh-cn zh-tw ar-sa; do
    message_resource="$MSI45_REDIST/msimsg.dll.$ui_locale.mui"
    [ -f "$message_resource" ] && cp -f "$message_resource" "$DIST/msi45/"
done
[ -f "$MSI45_REDIST/PLACEHOLDER.txt" ] && cp -f "$MSI45_REDIST/PLACEHOLDER.txt" "$DIST/msi45/"
echo "   +$(ls "$DIST/msi45"/*.mui 2>/dev/null | wc -l) language message resources"

echo "== winsxs\\  (Windows XP SP3 side-by-side assemblies -> <Windows>\\WinSxS) =="
# Copied as a tree: XP's store layout (assembly directories, Manifests\,
# Policies\) under XP SP3's exact names; the installer mirrors it into the store.
if [ -d "$XP_WINSXS/Manifests" ]; then
    winsxs_target="$(cd "$DIST" && pwd)/winsxs"           # absolute: the copy runs from the payload folder
    mkdir -p "$winsxs_target"
    (cd "$XP_WINSXS" && find . -type f ! -name PLACEHOLDER.txt -print0 |
        while IFS= read -r -d '' payload_file; do
            mkdir -p "$winsxs_target/$(dirname "$payload_file")"
            cp -f "$payload_file" "$winsxs_target/$payload_file"
        done)
    echo "   winsxs: $(find "$winsxs_target" -type f ! -name PLACEHOLDER.txt | wc -l) files"
else
    echo "   (none: GDI+ for programs that import gdiplus.dll is not included;"
    echo "    see $XP_WINSXS/PLACEHOLDER.txt and tools/xp_winsxs_payload.py)"
fi
[ -f "$XP_WINSXS/PLACEHOLDER.txt" ] && mkdir -p "$DIST/winsxs" && cp -f "$XP_WINSXS/PLACEHOLDER.txt" "$DIST/winsxs/"

echo "== xpsys\\  (Windows XP SP3 system32 files Windows 2000 lacks -> system32, shared) =="
# Flat: each file goes to system32 under its own name, as a shared DLL -- the
# installer keeps a copy of the same or a newer version another program put
# there, updates an older one, and counts its use under SharedDLLs, so its
# uninstall removes the file only when no other program uses it.
mkdir -p "$DIST/xpsys"
xp_system_count=0
for xp_system_file in "$XP_SYSTEM"/*.dll; do
    [ -f "$xp_system_file" ] || continue
    cp -f "$xp_system_file" "$DIST/xpsys/"
    xp_system_count=$((xp_system_count + 1))
done
if [ "$xp_system_count" -gt 0 ]; then
    echo "   xpsys: $xp_system_count files"
else
    echo "   (none: msvcp60.dll for Office's ink components is not included;"
    echo "    see $XP_SYSTEM/PLACEHOLDER.txt and tools/xp_system_payload.py)"
fi
[ -f "$XP_SYSTEM/PLACEHOLDER.txt" ] && cp -f "$XP_SYSTEM/PLACEHOLDER.txt" "$DIST/xpsys/"

echo
echo "== package assembled =="
du -sh "$DIST"
find "$DIST" -maxdepth 2 -type f | sed "s#$DIST/##" | sort
