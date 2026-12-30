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
#                               XP's WMI path and query parsers; ExWbem.dll: WMI's
#                               locator with XP's connection flags; wmicookr.dll: XP's
#                               formatted performance data) -> system32\wbem,
#                               registered (DllRegisterServer); ExWmiPrv.exe, the
#                               host of Windows XP's WMI providers, beside them
#       sysaug\                 sysdlls.recipe: the export-table edits that add
#                               Windows XP's functions to Windows 2000's system DLLs;
#                               the installer applies it to the machine's OWN DLLs
#                               (its language, its update level) and swaps the results
#                               into system32 -- no system DLL is shipped
#       drivers\                ExNtos.sys, ExWrapper's kernel-mode part -> system32\drivers,
#                               registered as the system-start kernel driver "ExNtos"
#       tools\                  ExSpoof / ExSpoofGui / ExCompatCfg / ExSvcAcctd /
#                               ExSvcHost / ExWerFault (the AeDebug crash handler:
#                               Vista's application recovery and restart)
#                               -> %ProgramFiles%\ExWrapper
#       msi45\                  the Windows Installer 4.5 binaries (+ per-language
#                               message resources), swapped into system32 on reboot
#       winsxs\                 Windows XP SP3's own side-by-side assemblies (GDI+,
#                               Common Controls 6.0 and the system default), in
#                               XP's WinSxS layout -> <Windows>\WinSxS (optional:
#                               user-supplied)
#       xpsys\                  Windows XP SP3's own system32 files Windows 2000
#                               does not ship (msvcp60.dll, faultrep.dll, dwwin.exe,
#                               dumprep.exe, credui.dll, the DirectX 9.0c core:
#                               d3d9.dll, d3d8.dll, d3d8thk.dll, MSXML 6.0, the
#                               Bluetooth API bthprops.cpl, ...) -> system32, as
#                               shared files; and newer ones that replace Windows
#                               2000's own (MSXML 3.0, the Windows Media DRM
#                               client) (optional: user-supplied)
#       tabletpc\               InkBall and the Tablet PC ink platform from the
#                               Tablet PC Edition 2005's Disc 2 (inkball.exe,
#                               inkball.chm, wisptis.exe, InkObj.dll, TpcPs.dll)
#                               -> system32, Help and Common Files\Microsoft
#                               Shared\Ink, as shared files (optional: user-supplied)
#       xpprogs\                MSConfig and the games of Windows XP SP3 that
#                               Windows 2000 does not have (Hearts, Spider
#                               Solitaire and the five Internet games)
#                               -> <Windows>\PCHealth\HelpCtr\Binaries, system32,
#                               Help and <Program Files>\MSN Gaming Zone\Windows,
#                               as shared files (optional: user-supplied)
#       xpwmi\                  Windows XP SP3's WMI providers and the files with
#                               the classes Windows 2000 does not have
#                               -> system32\wbem\xp, run by ExWmiPrv.exe (optional:
#                               user-supplied)
#
# The system-DLL recipe is in git: build/sysdlls.recipe, written by
# tools/sysdll_recipe.py from the build's augmented Rollup 1 DLLs
# (build/sysrepl_rollup1/, SYSREPL_SRC) and their pristine originals; when both
# folders are present here (the pristine one named by EXW_PRISTINE_DLLS) this
# script checks that the committed recipe still describes them.
#
# Inputs that are Microsoft binaries (not in git) come from durable in-tree folders:
#   build/msi45_redist/      the Installer 4.5 redistributable files (MSI45_SRC)
#   build/xp_winsxs/         XP SP3's GDI+ + system default assemblies (XP_WINSXS_SRC),
#                            laid out by tools/xp_winsxs_payload.py from XP SP3 media
#   build/xp_system/         XP SP3's system32 files Windows 2000 lacks: msvcp60.dll,
#                            faultrep.dll, msxml6.dll, ... (XP_SYSTEM_SRC), taken by
#                            tools/xp_system_payload.py from XP SP3 media
#   build/xp_tabletpc/       InkBall and the Tablet PC ink platform (XP_TABLETPC_SRC),
#                            taken by tools/tabletpc_payload.py from the Tablet PC
#                            Edition 2005's Disc 2
#   build/xp_programs/       MSConfig and Windows XP's games (XP_PROGRAMS_SRC), taken
#                            by tools/xp_programs_payload.py from XP SP3 media
#   build/xp_wmi/            Windows XP's WMI providers and classes (XP_WMI_SRC), taken
#                            by tools/xp_wmi_payload.py from XP SP3 media
# Each holds a tracked PLACEHOLDER.txt explaining how to regenerate/obtain it.
#
# The recipe describes the UNION of the project's two augmentation campaigns
# (Office/services + the Mypal browser), so one package supports both:
#   kernel32/user32         -- the Mypal builds (strict supersets of the Office ones)
#   advapi32                -- a union (Office GetTokenInformation/Safer*/LsaLookupNames
#                              redirects + the Mypal Cred* forwarders)
#   ntdll/ws2_32/psapi/iphlpapi/dbghelp/shell32/wtsapi32 -- the Mypal builds
#   oleaut32                -- the ordinal-327 (VarDateFromUdateEx) augmentation
#   msvcrt/rpcrt4/dnsapi/msv1_0 -- the Office/service-account builds
#   crypt32                 -- the Office build (CryptProtectData -> ExCrypt)
#============================================================================
set -e
cd "$(dirname "$0")"
B=.                       # build output dir (Ex* modules + tools live here)
# The system-DLL recipe (in git), and -- optionally, only to check that recipe --
# the build's augmented Rollup 1 DLLs and their pristine originals.
SYSDLL_RECIPE="$B/sysdlls.recipe"
SYSREPL_RU1="${SYSREPL_SRC:-$B/sysrepl_rollup1}"
PRISTINE_DLLS="${EXW_PRISTINE_DLLS:-}"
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
# components (OneNote's ink among them) miss msvcp60.dll, and its ink analysis
# Windows XP's error reporting (faultrep.dll).
XP_SYSTEM="${XP_SYSTEM_SRC:-$B/xp_system}"
# InkBall and the Tablet PC ink platform from the Tablet PC Edition 2005's
# Disc 2 (tools/tabletpc_payload.py takes them from the user's media).
XP_TABLETPC="${XP_TABLETPC_SRC:-$B/xp_tabletpc}"
# MSConfig and the games of Windows XP that Windows 2000 does not have
# (tools/xp_programs_payload.py takes them from the user's XP SP3 media).
XP_PROGRAMS="${XP_PROGRAMS_SRC:-$B/xp_programs}"
# Windows XP's WMI providers and the classes Windows 2000 does not have
# (tools/xp_wmi_payload.py takes them from the user's XP SP3 media).
XP_WMI="${XP_WMI_SRC:-$B/xp_wmi}"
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

# copy_flat_payload SOURCE_FOLDER PACKAGE_FOLDER TOOL -- lay an optional payload
# of Microsoft's files (every file but its PLACEHOLDER.txt) out in the package's
# PACKAGE_FOLDER, flat: the installer knows where each file goes. Files an
# earlier assembly left there are removed first. TOOL is the script that takes
# the files from the user's own media.
copy_flat_payload() {
    local source_folder="$1" package_folder="$2" tool="$3"
    local payload_file payload_count=0
    mkdir -p "$DIST/$package_folder"
    find "$DIST/$package_folder" -maxdepth 1 -type f ! -name 'PLACEHOLDER.txt' -delete
    for payload_file in "$source_folder"/*; do
        [ -f "$payload_file" ] || continue
        [ "$(basename "$payload_file")" = "PLACEHOLDER.txt" ] && continue
        cp -f "$payload_file" "$DIST/$package_folder/"
        payload_count=$((payload_count + 1))
    done
    if [ "$payload_count" -gt 0 ]; then
        echo "   $package_folder: $payload_count files"
    else
        echo "   (none: these files are not included; see"
        echo "    $source_folder/PLACEHOLDER.txt and tools/$tool)"
    fi
    if [ -f "$source_folder/PLACEHOLDER.txt" ]; then
        cp -f "$source_folder/PLACEHOLDER.txt" "$DIST/$package_folder/"
    fi
}

# The recipe and the five Installer 4.5 binaries the package needs.
MSI45_BINARIES="msi.dll msiexec.exe msihnd.dll msimsg.dll msisip.dll"
if [ ! -f "$SYSDLL_RECIPE" ]; then
    echo "ERROR: missing $SYSDLL_RECIPE (in git; regenerate it with tools/sysdll_recipe.py)" >&2
    exit 1
fi
require_files "$MSI45_REDIST" $MSI45_BINARIES

echo "== system-DLL recipe: still the build's augmentation? =="
# Whenever the augmented DLLs and their originals are both at hand, the recipe
# derived from them must be the one committed -- otherwise the build's
# augmentation changed and the recipe was not regenerated.
if [ -n "$PRISTINE_DLLS" ] && [ -d "$PRISTINE_DLLS" ] && ls "$SYSREPL_RU1"/*.DLL >/dev/null 2>&1; then
    derived_recipe="$(mktemp)"
    python3 ../tools/sysdll_recipe.py "$PRISTINE_DLLS" "$SYSREPL_RU1" "$derived_recipe"
    if ! cmp -s "$derived_recipe" "$SYSDLL_RECIPE"; then
        rm -f "$derived_recipe"
        echo "ERROR: build/sysdlls.recipe no longer describes $SYSREPL_RU1; regenerate it:" >&2
        echo "       python3 tools/sysdll_recipe.py $PRISTINE_DLLS $SYSREPL_RU1 build/sysdlls.recipe" >&2
        exit 1
    fi
    rm -f "$derived_recipe"
    echo "   current ($(grep -c '^dll ' "$SYSDLL_RECIPE") DLLs)"
else
    echo "   (augmented or pristine DLLs not on this host -- the committed recipe is used as is)"
fi

echo "== the installer is current? =="
# build-setup.sh builds the installer; this script only takes it. An installer
# older than one of its sources (or than the recipe format it must apply) would
# ship stale code -- e.g. an augmenter that does not know a recipe record the
# committed recipe now uses, which then leaves that system DLL unaugmented on
# every machine -- so the order is build.sh, build-setup.sh, then this script.
for installer_source in ../modules/exsetupgui/*.c ../modules/exsetupgui/*.h ../modules/exsetupgui/*.rc; do
    if [ "$installer_source" -nt "$B/ExWrapperSetup.exe" ]; then
        echo "ERROR: $B/ExWrapperSetup.exe is older than $installer_source -- run build/build-setup.sh first" >&2
        exit 1
    fi
done
echo "   build/ExWrapperSetup.exe is newer than its sources"

echo "== clean + create layout under $DIST =="
rm -rf "$DIST"
mkdir -p "$DIST/modules" "$DIST/wbem" "$DIST/sysaug" "$DIST/drivers" "$DIST/tools" "$DIST/msi45"

echo "== the installer itself =="
cp -f "$B/ExWrapperSetup.exe" "$DIST/ExWrapperSetup.exe"

echo "== modules\\  (Ex* shim modules + new DLLs apps load by real name) =="
# Every PRODUCTION Ex*.dll is a shim module the augmented system DLLs forward
# into. Diagnostic variants built beside them for VM test runs carry a suffix
# after a hyphen (ExRpcrt4-gpa.dll, ExRpcrt4-diag.dll, ExCompat-trace.dll, ...)
# and are never shipped: they write to COM1, pause for a debugger, or hold the
# serial port, none of which belongs on a user's machine.
# ExWbem.dll is a COM server of WMI's folder, not a shim module: it goes to
# wbem\ below.
for module in "$B"/Ex*.dll; do
    case "$(basename "$module")" in
        *-*)        echo "   (skipping diagnostic build $(basename "$module"))" ;;
        ExWbem.dll) ;;
        *)          cp -f "$module" "$DIST/modules/" ;;
    esac
done
# New DLLs that do not exist on Windows 2000 and are loaded by their real name.
cp -f "$B/uxtheme.dll" "$DIST/modules/"      # XP visual-styles API
cp -f "$B/Bcrypt.dll"  "$DIST/modules/"      # CNG BCrypt* primitives
cp -f "$B/ncobjapi.dll" "$DIST/modules/"     # XP's WMI events of programs that do not use COM
echo "   modules: $(ls "$DIST/modules" | wc -l) files"

echo "== wbem\\  (COM servers -> system32\\wbem, registered) =="
# ExWrapper's wmiutils.dll: Windows XP's WMI object path parser (CLSID_WbemDefPath)
# and WQL query parser (CLSID_WbemQuery), which Windows 2000 never had and WMI
# providers written for XP create -- Office 2010's licensing provider (OSPPWMI,
# behind OSPP.VBS) among them. XP keeps the DLL in system32\wbem; the installer
# puts it there and registers it.
cp -f "$B/wmiutils.dll" "$DIST/wbem/"
# ExWbem.dll: WMI's locator class (CLSID_WbemLocator) with Windows XP's
# connection flags -- WBEM_FLAG_CONNECT_USE_MAX_WAIT, which Steam's client
# connects with and Windows 2000's own locator refuses -- around Windows 2000's
# own wbemprox.dll. Its DllRegisterServer makes it the class's server and keeps
# the one before; DllUnregisterServer, at uninstall, puts that one back.
cp -f "$B/ExWbem.dll" "$DIST/wbem/"
# wmicookr.dll: Windows XP's provider of the formatted performance data
# (HiPerfCooker_v1, the classes Win32_PerfFormattedData_...), written for Windows
# 2000's WMI, with the maker of the classes; ExWbem.dll calls the latter when
# counters have been installed or removed.
cp -f "$B/wmicookr.dll" "$DIST/wbem/"
# ExWmiPrv.exe: the process in which Windows XP's WMI providers run (xpwmi\ below).
# COM starts it; there is nothing for it to register by itself. It also compiles
# the class files, ExWrapper's own among them: xpdrivers.mof, what ExNtos.sys has
# added to the data of Windows 2000's drivers, xptrace.mof, what the events in trace
# files mean, xpdecoupled.mof, where programs register providers of their own,
# xpservices.mof, what the service controller says about services, and the files that
# take them out again.
# With Windows' line ends: for Windows 2000's compiler a line without any character
# before its end is the end of the file.
cp -f "$B/ExWmiPrv.exe" "$DIST/wbem/"
for class_file in xpdrivers xpdrivers-remove xptrace xptrace-remove xpdecoupled xpdecoupled-remove xpservices xpservices-remove \
                  xpproviders xpproviders-remove; do
    sed 's/$/\r/' ../modules/exwmiprv/$class_file.mof > "$DIST/wbem/$class_file.mof"
done
echo "   wbem: $(ls "$DIST/wbem" | wc -l) files"

echo "== sysaug\\  (the system-DLL recipe, applied on the user's machine) =="
# The installer applies it to the machine's own system DLLs (exwrapsetup.c,
# Section 10d). What it adds -- on Windows 2000 SP4 + Update Rollup 1 (KB891861),
# the installer's prerequisite -- is what the build's augmentation adds to the
# Rollup 1 DLLs, whose own code and fixes stay in place:
#   * the DLLs Rollup1 updates gain only forwarders for the APIs it still lacks:
#        ntdll 5.0.2195.7006, kernel32 7006, advapi32 7038, rpcrt4 7020,
#        shell32 5.0.3900.7032, dnsapi 7003, msv1_0 6926, crypt32 5.131.2195.6926
#     (where Rollup1 added an API natively -- e.g. kernel32!HeapSetInformation --
#      the machine's native export is kept);
#   * ws2_32, psapi, iphlpapi, dbghelp, wtsapi32, oleaut32 and msvcrt (SP4 level);
#   * ole32 and shlwapi carry the forwarders Office 2010's applications import
#     (tools/augment_sysrepl_office.py, which also extends kernel32/advapi32/ws2_32/
#     rpcrt4/shell32 for them); crypt32 redirects CryptProtectData to ExCrypt.
# To change the augmentation: re-run build/augment_system_dlls.sh (+ the Office
# and Mypal campaigns, see DEFERRED_LOWLEVEL.md "Rollup1 rebase") into
# $SYSREPL_RU1, then regenerate build/sysdlls.recipe with tools/sysdll_recipe.py.
cp -f "$SYSDLL_RECIPE" "$DIST/sysaug/sysdlls.recipe"
echo "   sysaug: sysdlls.recipe ($(grep -c '^dll ' "$SYSDLL_RECIPE") DLLs)"

echo "== drivers\\  (ExNtos.sys -> system32\\drivers, the kernel driver service \"ExNtos\") =="
# What Windows XP's kernel does for every program that no user-mode code can
# do (modules/exntos/exntos.c): Windows XP's processor feature SSE2.
cp -f "$B/ExNtos.sys" "$DIST/drivers/ExNtos.sys"
echo "   drivers: $(ls "$DIST/drivers" | wc -l) files"

echo "== tools\\  (-> %ProgramFiles%\\ExWrapper) =="
for t in ExSpoof.exe ExSpoofGui.exe ExCompatCfg.exe ExSvcAcctd.exe ExSvcHost.exe ExWerFault.exe; do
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
# Flat: each file goes to system32 under its own name, as a shared file -- the
# installer keeps a copy of the same or a newer version another program put
# there, updates an older one, and counts its use under SharedDLLs, so its
# uninstall removes the file only when no other program uses it. Files an
# earlier assembly left here that the payload no longer has are removed first.
mkdir -p "$DIST/xpsys"
find "$DIST/xpsys" -maxdepth 1 -type f \( -iname '*.dll' -o -iname '*.exe' -o -iname '*.cpl' \) -delete
xp_system_count=0
for xp_system_file in "$XP_SYSTEM"/*.dll "$XP_SYSTEM"/*.exe "$XP_SYSTEM"/*.cpl; do
    [ -f "$xp_system_file" ] || continue
    cp -f "$xp_system_file" "$DIST/xpsys/"
    xp_system_count=$((xp_system_count + 1))
done
if [ "$xp_system_count" -gt 0 ]; then
    echo "   xpsys: $xp_system_count files"
else
    echo "   (none: MSXML 6.0 for the setup of Office 2010, msvcp60.dll for its ink"
    echo "    components and faultrep.dll for its ink analysis are not included; see"
    echo "    $XP_SYSTEM/PLACEHOLDER.txt and tools/xp_system_payload.py)"
fi
[ -f "$XP_SYSTEM/PLACEHOLDER.txt" ] && cp -f "$XP_SYSTEM/PLACEHOLDER.txt" "$DIST/xpsys/"
# Windows XP's drivers (xpsys\drivers\ -> system32\drivers, each with its
# kernel driver service as Windows XP has it: the installer's Section 10e):
# http.sys, the HTTP Server API's driver.
rm -rf "$DIST/xpsys/drivers"
xp_driver_count=0
for xp_driver_file in "$XP_SYSTEM"/drivers/*.sys; do
    [ -f "$xp_driver_file" ] || continue
    mkdir -p "$DIST/xpsys/drivers"
    cp -f "$xp_driver_file" "$DIST/xpsys/drivers/"
    xp_driver_count=$((xp_driver_count + 1))
done
if [ "$xp_driver_count" -gt 0 ]; then echo "   xpsys\\drivers: $xp_driver_count files"; fi

echo "== tabletpc\\  (InkBall and the Tablet PC ink platform -> system32, Help, Common Files) =="
# The installer puts each of the five files where Windows XP's TABLETPC.INF and
# TABLETOC.DLL do (Section 10l), as shared files, registers the ink platform
# where the machine has none of its own and adds InkBall to the Start menu's
# games.
copy_flat_payload "$XP_TABLETPC" tabletpc tabletpc_payload.py

echo "== xpprogs\\  (MSConfig and Windows XP's games -> Windows, system32, Help, Program Files) =="
# The installer puts each file where Windows XP's pchealth.inf, games.inf and
# igames.inf do (Section 10n), as shared files, registers the Internet games'
# client and adds the games to the Start menu's games.
copy_flat_payload "$XP_PROGRAMS" xpprogs xp_programs_payload.py

echo "== xpwmi\\  (Windows XP's WMI providers and classes -> system32\\wbem\\xp) =="
# The installer puts them beside ExWmiPrv.exe, which runs them, registers each
# provider's class with COM (Section 10p) and leaves the compilation of the
# class files to the first start of Windows.
copy_flat_payload "$XP_WMI" xpwmi xp_wmi_payload.py

echo
echo "== the modules' and programs' imports: only what Windows 2000's own DLLs export =="
# A name ExWrapper adds to a system DLL is looked up at run time, never
# imported: between an upgrade and its restart the new modules run against
# the earlier augmentation, and a first installation against Windows 2000's
# own DLLs (tools/check_module_imports.py). Needs the pristine DLLs.
if [ -n "$PRISTINE_DLLS" ] && [ -d "$PRISTINE_DLLS" ]; then
    python3 ../tools/check_module_imports.py "$PRISTINE_DLLS" "$DIST"/ExWrapperSetup.exe "$DIST"/modules/*.dll \
        $(find "$DIST" -maxdepth 2 -name '*.exe' ! -name 'ExWrapperSetup.exe' -path '*/tools/*') \
        $(find "$DIST"/wbem -maxdepth 1 \( -name '*.dll' -o -name '*.exe' \) 2>/dev/null)
else
    echo "   (pristine DLLs not on this host -- not checked)"
fi

echo
echo "== the modules' slots in their address block (build/build.sh) =="
# Every module the package installs keeps to its slot: none in the address
# range programs give their own DLLs, none overlapping another.
python3 ../tools/check_module_slots.py "$DIST"/modules/*.dll "$DIST"/wbem/*.dll

echo
echo "== package assembled =="
du -sh "$DIST"
find "$DIST" -maxdepth 2 -type f | sed "s#$DIST/##" | sort
