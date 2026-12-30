#!/bin/bash
#============================================================================
# run-uninstall-check.sh -- uninstall ExWrapper from a Windows 2000 image an
# installer-based run left behind, the way a user does it (/uninstall, then the
# restart it asks for), and check after that restart that the machine is as
# Windows had it before ExWrapper:
#   * Windows starts and logs on again (phase B runs at all);
#   * every system DLL ExWrapper augmented is Windows' own original again, in
#     system32 and in Windows File Protection's cache (dllcache), byte for byte;
#   * nothing of ExWrapper is left: its modules, both catalogs, both roots (the
#     build's and the one that installation made), %ProgramFiles%\ExWrapper,
#     the install record and its Add/Remove Programs entry, the service, the
#     kernel driver (ExNtos.sys and its service), the
#     LSA package registration, the resident's AppInit_DLLs entry, the
#     Windows XP SP3 algorithm entries it registered with crypt32, the WFP
#     switch earlier versions wrote, any file a replacement leaves beside its
#     target, and any restart-time operation still pending;
#   * InkBall and the Tablet PC ink platform the install set up are as the
#     machine had them before (EXW_BEFORE_IMAGE): gone where it had none,
#     another program's ink platform (Office 2010's) untouched, no InkBall
#     shortcut left;
#   * MSConfig and the games of Windows XP the install set up are gone, with
#     their folders, shortcuts, App Paths entries and MSConfig's Run entry.
#
# Usage:
#   harness/run-uninstall-check.sh INSTALLED_IMAGE
#     INSTALLED_IMAGE  a system image with ExWrapper installed, e.g. the one an
#                      acceptance run leaves (vm/w2kinstall/w2krun-acceptance.img);
#                      a sparse scratch copy is booted, the image stays as it is
# Environment:
#   EXW_PRISTINE_DLLS  the originals of the augmented DLLs as the machine had them
#                      before ExWrapper (test lab only, never committed or
#                      shipped): Windows 2000 SP4 + Rollup 1 + Internet Explorer 6
#                      SP1, the installer's prerequisite, whose shlwapi.dll and
#                      urlmon.dll replace Windows 2000's; default
#                      /tmp/claude-0/w2kpristine-ie6sp1 (/tmp/claude-0/w2kpristine,
#                      without Internet Explorer 6 SP1, is the build's input,
#                      not a machine's originals)
#   EXW_REFERENCE_IMAGE  the clean Windows 2000 image the machine was installed
#                      from (default vm/w2kinstall/w2kclean-ru1.img, the acceptance
#                      runs' master): Windows' own Windows Installer files are
#                      compared with it; skipped when the image does not exist
#   EXW_BEFORE_IMAGE   the image the installation was made on -- for an
#                      acceptance run, its EXW_MASTER_IMAGE (an --upgrade run's
#                      master holds Office, whose ink platform the install
#                      leaves alone) --: the Tablet PC payload's files, their
#                      SharedDLLs counts and the InkBall shortcut -- and those of
#                      MSConfig and the games of Windows XP -- are compared
#                      with it; default EXW_MASTER_IMAGE when that is set,
#                      else the reference image
#   EXW_UNINSTALLER    "installed" (default): the uninstaller Add/Remove Programs
#                      runs, the copy in %ProgramFiles%\ExWrapper -- after an
#                      acceptance run that is the current build; "current": the
#                      current build's, from the data disk, whatever is installed
#
# Phase A (diagnostics/UNINST.src.bat) notes the installation's root, arms phase
# B through RunOnce and runs the uninstaller with /uninstall /silent /reboot;
# phase B (diagnostics/UCHECK.src.bat) checks from inside Windows and reports
# each finding as a UCHECK-* line on COM1 (vm/guestbatch[-NAME]-serial.log). After the
# graceful power-down, harness/uninstall_offline_check.py reads the image itself
# (registry hives and files). The result is clean when phase B says
# "UCHECK-VERIFIED" with no -DIFFERS / -LEFT line and the offline check says
# "OFFLINE-RESULT: clean".
#============================================================================
set -eu
[ $# -eq 1 ] || { sed -n '2,61p' "$0" >&2; exit 2; }
INSTALLED_IMAGE="$1"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VM_DIR=/home/claude/vm
PRISTINE_DLLS="${EXW_PRISTINE_DLLS:-/tmp/claude-0/w2kpristine-ie6sp1}"
UNINSTALLER_MODE="${EXW_UNINSTALLER:-installed}"
REFERENCE_IMAGE="${EXW_REFERENCE_IMAGE:-/home/claude/vm/w2kinstall/w2kclean-ru1.img}"
BEFORE_IMAGE="${EXW_BEFORE_IMAGE:-${EXW_MASTER_IMAGE:-$REFERENCE_IMAGE}}"
PACKAGE_DIR="$REPO_DIR/dist/ExWrapperSetup"
SCRATCH_IMAGE="$VM_DIR/w2kinstall/w2kuninstall-check.img"
DATA_IMAGE="$VM_DIR/uninstall-check-data.img"
DATA_SIZE_MIB=128
PARTITION_START_SECTOR=2048
FAT_TARGET="$DATA_IMAGE@@$((PARTITION_START_SECTOR * 512))"

fail() { echo "ERROR: $*" >&2; exit 1; }
[ -f "$INSTALLED_IMAGE" ] || fail "no image at $INSTALLED_IMAGE"
[ -f "$REPO_DIR/build/ExWrapperSetup.exe" ] || fail "no build/ExWrapperSetup.exe (run build/build-setup.sh)"
ls "$PRISTINE_DLLS"/*.DLL >/dev/null 2>&1 || fail "no original DLLs in $PRISTINE_DLLS"
case "$UNINSTALLER_MODE" in installed|current) ;; *) fail "EXW_UNINSTALLER must be installed or current" ;; esac
[ -d "$PACKAGE_DIR/modules" ] || fail "no assembled package at $PACKAGE_DIR (run build/assemble_package.sh)"
for tool in sfdisk mkfs.vfat mcopy mmd mtype; do command -v "$tool" >/dev/null || fail "missing host tool $tool"; done

# The root certificate packages before December 30, 2026 brought: its thumbprint
# is the name the ROOT store files it under. It must be gone, too.
BUILD_ROOT=$(sed -n 's/.*kEarlierBuildRootThumbprint\[\] = L"\([0-9A-F]*\)".*/\1/p' \
             "$REPO_DIR/modules/exsetupgui/exwrapsetup.c")
[ -n "$BUILD_ROOT" ] || fail "cannot read the earlier root's thumbprint from exwrapsetup.c"

echo "== data disk $DATA_IMAGE (${DATA_SIZE_MIB} MiB, FAT32) =="
rm -f "$DATA_IMAGE"
truncate -s "${DATA_SIZE_MIB}M" "$DATA_IMAGE"
printf 'label: dos\nstart=%d, type=c\n' "$PARTITION_START_SECTOR" | sfdisk --quiet "$DATA_IMAGE"
mkfs.vfat -F 32 -n UNINSTCHK --offset="$PARTITION_START_SECTOR" -h "$PARTITION_START_SECTOR" \
          "$DATA_IMAGE" >/dev/null
STAGING_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGING_DIR"' EXIT
for batch in UNINST UCHECK; do
    sed 's/\r*$/\r/' "$REPO_DIR/diagnostics/$batch.src.bat" > "$STAGING_DIR/$batch.BAT"
    mcopy -o -i "$FAT_TARGET" "$STAGING_DIR/$batch.BAT" "::/$batch.BAT"
done
printf '%s\r\n' "$BUILD_ROOT" > "$STAGING_DIR/BROOT.TXT"
mcopy -o -i "$FAT_TARGET" "$STAGING_DIR/BROOT.TXT" "::/BROOT.TXT"
printf '%s\r\n' "$UNINSTALLER_MODE" > "$STAGING_DIR/UNINSTALLER.TXT"
mcopy -o -i "$FAT_TARGET" "$STAGING_DIR/UNINSTALLER.TXT" "::/UNINSTALLER.TXT"
mcopy -o -i "$FAT_TARGET" "$REPO_DIR/build/ExWrapperSetup.exe" "::/ExWrapperSetup.exe"
mmd -i "$FAT_TARGET" "::/PRISTINE"
mcopy -o -i "$FAT_TARGET" "$PRISTINE_DLLS"/*.DLL "::/PRISTINE/"
# winspool.drv is a DLL under a driver's extension (ExWrapper augments it too)
for driver_library in "$PRISTINE_DLLS"/*.DRV; do
    if [ -f "$driver_library" ]; then mcopy -o -i "$FAT_TARGET" "$driver_library" "::/PRISTINE/"; fi
done

echo "== scratch copy of $(basename "$INSTALLED_IMAGE") =="
rm -f "$SCRATCH_IMAGE"
cp --sparse=always "$INSTALLED_IMAGE" "$SCRATCH_IMAGE"

echo "== uninstall, restart, check =="
"$REPO_DIR/harness/run-guest-batch.sh" "$SCRATCH_IMAGE" "$DATA_IMAGE" \
    'cmd /c for %d in (D E F G H I) do @if exist %d:\UNINST.BAT call %d:\UNINST.BAT' UCHECK-DONE 2700

echo "== findings: inside Windows (phase B) =="
# The batch's COM1 log: run-guest-batch.sh names it after EXW_INSTANCE when this
# check runs as a second instance beside another probe (guestbatch-NAME-serial.log).
GUEST_SERIAL_LOG="$VM_DIR/guestbatch${EXW_INSTANCE:+-$EXW_INSTANCE}-serial.log"
tr -d '\r' < "$GUEST_SERIAL_LOG" | grep -a 'UNINST-\|UCHECK-\|\.\.\. ' || true
GUEST_CLEAN=0
if grep -aq 'UCHECK-VERIFIED' "$GUEST_SERIAL_LOG" &&
   ! grep -aq 'DIFFERS\|-LEFT\|UCHECK-NO-' "$GUEST_SERIAL_LOG"; then
    GUEST_CLEAN=1
fi

echo "== findings: the image itself (offline) =="
MACHINE_ROOT=$(mtype -i "$FAT_TARGET" "::/UROOT.TXT" 2>/dev/null | tr -d '\r\n ' || true)
OFFLINE_ARGUMENTS=(--root "$BUILD_ROOT")
[ -n "$MACHINE_ROOT" ] && OFFLINE_ARGUMENTS+=(--root "$MACHINE_ROOT")
[ -f "$REFERENCE_IMAGE" ] && OFFLINE_ARGUMENTS+=(--reference-image "$REFERENCE_IMAGE")
[ -f "$BEFORE_IMAGE" ] && OFFLINE_ARGUMENTS+=(--before-image "$BEFORE_IMAGE")
OFFLINE_CLEAN=0
if python3 -I "$REPO_DIR/harness/uninstall_offline_check.py" "$SCRATCH_IMAGE" \
       --package "$PACKAGE_DIR" --pristine "$PRISTINE_DLLS" "${OFFLINE_ARGUMENTS[@]}"; then
    OFFLINE_CLEAN=1
fi

if [ "$GUEST_CLEAN" = 1 ] && [ "$OFFLINE_CLEAN" = 1 ]; then
    echo "RESULT: the machine is as Windows had it"
else
    echo "RESULT: NOT clean (see the findings above)"
    exit 1
fi
