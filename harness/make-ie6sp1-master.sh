#!/bin/bash
#============================================================================
# make-ie6sp1-master.sh -- make the test lab's Windows 2000 SP4 + Update
# Rollup 1 + Internet Explorer 6 SP1 master, the configuration ExWrapper's
# setup requires (Internet Explorer 6 SP1 is its prerequisite, see
# modules/exsetupgui/exwrapsetup.c Section 8b):
#
#   1. a sparse copy of the SP4 + Rollup 1 master (never booted itself);
#   2. a small FAT32 data disk with the Internet Explorer 6 SP1 offline package
#      (EXW_IE6SP1_PACKAGE: the folder holding ie6setup.exe and its cabinets --
#      the user's own copy, never part of this repository) and the batches
#      diagnostics/IE6SP1.src.bat, IECHECK.src.bat and IEVER.src.vbs;
#   3. boot, log on, IE6SP1.BAT installs Internet Explorer quietly, graceful
#      power-down;
#   4. boot again (the files in use are replaced at this start, and the first
#      logon finishes Internet Explorer's per-user setup), IECHECK.BAT reports
#      the versions, power-down. The master is ready when shlwapi.dll and
#      urlmon.dll report 6.0.2800.1106.
#
# Usage:  make-ie6sp1-master.sh [OUTPUT_IMAGE]
#   default output vm/w2kinstall/w2kclean-ru1-ie6sp1.img; the source master is
#   EXW_SOURCE_MASTER (default vm/w2kinstall/w2kclean-ru1.img).
#============================================================================
set -eu
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VM_DIR=/home/claude/vm
SOURCE_MASTER="${EXW_SOURCE_MASTER:-$VM_DIR/w2kinstall/w2kclean-ru1.img}"
OUTPUT_IMAGE="${1:-$VM_DIR/w2kinstall/w2kclean-ru1-ie6sp1.img}"
IE6SP1_PACKAGE="${EXW_IE6SP1_PACKAGE:-/tmp/claude-0/ie6sp1}"
DATA_IMAGE="$VM_DIR/ie6sp1-data.img"
DATA_SIZE_MIB=160
PARTITION_START_SECTOR=2048
FAT_TARGET="$DATA_IMAGE@@$((PARTITION_START_SECTOR * 512))"

fail() { echo "make-ie6sp1-master: $*" >&2; exit 1; }
[ -f "$SOURCE_MASTER" ] || fail "no source master at $SOURCE_MASTER"
[ -f "$IE6SP1_PACKAGE/ie6setup.exe" ] || fail "no ie6setup.exe in $IE6SP1_PACKAGE (EXW_IE6SP1_PACKAGE)"
for tool in sfdisk mkfs.vfat mcopy mmd; do command -v "$tool" >/dev/null || fail "missing host tool $tool"; done

echo "== data disk $DATA_IMAGE =="
rm -f "$DATA_IMAGE"
truncate -s "${DATA_SIZE_MIB}M" "$DATA_IMAGE"
printf 'label: dos\nstart=%d, type=c\n' "$PARTITION_START_SECTOR" | sfdisk --quiet "$DATA_IMAGE"
mkfs.vfat -F 32 -n IE6SP1 --offset="$PARTITION_START_SECTOR" -h "$PARTITION_START_SECTOR" "$DATA_IMAGE" >/dev/null
STAGING_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGING_DIR"' EXIT
sed 's/\r*$/\r/' "$REPO_DIR/diagnostics/IE6SP1.src.bat"  > "$STAGING_DIR/IE6SP1.BAT"
sed 's/\r*$/\r/' "$REPO_DIR/diagnostics/IECHECK.src.bat" > "$STAGING_DIR/IECHECK.BAT"
sed 's/\r*$/\r/' "$REPO_DIR/diagnostics/IEVER.src.vbs"   > "$STAGING_DIR/IEVER.VBS"
for file in IE6SP1.BAT IECHECK.BAT IEVER.VBS; do mcopy -o -i "$FAT_TARGET" "$STAGING_DIR/$file" "::/$file"; done
mmd -i "$FAT_TARGET" "::/IE6SP1"
# the package's own files only (not anything extracted beside them)
find "$IE6SP1_PACKAGE" -maxdepth 1 -type f -print0 | xargs -0 -I{} mcopy -o -i "$FAT_TARGET" "{}" "::/IE6SP1/"

echo "== sparse copy of $(basename "$SOURCE_MASTER") -> $(basename "$OUTPUT_IMAGE") =="
rm -f "$OUTPUT_IMAGE"
cp --sparse=always "$SOURCE_MASTER" "$OUTPUT_IMAGE"

echo "== install Internet Explorer 6 SP1 =="
"$REPO_DIR/harness/run-guest-batch.sh" "$OUTPUT_IMAGE" "$DATA_IMAGE" \
    'cmd /c for %d in (D E F G H I) do @if exist %d:\IE6SP1.BAT call %d:\IE6SP1.BAT' IE6-DONE 3600

echo "== restart: Internet Explorer's setup finishes; check the versions =="
"$REPO_DIR/harness/run-guest-batch.sh" "$OUTPUT_IMAGE" "$DATA_IMAGE" \
    'cmd /c for %d in (D E F G H I) do @if exist %d:\IECHECK.BAT call %d:\IECHECK.BAT' VER-DONE 900

# cscript writes its lines to COM1 as UTF-16: drop the zero bytes before matching
REPORT="$(tr -d '\000\r' < "$VM_DIR/guestbatch-serial.log")"
if grep -qa "IEVER shlwapi.dll 6.0.2800.1106" <<<"$REPORT" &&
   grep -qa "IEVER urlmon.dll 6.0.2800.1106" <<<"$REPORT"; then
    echo "== master ready: $OUTPUT_IMAGE =="
else
    fail "Internet Explorer 6 SP1's files are not in place (see $VM_DIR/guestbatch-serial.log)"
fi
