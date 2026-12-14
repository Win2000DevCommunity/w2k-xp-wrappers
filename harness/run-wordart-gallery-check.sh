#!/bin/bash
#============================================================================
# run-wordart-gallery-check.sh -- Word 2010's Insert > WordArt, driven through
# Word's own user interface on a machine an acceptance run left behind
# (Windows 2000 + ExWrapper + Office 2010), with a screenshot after each step.
#
# Why through the interface: the WordArt gallery draws its previews -- the
# styles with reflections, glows and bevels -- through Office's graphics engine
# (GFX.DLL), which takes Direct3D 9 for them. Before ExWrapper brought Windows
# XP's Direct3D 9 runtime, Word ended ("Microsoft Word has encountered a
# problem and needs to close", raised in kernel32 by the failed delay-load of
# d3d9.dll) the moment the gallery opened. A script cannot open the gallery
# (OFFDOC.VBS makes WordArt through Word's object model, which draws no
# previews), so this check presses the keys a user presses:
#   1. Word is started from Start -> Run;
#   2. Alt, N: the Insert tab;  W: the WordArt gallery      -> wordart-gallery
#   3. Enter: the first style is inserted                  -> wordart-style-first
#   4. the gallery again, and the style of the fifth row, fifth column
#      (fill, outline and reflection), clicked             -> wordart-style-reflection
#   5. the gallery again, and the last style (bevel and reflection), clicked
#                                                           -> wordart-style-bevel
#   6. Text Effects > 3-D Rotation > a perspective preset   -> wordart-3d-rotation
#   7. Word closed without saving                          -> wordart-closed
# The screenshots (in drive.py's folder, /tmp/claude-0/w2kshots) are the
# result: Word's window with the WordArt after each step, and no error report.
# The clicks use the positions of Word 2010's maximized window at the guest's
# 800x600 resolution, the acceptance runs' display.
#
# Usage:
#   harness/run-wordart-gallery-check.sh SYSTEM_IMAGE DATA_IMAGE [--keep]
#     SYSTEM_IMAGE  a copy of the system image an acceptance run left
#                   (vm/w2kinstall/w2krun-acceptance.img) -- it is booted as it
#                   is, so pass a copy
#     DATA_IMAGE    a copy of that run's data disk, on which Office is installed
#                   (the guest sees it as E:)
#     --keep        leave the guest running afterwards (for gdb on :1234 or more
#                   steps with harness/drive.py); powered down otherwise
#============================================================================
set -u
[ $# -ge 2 ] || { sed -n '2,40p' "$0" >&2; exit 2; }
SYSTEM_IMAGE="$1"; DATA_IMAGE="$2"; KEEP_GUEST="${3:-}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VM_DIR=/home/claude/vm
SERIAL_LOG="$VM_DIR/wordart-serial.log"
QEMU_STDERR_LOG="$VM_DIR/wordart-qemu.log"
QEMU_PID_FILE="$VM_DIR/wordart-qemu.pid"
RUN_LOG="$VM_DIR/wordart-run.log"
# shellcheck source=guest_session.sh
. "$REPO_DIR/harness/guest_session.sh"

# Word, from the data disk the acceptance run installed Office on.
WORD_COMMAND='"E:\Microsoft Office\Office14\WINWORD.EXE"'
# Seconds Word and the gallery are given on this emulated machine.
WORD_START_SECONDS=75
GALLERY_DRAW_SECONDS=25
STYLE_INSERT_SECONDS=40
# Word 2010's maximized window at 800x600: two gallery cells and the Text
# Effects menu.
GALLERY_REFLECTION_STYLE="754 346"         # row 5, column 5
GALLERY_BEVEL_STYLE="754 402"              # row 6, column 5
TEXT_EFFECTS_BUTTON="385 104"              # Drawing Tools > Format > Text Effects
TEXT_EFFECTS_3D_ROTATION="445 316"
PERSPECTIVE_PRESET="646 455"
EMPTY_PAGE_SPOT="600 470"

for image in "$SYSTEM_IMAGE" "$DATA_IMAGE"; do
    [ -f "$image" ] || { echo "missing image $image" >&2; exit 1; }
done
qemu_alive && { echo "a WordArt-check VM is already running (pid $(cat "$QEMU_PID_FILE"))" >&2; exit 1; }
: > "$RUN_LOG"

# A new line at the end of the document, then the WordArt gallery (Alt, N, W).
open_wordart_gallery() {
    drive_guest click $EMPTY_PAGE_SPOT; sleep 2
    drive_guest key ctrl+end; sleep 1
    drive_guest key ret; sleep 1
    drive_guest key alt; sleep 3
    drive_guest key n; sleep 4
    drive_guest key w; sleep "$GALLERY_DRAW_SECONDS"
}

log "boot: $(basename "$SYSTEM_IMAGE") + data disk $(basename "$DATA_IMAGE")"
start_guest "$SYSTEM_IMAGE" "$DATA_IMAGE"
log "logging on"; log_on
log "starting Word"
run_from_start_menu "$WORD_COMMAND"; sleep "$WORD_START_SECONDS"
drive_guest shot wordart-word

log "the WordArt gallery, then the first style"
drive_guest key alt; sleep 3
drive_guest key n; sleep 4
drive_guest key w; sleep "$GALLERY_DRAW_SECONDS"
drive_guest shot wordart-gallery
drive_guest key ret; sleep "$STYLE_INSERT_SECONDS"
drive_guest shot wordart-style-first

log "the reflection style"
drive_guest key esc; sleep 1; drive_guest key esc; sleep 1
open_wordart_gallery
drive_guest click $GALLERY_REFLECTION_STYLE; sleep "$STYLE_INSERT_SECONDS"
drive_guest shot wordart-style-reflection

log "the bevel and reflection style"
drive_guest key esc; sleep 1; drive_guest key esc; sleep 1
open_wordart_gallery
drive_guest click $GALLERY_BEVEL_STYLE; sleep "$STYLE_INSERT_SECONDS"
drive_guest shot wordart-style-bevel

log "Text Effects > 3-D Rotation > a perspective preset"
drive_guest click $TEXT_EFFECTS_BUTTON; sleep 8
drive_guest click $TEXT_EFFECTS_3D_ROTATION; sleep 12
drive_guest click $PERSPECTIVE_PRESET; sleep 25
drive_guest click $EMPTY_PAGE_SPOT; sleep 10
drive_guest shot wordart-3d-rotation

log "closing Word without saving"
drive_guest key alt+f4; sleep 6
drive_guest key n; sleep 10
drive_guest shot wordart-closed

if [ "$KEEP_GUEST" = "--keep" ]; then
    log "the guest keeps running (qemu pid $(cat "$QEMU_PID_FILE"); gdb stub on :1234)"
else
    log "graceful power-down"
    power_down_guest
fi
log "done (+$(elapsed_minutes) min); screenshots wordart-*.png in /tmp/claude-0/w2kshots"
