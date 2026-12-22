#!/bin/bash
#============================================================================
# run-guest-batch.sh -- boot a Windows 2000 image with a data disk, log on, run
# one command from Start -> Run, wait for the marker it writes to COM1, and
# power the guest down: the building block for a focused on-target probe (a
# batch staged on the data disk with mtools, run on a scratch copy of an image
# an acceptance run left behind).
#
# Usage:
#   run-guest-batch.sh SYSTEM_IMAGE DATA_IMAGE "COMMAND" DONE_MARKER [TIMEOUT_SECONDS]
# The images are booted as they are -- pass a copy when the image must stay
# unchanged. COMMAND is typed into the Run box (it finds the data disk itself,
# e.g. "cmd /c for %d in (D E F G H I) do @if exist %d:\PROBE.BAT call %d:\PROBE.BAT").
# COM1 goes to $VM_DIR/guestbatch-serial.log, the run log to
# $VM_DIR/guestbatch-run.log; the last screenshot is guestbatch-last.png in the
# drive.py screenshot folder. The gdb stub listens on :1234 throughout.
#
# EXW_INSTANCE=NAME runs a second, independent probe beside the usual one: its
# files are guestbatch-NAME-*, its QMP socket mon-fresh-NAME.sock, and its gdb
# stub listens on EXW_GDB_PORT (set one other than 1234).
#============================================================================
set -u

[ $# -ge 4 ] || { sed -n '2,20p' "$0" >&2; exit 2; }
SYSTEM_IMAGE="$1"; DATA_IMAGE="$2"; GUEST_COMMAND="$3"; DONE_MARKER="$4"; TIMEOUT_SECONDS="${5:-1800}"

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VM_DIR=/home/claude/vm
INSTANCE="${EXW_INSTANCE:+-$EXW_INSTANCE}"
SERIAL_LOG="$VM_DIR/guestbatch$INSTANCE-serial.log"
QEMU_STDERR_LOG="$VM_DIR/guestbatch$INSTANCE-qemu.log"
QEMU_PID_FILE="$VM_DIR/guestbatch$INSTANCE-qemu.pid"
RUN_LOG="$VM_DIR/guestbatch$INSTANCE-run.log"
[ -n "$INSTANCE" ] && QMP_SOCKET="${QMP_SOCKET:-$VM_DIR/mon-fresh$INSTANCE.sock}"
# shellcheck source=guest_session.sh
. "$REPO_DIR/harness/guest_session.sh"

for image in "$SYSTEM_IMAGE" "$DATA_IMAGE"; do
    [ -f "$image" ] || { echo "missing image $image" >&2; exit 1; }
done
qemu_alive && { echo "a guest-batch VM is already running (pid $(cat "$QEMU_PID_FILE"))" >&2; exit 1; }
: > "$RUN_LOG"
log "boot: $(basename "$SYSTEM_IMAGE") + data disk $(basename "$DATA_IMAGE")"
start_guest "$SYSTEM_IMAGE" "$DATA_IMAGE"
log "logging on"; log_on

for attempt in 1 2 3; do
    log "running the command (attempt $attempt)"
    run_from_start_menu "$GUEST_COMMAND"
    # the command's first COM1 line, whatever it is, shows that it started
    for _ in $(seq 1 18); do [ -s "$SERIAL_LOG" ] && break; sleep 5; done
    [ -s "$SERIAL_LOG" ] && break
    drive_guest shot "guestbatch$INSTANCE-last"
done
if wait_for_serial "$DONE_MARKER" "$TIMEOUT_SECONDS"; then
    log "done marker seen (+$(elapsed_minutes) min)"
else
    log "WARNING: done marker '$DONE_MARKER' not seen (+$(elapsed_minutes) min)"
fi
drive_guest shot "guestbatch$INSTANCE-last"
tr -d '\r' < "$SERIAL_LOG" | sed 's/^/    /' | tee -a "$RUN_LOG"
log "graceful power-down"
power_down_guest
log "done (+$(elapsed_minutes) min)"
