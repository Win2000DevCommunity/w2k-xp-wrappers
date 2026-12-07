#!/bin/bash
#============================================================================
# run-acceptance.sh -- installer-based ACCEPTANCE run of ExWrapper + Office 2010
# ProPlus on a fresh copy of the clean Windows 2000 SP4 + Update Rollup 1 master,
# the way a user deploys it:
#
#   phase A  GINST.BAT (data disk): arms one automatic logon + a RunOnce for
#            phase B, then runs the CURRENT ExWrapperSetup.exe /silent /reboot
#            (installer transcript on COM1). The installer lays down the modules,
#            the Rollup1-augmented system DLLs (KnownDLL swaps on the restart),
#            Windows Installer 4.5, the tools in %ProgramFiles%\ExWrapper, the
#            permanent Local Service / Network Service account host and the
#            OS-version spoof resident.
#   phase B  GOFFAES3.BAT (from RunOnce after the restart): verifies the
#            installer's files byte-for-byte, cleans Office/SPP state, runs the
#            PROV_RSA_AES self-test, installs MSXML 6, then the silent ProPlus
#            install through the INSTALLED spoof tools (ExCompatCfg + ExSpoof),
#            collects the Installer/SPP/userenv/event logs into <data>\LOGS and
#            reports the licensing state with Office's own OSPP.VBS /dstatus.
#
# Inputs: the clean master (never booted by this script; a sparse copy is made
# per run) and the data disk built by harness/build-exwdata.sh.
#
# QEMU runs in its own session (setsid), so this monitoring script can be
# stopped and restarted (--resume) without touching the VM: an interrupted or
# timed-out monitor must never take a two-hour Office install down with it.
#
# The guest is driven over QMP with harness/drive.py (screenshots, clicks,
# typing) and harness-independent progress comes from COM1 markers written by
# the batches. A gdb stub listens on :1234 for live debugging (-s); nothing
# attaches to it unless a debugging session is started separately.
#
# Usage:  run-acceptance.sh            fresh run (new image copy, boot, phases A+B)
#         run-acceptance.sh --resume   keep the running VM, continue waiting
#============================================================================
set -u

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VM_DIR=/home/claude/vm
QEMU_BINARY="${QEMU_BINARY:-qemu-system-i386}"
CLEAN_MASTER_IMAGE="${EXW_MASTER_IMAGE:-$VM_DIR/w2kinstall/w2kclean-ru1.img}"
RUN_IMAGE="$VM_DIR/w2kinstall/w2krun-acceptance.img"
DATA_IMAGE="${EXW_DATA_IMAGE:-$VM_DIR/exwdata.img}"
QMP_SOCKET="$VM_DIR/mon-fresh.sock"          # the socket drive.py / qf.py use
SERIAL_LOG="$VM_DIR/acceptance-serial.log"
QEMU_STDERR_LOG="$VM_DIR/acceptance-qemu.log"
QEMU_PID_FILE="$VM_DIR/acceptance-qemu.pid"
RUN_LOG="$VM_DIR/acceptance-run.log"
GUEST_DRIVER="$REPO_DIR/harness/drive.py"
QMP_HELPER="$REPO_DIR/diagnostics/qf.py"
SCREENSHOT_NAME=acceptance-last

RUN_STARTED_AT=$(date +%s)
log()             { echo "[$(date +%H:%M:%S)] $*" | tee -a "$RUN_LOG"; }
elapsed_minutes() { echo $(( ($(date +%s) - RUN_STARTED_AT) / 60 )); }
drive_guest()     { python3 -I "$GUEST_DRIVER" "$@" >/dev/null 2>&1; }
serial_has()      { grep -qa "$1" "$SERIAL_LOG" 2>/dev/null; }
qemu_alive()      { [ -f "$QEMU_PID_FILE" ] && kill -0 "$(cat "$QEMU_PID_FILE")" 2>/dev/null; }

# wait_for_serial MARKER_REGEX TIMEOUT_SECONDS -- 0 once the marker is on COM1,
# 1 on timeout, 2 if the VM went away while waiting.
wait_for_serial() {
    local marker="$1" timeout_seconds="$2" waited=0
    while [ "$waited" -lt "$timeout_seconds" ]; do
        serial_has "$marker" && return 0
        qemu_alive || return 2
        sleep 5; waited=$((waited + 5))
    done
    serial_has "$marker"
}

# C: (first IDE disk) bytes read so far, in MiB -- a cheap "is the guest still
# booting" signal: reads go flat once the logon screen is idle.
system_disk_read_mib() {
    python3 -I "$QMP_HELPER" stats 2>/dev/null |
        awk '/ide0-hd0/{for(j=1;j<=NF;j++)if($j~/rd=/){sub("rd=","",$j);sub("MB","",$j);print int($j)}}'
}

# Log on with the blank administrator password of the clean master, and verify
# that the logon really happened. Ctrl+Alt+Del first in case the "press
# Ctrl+Alt+Del" welcome screen is showing (harmless on the logon dialog itself);
# Enter then presses the dialog's default OK button. Keys sent before winlogon
# has put its dialog up are simply lost, so success is measured, not assumed:
# loading the profile and Explorer reads several MiB from C: (about 8 MiB on the
# clean master), while an idle logon dialog reads nothing at all. Up to three
# attempts.
LOGON_READ_GROWTH_MIB=4
log_on() {
    local attempt read_before read_now waited
    for attempt in 1 2 3; do
        read_before=$(system_disk_read_mib); read_before=${read_before:-0}
        drive_guest key ctrl+alt+delete; sleep 6
        drive_guest key ret
        waited=0
        while [ "$waited" -lt 60 ]; do
            sleep 5; waited=$((waited + 5))
            read_now=$(system_disk_read_mib); read_now=${read_now:-0}
            if [ $((read_now - read_before)) -ge "$LOGON_READ_GROWTH_MIB" ]; then
                log "logon accepted (attempt $attempt, C: read +$((read_now - read_before)) MiB)"
                sleep 30          # let Explorer finish starting
                # Close the "Getting Started" window if it opened (its title-bar
                # close box); on an empty desktop this click lands on nothing.
                drive_guest click 628 123; sleep 3
                return 0
            fi
        done
        log "logon not taken yet (attempt $attempt); retrying"
    done
    log "WARNING: logon could not be confirmed"
    return 1
}

# Start -> Run..., clear the field, type COMMAND, Enter.
run_from_start_menu() {
    local command_line="$1"
    drive_guest click 30 586; sleep 3          # Start
    drive_guest click 83 518; sleep 3          # Run...
    drive_guest click 190 481; sleep 1         # the Open: field
    drive_guest key end
    for _ in $(seq 1 60); do drive_guest key backspace; done   # clear any MRU text
    drive_guest type "$command_line"; sleep 1
    drive_guest key ret
}

#--- resume or fresh start ---------------------------------------------------
if [ "${1:-}" = "--resume" ]; then
    qemu_alive || { echo "no running acceptance VM to resume" >&2; exit 1; }
    log "resuming monitoring of the running VM (pid $(cat "$QEMU_PID_FILE"))"
else
    qemu_alive && { echo "an acceptance VM is already running (pid $(cat "$QEMU_PID_FILE")); use --resume" >&2; exit 1; }
    [ -f "$CLEAN_MASTER_IMAGE" ] || { echo "missing clean master $CLEAN_MASTER_IMAGE" >&2; exit 1; }
    [ -f "$DATA_IMAGE" ]         || { echo "missing data disk $DATA_IMAGE (harness/build-exwdata.sh)" >&2; exit 1; }
    : > "$RUN_LOG"; : > "$SERIAL_LOG"; rm -f "$QMP_SOCKET"
    # A fresh test image from the clean master every run; the master itself is
    # never booted, so it stays a known-good SP4 + Rollup 1 baseline.
    rm -f "$RUN_IMAGE"
    cp --sparse=always "$CLEAN_MASTER_IMAGE" "$RUN_IMAGE" || { log "image copy failed"; exit 1; }
    log "boot: fresh copy of $(basename "$CLEAN_MASTER_IMAGE") + data disk $(basename "$DATA_IMAGE")"
    # Single CPU: the clean master was installed with the uniprocessor HAL.
    setsid "$QEMU_BINARY" -machine pc -accel tcg -m 1024 -cpu pentium3 -smp 1 \
        -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
        -drive file="$RUN_IMAGE",if=ide,index=0,media=disk,format=raw \
        -drive file="$DATA_IMAGE",if=ide,index=1,media=disk,format=raw \
        -boot order=c -vga cirrus -display none -rtc base=localtime \
        -usb -device usb-tablet -s \
        -qmp unix:"$QMP_SOCKET",server,nowait \
        -serial file:"$SERIAL_LOG" > "$QEMU_STDERR_LOG" 2>&1 < /dev/null &
    echo $! > "$QEMU_PID_FILE"
    log "qemu pid $(cat "$QEMU_PID_FILE"); waiting for the QMP socket"
    for _ in $(seq 1 30); do [ -S "$QMP_SOCKET" ] && break; sleep 1; done

    #--- boot settle: C: reads stop growing once the logon screen is idle -----
    previous_read=-1; stable_samples=0
    for sample in $(seq 1 70); do
        sleep 12
        current_read=$(system_disk_read_mib); current_read=${current_read:-0}
        if [ "$current_read" = "$previous_read" ]; then stable_samples=$((stable_samples + 1)); else stable_samples=0; fi
        # Past the boot loader (a booted, idle W2K has read well over 50 MiB).
        [ "$stable_samples" -ge 2 ] && [ "$sample" -ge 3 ] && [ "$current_read" -ge 50 ] && break
        previous_read="$current_read"
    done
    log "boot settled (C: read $(system_disk_read_mib) MiB, +$(elapsed_minutes) min)"

    log "logging on"; log_on; drive_guest shot "$SCREENSHOT_NAME"
fi

#--- phase A: GINST.BAT, wherever the data disk landed ------------------------
# The data disk's letter depends on the image's MountedDevices, so the command
# runs GINST.BAT from whichever drive holds it.
FIND_AND_RUN_GINST='cmd /c for %d in (D E F G H I) do @if exist %d:\GINST.BAT call %d:\GINST.BAT'
if ! serial_has 'GINST-START'; then
    for attempt in 1 2 3; do
        log "phase A: starting GINST.BAT (attempt $attempt)"
        run_from_start_menu "$FIND_AND_RUN_GINST"
        wait_for_serial 'GINST-START' 90 && break
        drive_guest shot "$SCREENSHOT_NAME"
    done
fi
serial_has 'GINST-START' && log "GINST started (+$(elapsed_minutes) min)" || { log "ERROR: GINST-START never seen"; exit 1; }
wait_for_serial 'GINST-PHASE-B-ARMED' 120 && log "phase B armed" || log "WARNING: phase B not armed"
grep -a 'GINST-NO-\|GINST-INSTALLER=' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"

#--- the installer runs, restarts the machine, autologon starts phase B -------
log "installer running /silent /reboot; waiting for the restart and GAES3-START"
if ! wait_for_serial 'GAES3-START' 2700; then
    log "WARNING: GAES3-START not seen (+$(elapsed_minutes) min); trying a manual logon"
    log_on
    wait_for_serial 'GAES3-START' 900 || { log "ERROR: phase B never started"; drive_guest shot "$SCREENSHOT_NAME"; exit 1; }
fi
log "phase B started after the restart (+$(elapsed_minutes) min)"
log "installer transcript (COM1):"
sed -n '/GINST-PHASE-B-ARMED/,/GAES3-START/p' "$SERIAL_LOG" | tr -d '\r' | grep -av '^$' | sed 's/^/    /' | tee -a "$RUN_LOG"

#--- phase B milestones -------------------------------------------------------
wait_for_serial 'GAES3-INSTALL-VERIFIED\|GAES3-NO-PAYLOAD' 600 && log "installed files verified (+$(elapsed_minutes) min)"
grep -a 'GAES3-MODULE-DIFFERS\|GAES3-TOOL-DIFFERS\|GAES3-STALE\|GAES3-NO-\|GAES3-TRACE' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
if wait_for_serial 'GAES3-SELFTEST-RC' 900; then
    log "PROV_RSA_AES self-test:"; grep -a 'AESPROV:\|GAES3-SELFTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
wait_for_serial 'GAES3-LAUNCH-SETUP' 600 && log "Office setup launched through ExSpoof (+$(elapsed_minutes) min)"
log "waiting for Office setup to return"
if wait_for_serial 'GAES3-SETUP-RETURNED' 14400; then
    log "setup returned (+$(elapsed_minutes) min): $(grep -a 'GAES3-SETUP-RETURNED' "$SERIAL_LOG" | tr -d '\r')"
else
    log "WARNING: setup did not return in the window (+$(elapsed_minutes) min)"
fi
wait_for_serial 'GAES3-DONE' 1800 && log "logs collected, /dstatus done (+$(elapsed_minutes) min)"
grep -a 'GAES3-DSTATUS\|GAES3-NO-OSPPVBS' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
drive_guest shot "$SCREENSHOT_NAME"

#--- graceful power-down (the FAT32 data disk is then readable offline) -------
log "graceful power-down (+$(elapsed_minutes) min)"
python3 -I "$QMP_HELPER" powerdown >/dev/null 2>&1
for _ in $(seq 1 60); do qemu_alive || break; sleep 3; done
if qemu_alive; then log "guest did not power off; stopping qemu"; kill -TERM "$(cat "$QEMU_PID_FILE")"; sleep 8; fi
qemu_alive && kill -9 "$(cat "$QEMU_PID_FILE")"
rm -f "$QEMU_PID_FILE"
log "done (+$(elapsed_minutes) min)"
