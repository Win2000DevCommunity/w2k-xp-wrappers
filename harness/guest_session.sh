#!/bin/bash
#============================================================================
# guest_session.sh -- the shared pieces of the harness scripts that drive a
# Windows 2000 guest in QEMU: start the VM in its own session, wait for the
# logon screen, log on, run a command from Start -> Run, watch COM1 for the
# markers the guest's batches write, and power the guest down.
#
# Sourced (not run) by harness/run-acceptance.sh and harness/run-guest-batch.sh.
# The sourcing script sets, before sourcing:
#     REPO_DIR, SERIAL_LOG, RUN_LOG, QEMU_PID_FILE, QEMU_STDERR_LOG
# and may override QMP_SOCKET / QEMU_BINARY. EXW_PROCESSORS (default 1) is
# the number of processors the guest gets: more than one only for a system
# image whose computer type was switched to "ACPI Multiprocessor PC" in Device
# Manager (the masters are uniprocessor installations). EXW_MEMORY_MB (default
# 1024) is the guest's memory in megabytes, for programs that want more room
# (Adobe Creative Suite 4's setup lists 1 GB as its minimum; its lab runs used
# 1536). QEMU_EXTRA_ARGS, when
# set, is added to the QEMU command line -- e.g. "-nic user,model=rtl8139,restrict=on"
# gives the guest a network card Windows 2000 and Windows XP both have a
# driver for (QEMU's default card has none on either), on an isolated
# user-mode network. The guest is driven over QMP with
# harness/drive.py (screenshots, clicks, typing); diagnostics/qf.py reads the
# block statistics and sends the ACPI power button.
#============================================================================

VM_DIR="${VM_DIR:-/home/claude/vm}"
QEMU_BINARY="${QEMU_BINARY:-qemu-system-i386}"
QMP_SOCKET="${QMP_SOCKET:-$VM_DIR/mon-fresh.sock}"     # the socket drive.py / qf.py use
export QMP_SOCKET                                         # drive.py reads it
GDB_PORT="${EXW_GDB_PORT:-1234}"                          # QEMU's gdb stub (a second instance: another port)
GUEST_DRIVER="$REPO_DIR/harness/drive.py"
QMP_HELPER="$REPO_DIR/diagnostics/qf.py"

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

# The format of a disk image: qcow2 when the file starts with QEMU's qcow2
# signature ("QFI" 0xFB) -- a copy-on-write overlay over a raw master, such as
# a master switched to the multiprocessor computer type kept beside the
# uniprocessor one -- raw otherwise.
disk_image_format() {
    if [ "$(head -c 4 "$1" | od -An -tx1 | tr -d ' \n')" = "514649fb" ]; then echo qcow2; else echo raw; fi
}

# start_guest SYSTEM_IMAGE DATA_IMAGE -- boot the two disks in QEMU (the data
# disk raw, the system disk raw or a qcow2 overlay), in its own session
# (setsid), so a monitoring script can stop and restart without taking the VM
# down; then wait until the boot settles (C: reads stop growing once the logon
# screen is idle). EXW_PROCESSORS processors (default 1: the masters were
# installed with the uniprocessor HAL); the processor model is EXW_CPU
# (default pentium3, as the masters were installed; a model with SSE2 --
# Conroe, say -- for the tests of Windows XP's SSE2 math routines). A gdb stub listens on :$GDB_PORT
# (EXW_GDB_PORT, default 1234) for live debugging.
start_guest() {
    local system_image="$1" data_image="$2" previous_read=-1 stable_samples=0 sample current_read
    : > "$SERIAL_LOG"; rm -f "$QMP_SOCKET"
    setsid "$QEMU_BINARY" -machine pc -accel tcg -m "${EXW_MEMORY_MB:-1024}" -cpu "${EXW_CPU:-pentium3}" -smp "${EXW_PROCESSORS:-1}" \
        -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
        -drive file="$system_image",if=ide,index=0,media=disk,format="$(disk_image_format "$system_image")" \
        -drive file="$data_image",if=ide,index=1,media=disk,format=raw \
        -boot order=c -vga cirrus -display none -rtc base=localtime \
        -usb -device usb-tablet,id=tablet -gdb tcp::"$GDB_PORT" ${QEMU_EXTRA_ARGS:-} \
        -qmp unix:"$QMP_SOCKET",server,nowait \
        -serial file:"$SERIAL_LOG" > "$QEMU_STDERR_LOG" 2>&1 < /dev/null &
    echo $! > "$QEMU_PID_FILE"
    log "qemu pid $(cat "$QEMU_PID_FILE") (${EXW_PROCESSORS:-1} processor(s), ${EXW_MEMORY_MB:-1024} MB); waiting for the QMP socket"
    for _ in $(seq 1 30); do [ -S "$QMP_SOCKET" ] && break; sleep 1; done
    for sample in $(seq 1 70); do
        sleep 12
        current_read=$(system_disk_read_mib); current_read=${current_read:-0}
        if [ "$current_read" = "$previous_read" ]; then stable_samples=$((stable_samples + 1)); else stable_samples=0; fi
        # Past the boot loader (a booted, idle W2K has read well over 50 MiB).
        [ "$stable_samples" -ge 2 ] && [ "$sample" -ge 3 ] && [ "$current_read" -ge 50 ] && break
        previous_read="$current_read"
    done
    log "boot settled (C: read $(system_disk_read_mib) MiB, +$(elapsed_minutes) min)"
}

# Log on with the blank administrator password of the masters, and verify that
# the logon really happened. Ctrl+Alt+Del first in case the "press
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
#
# The Run box opens pre-filled with the most recent command (its MRU), however
# long: the field is emptied by selecting everything in it (End, Shift+Home) and
# deleting the selection -- a fixed number of backspaces would leave the tail of
# a long earlier command in front of the new one (an upgrade run's machine has
# the previous run's command there). The AutoComplete list the MRU may raise
# selects nothing by itself, so Enter runs exactly the typed text.
run_from_start_menu() {
    local command_line="$1"
    drive_guest click 30 586; sleep 3          # Start
    drive_guest click 83 518; sleep 3          # Run...
    drive_guest click 190 481; sleep 1         # the Open: field
    drive_guest key end; sleep 0.5
    drive_guest key shift+home; sleep 0.5
    drive_guest key delete; sleep 1
    drive_guest type "$command_line"; sleep 2
    drive_guest key ret
}

# Graceful power-down (ACPI power button), so the FAT32 data disk is readable
# offline; hard stop only if the guest does not power off within three minutes.
# A guest that does not power off is usually held by a window on the screen (a
# program asking to be ended, an error report): the screen is kept as
# /tmp/claude-0/w2kshots/poweroff-blocked-HHMMSS.png before qemu is stopped.
power_down_guest() {
    python3 -I "$QMP_HELPER" powerdown >/dev/null 2>&1
    for _ in $(seq 1 60); do qemu_alive || break; sleep 3; done
    if qemu_alive; then
        local blocked_screen="poweroff-blocked-$(date +%H%M%S)"
        drive_guest shot "$blocked_screen"
        log "guest did not power off (screen: $blocked_screen.png); stopping qemu"
        kill -TERM "$(cat "$QEMU_PID_FILE")"; sleep 8
    fi
    qemu_alive && kill -9 "$(cat "$QEMU_PID_FILE")"
    rm -f "$QEMU_PID_FILE"
}
