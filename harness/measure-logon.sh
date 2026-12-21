#!/bin/bash
#============================================================================
# measure-logon.sh -- how long Windows 2000 takes to start and to log on, so a
# machine with ExWrapper can be compared with the same machine without it.
#
# Usage:
#   measure-logon.sh SYSTEM_IMAGE DATA_IMAGE TAG [RUNS]
#
# SYSTEM_IMAGE is booted as it is: pass a qcow2 overlay of a master. It must
# already start LOGONTL.EXE at logon (test/logontimeline.c; the data disk's
# LOGONTL.REG, imported once with SETLTL.BAT through run-guest-batch.sh, puts
# it in HKEY_CURRENT_USER's Run key, finding the data disk by itself).
# DATA_IMAGE carries LOGONTL.EXE.
#
# Each run, measured from the host with a fine clock:
#   boot   -- from QEMU's start to the logon screen standing still (the system
#             disk's read counter unchanged for three samples two seconds
#             apart, past the boot loader);
#   logon  -- from the Enter that logs the administrator on to LOGONTL.EXE's
#             first line on COM1: Explorer has started and run the Run key;
# and, from inside Windows, LOGONTL.EXE's timeline: when smss, csrss, winlogon,
# services, lsass, the service hosts and explorer were created, in
# milliseconds after the system started, the CPU time winlogon, services,
# lsass and explorer used, and how many modules an ordinary program loads.
# The results go to $VM_DIR/measure-logon-TAG.log; the guest is powered down
# gracefully after each run. EXW_PROCESSORS (default 1) sets the processor
# count -- an image installed with, or switched to, the multiprocessor HAL --
# and QEMU_EXTRA_ARGS, when set, is added to the QEMU command line (e.g.
# "-nic user,model=rtl8139,restrict=on" for a network adapter, as
# harness/guest_session.sh takes it).
#============================================================================
set -u
[ $# -ge 3 ] || { sed -n '2,28p' "$0" >&2; exit 2; }
SYSTEM_IMAGE="$1"; DATA_IMAGE="$2"; TAG="$3"; RUNS="${4:-2}"

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VM_DIR=/home/claude/vm
SERIAL_LOG="$VM_DIR/measure-logon-serial.log"
QEMU_STDERR_LOG="$VM_DIR/measure-logon-qemu.log"
QEMU_PID_FILE="$VM_DIR/measure-logon-qemu.pid"
RUN_LOG="$VM_DIR/measure-logon-$TAG.log"
# shellcheck source=guest_session.sh
. "$REPO_DIR/harness/guest_session.sh"

now() { date +%s.%N; }
seconds_between() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", b - a }'; }

: > "$RUN_LOG"
for run in $(seq 1 "$RUNS"); do
    qemu_alive && { log "a VM of this script is still running"; exit 1; }
    : > "$SERIAL_LOG"; rm -f "$QMP_SOCKET"
    started=$(now)
    setsid "$QEMU_BINARY" -machine pc -accel tcg -m 1024 -cpu pentium3 -smp "${EXW_PROCESSORS:-1}" \
        -global PIIX4_PM.disable_s3=1 -global PIIX4_PM.disable_s4=1 \
        -drive file="$SYSTEM_IMAGE",if=ide,index=0,media=disk,format="$(disk_image_format "$SYSTEM_IMAGE")" \
        -drive file="$DATA_IMAGE",if=ide,index=1,media=disk,format=raw \
        -boot order=c -vga cirrus -display none -rtc base=localtime \
        -usb -device usb-tablet ${QEMU_EXTRA_ARGS:-} -qmp unix:"$QMP_SOCKET",server,nowait \
        -serial file:"$SERIAL_LOG" > "$QEMU_STDERR_LOG" 2>&1 < /dev/null &
    echo $! > "$QEMU_PID_FILE"
    for _ in $(seq 1 30); do [ -S "$QMP_SOCKET" ] && break; sleep 1; done

    # the logon screen: the read counter still for three samples, past 50 MiB
    previous=-1; still=0; settled=""
    for _ in $(seq 1 600); do
        sleep 2
        current=$(system_disk_read_mib); current=${current:-0}
        if [ "$current" = "$previous" ]; then
            still=$((still + 1))
            [ -z "$settled" ] && settled=$(now)
        else
            still=0; settled=""
        fi
        [ "$still" -ge 3 ] && [ "$current" -ge 50 ] && break
        previous="$current"
    done
    boot_seconds=$(seconds_between "$started" "$settled")

    drive_guest key ctrl+alt+delete; sleep 6
    drive_guest key ret
    entered=$(now)
    logged_on=""
    for _ in $(seq 1 1200); do
        if serial_has "LOGONTL: self"; then logged_on=$(now); break; fi
        sleep 0.5
    done
    wait_for_serial "LOGONTL: DONE" 120 >/dev/null
    if [ -n "$logged_on" ]; then
        logon_seconds=$(seconds_between "$entered" "$logged_on")
    else
        logon_seconds="(no LOGONTL line in 600 s)"
    fi
    log "$TAG run $run: boot ${boot_seconds} s to a still logon screen, logon ${logon_seconds} s from Enter to the Run key"
    tr -d '\r' < "$SERIAL_LOG" | grep -a "LOGONTL:" | sed 's/^/    /' | tee -a "$RUN_LOG" >/dev/null
    sleep 20
    power_down_guest
done
log "$TAG: $RUNS run(s) done"
