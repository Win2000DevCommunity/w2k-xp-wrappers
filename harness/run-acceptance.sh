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
#            PROV_RSA_AES self-test, goes through the installer's MSXML 6.0 and
#            3.0 (MSXMLT.VBS), then the silent ProPlus
#            install through the INSTALLED spoof tools (ExCompatCfg + ExSpoof),
#            collects the Installer/SPP/userenv logs into <data>\LOGS, and
#            checks the installed Office (OFFCHECK.BAT): Office's WMI provider
#            through Side-by-Side, the licensing state with Office's own
#            OSPP.VBS /dstatus, every application's start-up (OFFSMOKE.EXE, one
#            screenshot per application), the WMI / Dr. Watson / event logs.
#
# Inputs: the clean master (never booted by this script; a sparse copy is made
# per run) and the data disk built by harness/build-exwdata.sh.
#
# UPGRADE run (--upgrade): the master is a machine on which an earlier run left
# ExWrapper and Office installed (EXW_MASTER_IMAGE, required), with that run's
# data disk refreshed by `build-exwdata.sh --refresh` (EXW_DATA_IMAGE): phase A
# upgrades ExWrapper with the CURRENT installer, and phase B (mode CHECK) skips
# the Office install and checks the existing installation. This is both the
# quick way to re-test the Office applications after a change and the upgrade
# path users take.
#
# SEVERAL PROCESSORS (EXW_PROCESSORS=N): the guest gets N processors. The
# masters are uniprocessor installations, so the master must first be switched
# the way a user does it -- Device Manager, Computer, "ACPI Uniprocessor PC",
# Update Driver, "ACPI Multiprocessor PC" -- which replaces the kernel, the HAL
# and the uniprocessor builds of ntdll.dll, kernel32.dll, winsrv.dll and
# win32k.sys (ExWrapper's augmented ones among them) with the multiprocessor
# builds from the driver cache. Keep such a master as a qcow2 overlay over the
# uniprocessor one (qemu-img create -f qcow2 -b MASTER -F raw ...): the run
# copies the overlay, and start_guest boots a qcow2 system image as such. An
# --upgrade run on it is the user's path after the switch: run ExWrapper's
# setup again, which augments the multiprocessor builds.
#
# DUALVIEW (EXW_DUALVIEW=1): the guest gets two more display adapters (QEMU's
# bochs-display) for XPDVT.EXE, the test of Windows XP's DualView. Windows asks
# for a driver for them at each logon, so the applications' screenshots show
# its wizard: a run of its own for this test.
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
#         run-acceptance.sh --upgrade  upgrade run (see above)
#         run-acceptance.sh --resume   keep the running VM, continue waiting
#                                      (add --upgrade when resuming one)
#============================================================================
set -u

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VM_DIR=/home/claude/vm
CLEAN_MASTER_IMAGE="${EXW_MASTER_IMAGE:-$VM_DIR/w2kinstall/w2kclean-ru1.img}"
RUN_IMAGE="$VM_DIR/w2kinstall/w2krun-acceptance.img"
DATA_IMAGE="${EXW_DATA_IMAGE:-$VM_DIR/exwdata.img}"
SERIAL_LOG="$VM_DIR/acceptance-serial.log"
QEMU_STDERR_LOG="$VM_DIR/acceptance-qemu.log"
QEMU_PID_FILE="$VM_DIR/acceptance-qemu.pid"
RUN_LOG="$VM_DIR/acceptance-run.log"
TEST_DISC="$VM_DIR/acceptance-disc.iso"
USB_TEST_DEVICES="$REPO_DIR/harness/usb_test_devices.py"
USB_TEST_SOCKETS="$VM_DIR/acceptance-usb"
USB_TEST_LOG="$VM_DIR/acceptance-usb.log"
SCREENSHOT_NAME=acceptance-last
# shellcheck source=guest_session.sh
. "$REPO_DIR/harness/guest_session.sh"

RESUME_RUNNING_VM=0
UPGRADE_RUN=0
for argument in "$@"; do
    case "$argument" in
        --resume)  RESUME_RUNNING_VM=1 ;;
        --upgrade) UPGRADE_RUN=1 ;;
        *) echo "unknown argument: $argument" >&2; exit 2 ;;
    esac
done
# Phase B's mode (GINST.BAT hands it on): empty = install Office, CHECK = check only.
PHASE_B_MODE=""
if [ "$UPGRADE_RUN" = 1 ]; then
    PHASE_B_MODE=CHECK
    # never check a machine without Office by accident: the master must be named
    [ -n "${EXW_MASTER_IMAGE:-}" ] || { echo "--upgrade needs EXW_MASTER_IMAGE (an image with ExWrapper + Office installed)" >&2; exit 2; }
fi

#--- resume or fresh start ---------------------------------------------------
if [ "$RESUME_RUNNING_VM" = 1 ]; then
    qemu_alive || { echo "no running acceptance VM to resume" >&2; exit 1; }
    log "resuming monitoring of the running VM (pid $(cat "$QEMU_PID_FILE"))"
else
    qemu_alive && { echo "an acceptance VM is already running (pid $(cat "$QEMU_PID_FILE")); use --resume" >&2; exit 1; }
    [ -f "$CLEAN_MASTER_IMAGE" ] || { echo "missing clean master $CLEAN_MASTER_IMAGE" >&2; exit 1; }
    [ -f "$DATA_IMAGE" ]         || { echo "missing data disk $DATA_IMAGE (harness/build-exwdata.sh)" >&2; exit 1; }
    : > "$RUN_LOG"
    # A fresh test image from the clean master every run; the master itself is
    # never booted, so it stays a known-good SP4 + Rollup 1 baseline.
    rm -f "$RUN_IMAGE"
    cp --sparse=always "$CLEAN_MASTER_IMAGE" "$RUN_IMAGE" || { log "image copy failed"; exit 1; }
    log "boot: fresh copy of $(basename "$CLEAN_MASTER_IMAGE") + data disk $(basename "$DATA_IMAGE")${PHASE_B_MODE:+ (upgrade run, phase B mode $PHASE_B_MODE)}"
    [ "${EXW_DUALVIEW:-0}" = 1 ] &&
        export QEMU_EXTRA_ARGS="${QEMU_EXTRA_ARGS:-} -device bochs-display -device bochs-display"
    # A data disc for the CD-ROM part of the control-code test (XPCODES.EXE): the
    # repository's own documents.
    rm -f "$TEST_DISC"
    if genisoimage -quiet -V EXWTEST -J -r -o "$TEST_DISC" "$REPO_DIR"/*.md; then
        export QEMU_EXTRA_ARGS="${QEMU_EXTRA_ARGS:-} -drive file=$TEST_DISC,if=ide,index=2,media=cdrom,readonly=on"
    else
        log "WARNING: no data disc (genisoimage is missing): XPCODES.EXE will miss it"
    fi
    # A USB controller for the test of Microsoft's USB descriptors (MSDESC.EXE); what will be
    # plugged into it waits for its program, which is started when the test is ready.
    mkdir -p "$USB_TEST_SOCKETS"
    export QEMU_EXTRA_ARGS="${QEMU_EXTRA_ARGS:-} -device pci-ohci,id=usbtest,num-ports=15 $(python3 "$USB_TEST_DEVICES" --qemu-arguments "$USB_TEST_SOCKETS" usbtest.0)"
    start_guest "$RUN_IMAGE" "$DATA_IMAGE"

    log "logging on"; log_on; drive_guest shot "$SCREENSHOT_NAME"
fi

#--- phase A: GINST.BAT, wherever the data disk landed ------------------------
# The data disk's letter depends on the image's MountedDevices, so the command
# runs GINST.BAT from whichever drive holds it.
FIND_AND_RUN_GINST="cmd /c for %d in (D E F G H I) do @if exist %d:\\GINST.BAT call %d:\\GINST.BAT $PHASE_B_MODE"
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
grep -a 'GAES3-MODULE-DIFFERS\|GAES3-WBEM-DIFFERS\|GAES3-TOOL-DIFFERS\|GAES3-XPSYS-DIFFERS\|GAES3-SYSDLL-DIFFERS\|GAES3-SYSAUG-COUNT\|GAES3-SETUPLOG\|GAES3-STALE\|GAES3-NO-\|GAES3-TRACE' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
if wait_for_serial 'GAES3-SELFTEST-RC' 900; then
    log "PROV_RSA_AES self-test:"; grep -a 'AESPROV:\|GAES3-SELFTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-FILECOPY-RC' 300; then
    log "CopyFileEx (Windows XP flags) test:"; grep -a 'FILECOPY:\|GAES3-FILECOPY' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-CRYPT32-RC' 300; then
    log "crypt32 (Windows XP behaviour) test:"; grep -a 'CRYPT32:\|GAES3-CRYPT32' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-FAULTREP-RC' 300; then
    log "Windows XP error reporting (faultrep.dll, ntdll's loader lock) test:"
    grep -a 'FAULTREP:\|GAES3-FAULTREP' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-NLSINV-RC' 300; then
    log "Windows XP invariant locale (ExNls) test:"
    grep -a 'NLSINV:\|GAES3-NLSINV' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-OLEI8-RC' 900; then
    log "64-bit integer OLE Automation comparison (report: data disk \\LOGS\\OLEI8RPT.TXT):"
    grep -a 'OLEAUTI8:\|GAES3-OLEI8' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-IPHLP-RC' 300; then
    log "Windows XP GetBestInterfaceEx (iphlpapi -> ExWsock) test:"
    grep -a 'IPHLP:\|GAES3-IPHLP' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-CONNEX-RC' 300; then
    log "Windows XP ConnectEx / DisconnectEx / SO_UPDATE_CONNECT_CONTEXT (msafd -> ExWsock) test:"
    grep -a 'CONNECTEX:\|GAES3-CONNEX' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-TCPTAB-RC' 300; then
    log "Windows XP TCP/UDP owner tables (iphlpapi -> ExWsock) test:"
    grep -a 'TCPTABLE:\|GAES3-TCPTAB' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-ADAPTADDR-RC' 300; then
    log "Windows XP GetAdaptersAddresses (iphlpapi -> ExWsock) test:"
    grep -a 'ADAPTADDR:\|GAES3-ADAPTADDR' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-ADDRINFO-RC' 300; then
    log "Windows XP getaddrinfo / getnameinfo (ws2_32 -> ExWsock) test:"
    grep -a 'ADDRINFO:\|GAES3-ADDRINFO' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPLOOKUP-RC' 300; then
    log "Windows XP functions Steam looks up at run time (ntdll, kernel32, hid, psapi, iphlpapi) test:"
    grep -a 'XPLOOKUP:\|GAES3-XPLOOKUP' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-WMIFLAG-RC' 300; then
    log "WMI's locator with Windows XP's connection flags (CLSID_WbemLocator -> ExWbem) test:"
    grep -a 'WMIFLAG:\|GAES3-WMIFLAG' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-JOBCLOSE-RC' 300; then
    log "Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (kernel32 -> ExKernel, ExSvcHost) test:"
    grep -a 'JOBCLOSE:\|GAES3-JOBCLOSE' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-CERTSHA2-RC' 300; then
    log "Windows XP SP3's SHA-2 certificate signatures (crypt32's OID entries, advapi32 -> ExAdvapi) test:"
    grep -a 'CERTSHA2:\|GAES3-CERTSHA2' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-NLATEST-RC' 300; then
    log "Windows XP's Network Location Awareness name space (ExWsock's NS_NLA provider, ws2_32 -> ExWsock, ExSvcHost) test:"
    grep -a 'NLATEST:\|GAES3-NLATEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-DROPSHAD-RC' 300; then
    log "Windows XP's CS_DROPSHADOW and drop shadow (user32 -> ExUser) test:"
    grep -a 'DROPSHADOW:\|GAES3-DROPSHAD' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-ALPHAICO-RC' 300; then
    log "Windows XP's 32-bpp alpha icons and cursors (user32 -> ExUser) test:"
    grep -a 'ALPHAICON:\|GAES3-ALPHAICO' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SHATTR-RC' 300; then
    log "Windows XP's SFGAO_STREAM (shell32 -> ExShell) test:"
    grep -a 'SHELLATTR:\|GAES3-SHATTR' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-CC5TEST-RC' 300; then
    log "Windows XP's Common Controls 6.0 through the manifest (ExKernel's Side-by-Side) test:"
    grep -a 'CC6TEST:\|CC5TEST:\|GAES3-CC6TEST\|GAES3-CC5TEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-VCLSLAZYDLG-RC' 300; then
    log "Windows XP's versioned window classes (user32 -> ExUser) and module contexts (ExNtdll) test:"
    grep -a 'VCLSTEST:\|VCLSMIX:\|VCLSLAZY:\|GAES3-VCLSTEST\|GAES3-VCLSMIX\|GAES3-VCLSLAZY' "$SERIAL_LOG" | \
        tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-PENDTEST-RC' 300; then
    log "A process ends although one of its threads held a lock (ExCore) test:"
    grep -a 'PENDTEST:\|GAES3-PENDTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-IMGLTEST-RC' 300; then
    log "Image lists for both libraries of common controls (ExComctl) test:"
    grep -a 'IMGLTEST:\|GAES3-IMGLTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-INFREGT-RC' 300; then
    log "Modules an INF section registers, as Windows XP does it (ExSetup) test:"
    grep -a 'INFREGT:\|GAES3-INFREGT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-DRVPOLCY-RC' 300; then
    log "Packages signed for the Windows a setup program was given (ExTrust) test:"
    grep -a 'DRVPOLCY:\|GAES3-DRVPOLCY' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SHITEMST-RC' 300; then
    log "Items of the shell and names typed in (ExShell, shell32's 747, 748, 750) test:"
    grep -a 'SHITEMST:\|GAES3-SHITEMST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-DELGFLD-RC' 300; then
    log "Items of shell extensions among those of My Computer (ExShell, delegate folders) test:"
    grep -a 'DELGFLD:\|GAES3-DELGFLD' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-KDLLTEST-RC' 300; then
    log "Windows XP's rule that activation contexts come before the Known DLLs (ExNtos.sys) test:"
    grep -a 'KDLLTEST:\|GAES3-KDLLTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-WMFTEST-RC' 300; then
    log "the Windows Media Format runtime (Windows XP's, set up by the installer) test:"
    grep -a 'WMFTEST:\|GAES3-WMFTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-INKTEST-RC' 300; then
    log "InkBall and the Tablet PC ink platform (set up by the installer from the Tablet PC media) test:"
    grep -a 'INKTEST:\|GAES3-INKTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPPROGT-RC' 600; then
    log "MSConfig and the games of Windows XP (set up by the installer from the Windows XP SP3 media) test:"
    grep -a 'XPPROGRAMS:\|GAES3-XPPROGT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-MANYAPPS-RC' 3600; then
    log "every program of the Start menu at the same time:"
    grep -a 'MANYAPPS:\|GAES3-MANYAPPS' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-COMPOSIT-RC' 300; then
    log "Windows XP's WS_EX_COMPOSITED (user32 -> ExUser) test:"
    grep -a 'COMPOSITED:\|GAES3-COMPOSIT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SUSPPROC-RC' 300; then
    log "Windows XP's NtSuspendProcess / NtResumeProcess (ntdll -> ExNtdll) test:"
    grep -a 'SUSPENDPROCESS:\|GAES3-SUSPPROC' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-PROCFEAT-RC' 300; then
    log "Windows XP's processor features (IsProcessorFeaturePresent; SSE2 from ExNtos.sys) test:"
    grep -a 'PROCFEAT:\|GAES3-PROCFEAT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-FASTCALL-RC' 600; then
    log "Windows XP's fast system calls (ntdll's KiFastSystemCall block; SYSENTER from ExNtos.sys) test:"
    grep -a 'FASTCALL:\|GAES3-FASTCALL' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-WAITALL-RC' 300; then
    log "Windows XP's answer to a satisfied wait for all objects (ntdll's NtWaitForMultipleObjects routine) test:"
    grep -a 'WAITALL:\|GAES3-WAITALL' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-EXTPROC-RC' 300; then
    log "Windows XP's process information answers (classes 57 and 5: ntdll's routine -> ExNtos.sys) test:"
    grep -a 'EXTPROC:\|GAES3-EXTPROC' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-HANDLEX-RC' 300; then
    log "Windows XP's SystemExtendedHandleInformation (class 64: ntdll's routine -> ExNtos.sys) test:"
    grep -a 'HANDLEX:\|GAES3-HANDLEX' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-PNAMES-RC' 300; then
    log "Windows XP's process image names (classes 5 and 57: ntdll's routine -> ExNtos.sys) test:"
    grep -a 'PNAMES:\|GAES3-PNAMES' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-PIMAGE-RC' 300; then
    log "Windows XP's ProcessImageFileName (class 27: ntdll's routine -> ExNtos.sys) and psapi's GetProcessImageFileNameW/A test:"
    grep -a 'PIMAGE:\|GAES3-PIMAGE' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-STACKBT-RC' 300; then
    log "Windows XP's stack traces (RtlCaptureStackBackTrace / RtlWalkFrameChain -> ExNtdll) test:"
    grep -a 'STACKBT:\|GAES3-STACKBT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SIDSTR-RC' 300; then
    log "Windows XP's SID strings (ConvertStringSidToSidW / A -> ExAdvapi) test:"
    grep -a 'SIDSTR:\|GAES3-SIDSTR' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-IMGBASE-RC' 300; then
    log "Every loaded DLL at the address it is linked for (augmented system DLLs placed by the installer; the module block) test:"
    grep -a 'IMGBASE:\|GAES3-IMGBASE' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-NOIMPORT-RC' 300; then
    log "An image that imports nothing starts with kernel32 (the augmented ntdll's LdrInitializeThunk) test:"
    grep -a 'NOIMPORT:\|GAES3-NOIMPORT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-FIBERS-RC' 300; then
    log "Windows XP's fiber conversion (kernel32 -> ExKernel) and IsGUIThread (user32 -> ExUser) test:"
    grep -a 'FIBERS:\|GAES3-FIBERS' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-ATTACHC-RC' 300; then
    log "Windows XP's AttachConsole (kernel32 -> ExKernel, the console server -> ExConsrv) test:"
    grep -a 'ATTACHC:\|GAES3-ATTACHC' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-LAYERPLAIN-RC' 300; then
    log "Windows XP's layer inheritance (__COMPAT_LAYER; ExSpoof -> ExCompat) test:"
    grep -a 'LAYERINH: PASS\|LAYERINH: FAIL\|LAYERINH: RESULT\|GAES3-LAYER' "$SERIAL_LOG" | tr -d '\r' |
        sed 's/^/    /' | tee -a "$RUN_LOG"
fi
# WTSSESS.EXE also dumps every raw answer ("WTSSESS: DUMP ..."), the reference
# for a comparison with Windows XP; the run log keeps the checks.
if wait_for_serial 'GAES3-WTSSESS-RC' 300; then
    log "The machine's sessions through wtsapi32 (WTSEnumerateSessions / WTSQuerySessionInformation -> ExAdvapi) test:"
    grep -a 'WTSSESS: PASS\|WTSSESS: FAIL\|WTSSESS: RESULT\|GAES3-WTSSESS' "$SERIAL_LOG" | tr -d '\r' |
        sed 's/^/    /' | tee -a "$RUN_LOG"
fi
# SVCSESS.EXE locks the workstation to see WTS_SESSION_LOCK arrive, then asks
# for it to be unlocked (Ctrl+Alt+Del and the empty password, as at logon) to
# see WTS_SESSION_UNLOCK; the tests after it need the desktop again.
if wait_for_serial 'SVCSESS: LOCKED' 300; then
    log "unlocking the workstation for SVCSESS.EXE"
    sleep 5
    drive_guest key ctrl+alt+delete; sleep 6
    drive_guest key ret
fi
if wait_for_serial 'GAES3-SVCSESS-RC' 400; then
    log "Windows XP's session-change notifications (service -> ExAdvapi, window -> ExUser, source ExWinlogon) test:"
    grep -a 'SVCSESS:\|GAES3-SVCSESS' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
# SVCJOIN.EXE's services were created in phase A and did their work while Windows
# started; here it waits for them to have finished (at most five minutes).
if wait_for_serial 'GAES3-SVCJOIN-RC' 500; then
    log "the service controller serves programs while Windows starts (services.exe -> ExAdvapi) test:"
    grep -a 'SVCJOIN:\|GAES3-SVCJOIN' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-RAWIN-RC' 300; then
    log "Windows XP raw input (user32 -> ExUser) test:"
    grep -a 'RAWINPUT:\|GAES3-RAWIN' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-RAWPTR-RC' 300; then
    log "the mice's own records for raw input (ExUser <-> ExNtos.sys) test:"
    grep -a 'RAWPTR:\|GAES3-RAWPTR' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-IDESRCH-RC' 400; then
    log "Windows XP's quick search for the drives of an IDE channel (atapi.sys -> ExNtos.sys) test:"
    grep -a 'IDESRCH:\|GAES3-IDESRCH' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-CREDUI-RC' 300; then
    log "Windows XP credential prompt (credui.dll) and advapi32's Credp helpers (ExAdvapi) test:"
    grep -a 'CREDUI:\|GAES3-CREDUI' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-STGOPT-RC' 300; then
    log "Windows XP STGOPTIONS version 2 (ole32 -> ExOle) test:"
    grep -a 'STGOPT:\|GAES3-STGOPT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPNAMES-RC' 300; then
    log "Windows XP's names for comctl32/shell32/shlwapi ordinal-only exports test:"
    grep -a 'XPNAMES:\|GAES3-XPNAMES' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPEXP-RC' 300; then
    log "Windows XP's msvcrt/kernel32 functions for every program test:"
    grep -a 'XPEXP:\|GAES3-XPEXP' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPK32-RC' 300; then
    log "Windows XP's kernel32 functions published as XP SP3's code (8.3 names, pointers, NUMA, geo, LZ, DebugBreakProcess) test:"
    # 161 checks: the failures, the facts reported and the result
    grep -a 'XPK32: FAIL\|XPK32: INFO\|XPK32: RESULT\|GAES3-XPK32' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPEXP2-RC' 300; then
    log "Windows XP's advapi32 / shell32 / gdi32 functions published in round 2 (hashes, RegSaveKeyEx, ...) test:"
    grep -a 'XPEXP2: FAIL\|XPEXP2: INFO\|XPEXP2: RESULT\|GAES3-XPEXP2' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPLOCN-RC' 300; then
    log "Windows XP's SHSetLocalizedName (shell32, from ExShell) test:"
    grep -a 'XPLOCN: FAIL\|XPLOCN: INFO\|XPLOCN: RESULT\|GAES3-XPLOCN' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-VISTAEH-RC' 300; then
    log "Windows Vista's exception handling in msvcrt (C++ __CxxFrameHandler3/2, EH4 frames, from ExMsvcrt) test:"
    grep -a 'VISTAEH: FAIL\|VISTAEH: INFO\|VISTAEH: RESULT\|GAES3-VISTAEH' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPMSV3-RC' 300; then
    log "Windows XP's msvcrt functions published in round 3 (scanf engine, wide console, __crt* NLS) test:"
    grep -a 'XPMSV3: FAIL\|XPMSV3: INFO\|XPMSV3: RESULT\|GAES3-XPMSV3' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPNTD3-RC' 300; then
    log "Windows XP's ntdll functions published in round 3 (lock-free SList, debug-print filter) test:"
    grep -a 'XPNTD3: FAIL\|XPNTD3: INFO\|XPNTD3: RESULT\|GAES3-XPNTD3' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-TRACEG-RC' 300; then
    log "Windows XP's EnumerateTraceGuids (over Windows 2000's WMI service) test:"
    grep -a 'TRACEG: FAIL\|TRACEG: INFO\|TRACEG: RESULT\|GAES3-TRACEG' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPSETUP-RC' 300; then
    log "setupapi's Windows XP names (Windows 2000's renamed functions, ExSetup's Windows XP code) test:"
    grep -a 'XPSETUP: FAIL\|XPSETUP: INFO\|XPSETUP: RESULT\|GAES3-XPSETUP' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-CATRMT-RC' 300; then
    log "Windows XP's catalog administrator functions (ExTrust) test:"
    grep -a 'CATRMT: FAIL\|CATRMT: RESULT\|GAES3-CATRMT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-RPCUNRT-RC' 300; then
    log "Windows XP's RpcServerUnregisterIfEx (ExRpcrt4) test:"
    grep -a 'RPCUNRT: FAIL\|RPCUNRT: RESULT\|GAES3-RPCUNRT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-RPCCALLR-RC' 300; then
    log "The identity of an RPC server's caller (ExRpcrt4, RpcServerInqCallAttributesW and A) test:"
    grep -a 'RPCCALLR:\|GAES3-RPCCALLR' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-LOGONEXT-RC' 300; then
    log "Windows XP's LogonUserEx as LocalSystem (ExAdvapi) test:"
    grep -a 'LOGONEXT: FAIL\|LOGONEXT: RESULT\|GAES3-LOGONEXT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-KRNLVERSPOOF-RC' 600; then
    log "the kernel image's version for a program that is given Windows XP (ExCompat, ExSpoof) test:"
    grep -a 'KRNLVER: FAIL\|KRNLVER: RESULT\|GAES3-KRNLVER' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-MSIUI-RC' 600; then
    log "Windows Installer's external user interface (message resources in MUI\\<language>) test:"
    grep -a 'MSIUI: FAIL\|MSIUI: RESULT\|GAES3-MSIUI' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-PKGVER-RC' 1800; then
    log "Windows Installer follows the program: what packages are told (msi.dll -> ExMsi) test:"
    grep -a 'PKGVER: FAIL\|PKGVER: RESULT\|GAES3-PKGVER' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-NEWERNT-RC' 900; then
    log "\"Run as newer NT\" (ExSpoof /newer, ExSpoofGui /newer, ExCompat, Setup's menu entries) test:"
    grep -a 'NEWERNT: FAIL\|NEWERNT: RESULT\|GAES3-NEWERNT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-PRNDRV-RC' 300; then
    log "AddPrinterDriverEx's APD_COPY_FROM_DIRECTORY (winspool -> ExSpool) test:"
    grep -a 'PRNDRV: FAIL\|PRNDRV: RESULT\|GAES3-PRNDRV' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SSE2MATH-RC' 300; then
    log "msvcrt's Windows XP SSE2 math routines (-> ExMsvcrt) test:"
    grep -a 'SSE2MATH: FAIL\|SSE2MATH: INFO\|SSE2MATH: RESULT\|GAES3-SSE2MATH' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-ACCTNAME-RC' 300; then
    log "Windows XP's service accounts by name and by SID (advapi32 -> ExAdvapi) test:"
    grep -a 'ACCTNAME: FAIL\|ACCTNAME: RESULT\|GAES3-ACCTNAME' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SVCACCT-RC' 600; then
    log "services that run as LocalService and NetworkService, made, changed, read and started (advapi32 -> ExAdvapi) test:"
    grep -a 'SVCACCT: FAIL\|SVCACCT: INFO\|SVCACCT: RESULT\|GAES3-SVCACCT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SAFERTOK-RC' 300; then
    log "Windows XP's Safer token computation and NtCompareTokens (advapi32 -> ExAdvapi, ntdll -> ExNtdll) test:"
    grep -a 'SAFERTOK: FAIL\|SAFERTOK: RESULT\|GAES3-SAFERTOK' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SVCPROFT-RC' 400; then
    log "the service accounts' profiles as Windows XP's userenv makes them (advapi32 -> ExAdvapi) test:"
    grep -a 'SVCPROFT: FAIL\|SVCPROFT: RESULT\|GAES3-SVCPROFT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-KAVUTEST-RC' 300; then
    log "Kaspersky Anti-Virus 2019's user-mode needs from Windows XP (psapi, crypt32, rpcrt4, setupapi, ntdll) test:"
    grep -a 'KAVUTEST: FAIL\|KAVUTEST: RESULT\|GAES3-KAVUTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SYSPARAM-RC' 300; then
    log "Windows XP's per-user system parameters and IsWindowInDestroy (user32 -> ExUser) test:"
    grep -a 'SYSPARAM: FAIL\|SYSPARAM: RESULT\|GAES3-SYSPARAM' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-TSFTEST-RC' 300; then
    log "Windows XP's Text Services Framework (msctf.dll) and RtlUnhandledExceptionFilter test:"
    grep -a 'TSFTEST: FAIL\|TSFTEST: INFO\|TSFTEST: RESULT\|GAES3-TSFTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPKTEST-RC' 300; then
    log "Windows XP's kernel exports for drivers built for Windows XP (ExNtos.sys) test:"
    grep -a 'XPKTEST: FAIL\|XPKTEST: RESULT\|GAES3-XPKTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPWMIT-RC' 300; then
    log "Windows XP's contract for a WMI provider that registers a callback (ExNtos.sys) test:"
    grep -a 'XPWMIT: FAIL\|XPWMIT: INFO\|XPWMIT: RESULT\|GAES3-XPWMIT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPTRACE-RC' 600; then
    log "Windows XP's event tracing and WMI functions, for programs and drivers (ExAdvapi, ExNtdll, ExNtos.sys) test:"
    grep -a 'XPTRACE: FAIL\|XPTRACE: RESULT\|GAES3-XPTRACE' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPCODES-RC' 900; then
    log "Windows XP's device control codes for Windows 2000's drivers (ExNtos.sys) test:"
    grep -a 'XPCODES: FAIL\|XPCODES: RESULT\|GAES3-XPCODES' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPCODES-STRESS-RC' 300; then
    log "the same codes from many threads at once:"
    grep -a 'XPCODES: FAIL\|XPCODES: RESULT\|GAES3-XPCODES-STRESS' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tail -2 | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPWMIC-RC' 3600; then
    log "Windows XP's WMI classes (ExWmiPrv.exe, ExWbem.dll, wmicookr.dll) test:"
    grep -a 'XPWMIC: FAIL\|XPWMIC: RESULT\|GAES3-XPWMIC' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPWMIC-STRESS-RC' 900; then
    log "the same classes from many threads at once:"
    grep -a 'XPWMIC: FAIL\|XPWMIC: RESULT\|GAES3-XPWMIC-STRESS' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tail -2 | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPWMIS-RC' 900; then
    log "Windows XP's WMI scripting objects (wbemdisp.dll 1.2) test:"
    grep -a 'XPWMIS: FAIL\|XPWMIS: RESULT\|GAES3-XPWMIS' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPWMICMD-DONE' 1800; then
    log "Windows XP's command wmic test (every line: data disk \\LOGS\\XPWMICMD.TXT):"
    grep -a 'XPWMICMD: FAIL\|XPWMICMD: RESULT\|GAES3-XPWMICMD-RC' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPPNPT-RC' 300; then
    log "Windows XP's rule for a Plug and Play driver started before any device uses it (ExNtos.sys) test:"
    grep -a 'XPPNPT: FAIL\|XPPNPT: INFO\|XPPNPT: RESULT\|GAES3-XPPNPT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPDRVST-RC' 300; then
    log "A vendor's own Windows 2000 settings written before its driver's DriverEntry (ExNtos.sys) test:"
    grep -a 'XPDRVST: FAIL\|XPDRVST: INFO\|XPDRVST: RESULT\|GAES3-XPDRVST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPHIDT-RC' 900; then
    log "Windows XP's HidNotifyPresence, DllInitialize and DllUnload of hidclass.sys (ExNtos.sys) test:"
    grep -a 'XPHIDT: FAIL\|XPHIDT: RESULT\|GAES3-XPHIDT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-DEVREST-RC' 400; then
    log "Windows XP's restart of a device whose driver has reported a failure (ExNtos.sys) test:"
    grep -a 'DEVREST: FAIL\|DEVREST: RESULT\|GAES3-DEVREST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-DRVMODEL-RC' 400; then
    log "The models section an INF has for Windows XP (ExSetup) test:"
    grep -a 'DRVMODEL: FAIL\|DRVMODEL: RESULT\|GAES3-DRVMODEL' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'MSDESC: READY\|GAES3-MSDESC-RC' 400 && ! serial_has 'GAES3-MSDESC-RC'; then
    setsid python3 "$USB_TEST_DEVICES" --log "$USB_TEST_LOG" "$USB_TEST_SOCKETS" > /dev/null 2>&1 < /dev/null &
    usb_test_devices_pid=$!
fi
if wait_for_serial 'GAES3-MSDESC-RC' 900; then
    log "USB devices that say themselves which driver they are for, Microsoft's descriptors (ExNtos.sys) test:"
    grep -a 'MSDESC: FAIL\|MSDESC: RESULT\|GAES3-MSDESC' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
[ -n "${usb_test_devices_pid:-}" ] && kill "$usb_test_devices_pid" 2> /dev/null
if wait_for_serial 'GAES3-SDDLTXT-RC' 400; then
    log "Windows XP's security descriptors as text (ExAdvapi) test:"
    grep -a 'SDDLTXT: FAIL\|SDDLTXT: RESULT\|GAES3-SDDLTXT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SVCHTEST-RC' 400; then
    log "Windows XP's service host (ExAdvapi in svchost.exe) test:"
    grep -a 'SVCHTEST: FAIL\|SVCHTEST: RESULT\|GAES3-SVCHTEST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-USERNAME-RC' 400; then
    log "GetUserName for a thread that acts for a client, at every level (ExAdvapi) test:"
    grep -a 'USERNAME: FAIL\|USERNAME: RESULT\|GAES3-USERNAME' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-MODREF-RC' 400; then
    log "references to DLLs, and DLLs that come and go (ExKernel, ExNtdll) test:"
    grep -a 'MODREF: FAIL\|MODREF: RESULT\|GAES3-MODREF' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-HIVEUNL-RC' 600; then
    log "NtUnloadKeyEx, a registry hive that is still in use (ExNtdll, ExNtos.sys) test:"
    grep -a 'HIVEUNL: FAIL\|HIVEUNL: RESULT\|GAES3-HIVEUNL' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SHORTNAM-RC' 600; then
    log "SetFileShortName, another 8.3 name for a file (ExKernel, ExNtos.sys) test:"
    grep -a 'SHORTNAM: FAIL\|SHORTNAM: RESULT\|GAES3-SHORTNAM' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPBASEFN-RC' 600; then
    log "Windows XP's smaller ntdll and kernel32 functions (ExNtdll, ExKernel) test:"
    grep -a 'XPBASEFN: FAIL\|XPBASEFN: RESULT\|GAES3-XPBASEFN' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-IDLETASK-RC' 600; then
    log "Windows XP's idle tasks (ExAdvapi, ExSvcHost) test:"
    grep -a 'IDLETASK: FAIL\|IDLETASK: RESULT\|GAES3-IDLETASK' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPCRED-RC' 600; then
    log "Windows XP's stored credentials (ExAdvapi) test:"
    grep -a 'XPCRED: FAIL\|XPCRED: RESULT\|GAES3-XPCRED' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-SAFERPOL-RC' 600; then
    log "Windows XP's software restriction policies (ExAdvapi) test:"
    grep -a 'SAFERPOL: FAIL\|SAFERPOL: RESULT\|GAES3-SAFERPOL' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-DNSCONF-RC' 600; then
    log "the DNS client's configuration (ExDnsapi) test:"
    grep -a 'DNSCONF: FAIL\|DNSCONF: RESULT\|GAES3-DNSCONF' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-AUTOPLAY-RC' 600; then
    log "programs that refuse AutoPlay (ExShell, Explorer) test:"
    grep -a 'AUTOPLAY: FAIL\|AUTOPLAY: RESULT\|GAES3-AUTOPLAY' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
# CONSNOTE.EXE locks the workstation as SVCSESS.EXE does, and waits for it to be
# unlocked.
if wait_for_serial 'CONSNOTE: LOCKED' 300; then
    log "unlocking the workstation for CONSNOTE.EXE"
    sleep 5
    drive_guest key ctrl+alt+delete; sleep 6
    drive_guest key ret
fi
if wait_for_serial 'GAES3-CONSNOTE-RC' 600; then
    log "winsta's console notifications (ExUser, ExAdvapi) test:"
    grep -a 'CONSNOTE: FAIL\|CONSNOTE: RESULT\|GAES3-CONSNOTE' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-XPDVT-RC' 1200; then
    log "Windows XP's DualView, one adapter with two displays (ExNtos.sys) test$([ "${EXW_DUALVIEW:-0}" = 1 ] || echo ", skipped without the adapter (EXW_DUALVIEW=1)"):"
    grep -a 'XPDVT: FAIL\|XPDVT: RESULT\|GAES3-XPDVT' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-UXTHEME-RC' 300; then
    log "uxtheme.dll in the classic state (ExUxTheme, Windows XP's uxtheme with no visual style) test:"
    grep -a 'UXTHEME:\|GAES3-UXTHEME' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-D3D9-RC' 300; then
    log "Direct3D 9 / 8 and their kernel road (gdi32 DdEntry1..56 -> ExGdi) test:"
    grep -a 'D3D9:\|GAES3-D3D9' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-DEVMODE-RC' 300; then
    log "Windows XP printer DEVMODE check (winspool -> ExSpool) test:"
    grep -a 'DEVMODE:\|GAES3-DEVMODE' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-ADSSD-RC' 300; then
    log "Windows XP's activeds #29 / #30 (activeds -> ExAds) test (dumps: data disk \\LOGS\\ADSSD.TXT):"
    grep -a 'ADSSD:\|GAES3-ADSSD' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-MDUMP-RC' 900; then
    log "Windows XP minidump writer and reader (ExDbghelp) comparison (differing dumps: data disk \\MDUMPS):"
    grep -a 'MDUMP:\|GAES3-MDUMP' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-FILETRST-RC' 900; then
    log "Windows File Protection's verdict on every protected file, and damaged files put right again (the installer's catalog) test:"
    grep -a 'FILETRST: FAIL\|FILETRST: INFO\|FILETRST: RESULT\|GAES3-FILETRST' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if [ -z "$PHASE_B_MODE" ]; then
    wait_for_serial 'GAES3-LAUNCH-SETUP' 600 && log "Office setup launched through ExSpoof (+$(elapsed_minutes) min)"
    log "waiting for Office setup to return"
    if wait_for_serial 'GAES3-SETUP-RETURNED' 14400; then
        log "setup returned (+$(elapsed_minutes) min): $(grep -a 'GAES3-SETUP-RETURNED' "$SERIAL_LOG" | tr -d '\r')"
    else
        log "WARNING: setup did not return in the window (+$(elapsed_minutes) min)"
    fi
fi

#--- ExVersion: the version functions answered by the module that asks -------
if wait_for_serial 'GAES3-VERSION-RC' 1200; then
    log "ExVersion (kernel32's version functions by the asking module; Office's modules outside Office) test:"
    grep -a 'VERSION:\|GAES3-VERSION-RC' "$SERIAL_LOG" | grep -av 'GAES3-VERSIONGIVEN' | tr -d '\r' | \
        awk '/GAES3-VERSION-RC/{print; exit} {print}' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi
if wait_for_serial 'GAES3-VERSIONGIVEN-RC' 600; then
    log "ExVersion test again, the program given Windows XP SP3 by ExCompat (/given):"
    sed -n '/GAES3-VERSION-RC/,/GAES3-VERSIONGIVEN-RC/p' "$SERIAL_LOG" | grep -a 'VERSION:\|GAES3-VERSIONGIVEN' | \
        tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
fi

#--- the installed Office, checked (OFFCHECK.BAT) -----------------------------
wait_for_serial 'OFFCHECK-DSTATUS-RC\|OFFCHECK-NO-OFFICE' 3600 && log "licensing checked (+$(elapsed_minutes) min):"
grep -a 'GAES3-MSXML\|OFFCHECK-NO-\|OFFCHECK-OSPPWMI\|OFFCHECK-WMIUTILS\|OFFCHECK-DSTATUS' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
# One screenshot per application verdict (the application's own window, or the
# message box that stopped it), taken while the application is still showing.
log "application start-up test running; one screenshot per verdict"
screenshots_taken=0
waited=0
while [ "$waited" -lt 7200 ] && ! serial_has 'OFFCHECK-DONE\|GAES3-DONE'; do
    qemu_alive || break
    verdicts=$(grep -ac 'OSMOKE: .*: \(idle with\|STARTED\|EXITED\|NOT-STARTED\|TIMEOUT\)\|OSMOKE:   popup class' "$SERIAL_LOG")
    while [ "$screenshots_taken" -lt "$verdicts" ]; do
        screenshots_taken=$((screenshots_taken + 1))
        drive_guest shot "acceptance-app-$screenshots_taken"
    done
    # the document round trips: a screenshot once they end (or are ended)
    if [ -z "${documents_shot:-}" ] && serial_has 'OFFCHECK-DOCS-RC'; then
        documents_shot=1
        drive_guest shot "acceptance-documents"
    fi
    sleep 5; waited=$((waited + 5))
done
wait_for_serial 'GAES3-DONE' 1800 && log "Office checked, logs collected (+$(elapsed_minutes) min)"
log "application start-up (OSMOKE), $screenshots_taken screenshot(s) acceptance-app-N:"
grep -a 'OSMOKE: ' "$SERIAL_LOG" | grep -av 'OSMOKE:   module' | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
log "document round trips through the applications' automation (OFFDOC; files: data disk \\LOGS\\OFFDOC, screenshot acceptance-documents):"
grep -a 'OFFDOC: \|OFFCHECK-DOCS' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
drive_guest shot "$SCREENSHOT_NAME"

#--- the power button asks the programs first (PWRBTN.EXE) -------------------
# Windows XP ends the session -- every program gets WM_QUERYENDSESSION and may
# refuse -- when the ACPI power button is pressed; Windows 2000 alone powered
# off at once (ExWinlogon, exwinlogon_power.c). PWRBTN.EXE refuses, so the
# machine must still be running afterwards.
log "power button test: PWRBTN.EXE, then the ACPI power button"
run_from_start_menu "cmd /c for %d in (D E F G H I) do @if exist %d:\\PWRBTN.EXE start %d:\\PWRBTN.EXE"
if wait_for_serial 'PWRBTN: READY' 120; then
    sleep 5
    python3 -I "$QMP_HELPER" powerdown >/dev/null 2>&1
    wait_for_serial 'PWRBTN: RESULT' 180
    if qemu_alive; then log "    the machine is still running after the power button (a program refused)"
    else log "    ERROR: the machine powered off without asking the programs"; fi
    grep -a 'PWRBTN:' "$SERIAL_LOG" | tr -d '\r' | sed 's/^/    /' | tee -a "$RUN_LOG"
    sleep 20      # the cancelled shutdown's dialogs settle
else
    log "WARNING: PWRBTN.EXE did not start"
fi

#--- graceful power-down (the FAT32 data disk is then readable offline) -------
log "graceful power-down (+$(elapsed_minutes) min)"
qemu_alive && power_down_guest
log "done (+$(elapsed_minutes) min)"
