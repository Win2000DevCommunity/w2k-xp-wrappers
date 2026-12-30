# Clean W2K / XP install in QEMU (unattended, from ISO)

The VM lab is rebuilt from the uploaded media with **stock QEMU** (`qemu-system-i386`
8.2.2 from apt), not the previous custom build. Two `winnt.sif` details are essential
for a zero-prompt CD-boot install and are easy to get wrong:

1. **W2K uses `ProductID=`, XP uses `ProductKey=`.** Putting `ProductKey` in a W2K
   `winnt.sif` (or `ProductID` in XP's) makes `FullUnattended` stop at the key prompt.
2. **`[Data] MsDosInitiated=0`** for a CD-boot install. With `=1` (the winnt.exe / MS-DOS
   value) W2K text-mode setup uses the floppy/non-CD temp-file path and dies with
   *"Setup cannot find the temporary installation files … floppy disks … are not
   suitable for installing from CD."* even though the floppy only carries `winnt.sif`.

Boot the CD once (`-boot once=d`), press one key at "Press any key to boot from CD";
`once=d` then boots the HD for the GUI phase and the final boot, so no key dance and no
floppy-boot hang. Keys/keys: W2K `DDTPV-TXMX7-BBGJ9-WGY8K-B9GHM`, XP VL
`XCYBK-2B3KV-G8T8F-WXJM7-WCTYT`. Launchers: `launch-w2k-install.sh`, `launch-xp-install.sh`;
answer files: `w2k-winnt.sif`, `xp-winnt.sif`.

## The QEMU + Windows 2000 install loop (and how this config avoids it)

Two things cause the install to loop / never finish on QEMU, both avoided here:

* **MTTCG device-enumeration race.** With multi-threaded TCG (`-smp N`), W2K GUI
  setup's PnP device enumeration races the emulator and can hang or restart the
  "Installing Devices" phase forever. Fix: run **single-CPU TCG** (no `-smp`), so
  device enumeration is deterministic. (The "Installing Devices" view can still
  briefly redraw when the display driver loads and switches video mode — that is
  a repaint, not a loop; disk writes keep climbing and it advances to
  "Networking Settings" → "Installing Components" → "Performing Final Tasks".)
* **CD / floppy re-boot loop.** If the VM boots the CD on every reset it re-enters
  text-mode setup forever; if BIOS boots the leftover `winnt.sif` floppy (it has a
  0x55AA signature but no OS loader) it can fault-reboot. Fix: **`-boot once=d`**
  (CD is the boot device for the first boot only; every reboot then uses the HD),
  and **eject the floppy** once text-mode has copied `winnt.sif` to the HD
  (`eject floppy0` via the monitor), so the final reboots go straight to the HD.

## Update Rollup 1 for Windows 2000 SP4 (KB891861 v2) — install + verify

Installed on the running clean SP4 guest via a tiny data CD, driven over QMP, with a
serial port (`-serial file:...`) to capture completion markers from a batch file that
echoes to `COM1`.

Steps:
1. Build a data ISO carrying the self-extracting update and a launcher:
   - `GO.BAT`: `echo RU1-START >COM1` → `"%~dp0ROLLUP1.EXE" /quiet /norestart /nobackup`
     → `echo RU1-DONE rc=%errorlevel% >COM1`
   - `genisoimage -J -r -V RU1 -o rollup1.iso <dir>`
2. Boot the installed guest from the HD (`-boot order=c`), attach the ISO as the CD,
   add `-usb -device usb-tablet` (so absolute-coordinate mouse clicks work) and
   `-serial file:<log>`.
3. Log on (AdminPassword=`*` → blank; press Enter), close "Getting Started"
   (titlebar X — the tablet makes clicks land), Start → Run → `D:\GO.BAT`.
4. **`/norestart` exits `rc=3010` = ERROR_SUCCESS_REBOOT_REQUIRED** — success, reboot
   pending. Restart from inside the OS (Start → Shut Down → Restart) so the update's
   `PendingFileRenameOperations` replace the in-use system files on the next boot.
5. Verify in-system (no hardcoded paths): a VBScript using
   `FileSystemObject.GetSpecialFolder(1)` (the System folder, so WINNT **or** Windows)
   reads `GetFileVersion(sysdir & "\ntdll.dll")` and echoes it to `COM1`.
   **Rollup 1 present ⇔ `ntdll.dll` / `kernel32.dll` = `5.0.2195.7006`** (SP4 base is
   `5.0.2195.6xxx`).
6. Shut down cleanly (Start → Shut Down → Shut down) and snapshot the HD image:
   `cp --sparse=always w2kclean.img w2kclean-ru1.img`.

Gotcha: the **Run combo box keeps an MRU**; a fresh click does not clear it, so typing
appends to the previous entry (`D:\GO.BATD:\VER.BAT`). Clear it first (End, then hold
Backspace) before typing the next command.

Images kept: `w2kclean-sp4-pristine.img` (SP4 only), `w2kclean-ru1.img` (SP4+RU1 master).

## XP: skip the first-run wizard

XP's `winnt.sif` also needs **`[Unattended] UnattendSwitch=Yes`**; without it a
`FullUnattended` install ends at the "Welcome to Microsoft Windows" first-run wizard
(OOBE), which then wants several manual clicks. (Windows 2000 has no OOBE.) The image
`xpinstall/xpclean-sp3-oobe.img` was captured at that wizard before this was added.

## Long-running VMs: run QEMU in its own session

A VM started from a shell with a plain `nohup … &` belongs to that shell's session and
can be killed when the session is torn down (an XP install died this way the moment an
interrupted command ended). `harness/run-acceptance.sh` therefore starts QEMU with
`setsid` and records its pid; the monitoring part can be stopped and resumed
(`--resume`) without touching the guest.

## Installer-based acceptance run (ExWrapper + Office 2010)

1. `build/build.sh`, `build-excompat.sh`, `build-gui.sh`, `build-setup.sh`,
   `assemble_package.sh` (the package needs `build/sysrepl_rollup1/` and
   `build/msi45_redist/` populated — Microsoft binaries, not in git).
2. `harness/build-exwdata.sh` — one FAT32 data disk (`/home/claude/vm/exwdata.img`) with
   `\ExWrapperSetup\` (the package), `\OFF\` (Office 2010 ProPlus source, unpacked from
   `14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso`), the test batches
   (`GINST.BAT`, `GOFFAES3.BAT`, `CLEANUP.BAT`, …, CRLF), `AESTEST.EXE` and the other
   on-target tests. **MSXML 6** comes with the package (`xpsys\msxml6.dll` 6.20.1076.0 ≥
   Office's 6.10.1129.0, from the XP SP3 CD by `tools/xp_system_payload.py`); the run
   installs nothing of it by hand. `msxml6_SDK.msi` is the MSXML 6 *SDK* (headers, docs,
   import library) and contains no runtime DLL.
3. `harness/run-acceptance.sh` — boots a fresh sparse copy of
   `w2kinstall/w2kclean-ru1.img` (SP4 + Rollup 1, never booted itself) with the data
   disk, logs on, runs `GINST.BAT` from whichever drive letter the data disk received,
   and follows the COM1 markers through the installer restart and phase B to
   `GAES3-DONE`, then powers off. Logs: `acceptance-run.log`, `acceptance-serial.log`;
   phase B's logs are in the data disk's `\LOGS` (read offline with mtools:
   `mcopy -s -i exwdata.img@@1048576 ::/LOGS out/`).
4. Upgrade run (what users do when a new version comes out, and the quick way to re-test
   the Office applications): `harness/build-exwdata.sh --refresh <earlier data disk>
   --output vm/exwdata-upgrade.img`, then
   `EXW_MASTER_IMAGE=<image with ExWrapper + Office> EXW_DATA_IMAGE=vm/exwdata-upgrade.img
   harness/run-acceptance.sh --upgrade` -- phase A upgrades ExWrapper with the current
   installer, phase B checks the installation without reinstalling Office.

## Uninstall check

`harness/run-uninstall-check.sh <image with ExWrapper installed>` (for example the
`w2kinstall/w2krun-acceptance.img` an acceptance run leaves) boots a sparse scratch copy
with a small data disk of its own, runs `UNINST.BAT` (phase A: notes the installation's
root, arms phase B, runs the uninstaller Add/Remove Programs runs -- or, with
`EXW_UNINSTALLER=current`, the current build's -- with `/uninstall /silent /reboot`), and
after the restart `UCHECK.BAT` (phase B: Windows started and logged on; the originals back
in system32 and dllcache, compared byte for byte with the test lab's copies in
`EXW_PRISTINE_DLLS`; modules, catalogs, roots and the install folder gone). After the
graceful power-down `harness/uninstall_offline_check.py` reads the image itself -- the
registry hives (LSA packages, pending restart operations, the service, the install record
and Add/Remove Programs entry, `SFCDisable`, `AppInit_DLLs`, the ROOT store) and the files
(every module, any file a replacement leaves beside its target, the localized
`%ProgramFiles%\ExWrapper`, Windows' own Windows Installer files compared with the clean
master `EXW_REFERENCE_IMAGE`). It ends with `RESULT: the machine is as Windows had it` or
`RESULT: NOT clean` and the findings.
