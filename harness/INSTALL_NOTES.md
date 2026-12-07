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
