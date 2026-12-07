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
