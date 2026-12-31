# Installing Microsoft Office 2010 (ProPlus) on Windows 2000 — the complete runbook

This is the **full, ordered procedure** to install Office 2010 Professional Plus on a
Windows 2000 machine using the ExWrapper suite. Every step here is required; skipping any
one of them makes setup fail (often late, after a long install, or with a terse error code).
The notes marked **GOTCHA** are mistakes that have cost real time — do not repeat them.

Order matters:

```
Rollup 1  ->  Internet Explorer 6 SP1  ->  ExWrapper (with MSXML 6.0 and MSXML 3.0 SP9)  ->  osppsvc SPP bring-up  ->  launch setup (ExSpoof + ExCompat)
          ->  (for the applications) XP SP3 GDI+ assemblies, msvcp60.dll, faultrep.dll, credui.dll, DirectX 9.0c core (d3d9.dll) and the Text Services Framework (msctf.dll)  ->  run the applications (step 8)
```

---

## 0. Prerequisite: Windows 2000 SP4 + Update Rollup 1 (KB891861)

The whole suite is built on Rollup 1 (see README "Prerequisite" + DEFERRED "Rollup 1 rebase").
Verify: `ntdll.dll` revision must be `>= 7006` (i.e. `5.0.2195.7006`), or `KB891861` present
in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Hotfix`.

- Clean master with Rollup 1 (no shims): `vm/w2kinstall/w2kclean-pristine.img`.
- To install Rollup 1 from scratch: `Windows2000-KB891861-v2-x86-ENU.EXE /quiet /norestart /nobackup`
  (returns **3010** = success, reboot-required), then reboot to apply the deferred file swaps.

## 0a. Prerequisite: Internet Explorer 6 SP1

ExWrapper's setup requires **Internet Explorer 6 Service Pack 1** (6.0.2800.1106), the last
Internet Explorer for Windows 2000 (README "Prerequisite — Internet Explorer 6 SP1"). Two of
the system DLLs ExWrapper augments, `shlwapi.dll` and `urlmon.dll`, belong to Internet Explorer
and its setup replaces them, so Internet Explorer comes first; Office 2010's InfoPath needs it
too.

- Install it from Microsoft's full offline package (the folder holding `ie6setup.exe` and its
  cabinets): `ie6setup.exe /Q:A /R:N` runs it with no window and no restart (its administrator
  quiet command, `ie6wzd.exe /Q:A /S:"#e" /R:N`), or run `ie6setup.exe` and follow the wizard.
  **Restart** afterwards: the files in use are replaced at the next start, and the first logon
  finishes Internet Explorer's per-user setup.
- Verify: system32's `shlwapi.dll` and `urlmon.dll` report **6.0.2800.1106** (or later, with
  Internet Explorer 6 SP1 updates). ExWrapper's setup checks exactly that and otherwise stops
  before touching anything (exit code **7**, a localized message).
- Test lab: `harness/make-ie6sp1-master.sh` makes `vm/w2kinstall/w2kclean-ru1-ie6sp1.img` from
  the SP4 + Rollup 1 master that way (`diagnostics/IE6SP1.src.bat`, `IECHECK.src.bat`).
- **An Internet Explorer update installed after ExWrapper** (a security update, or Internet
  Explorer 6 SP1 set up again) replaces the augmented `shlwapi.dll` / `urlmon.dll` with plain
  newer files, and Office loses the Windows XP functions they carried: run ExWrapper's setup
  again -- it augments the newer files and keeps them as the originals the uninstaller restores.

## 1. ExWrapper shims — `ExWrapperSetup.exe /silent /reboot`

Adds Windows XP's functions to the machine's own system DLLs (from the package's recipe, in
the machine's language and at its update level), installs all `Ex*.dll` modules, the tools
(`ExSpoof`/`ExCompatCfg`/`ExSvcAcctd`/`ExSvcHost`) into `%ProgramFiles%\ExWrapper`, and
Windows Installer 4.5. **It refuses to run without Rollup 1** (exit code 6), **without Internet
Explorer 6 SP1** (exit code 7) **or without enough free disk space** (exit code 8: about 150 MB on
the system drive; the message names the drive and both figures -- empty `%TEMP%` or make the
paging file smaller, then run it again; README "Prerequisite — enough free disk space"). Its
transcript, in the machine's language, is appended to
`ExWrapperSetup.log` in the Windows folder (`%SystemRoot%\ExWrapperSetup.log`); the exit code is
the number of steps that reported a problem. (`/serial` sends the transcript to COM1 as well --
for a test machine whose serial port is captured; never on a machine with a UPS on COM1.) The `/reboot`
applies the KnownDLL swaps via the session manager. After the restart the Local Service /
Network Service account host runs permanently, and the spoof tools (`ExSpoofGui` in the Start
Menu, `ExSpoof`/`ExCompatCfg` beside it) are what launch Office setup (step 4).

**Build the package with the XP SP3 GDI+ assemblies** (once): Windows XP has no gdiplus.dll in
system32 -- its programs load GDI+ from WinSxS through the system default activation context,
which ExWrapper implements -- so SharePoint Workspace (GROOVE.EXE), which imports gdiplus.dll,
needs XP SP3's own GDI+ assemblies in the store. They are Microsoft's files and come from your
XP SP3 media: run `python3 tools/xp_winsxs_payload.py <XP SP3 CD .iso | CD folder | XP SP3
WinSxS folder>` before `build/assemble_package.sh`; the package then carries them in
`winsxs\` and the installer copies them into `%SystemRoot%\WinSxS` (transcript: "Installing the
Windows XP side-by-side assemblies (GDI+)..."). The uninstaller removes exactly what it added.

**... and with XP SP3's `msvcp60.dll`** (once, from the same media): Office's ink components
(`Common Files\Microsoft Shared\INK\INKOBJ.DLL`, `INKDIV.DLL`, the pen input service
`wisptis.exe`) import the Visual C++ 6.0 C++ runtime, which every Windows XP has in system32 and
Windows 2000 does not ship, so without it they cannot load (OneNote tries `INKOBJ.DLL` at every
start). Run `python3 tools/xp_system_payload.py <XP SP3 CD .iso | CD folder | XP SP3 system32
folder>` before `build/assemble_package.sh`; the package then carries it in `xpsys\` and the
installer puts it into system32 (transcript: "Installing the Windows XP system files Windows
2000 does not have... msvcp60.dll 6.2.3104.0 ... Done") as a shared DLL: a copy of the same or
a newer version that another program installed is kept, an older one is updated, ExWrapper's
use is counted under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs`, and the
uninstaller removes the file only when no other program counts on it and it is still the version
ExWrapper counted (a program that replaced it without counting itself made it its own).

**... and with XP SP3's error reporting** (the same run of `tools/xp_system_payload.py`):
Office's ink analysis (`Common Files\Microsoft Shared\OFFICE14\IACOM2.DLL`) imports
`faultrep.dll!ReportFault`, Windows XP's error reporting, which Windows 2000 does not have. The
tool takes XP SP3's `faultrep.dll` and the two programs it starts (`dwwin.exe`, `dumprep.exe`)
into `xpsys\` as well; the installer puts them into system32 the same way and registers the
event sources Windows XP registers for `faultrep.dll` ("Application Error", "Application Hang",
"System Error"). The ntdll functions `faultrep.dll` needs and Windows 2000 lacks
(`LdrLockLoaderLock`, `LdrUnlockLoaderLock`, `_vsnwprintf`) come with ExWrapper itself (ExNtdll,
through the augmented ntdll.dll). So does the minidump its reports carry: Windows 2000's
dbghelp.dll has no `MiniDumpWriteDump` and no `MiniDumpReadDumpStream`, so the augmented
dbghelp.dll forwards both to ExDbghelp, Windows XP's own minidump writer and reader -- which
Office's crash reporter `DW20.EXE` uses as well (see `DEFERRED_LOWLEVEL.md`, "Windows XP's
minidump writer").

**... and with XP SP3's credential prompt** (the same run of `tools/xp_system_payload.py`):
Outlook's MAPI layer (`OLMAPI32.DLL`) and SharePoint Workspace (`GROOVE.EXE`) load `credui.dll`
-- Windows XP's "Connect to <server>" user-name / password dialog -- when a server asks for a
password. Windows 2000 has no `credui.dll`, so on Windows 2000 that moment ended the program. The
tool takes XP SP3's `credui.dll` into `xpsys\` as well (its dialog's text is in the file itself:
media in your Windows language gives the dialog in your language); the installer puts it into
system32 the same way. The advapi32 functions it needs and Windows 2000 lacks (the Credential
Manager's `CredpConvertCredential`, `CredpConvertTargetInfo`, `CredpDecodeCredential`) come with
ExWrapper itself (ExAdvapi, through the augmented advapi32.dll).

**... and with XP SP3's DirectX 9.0c core runtime** (the same run of `tools/xp_system_payload.py`):
PowerPoint's graphics engine (`GFX.DLL`) calls Direct3D 9 through a delay-load with no fallback;
on Windows XP SP2 and later `d3d9.dll` is part of Windows, on Windows 2000 it is not, and without
it PowerPoint stops at start-up (exception 0xC06D007E, then Office's hang detector ends the
process). The tool takes XP SP3's `d3d9.dll`, `d3d8.dll` and `d3d8thk.dll` (5.3.2600.5512,
expanded from `D3D9.DL_`, `D3D8.DL_` and `D3D8THK.DL_` on the CD) into `xpsys\` as well; the
installer puts them into system32 the same way. What they need from Windows -- the 56 DirectDraw /
Direct3D kernel entry points `d3d8thk.dll` imports from gdi32 (`DdEntry1..56`) -- comes with
ExWrapper itself (ExGdi, through the augmented gdi32.dll), each entering Windows 2000's own kernel
service of the same name, so Direct3D reaches the display driver through Windows 2000's own
kernel. PowerPoint needs this core runtime only, not a redistributable's helper libraries (on
Windows XP SP3 its process loads `d3d9.dll` and `d3d8thk.dll` and no D3DX library). If a DirectX
8.1 or 9.0c redistributable is already installed, the installer leaves its `d3d9.dll`,
`d3d8.dll` and `d3d8thk.dll` exactly as they are (transcript: the file "... Done" with the
version found there) and the uninstaller never touches them. In the other order -- a redistributable
installed after ExWrapper -- a file the redistributable replaced is its own and stays when
ExWrapper is uninstalled, but one it left in place (Windows XP's versions are higher than the
redistributable's) is still ExWrapper's and goes: after uninstalling ExWrapper, run that
redistributable again to have its own Direct3D back (not tried here). ExWrapper does not change the DirectX version Windows records
(`HKLM\SOFTWARE\Microsoft\DirectX`, Version): only the Direct3D core comes with it, not the rest of
DirectX 9.0c.

**... and with XP SP3's Text Services Framework** (the same run of `tools/xp_system_payload.py`):
Office 2010 registers a text service of its own (its ink input, under
`HKLM\SOFTWARE\Microsoft\CTF\TIP`), and from then on WPF programs (.NET Framework 3.0 and 4.0) load
the Text Services Framework, `msctf.dll`, on every WPF thread -- on Windows 2000, which has none, every
WPF program stopped with "Unable to load DLL 'msctf.dll'". The tool takes XP SP3's `msctf.dll`
(5.1.2600.5512, from `MSCTF.DL_`) into `xpsys\`; the installer puts it into system32 as a shared
DLL and registers it as Windows XP's setup does (its own DllRegisterServer, after the restart that
activates the two functions it needs from Windows -- ntdll's RtlUnhandledExceptionFilter and
user32's IsWindowInDestroy, ExNtdll's and ExUser's through the augmented DLLs), and unregisters it
before it removes it. Office's own text service then runs in the Office applications and in WPF
programs as on Windows XP.

**... and with Windows Vista's application recovery and restart**, which come with ExWrapper itself
(ExKernel, through the augmented kernel32.dll, and the crash handler `ExWerFault.exe`, which the
installer makes the AeDebug debugger -- see `DEFERRED_LOWLEVEL.md`, B21). Office 2010 registers
with them only on Windows Vista and later: MSO.DLL checks that the major version is 6 or more
before it calls RegisterApplicationRecoveryCallback / RegisterApplicationRestart (with the
Windows XP version ExCompat shows Office, it does not). So on Windows 2000 Office keeps its own
crash reporting, `DW20.EXE`, exactly as on Windows XP, and a crash its own handler passes on
reaches ExWerFault, which hands it to the debugger that was set before the install (Windows 2000's
Dr. Watson on most machines) -- for Office nothing changes. The installer's transcript shows the
step as "Windows Vista application recovery and restart ... Done".

**... and with Windows Vista's locale functions**, which come with ExWrapper too (ExNls, through the
augmented kernel32.dll: the named-locale functions, FindNLSString / FindNLSStringEx, and
CompareStringEx / LCMapStringEx with Vista's linguistic flags -- see `DEFERRED_LOWLEVEL.md`, B20).
MSO.DLL has a table of them (FindNLSStringEx, CompareStringOrdinal, CompareStringEx,
GetLocaleInfoEx, LocaleNameToLCID, ...) that it fills only on Windows Vista and later (it checks
that the major version is 6 or more first); with the Windows XP version ExCompat shows Office it
keeps using the LCID functions, as on Windows XP -- for Office nothing changes. Programs built for
Windows Vista and later are the ones that use them.

**Always use the current installer.** Every Office fix ships inside it — the PROV_RSA_AES
CryptoAPI provider that fixes 25004 (ExAdvapi) and the mofcomp rendering that fixes the
`InstallOSppMof` 1603 (ExCompat) included; an older `ExWrapperSetup.exe` has neither. Installing
over an earlier ExWrapper is supported and is the normal update path: modules and system DLLs
are replaced live (each new file staged beside its target, then the file in use renamed aside
and the staged copy renamed into its name; running programs keep the copy they mapped until the
restart), the original-file backups from the first install are kept for the uninstaller, and
diagnostic DLLs that early test packages installed
(`ExRpcrt4-diag.dll`, `ExRpcrt4-trace.dll`, `ExCompat-trace.dll`) are removed ("removed (no longer
part of ExWrapper)" in the transcript). The package ships production builds only.
(`build/assemble_package.sh` lays it out from the build; the VM harness
`harness/run-acceptance.sh` + `GINST.BAT` / `GOFFAES3.BAT` tests exactly this install →
restart → Office install path on a fresh copy of the clean SP4 + Rollup 1 image — see
`harness/INSTALL_NOTES.md`.)

### 1a. Verify the shim install in `system32` (do this every time)

The `kernel32.dll` and `ntdll.dll` swaps are the ones that matter most: they are protected
KnownDLLs, in use by every process, so the installer puts them in by renames (the live file
renamed aside -- NTFS allows that even for a mapped image -- and the staged copy renamed into
its name) and the `/reboot` makes Windows map them. Only a file that cannot even be renamed is
swapped at the restart instead, with `Session Manager\AllowProtectedRenames` set for that boot:
without it Windows 2000's Session Manager refuses a restart-time move onto a protected file and
deletes the staged copy, and `system32` keeps the *stock* Rollup 1 DLLs -- everything
downstream then mis-behaves in ways that look like unrelated bugs.

**A version check is not sufficient here:** the augmented `kernel32`/`ntdll` carry the
*same* version as Windows' own (e.g. Rollup 1's `5.0.2195.7006`) — the augmentation adds exports
but keeps the version resource. Only a **byte compare** distinguishes "augmented" from "stock".
The installer keeps the copies it made on this machine in `%ProgramFiles%\ExWrapper\sysaug`
(and Windows' originals in `%ProgramFiles%\ExWrapper\backups`, for the uninstaller), so verify
both, from a live command prompt after the reboot:

```bat
:: system32 must hold exactly the copies the installer augmented on this machine
cd /d "%ProgramFiles%\ExWrapper\sysaug"
for %F in (*.DLL) do fc /b "%F" "%SystemRoot%\system32\%F"
:: each must print "FC: no differences encountered" (18 DLLs)

:: and the live versions (EXVER.EXE, built by build/build-exver.sh)
EXVER %SystemRoot%\system32\ntdll.dll %SystemRoot%\system32\kernel32.dll
```

The versions are Windows' own (the augmentation keeps them) -- on SP4 + Update Rollup 1:
`ntdll` and `kernel32` **5.0.2195.7006**, `advapi32` 5.0.2195.7038, `rpcrt4` 5.0.2195.7020,
`shell32` 5.0.3900.7032, `user32` 5.0.2195.7032; each file is a little larger than Windows'
own (the appended export section). (`%SystemRoot%` derives the Windows dir — WINNT or Windows — at
runtime; never hardcode it. `E:\VERIFY.BAT` in `vm/` runs this whole check to COM1.)

### 1b. Uninstalling ExWrapper

Add/Remove Programs → "ExWrapper", or `"%ProgramFiles%\ExWrapper\ExWrapperSetup.exe" /uninstall`
(`/silent /reboot` for a scripted uninstall), then restart. Every augmented system DLL forwards
into the `Ex*` modules, so the uninstaller works in the one safe order: it stages Windows' own
original of every file the install replaced (if that fails -- a full disk -- it stops having
changed nothing, says so, and Windows keeps starting) -- of every file `system32` still holds
ExWrapper's version of: a file Windows put there since ExWrapper was installed stays, whatever
its version (`shlwapi.dll` or `urlmon.dll` from an Internet Explorer update; the multiprocessor
`ntdll.dll`, `kernel32.dll` and `winsrv.dll` a switch to "ACPI Multiprocessor PC" in Device
Manager copies in -- the uniprocessor builds backed up would stop Windows with STOP `c0000249`
{UP/MP Image Mismatch} at every start), the stale backup is discarded and WFP's cache copy becomes Windows' file
where it was still ExWrapper's augmentation -- removes the shortcuts, the resident, the
services and the LSA package registration, puts the originals back live into `system32` and
Windows File Protection's cache (`dllcache`), and only then removes the modules, the WFP trust,
the install record and `%ProgramFiles%\ExWrapper` (what is in use, at the restart). After the
restart Windows is as it was before ExWrapper; `harness/run-uninstall-check.sh` checks exactly
that in the test lab. (Office itself is not touched: uninstall it first if it goes too -- it
needs ExWrapper to run, and its own uninstaller runs through Windows Installer 4.5.)

One thing stays on purpose: the profiles of LocalService and NetworkService, with their two
entries in the list of profiles. Programs keep data there -- Office's licence service runs as
NetworkService --, and find it again when ExWrapper is installed again.

The uninstaller refuses to run (changing nothing, exit code 1 in silent mode) while the
install's own restart is still due: the file swaps the install queued for that restart would
otherwise apply after the uninstall and bring back augmented `kernel32.dll` / `ntdll.dll`
forwarding into modules that are gone. Restart first, then uninstall.

## 2. MSXML 6.0 and MSXML 3.0 — the ExWrapper installer brings both

There is **nothing to do by hand** here any more (since 2026-12-30). What Office wants, and what
the installer does about it:

* **MSXML 6.0, for the setup itself.** Office 2010 setup's very first check is
  `CoCreateInstance(CLSID_DOMDocument60)` (`{88D96A05-F192-11D4-A65F-0040963251E5}`). Without
  MSXML 6.0 it ends **immediately, before any window**, with:

  ```
  Return code: 30066.  Exception caught: PreReqCheckFailure
  Error: CoCreateInstance failed HResult: 0x80040154   (REGDB_E_CLASSNOTREG)
  "...requires that MSXML version 6.10.1129.0 be installed..."
  ```

  Windows 2000 has no MSXML 6.0. The installer puts Windows XP SP3's into system32
  (`msxml6.dll` 6.20.1076.0 and its texts, `msxml6r.dll`) and registers it as Windows XP's setup does.
* **MSXML 3.0 Service Pack 9, for SharePoint Workspace.** GROOVE.EXE creates its XML documents as
  MSXML 3.0 documents and sets their `MaxElementDepth` property. Windows 2000 SP4's own `msxml3.dll`
  (8.50.2162.0, Service Pack 5) does not know it: the first-run Account Configuration Wizard then
  fails with **"Property name is invalid." (HRESULT 0x80004005)**. The installer replaces it by
  Windows XP SP3's (8.90.1101.0) the way a service pack does -- `msxml3.dll` is a protected system
  file: this installation's catalog vouches for the new one --, and the uninstaller puts Windows
  2000's back. `msxml3r.dll`, the texts, is the same version in both systems and stays, in the
  machine's language.

Both work at once, also before the restart the installation ends with. The installer's window names them:
`msxml6.dll 6.20.1076.0 ... Done`, `msxml3.dll 8.90.1101.0 ... Done`. `test/msxmltest.vbs` goes through
everything the two can do; Windows XP SP3 gives the same 104 answers.

**What is there already stays.** MSXML 6.0 installed with Microsoft's own package (`msxml6.msi`), or by
copying the two files as this readme used to say, is kept when it is as new, updated when it is older, and
is still there after ExWrapper has been uninstalled. The same goes for a newer MSXML 3.0: Microsoft's last update for
Windows 2000 SP4 (KB955069, MS08-069) brings a newer one than Windows XP SP3 has.

**A package built without Windows XP's files** (its `xpsys\` folder is empty: `tools/xp_system_payload.py` fills it from
a Windows XP SP3 CD) has neither. Then install Microsoft's MSXML 6.0 SP1 or later for Windows 2000 SP4
(`msxml6.msi`) and, for SharePoint Workspace, KB955069, or do the installer's work for MSXML 6.0 by hand with the
two files of a Windows XP SP3 CD (`I386\MSXML6.DL_`, `MSXML6R.DL_`, cabinet-compressed):

```bat
copy /y <SRC>\MSXML6.DLL  %SystemRoot%\system32\msxml6.dll
copy /y <SRC>\MSXML6R.DLL %SystemRoot%\system32\msxml6r.dll
regsvr32 /s %SystemRoot%\system32\msxml6.dll      :: DllRegisterServer -> "succeeded"
```

> **GOTCHA — `msxml6_SDK.msi` is not the runtime.** It is the MSXML 6.0 *SDK*: the help
> file, `msxml6.h` / `msxml6.idl` / `msxml6did.h` and the import library `msxml6.lib` —
> no `msxml6.dll`. Installing it leaves `CLSID_DOMDocument60` unregistered and setup fails
> with the 30066 prerequisite error above. (It is still a handy small MSI for exercising
> Windows Installer 4.5 itself.)

> **GOTCHA — `reg.exe` is not on base Windows 2000.** Only `regedit.exe` is. To read a key,
> use `regedit /e C:\OUT.TXT "HKLM\...key"` then `type C:\OUT.TXT` (the export is UTF-16; strip
> NULs host-side). `reg query` silently "fails" because the command does not exist — it does
> **not** mean the key is missing.

## 3. osppsvc SPP bring-up (service accounts + the real NetworkService)

Office registers its licensing service `osppsvc` as `NT AUTHORITY\NetworkService` (PE subsystem
**5.1**). Stock W2K cannot start that. **The ExWrapper installer now sets up everything needed
for this permanently — there is nothing to do by hand at install time.** What the installer puts
in place, and why each matters:

- **The always-up account-host service (`ExW2kServiceAccountHost`, installed by the installer,
  LocalSystem, auto-start).** On every boot it registers the LocalService/NetworkService accounts
  (ProfileList + `SeServiceLogonRight`), mounts the S-1-5-19/20 hives -- the accounts' profiles
  made and loaded as Windows XP's userenv makes them: the folder and the hive owned by the account,
  Default User's system folders, the per-user classes hive (DEFERRED_LOWLEVEL.md B30) -- and runs a continuous
  watcher that rewrites any service's `ObjectName` from `NT AUTHORITY\NetworkService` to the `.\`
  form **before it starts** (the `NT AUTHORITY\` form makes the W2K SCM inject an unstartable Net
  Logon dependency; `.\` starts directly). This replaces the old manual `ExSvcAcctd` + `SPPBASE`
  steps — they are no longer needed for a fresh install.
- **The service controller's loader gate is relaxed (`LoaderRelax\services.exe`).** This is the
  fix for **Error 1920 "osppsvc failed to start."** The SCM launches every service with
  `CreateProcessAsUserW`, which runs `kernel32!BasepIsImageVersionOk` in *services.exe's own*
  address space; un-relaxed, it refuses the 5.1 osppsvc image with `ERROR_BAD_EXE_FORMAT` and the
  service never even spawns. Opting services.exe into LoaderRelax makes the resident ExCompat (it
  is already there via AppInit) relax that gate at boot. (Root-cause detail + RAM-dump evidence:
  DEFERRED_LOWLEVEL.md § "Office 2010 SPP: service launch — Windows Installer 1920".)
- **osppsvc is pre-armed (`/set osppsvc.exe xpsp3` + `/relax osppsvc.exe`).** Once the SCM can
  launch it, osppsvc.exe loads USER32 and so receives ExCompat via AppInit automatically; the
  spoof makes its `GetVersionEx` see XP. No `CreateProcessAsUserW` hook is required.
- **During a fresh install do NOT pre-create osppsvc with MKOSPPSV** — its `osppsvc.exe` does
  not exist yet, and setup registers the service itself. (MKOSPPSV + `net start osppsvc` is for
  *per-boot* bring-up of an *already-installed* Office, e.g. to run SLOpen tests.)

## 4. Launch setup — the two-part spoof (ExSpoof **and** ExCompat)

`setup.exe` is a subsystem-5.1 (XP) image. **Never launch it directly** — a plain run from
`cmd` fails with `ERROR_BAD_EXE_FORMAT (193)` because the launcher's own version gate rejects
the 5.1 child, and ExCompat then never gets to touch it.

**With ExWrapper installed by its setup, that is one step:** right-click `<SRC>\OFF\setup.exe` and choose
**"Run as newer NT"** (README, "Run as newer NT"), or choose it in ExSpoofGui and press Go, or

```bat
"%ProgramFiles%\ExWrapper\ExSpoof.exe" <SRC>\OFF\setup.exe
```

Everything else is there: the entries for `ose.exe` and `osppsvc.exe`, the resident, and Windows
Installer, which tells every package what setup.exe sees. Checked on 2026-12-31 on a new Windows 2000 with
nothing but ExWrapper (with `/config OIC.XML`), by ExSpoof and by "Run as newer NT": 0, all 18 packages installed for Windows XP SP3. The
block below is what a machine needs whose files were put there by hand, and does no harm on others.

```bat
C:\EXCCFG.EXE /set setup.exe xpsp3     :: ExCompat will spoof setup.exe -> XP SP3
C:\EXCCFG.EXE /relax setup.exe         :: relax setup's own loader gate (for its 5.1 children)
C:\EXCCFG.EXE /set ose.exe xpsp3       :: GOTCHA: ose.exe must be spoofed explicitly (see below)
C:\EXCCFG.EXE /relax ose.exe
C:\EXCCFG.EXE /enable                  :: enable the AppInit resident (ExWrapperSetup already did this)
C:\EXSPOOF.EXE <SRC>\OFF\setup.exe /config C:\OIC.XML
```

ExSpoof births setup past the launcher gate and writes XP SP3 into its PEB before it runs;
ExCompat (via AppInit_DLLs) then propagates the spoof into every 5.1 child setup spawns
(`ose.exe`, the component MSIs, osppsvc). Both are required.

Since the layer-inheritance work (DEFERRED_LOWLEVEL.md B45) ExSpoof also hands Windows XP's
`WINXPSP3` layer down in the `__COMPAT_LAYER` variable setup inherits, as Windows XP hands
down a compatibility mode: every program setup starts itself sees Windows XP SP3 as well, by
Windows XP's rules -- the system directory's programs (msiexec, rundll32, mofcomp) excepted, as
on XP. What the Windows Installer *service* runs for setup (the component MSIs and their custom actions)
does not descend from setup, but gets the same version since 2026-12-31: Windows Installer follows the program
it works for (B53), and `msiexec.exe` needs no entry. `ose.exe` and osppsvc are services and keep theirs, which
ExWrapper's setup makes itself (`/preset office2010`).

> **GOTCHA — `ose.exe` (Office Source Engine) needs its OWN spoof entry.** Early in the install
> (`Job::DoCacheWork`) setup starts `ose.exe` to cache the source to MSOCache. `ose.exe` is a
> subsystem-5.1 image **with no user32 import**, so AppInit_DLLs cannot load ExCompat into it —
> it reaches it only via setup's CreateProcessW-hook. If `ose.exe` is not in the ExCompat
> spoof+relax list it launches effectively unspoofed and never signals ready, and setup fails:
> ```
> Cannot start standalone OSE. from <SRC>\OFF\ProPlus.WW\ose.exe. Error code: 0x80070102
> Return code: 30088.  Exception caught: UnexpectedError
> ```
> (`0x80070102` = WAIT_TIMEOUT.) Adding `/set ose.exe xpsp3` + `/relax ose.exe` before launch
> fixes it. Also clear any partial prior attempt first (`rmdir /s /q C:\MSOCache`,
> `C:\Config.Msi`, and `<SRC>\Microsoft Office`) so DoCacheWork starts clean.

## 5. The config (`OIC.XML`)

```xml
<Configuration Product="ProPlus">
 <Display Level="basic" CompletionNotice="yes" SuppressModal="yes" AcceptEula="yes" />
 <Logging Type="standard" Path="C:\" Template="OfficeSetup(*).txt" />
 <INSTALLLOCATION Value="<SRC>\Microsoft Office" />
 <Setting Id="SETUP_REBOOT" Value="Never" />
</Configuration>
```

Install into the **source drive** (the FAT Office data disk): it has free space and the install
reuses it without growing the C: image. The setup log lands at `C:\OfficeSetup(NNNN).txt` —
read it to track progress and diagnose failures.

> **GOTCHA — drive letters are NOT stable between images.** The FAT Office data disk mounts as
> `D:` on one image and `E:` on another (W2K assigns letters from `MountedDevices`, by disk
> signature). **Never hardcode the source drive.** Auto-detect it: scan `for %d in (C D E F G H)`
> for the one holding `%d:\OFF\setup.exe`, and build every source path and `INSTALLLOCATION`
> from it. (`GOFFICE.BAT` below does this.)

## 6. Monitoring

- GUI: screenshot the "Installation Progress" window.
- Log: `type C:\OfficeSetup(NNNN).txt` (ASCII; the component MSI logs are UTF-16 → use
  `regedit`-style NUL-stripping host-side).
- Watcher window: it prints each `ObjectName` it normalizes.
- `SuppressModal=yes` hides error dialogs — the **log** is the source of truth, not the screen.

## 7. Error 25004 (SPP product-key) — root cause found and fixed

Until 2026-12-07 every install that got this far failed at **"Installing PIDKEY"** with
`0xC004F050 SL_E_INVALID_PRODUCT_KEY` (25004). **Root cause:** osppsvc's XML license engine opens
every license check with `CryptAcquireContextW(…, PROV_RSA_AES (24), CRYPT_VERIFYCONTEXT)` — the
*Microsoft Enhanced RSA and AES Cryptographic Provider* that arrived with XP SP3 / Server 2003.
Windows 2000 has no type-24 provider, so no license signature could be verified, the signed
pkeyconfig was never trusted or decrypted, and the product-config collection stayed empty →
0xC004F050. (Confirmed live: `vm/capture_cryptoapi.py` shows the one failing call,
`NTE_PROV_TYPE_NOT_DEF`, then the validator with an empty collection.)

**Fix (in the installer since 2026-12-07 — nothing to do by hand):** ExAdvapi carries a
PROV_RSA_AES provider for Windows 2000 (SHA-2, HMAC, AES, RSA PKCS#1 v1.5 + OAEP; native
CryptoAPI is always asked first). Since 2026-12-08 it is system-wide, as on Windows XP: the
augmented advapi32 forwards its CryptoAPI exports to it, which every Office application needs as
well (see "The applications' license check" below). Just install the **current**
`ExWrapperSetup.exe` (step 1) — an older installer does not have it. Technical detail:
`DEFERRED_LOWLEVEL.md` **B13** and the 25004 section.

**Quick self-check on a machine:** `aesprovtest.exe` (built by `build/build.sh`) must print
`AESPROV: RESULT pass=20 fail=0`.

### The applications' license check ("cannot verify the license") — fixed (2026-12-08)

With an older ExWrapper every Office application showed *"non-commercial use (Product Activation
Failed)"* in its title, reported *"Microsoft Office Professional Plus 2010 cannot verify the
license for this product"* and closed, although `OSPP.VBS /dstatus` reported the license in its
grace period. MSO.DLL authenticates the licensing service's answers with a PROV_RSA_AES session key
and HMAC-SHA1; the current installer provides both system-wide. Nothing to do by hand: install
the current `ExWrapperSetup.exe`.

**Confirmed on Windows 2000 (2026-12-07):** the Installer log of `ProPlusWW.msi` now shows every
license installed, then `Installing PIDKEY` → `Starting ConsumeRight` → `InstallExecute. Return
value 1` — the product key is accepted.

**Next blocker, found and fixed the same day — `InstallOSppMof` (Windows Installer 1603).** With
25004 gone, the install reached `InstallFinalize`, where the commit action runs
`mofcomp ...\Wbem\OSPPWMI.MOF` to register the SPP WMI provider. That MOF sets
`HostingModel = "NetworkServiceHost"`, a `__Win32Provider` property only Windows XP has; Windows 2000's
WMI cannot store it, mofcomp fails and the whole install rolls back. ExCompat now hands mofcomp — and
only mofcomp — the Windows 2000 form of such a MOF on the fly (the same text without that one
assignment; providers on W2K always load in-process). Nothing is staged or modified on disk; it ships
in the current installer. (An older ExCompat redirected mofcomp to a hand-copied `OSPPW2K.MOF`; nothing
deployed that file, so mofcomp reported `error SYNTAX 0X0089: This is not a valid MOF file` at line 1
— if you ever see that, the machine has an old ExWrapper: reinstall the current one.)

**Result (2026-12-07, run #4): the install completes — setup exits with code 0.** `InstallOSppMof`
logs *"MOF file has been successfully parsed … Storing data in the repository … Done!"*,
`InstallFinalize` returns 1, the chainer reports "Successfully installed package: ProPlusWW", and the
Office Software Protection service logs *"Proof of Purchase installed successfully"* followed by a
completed licensing status check (Application event log, source "Office Software Protection Platform
Service", events 1016 and 1003).

> **GOTCHA — read the Windows Installer log, not just the setup log.** The Office chainer's log can
> omit a package's Installer messages entirely (seen for `ProPlusWW` on W2K). Set the logging policy
> before setup — `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer` `"Logging"="voicewarmupx"`
> (`vm/MSILOG.REG`) — and every package writes a full verbose `MSI*.LOG` to the installing user's
> `%TEMP%`; search it for `Return value 3` and the custom action just before it.


What the 25004 investigation proved along the way (kept because it rules things out quickly if
SPP ever misbehaves again): it is **not** a cache/pollution problem (a full clean-state
reinstall — `vm/CLEANUP.BAT`, run-time-derived paths — reproduced it); **not** the OS version
(the validator runs inside `OSPPSVC.EXE`, whose PEB already says XP 5.1.2600); **not** a
reload/timing problem (a fresh osppsvc with the configs already stored failed identically). The
SPP config loader is Microsoft *Warbird*-obfuscated, so diagnosis is by GDB + RAM dumps, not
static RE.

> **GOTCHA — run setup SILENTLY when diagnosing.** With `Display Level="basic"` an install
> error (e.g. the old 25004) is a **modal dialog**: `setup.exe` never returns, so `GOFFICE-SETUP-RETURNED` never
> prints and the batch appears to hang. Use `Display Level="none"` (see `vm/GOFFDIAG.BAT`) and
> setup returns exit code **25004**, letting post-steps (log copy, `regedit /e` dumps) run. Log
> to the FAT data disk (`Path="E:\LOGS"`), not `C:` — the C: logs are NTFS and not readable
> offline from the host.
>
> **GOTCHA — never power the machine down while that modal 25004 dialog is up → Error 1704
> next time.** The Office chainer installs several MSI packages per pass (e.g. *Publisher MUI*)
> and rolls them **all** back only *after* the 25004 dialog is dismissed. Powering down at the
> dialog leaves those packages in a **suspended** MSI transaction, and the next setup stops
> before licensing with *"Error 1704. An installation for Microsoft Office Publisher MUI
> (English) 2010 is currently suspended. You must undo the changes…"*. With
> `Display Level="none"` setup completes its own rollback before returning, so nothing is left
> suspended — use it for every repeated test run. (If a machine is already in the 1704 state,
> let setup undo the suspended install, or restore a clean image; `CLEANUP.BAT` alone does not
> clear the suspended MSI transaction.)

## 8. Running the Office applications

Nothing more is needed per application once the steps above are done -- the installer has
already:

- preset the Office 2010 programs in ExCompat (`ExCompatCfg /preset office2010`): MSO.DLL, which
  every Office program loads, refuses to initialize below Windows 5.1 ("The operating system is
  not presently configured to run this application"). Each of the 36 programs (WINWORD, EXCEL,
  POWERPNT, OUTLOOK, MSACCESS, MSPUB, ONENOTE, INFOPATH, GROOVE, OIS, VISIO, WINPROJ, ...) gets a
  Windows XP SP3 entry **restricted to product version 14** (`5.1.2600.3 product=14`), so an
  older Office with the same file names keeps seeing Windows 2000. Entries you saved yourself are
  kept; `ExCompatCfg /unpreset office2010` removes exactly the preset ones; `ExCompatCfg /status`
  lists the saved entries. (It runs three more presets the same way -- `chrome49`, `xpsep` and
  `adobecs4`, for Adobe Creative Suite 4's programs: README.md, "Running Adobe Creative Suite 4
  (Photoshop, Bridge, After Effects) on Windows 2000" -- none of which touches an Office entry.
  Windows' own DLLs in an Office program keep seeing Windows 2000, as Windows XP's compatibility
  layers leave System32 and WinSxS modules out of their version lie: DEFERRED_LOWLEVEL.md B39.)
- made the desktop come at once with Office installed. Office's shell extension (`GROOVEEX.DLL`,
  SharePoint Workspace) registers an event trace provider inside Explorer before the desktop is there;
  Windows 2000 keeps these in a service (Wmi) that it started only when every automatic service was up,
  so the screen stayed empty for 15 seconds and more after the startup sound. The installer starts that
  service with the system (transcript: "Windows XP's service start order (faster logon) ... Done";
  `DEFERRED_LOWLEVEL.md`, "The desktop does not wait for the services either").
- installed the Side-by-Side loader layer (ExCompat starts it in every process), so the Visual C++
  2008 runtime Office installed into WinSxS is found, and GDI+ through the system default context.
- installed Windows XP SP3's `msvcp60.dll` into system32 (when the package carries it, step 1),
  which Office's ink components -- OneNote's ink among them -- need, and XP SP3's `faultrep.dll`
  (with `dwwin.exe`, `dumprep.exe` and its event sources), which Office's ink analysis
  (`IACOM2.DLL`) needs, XP SP3's `credui.dll`, the password prompt Outlook and SharePoint
  Workspace open when a server asks for a password, and XP SP3's DirectX 9.0c core runtime
  (`d3d9.dll`, `d3d8.dll`, `d3d8thk.dll`), which PowerPoint's graphics engine calls -- with
  gdi32's `DdEntry1..56` (ExGdi) on Windows 2000's own kernel services.
- installed and registered `wbem\wmiutils.dll` -- Windows XP's WMI object path and query parsers
  (`CLSID_WbemDefPath`, `CLSID_WbemQuery`), which Office's licensing WMI provider (`OSPPWMI.DLL`,
  the one `OSPP.VBS` talks to) needs and Windows 2000 never had. Without them every
  `OSPP.VBS /dstatus` query fails with WMI error 0x80041013 (the provider cannot initialize).

**GOTCHA -- DirectX 9.0c for PowerPoint.** PowerPoint's graphics engine (GFX.DLL) calls Direct3D 9
through a delay-load with no fallback: on Windows XP SP2 and later d3d9.dll is part of Windows.
On Windows 2000 it comes with ExWrapper when the package was built with your XP SP3 media (step 1:
`tools/xp_system_payload.py`; the installer's transcript lists `d3d9.dll`, `d3d8.dll` and
`d3d8thk.dll`). A package built without them leaves PowerPoint as before: it stops at start-up
(exception 0xC06D007E, then Office's hang detector ends the process) unless Microsoft's DirectX
9.0c redistributable is installed (the February 2010 release is the last one that installs on
Windows 2000). PowerPoint needs DirectX 9.0c's **core runtime** only: on a Windows XP SP3 with
nothing but its own DirectX 9.0c (`d3d9.dll` 5.3.2600.5512, no `d3dx9_*.dll`) all ten Office
2010 applications start, PowerPoint's process loading `d3d9.dll` and `d3d8thk.dll` and no D3DX
library (checked on the XP SP3 reference machine, 2026-12-09) -- and on Windows 2000 with
ExWrapper and that same runtime all ten start as well (upgrade acceptance runs #44 to #47).
Inside PowerPoint, which ExCompat gives Windows XP SP3, ExVersion still answers `d3d9.dll` the
running system's own version, so the runtime takes the paths it has for Windows 2000's kernel
(`DEFERRED_LOWLEVEL.md`, "Direct3D 9 on Windows 2000"). Word needs the same runtime for its WordArt
gallery (Insert > WordArt), which draws its style previews through Direct3D 9: without it Word
ends the moment the gallery opens.

**Publisher, and Word's 97-2003 documents.** Publisher creates the scratch file of every
publication -- and its save file -- with Windows XP's version 2 of the storage options
(`STGOPTIONS`), which Windows 2000's ole32 refuses; the augmented ole32 hands those calls to ExOle,
which takes them as Windows XP does (`DEFERRED_LOWLEVEL.md`, "Publisher cannot create a
publication"). Without it Publisher could make no publication, and its automation server
(`CreateObject("Publisher.Application")`) closed at once. Word passes the document itself as the
template when it saves in the 97-2003 format, so an EFS-encrypted document's copy is encrypted
too, as on Windows XP.

**Window subclassing and printer settings.** Every Office application subclasses its windows
through comctl32's `SetWindowSubclass`, which it looks up by name; Windows 2000's comctl32 has the
function but exports it by ordinal only (Windows XP's names it), so those windows went without
their subclass procedures. The augmented comctl32 exports Windows XP's names for it and 24 more of
its functions, and shell32 the name `SHRestricted`; Word, Excel, PowerPoint and Publisher check a
document's printer settings with winspool's `IsValidDevmodeW`, which ExSpool provides as Windows XP
does (`DEFERRED_LOWLEVEL.md`, "Office 2010 looks XP-era functions up at run time").

**Office's modules outside Office: Explorer and sending mail.** Office's shared library MSO.DLL
refuses, as it loads, any Windows older than XP, and SharePoint Workspace's shell extension
GROOVEEX.DLL any older than XP SP3. In the Office programs themselves ExCompat's saved entries give
the whole program Windows XP SP3; but Explorer loads GROOVEEX.DLL for SharePoint Workspace's
folders, and every program that sends mail through Simple MAPI (Explorer's "Send To > Mail
Recipient", a program's "send as attachment") loads Outlook's MAPI layer, which loads MSO.DLL.
ExVersion answers kernel32's version functions by the module that asks: the installer's
`ExCompatCfg /preset office2010` also saves the module entry `* = 5.1.2600.3 product=14`, with
which every Office 2010 module sees Windows XP SP3 in whatever program loaded it, while that
program and its other modules keep seeing Windows 2000. Without the entry (`ExCompatCfg /del *`
or `/unpreset office2010`) Explorer shows no SharePoint Workspace folder integration and a program
sending mail with Outlook as the mail client ends with the exception 0xC06D007E
(`DEFERRED_LOWLEVEL.md`, "Office's modules outside Office").

**InfoPath and directory security descriptors.** InfoPath reads a directory object's security
descriptor through Windows XP's `activeds.dll` export #30 (`SecurityDescriptorToBinarySD`; #29
is its counterpart), which Windows 2000's activeds does not have -- without it InfoPath ends the
first time it looks, e.g. at a distribution list's membership in a domain. The installer adds
both to the machine's own activeds.dll as forwarders to ExAds, Windows XP's own conversions;
nothing needs configuring (`DEFERRED_LOWLEVEL.md`, "InfoPath reads a directory object's security
descriptor").

**GOTCHA -- Excel's PDF / XPS export needs a printer.** Excel lays its pages out with the default
printer's driver; on a Windows with no printer installed (any Windows, XP included) File > Save As
PDF and `ExportAsFixedFormat` fail ("unknown printer (check your Control Panel)", automation error
0x3EC). Installing any printer is enough -- Windows 2000's own "Generic / Text Only" on the FILE:
port will do (Control Panel > Printers > Add Printer). Word exports without one.

**InfoPath needs Internet Explorer 6** (it asks "Microsoft InfoPath requires Internet Explorer
version 6 or 7. Do you want to install the latest version of Internet Explorer?" on Windows 2000's
IE 5.01): Internet Explorer 6 SP1, the last version for Windows 2000, is ExWrapper's own
prerequisite (step 0a), so it is in place; its urlmon.dll has the `CreateURLMonikerEx` InfoPath
imports.

Outlook's Social Connector add-in needs Internet Explorer's feature control (urlmon
`CoInternetSetFeatureEnabled`), which came with Windows XP SP2 and which no Internet Explorer
for Windows 2000 has, not even 6 SP1: ExUrlmon implements it as XP SP3's urlmon.dll does, and
the augmented urlmon.dll forwards it there (`DEFERRED_LOWLEVEL.md`, "Internet Explorer's feature
control").

Known open items (being worked on; see `DEFERRED_LOWLEVEL.md`, "Office 2010 applications on
Windows 2000"): SharePoint
Workspace (GROOVE.EXE) now starts -- its exit -5 (Windows XP's CopyFileEx flags) and its exit 2
(Windows XP's 64-bit integer VARIANTs, ExOleaut) are fixed -- and, with MSXML 3.0 SP9
(section 2), its first-run wizard creates the account (Windows XP's `CryptProtectData`,
ExCrypt) and its Launchbar opens; offline it then reports "Cannot contact provisioning server.",
as it does on any computer without a network. File > Help shows the licence as on Windows XP --
the activation status ("Product Activation Required" for a KMS client without a KMS host), the
product and its applications, "Change Product Key", and the product ID under "About" -- since
ExNls gives Windows 2000 Windows XP's invariant locale, which Office's licence client compares
the licence type with (`DEFERRED_LOWLEVEL.md`, "File > Help shows no product ID"). Check the
licensing state with `cscript
"%ProgramFiles%\Microsoft Office\Office14\OSPP.VBS" /dstatus` -- it works on Windows 2000 with the
current ExWrapper (a KMS client installation without a KMS host reports "---OOB_GRACE---",
0x4004F00C, 30 days of grace, exactly as on Windows XP), and the applications accept that license.

---

### An empty desktop after a start, programs that hang (fixed 2026-12-30)

With Office installed the desktop sometimes stayed empty after a start of Windows, or a program that had been closed stayed in
the Task Manager and everything started after it hung. Office's MSO.DLL and Explorer's GROOVEEX.DLL register an event trace
provider as they are loaded; Windows 2000's WMI service tells every program that listens, one after the other, and waited for
one that was just ending -- for ever. ExWrapper of 2026-12-30 gives each listener a queue of its own, as Windows XP does
(DEFERRED_LOWLEVEL.md B47). To update a machine that is in this state: start the new `ExWrapperSetup.exe`; it ends the program
that hangs and goes on. (No desktop: Ctrl+Alt+Del, Task Manager, File, New Task. If nothing opens there, start Windows again:
it does not happen at every start.)

## 8a. Changing an installed Office: more components, fewer, repair

Add/Remove Programs -> "Microsoft Office Professional Plus 2010" -> **Change** works as on Windows XP: "Add or Remove
Features", "Repair", "Remove". Nothing has to be started through ExSpoof for it: what Add/Remove Programs starts is Office's
own setup.exe in `Common Files\Microsoft Shared\OFFICE14\Office Setup Controller`, and ExCompat knows it by its name. The
Office disc is not needed either; setup takes the files from the copy it has kept (`MSOCache`).

Checked on 2026-12-30 (the current package, Office 2010 with .NET Framework 3.5 SP1 and 4.0 on the machine, installed with
the usual choices), each time with Windows Installer's own log beside setup's -- no step ended with **error 1603**:

| What | Result |
|---|---|
| Every component "Run all from My Computer" (`setup.exe /modify ProPlus /config ...`), the ones for the .NET Framework among them: programmability support of all programs, Visual Studio Tools for Applications, Business Connectivity Services | 0; 148 components before, 166 afterwards |
| Access, Publisher, OneNote, InfoPath, SharePoint Workspace, templates and add-ins taken away, through Add/Remove Programs' own command | 3010: done, a restart is due |
| The same ones added again at once, **without** that restart | 0; the same 166 |
| Publisher taken away and added again in setup's windows, the second time while Word was open | "The configuration ... is complete"; Publisher starts |
| A change cancelled in setup's window, at 25 % and at 93 % of the bar | "... configuration has been cancelled": everything as before; the same change once more: complete |
| Repair | 3010: done, a restart is due; all 18 packages without an error. Before 2026-12-30 it ended with **error 1923** ("Service 'Office Software Protection Platform' (osppsvc) could not be installed") and 1603, and everything was rolled back: DEFERRED_LOWLEVEL.md, B33 |

Again on 2026-12-31, on a new machine that had got nothing but ExWrapper and, with only its `setup.exe` chosen, Office
(no entry for `msiexec.exe` any more, DEFERRED_LOWLEVEL.md B53): repair 3010, all 18 packages without an error; components
taken away 3010, added again 0.

**One moment is too late to cancel, on Windows XP as well.** A "Yes" to "Are you sure you want to cancel setup?" in the last
three seconds of the last package (that long under emulation) ends setup.exe with an error (Windows 2000: "Setup.exe has
generated errors"; Windows XP: "Microsoft Setup Bootstrapper has encountered a problem"). It is Office's own fault: OSETUP.DLL
of Office 2010, which then has to undo a package that is complete already, hands its C runtime an invalid argument
(exception 0xC0000417 at OSETUP.DLL+2F6433) while it notes Windows Installer's messages. Made to happen on both systems by
letting Windows Installer's service wait at that place, it is the same address with the same callers. Nothing is damaged: the
service goes on undoing the change by itself -- until it has finished, some minutes, setup says "Another install is currently
in progress" --, and then the change can be made again.

Components that need the .NET Framework are only offered when it is there: without it setup leaves 21 of them out (on Windows
XP as well). Install the Framework first, then add them.

Lines such as `FormatFilesInUseTemplate: ... ErrorId=1603, Template='The file is being held in use ...'` in setup's log
(`%TEMP%\SetupExe(...).log`) are no error: setup notes the text it would show if a file were in use, and that text has the
number 1603 in Windows Installer's own table. An error has the line `MainEngineThread is returning 1603` in Windows
Installer's log (`MSI*.LOG`).

## Reference scripts

### `SPPUP.BAT` (per-boot bring-up — osppsvc of an already-installed Office)
```bat
net stop osppsvc & C:\SVCDEL.EXE            :: clear stale service
start "svcacctd" C:\EXSVCACC.EXE            :: watcher (accounts + ObjectName normalize)
C:\SPPBASE.EXE                              :: account base + hives
C:\EXCCFG.EXE /relax osppsvc.exe            :: loader gate
C:\MKOSPPSV.EXE                             :: (re)create osppsvc = .\NetworkService
net start osppsvc                           :: start it
```

### `GOFFICE.BAT` (one-shot fresh Office install driver — drive-agnostic)
Deploys the SPP tools to `C:\`, generates `OIC.XML` for the detected source drive, runs the
install-time bring-up (watcher + SPPBASE + relax; **no MKOSPPSV**), arms ExCompat for
`setup.exe`, and launches via ExSpoof. Lives on the Office data disk; run it by any letter —
it finds its own source drive via `\OFF\setup.exe`. It assumes that MSXML 6.0 is registered,
as the ExWrapper installer leaves it (step 2).

The canonical copies are staged on the Office data disk and under `vm/` in this repo.
