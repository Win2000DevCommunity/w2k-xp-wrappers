# Installing Microsoft Office 2010 (ProPlus) on Windows 2000 — the complete runbook

This is the **full, ordered procedure** to install Office 2010 Professional Plus on a
Windows 2000 machine using the ExWrapper suite. Every step here is required; skipping any
one of them makes setup fail (often late, after a long install, or with a terse error code).
The notes marked **GOTCHA** are mistakes that have cost real time — do not repeat them.

Order matters:

```
Rollup 1  ->  ExWrapper shims  ->  MSXML 6.0  ->  osppsvc SPP bring-up  ->  launch setup (ExSpoof + ExCompat)
```

---

## 0. Prerequisite: Windows 2000 SP4 + Update Rollup 1 (KB891861)

The whole suite is built on Rollup 1 (see README "Prerequisite" + DEFERRED "Rollup 1 rebase").
Verify: `ntdll.dll` revision must be `>= 7006` (i.e. `5.0.2195.7006`), or `KB891861` present
in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Hotfix`.

- Clean master with Rollup 1 (no shims): `vm/w2kinstall/w2kclean-pristine.img`.
- To install Rollup 1 from scratch: `Windows2000-KB891861-v2-x86-ENU.EXE /quiet /norestart /nobackup`
  (returns **3010** = success, reboot-required), then reboot to apply the deferred file swaps.

## 1. ExWrapper shims — `ExWrapperSetup.exe /silent /reboot`

Installs the Rollup1-augmented system DLLs, all `Ex*.dll` modules, the tools
(`ExSpoof`/`ExCompatCfg`/`ExSvcAcctd`/`ExSvcHost`) into `%ProgramFiles%\ExWrapper`, and
Windows Installer 4.5. **It refuses to run without Rollup 1** (exit code 6). The `/reboot`
applies the KnownDLL swaps via the session manager.

### 1a. Verify the shim install in `system32` (do this every time)

The `kernel32.dll` and `ntdll.dll` swaps are the ones most likely to silently fail:
they are protected / KnownDLLs, so the installer cannot overwrite them live — it
schedules a **boot-time** swap and the `/reboot` applies it. If that swap does not land,
`system32` keeps the *stock* Rollup 1 DLLs and everything downstream mis-behaves in ways
that look like unrelated bugs.

**A version check is not sufficient here:** the augmented `kernel32`/`ntdll` carry the
*same* version as stock Rollup 1 (`5.0.2195.7006`) — the augmentation adds exports but
keeps the version resource. Only a **byte compare** distinguishes "augmented" from "stock
Rollup 1". So verify both, from a live command prompt after the reboot:

```bat
:: byte-exact match against the known-good augmented copies (reconstructed to C:\EXWSET\sysrepl)
for %F in (NTDLL KERNEL32 ADVAPI32 RPCRT4 SHELL32 USER32 DNSAPI MSV1_0 WS2_32 ^
           PSAPI IPHLPAPI DBGHELP WTSAPI32 OLEAUT32 MSVCRT) do ^
   fc /b %SystemRoot%\system32\%F.DLL C:\EXWSET\sysrepl\%F.DLL
:: each must print "FC: no differences encountered"

:: and the live versions (EXVER.EXE, built by build/build-exver.sh)
EXVER %SystemRoot%\system32\ntdll.dll %SystemRoot%\system32\kernel32.dll
```

Expected augmented versions: `ntdll` **5.0.2195.7006** / 508,416 B, `kernel32` **5.0.2195.7006** /
722,944 B, `advapi32` 5.0.2195.7038, `rpcrt4` 5.0.2195.7020, `shell32` 5.0.3900.7032,
`user32` 5.0.2195.7032. (`%SystemRoot%` derives the Windows dir — WINNT or Windows — at
runtime; never hardcode it. `E:\VERIFY.BAT` in `vm/` runs this whole check to COM1.)

## 2. MSXML 6.0 — **REQUIRED, easy to forget (GOTCHA)**

Office 2010 setup's very first prerequisite check is `CoCreateInstance(CLSID_DOMDocument60)`
(`{88D96A05-F192-11D4-A65F-0040963251E5}`). If MSXML 6.0 is not registered setup aborts
**immediately, before any UI**, with:

```
Return code: 30066.  Exception caught: PreReqCheckFailure
Error: CoCreateInstance failed HResult: 0x80040154   (REGDB_E_CLASSNOTREG)
"...requires that MSXML version 6.10.1129.0 be installed..."
```

The shimmed base does NOT ship MSXML 6.0. Install it from the redist staged on the Office
disk (`MSXML6.DLL` + `MSXML6R.DLL`, ~1.3 MB):

```bat
copy /y <SRC>\MSXML6.DLL  %SystemRoot%\system32\msxml6.dll
copy /y <SRC>\MSXML6R.DLL %SystemRoot%\system32\msxml6r.dll
regsvr32 /s %SystemRoot%\system32\msxml6.dll      :: DllRegisterServer -> "succeeded"
```

`msxml6.dll`'s `DllRegisterServer` works on the shimmed W2K (the augmented DLLs provide the
XP APIs it needs). The `MSXML6SD.MSI` route also works through the XP-spoofed msiexec, but the
direct copy + regsvr32 is simpler and deterministic. Confirm the "succeeded" message box.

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
  (ProfileList + `SeServiceLogonRight`), mounts the S-1-5-19/20 hives, and runs a continuous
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

## 7. Known remaining wall — 25004 (SPP product-key)

Even with every step above correct, the install reaches the SPP licensing step and fails at
**"Installing PIDKEY"** with `0xC004F050 SL_E_INVALID_PRODUCT_KEY` (25004). Reaching 25004
cleanly means steps 0–6 are all correct; everything before licensing works. This is the deep,
separate blocker tracked in `DEFERRED_LOWLEVEL.md` (§ Office 2010 SPP / 25004).

**What is proven about 25004 (2026-12-07):**

- **It is not a cache/pollution problem.** A full clean-state reinstall — the entire SPP store,
  the Office install, and the SPP/Office registry keys wiped first (`vm/CLEANUP.BAT`, all paths
  derived at run time) — reproduces 25004 identically. So "previous Office trials" (what the
  error text blames) is **not** the cause; do not chase store cleanup as the fix.
- **It is not an OS-version problem.** The proof-of-purchase validator runs *inside*
  `OSPPSVC.EXE`, and ExCompat already stamps that process's PEB to **XP 5.1.2600** (proven by
  both a frozen-RAM PEB read and a live TEB→PEB walk at the validator). It sees XP and still
  fails. `/set osppsvc.exe xpsp3` is kept (correct, harmless) but is not the fix.
- **Nothing is missing on disk.** In the setup log, `CAInstallSppPlugin` succeeds (the SPP
  plugin manifest installs) and `CAInstallLicenses` installs the licenses — afterwards the SPP
  store holds `tokens.dat` + `Cache\cache.dat`, i.e. the pkeyconfig is present — and only then
  does it log `Failed to install proof of purchase. HResult: 0xc004f050`. So the plugin and
  key-config are both installed *before* the proof-of-purchase, yet osppsvc's in-memory
  product-config collection (`OSPPOBJS [this+0x48]`) is empty at that moment.
- **The config loader cannot be read statically** — it is Microsoft **Warbird**-obfuscated
  (decrypts to RWX scratch at run time). Diagnosis is by GDB + RAM dump, not static RE.

**A reload/timing cause was tested and REFUTED (`vm/run-pass2.sh`).** The idea was that osppsvc
caches an empty config database at service start (it is demand-started to service the license
*installs themselves*) and never reloads before the same-session proof-of-purchase. The test
booted a machine whose `tokens.dat` already held the plugin + pkeyconfig (from a prior attempt)
and re-ran licensing, so a **freshly-started** osppsvc read the already-present configs — and the
collection was **still empty**. So it is not a timing problem; a fresh osppsvc that reads the
installed configs still fails.

**Current lead (H2): the W2K config load/parse itself diverges.** osppsvc reads `tokens.dat`
(configs present) yet builds an empty collection on W2K. Prime suspects: signature verification
of the signed configs (SHA-256/RSA via the ExBcrypt CNG shim), the XrML/XML parse (cf. the same
setup log's `XML document load failed ... HResult: 0x1`), or a diverging registry/file read at
enumerate. The fix, once the diverging step is found, will be in the relevant `Ex*` shim —
**from foundations, no binary patched**. Next diagnostic: a **startup** trace of osppsvc (the
load runs at service start, before the validator) — registry (`vm/capture_regtrace.py`) + crypto
(ExBcrypt `-DEXB_TRACE`).

> **GOTCHA — run setup SILENTLY to diagnose 25004.** With `Display Level="basic"` the 25004
> error is a **modal dialog**: `setup.exe` never returns, so `GOFFICE-SETUP-RETURNED` never
> prints and the batch appears to hang. Use `Display Level="none"` (see `vm/GOFFDIAG.BAT`) and
> setup returns exit code **25004**, letting post-steps (log copy, `regedit /e` dumps) run. Log
> to the FAT data disk (`Path="E:\LOGS"`), not `C:` — the C: logs are NTFS and not readable
> offline from the host.

---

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
it finds its own source drive via `\OFF\setup.exe`. **Install MSXML 6.0 (step 2) first** —
GOFFICE.BAT assumes it is already registered.

The canonical copies are staged on the Office data disk and under `vm/` in this repo.
