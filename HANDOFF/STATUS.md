# Office 2010 on Windows 2000 — Session Handoff & Live Status

**Purpose of this folder:** a self-contained record of the Office-2010-on-W2K effort so any
later session can continue without re-deriving anything. This file is the index; it is kept
current as work proceeds. The deep per-mechanism detail lives in `../DEFERRED_LOWLEVEL.md`;
the user-facing overview in `../README.md`.

Last updated: 2026-12-04 (session in progress).

---

## 1. GOAL

Microsoft Office 2010 Professional Plus, **fully installed and activatable** on augmented
Windows 2000 (SP4 + Update Rollup 1), permanently, through clean installer-driven mechanisms.
Hard rules (from the user, non-negotiable):

- **No binary patching** of any installer or OS binary on disk. Implement through
  in-memory IAT/GetProcAddress-slot redirection, registry, and file staging only.
- **No stubs / no fake success.** Implement missing functionality for real, the way XP has it.
- **All W2K locales.** Never hardcode localized strings or paths. The Windows directory may be
  `WINNT` or `Windows`; the system drive is not always `C:`. Derive at runtime
  (`%SystemRoot%`, `GetWindowsDirectory`, `SHGetFolderPath`, …).
- **Production-quality, self-documenting code:** clear names, thorough comments for future
  developers. Review existing code before adding new.
- **Keep docs current** (README.md, DEFERRED_LOWLEVEL.md, and this folder).

---

## 2. STATUS SUMMARY

| Blocker | State |
|---|---|
| **Error 1920** — osppsvc (SPP service) won't start | **SOLVED + validated end-to-end.** |
| **Error 25004** — product-key validation fails | **OPEN; NOT pollution + OS-version ELIMINATED (2026-12-07).** A full clean-state reinstall reproduces it (so not a stale/corrupt cache); the validator is confirmed running *inside* `OSPPSVC.EXE`, which is version-XP (frozen-RAM PEB 5.1.2600) → version doubly excluded. Setup log: `CAInstallSppPlugin` succeeds + `CAInstallLicenses` installs the licenses (`tokens.dat` present), then "Failed to install proof of purchase. HResult: 0xc004f050" → the collection `[this+0x48]` is empty despite the configs being on disk. The config loader is Microsoft **Warbird**-encrypted (static RE impossible by design). Reload-timing **REFUTED** (pass-2: a freshly-started osppsvc with the configs already in `tokens.dat` STILL builds an empty collection), so the divergence is in the W2K config **load/parse** itself (H2) — next: trace osppsvc's startup config read + signature verify (`vm/capture_regtrace.py`, ExBcrypt `-DEXB_TRACE`). Missing-export, COM, and version all excluded. |

### Error 1920 — SOLVED
Root cause: the W2K Service Control Manager launches services via
`CreateProcessAsUserW`, which runs `kernel32!BasepIsImageVersionOk` in **services.exe's own**
address space. `osppsvc.exe` is PE subsystem 5.1 (XP); ExCompat only relaxes that loader gate
in processes that are opted in (spoofed, or listed in `HKLM\SOFTWARE\ExWrapper\LoaderRelax`).
services.exe was in neither, so it rejected 5.1 osppsvc with `ERROR_BAD_EXE_FORMAT`.
**Fix:** opt services.exe into `LoaderRelax` (registry only, permanent, applied from the
installer). osppsvc imports USER32 so it gets ExCompat via AppInit automatically. Validated at
the gate level (fresh RAM dump shows services.exe RELAXED) and end-to-end (the installer now
reaches 25004, i.e. past 1920, every run).

### Error 25004 — OPEN (NOT pollution; OS-version ELIMINATED; reload-timing REFUTED; W2K config load/parse divergence [H2] 2026-12-07)

> **CURRENT STATE (2026-12-07) — supersedes the version-spoof notes below.**
> - **Not a cache/pollution problem** — a full clean-state reinstall (entire SPP store +
>   Office + registry wiped first, all paths run-time-derived) reproduces 25004 with the
>   product-config collection `[this+0x48]` still NULL.
> - **OS-version doubly eliminated** — the validator runs *inside* `OSPPSVC.EXE` (pid 0x3e4,
>   proven by a TEB→PEB→ImagePathName walk at the breakpoint), and that process's PEB is
>   XP 5.1.2600. It sees XP and still builds an empty collection.
> - **Config loader is Microsoft _Warbird_** (`FUN_6f08241f` is a runtime decrypt/anti-tamper
>   stub) — static RE is impossible by design; GDB + RAM dumps are the way through.
> - **Nothing is missing on disk** — `CAInstallSppPlugin` succeeds and `CAInstallLicenses`
>   installs the licenses (`tokens.dat` + `cache.dat` present) *before* the proof-of-purchase
>   step logs `HResult: 0xc004f050`.
> - **Reload-timing hypothesis REFUTED (`vm/run-pass2.sh`).** The idea was that osppsvc caches
>   an empty config DB at service start (demand-started to service the license *installs*) and
>   never reloads before the same-session PoP. Test: boot a machine whose `tokens.dat` already
>   holds the configs (from a prior attempt) and re-run licensing, so a freshly-started osppsvc
>   reads them. **Result: collection STILL NULL** — so a fresh osppsvc that reads the
>   already-installed configs *still* fails. Not a timing problem.
> - **Current lead (H2): the W2K config load/parse itself diverges.** osppsvc reads `tokens.dat`
>   (configs present) but builds an empty collection on W2K. Prime suspects: signature
>   verification of the signed configs (SHA-256/RSA via the ExBcrypt CNG shim), the XrML/XML
>   parse (cf. the setup log's `XML document load failed ... HResult: 0x1`), or a diverging
>   registry/file read at enumerate. Next: a **startup** trace of osppsvc (the load happens at
>   service start, before the validator) — registry (`vm/capture_regtrace.py`) + crypto
>   (ExBcrypt `-DEXB_TRACE`).
> Full technical detail in `DEFERRED_LOWLEVEL.md` § "Office 2010 SPP ... 25004".

> **CORRECTION (2026-12-04) [SUPERSEDED — OS-version is now eliminated, see above]:** An earlier note this session called 25004 "solved." That was
> **premature and is retracted.** 25004 **still reproduces** with `/set osppsvc.exe xpsp3`
> applied — the install's own dialog shows *"Error 25004 … (System error: -1073418160)"* =
> `0xC004F050`. The ~684 MB that had been written is the **normal pre-PIDKEY file staging**, and
> the absence of `GOFFICE-SETUP-RETURNED` was setup **blocked on the modal 25004 dialog**, not
> proceeding past it. What follows is the working **hypothesis**, not a confirmed fix.

**Hypothesis:** `osppsvc.exe` runs **un-version-spoofed** (it saw real W2K 5.0.2195). The SPP
service is demand-started by the SCM — it is *not* a child of `setup.exe`, so it inherits
neither spoof path: not the `_COMPAT_VER_NNN` environment variable (ExKernel `GetVersionExW`,
which only `setup.exe`'s own children inherit) and not the ExCompat PEB stamp (which needs a
per-exe `HKLM\SOFTWARE\ExWrapper\AppCompat` entry). `GOFF4.BAT` issued `/relax osppsvc.exe` but
never `/set osppsvc.exe xpsp3`, so no version entry existed for it. `OSPPOBJS.DLL` (which itself
imports `GetVersion` / `GetVersionExW`) then built an **empty** product-config collection on the
5.0 version → `[this+0x48]` NULL → `0x80041023` → `0xC004F050` → 25004. (This is why the
collection was empty — the NULL `[this+0x48]` proven by the earlier live capture was the
*symptom*; the un-spoofed version was the *cause*.)

**Fix (no patch, no stub — the designed per-exe compat mechanism, simply applied to osppsvc):**
`ExCompatCfg /set osppsvc.exe xpsp3`. `osppsvc` imports USER32, so the already-enabled ExCompat
resident (AppInit_DLLs) injects at service start, finds the entry, and stamps osppsvc's PEB to
XP 5.1.2600 — so osppsvc's (and OSPPOBJS's) `GetVersionEx` reports XP and the config loader
would build a non-empty collection. **STATUS: NOT confirmed.** The `/set osppsvc.exe xpsp3` entry
does save (ExCompatCfg `/status` lists `osppsvc.exe -> 5.1.2600.3`), but 25004 still occurs, so
that entry **alone is not sufficient**. The open question is whether ExCompat actually **stamps
osppsvc's PEB to XP at run time**: a live PEB read was attempted but osppsvc had already exited
(SPP idle-stop), so its PEB was gone (6 stale name hits in RAM, no live process).

**Next step — GDB capture (decisive):** break on `GetVersionExW` (augmented kernel32 /
ExKernel), filter to osppsvc's CR3 (identify via the PEB command line, see `capture_pebid.py`),
and read both the value returned and osppsvc's PEB OS-version fields:
- if osppsvc sees **5.0** → the ExCompat PEB stamp is not reaching the service; fix the delivery
  (AppInit injection into osppsvc / timing) — the hypothesis may still be right.
- if osppsvc sees **5.1** and still builds an empty collection → the **version hypothesis is
  wrong**; the empty-collection cause is elsewhere (re-open the store-read/parse investigation).
Note ExKernel's `GetVersionExW` spoof keys on the `_COMPAT_VER_NNN` **environment variable**
(exkernel_verlie.c:146), which a SCM-launched service does **not** inherit — so for osppsvc the
spoof must come from the ExCompat PEB stamp.

> **RESULT (2026-12-04) — version ELIMINATED.** Froze the VM with osppsvc alive during PIDKEY
> and read its PEB from physical RAM: `EPROCESS=0x5af2b00 CR3=0x305eb000 PEB=0x7ffdf000`,
> **OS version 5.1.2600 (XP), platformId 2.** So the ExCompat AppInit self-patch *does* stamp
> the SCM-launched osppsvc's PEB to XP (the `CreateProcessAsUserW` gap did not matter). osppsvc
> sees XP and **still** builds an empty collection → **the OS version is not the cause of
> 25004.** (`/set osppsvc.exe xpsp3` is correct and harmless, but is not the fix.) Scan note:
> EPROCESS `ImageFileName` is uppercase `OSPPSVC.EXE`.
>
> **Direction now:** missing-export, COM, and version are all excluded; the store is populated;
> static RE is blocked. The collection `[this+0x48]` is NULL = *never built*, so osppsvc
> enumerated **no** product-configs. Leads: (a) SPP product-config/plugin registration absent or
> too late on W2K (`HKLM\...\OfficeSoftwareProtectionPlatform` observed empty at 25004); (b) a
> statically-imported shim returns a W2K-wrong value that drops configs in the obfuscated parse
> (GetUserGeoID / GetTokenInformation / _vsnwprintf / SystemFunction036 / GetModuleHandleExW —
> the user's "all locales" emphasis points at GetUserGeoID/region first); (c) the definitive
> user-suggested route — a W2K-vs-XP GDB compare of the config-build at `0x6f07c056` /
> `0x6f08241f` (xp.img was deleted for disk space; rebuildable from `work/xpiso_re/*.iso`).

---

#### Diagnostic history (how the empty collection was first proven)
At "Installing PIDKEY", setup fails with **25004 / `SL_E_INVALID_PRODUCT_KEY` (0xC004F050)**.
A live GDB capture during the real installer (HW breakpoint at OSPPOBJS validator dispatch
`0x7c056`, hit 16×) proved the validator's in-memory product-config collection
**`[this+0x48]` is NULL on every hit** (`[this+0x40..0x68]` all zero). The pkeyconfig
product-configs are **never loaded** into osppsvc's validator cache on W2K → the matcher finds
zero candidate groups → `0x80041023` → `0xC004F050` → 25004.

Three things pinned down this session:
1. **Key-independent.** config.xml has no `PIDKEY`; `GOFF4.BAT` writes an `OIC.XML` with none
   either, so setup auto-applies the **GVLK** (KMS client key) for ProPlus — and even that
   fails. So this is the config load, not a bad key. Fixing it fixes activation for any key.
2. **Static RE is blocked by OSPP anti-tamper.** `rea decompile` shows the validator dispatch
   `FUN_6f07c056` → final matcher `FUN_6f07be7f`, and `this` is built by `FUN_6f08241f`
   (called from `FUN_6f07c16d`; the decompiler's `this=0` is a missed `ecx=eax`).
   `FUN_6f08241f` is a whitebox transform (LCG `*0x343fd+0x269ec3`, VirtualAlloc'd scratch
   pages, XOR-keyed byte permutation) — not statically interpretable.
3. **Crypto is excluded at runtime** (prior finding): across the whole failing run there is
   zero `CryptImportPublicKeyInfoEx2`, zero `BCryptVerifySignature` — OSPPOBJS bails early on
   the empty collection, before any crypto. So the failure is upstream of signature checks:
   the pkey→SKU hint lookup returns empty despite the populated store.

**Store is confirmed populated on W2K:** `TOKENS.DAT` (~2.4 MB, holds `sl.PKEYCONFIG.SIGNED`
+ product licenses) and `Cache\CACHE.DAT` are written to
`%CommonAppData%\Microsoft\OfficeSoftwareProtectionPlatform\`. So the data the load needs is
on disk; the step that reads it into the in-memory config cache is what fails/skips on W2K.

---

## 3. CURRENT ACTION — the GPA (GetProcAddress) trace diagnostic

OSPP is a Vista+ component. The already-fixed crypto bug was exactly *"OSPPOBJS resolves a
Vista+ export (`CryptImportPublicKeyInfoEx2`) via GetProcAddress → gets 0 on W2K → fails
silently."* The config load may fail the same way on a **different** missing export. To find
it, a new diagnostic build logs every by-name resolution the SPP engine makes.

- **Build flag `-DEXRPC_GPA_TRACE`** (`modules/exrpcrt4/exrpcrt4.c`). Logs `GPA <name>=0x<addr>`
  per resolution to COM1 (`0x00000000` = export absent on W2K). Independent of
  `EXRPC_SERVER_TRACE` (whose per-RPC trace floods COM1 ~20k lines and throttles the install
  ~10×). Cached COM1 handle; filtered to the osppsvc process.
- **`build/ExRpcrt4-gpa.dll`** — traces OSPPOBJS + OSPPCEXT (the crypto-engine modules).
- **`build/ExRpcrt4-gpa2.dll`** (comprehensive, currently deployed) — also traces **OSPPC.DLL**
  and the **OSPPSVC.EXE image**, and logs the crypto request itself so an "empty" trace can't
  be mistaken for a dead one. Use this one.

**Interpreting the result:**
- A `GPA <name>=0x00000000` on the config-load path → **that export is the missing dependency.**
  Implement it for real (e.g. in ExBcrypt/ExKernel/etc. as appropriate) and redirect that one
  GetProcAddress slot to it, exactly like the Bcrypt RSA importer does for crypto. No patching.
- If the trace shows resolutions but **no miss**, the load uses statically-imported APIs or COM
  (e.g. MSXML via `CoCreateInstance`) → escalate to **GDB** on osppsvc's store-read/parse at
  runtime, and/or a **RAM dump** at the config load to inspect whether the configs are in
  memory. (gdbstub is always on: `qemu -s` = tcp:1234; see `vm/pidkey_capture.py` for the
  late-attach pattern — remember to clear HW breakpoints before detaching.)
- Leading structural hypothesis if no export is missing: the SPP product-config /
  plugin registration (`HKLM\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform\Plugins`,
  observed empty) is created too late / fails on W2K, so osppsvc has nothing to load; or
  osppsvc caches an empty config set at first use and never reloads after pkeyconfig is
  installed mid-run → force a fresh osppsvc to handle PIDKEY after pkeyconfig lands.

---

## 4. KEY FILES, TOOLS, LOCATIONS

**Shim source / builds** (`/home/claude/w2k-shim/`)
- `modules/exrpcrt4/exrpcrt4.c` — the OSPP RPC/crypto shim. Holds the crypto redirect
  (`ExEnsureCryptRedirect`, `ExGetProcAddressHook`, `ExPatchGetProcSlot`) and the new
  `EXRPC_GPA_TRACE` logging + extended coverage.
- `build/build.sh` — full suite cross-build (clang i686-windows-msvc + lld-link, no CRT,
  OS version 5.00, then `fix_w2k_bss.py` + `fix_forwarders.py`). ExRpcrt4 base 0x23000000.
- Diagnostic ExRpcrt4 variants in `build/`: `ExRpcrt4-gpa.dll`, `ExRpcrt4-gpa2.dll` (GPA),
  `ExRpcrt4-diag.dll` (HANDLER_PAUSE), `ExRpcrt4-trace.dll` (SERVER_TRACE),
  `ExRpcrt4.dll` (production, no -D flags — RESTORE this for the final package).
- `modules/exsetupgui/exwrapsetup.c` — the ExWrapper installer (holds the 1920 fix:
  `ExCompatCfg /relax services.exe`).

**VM / run harness** (`/home/claude/vm/`)
- `run-office-dump.sh` — boots the install VM: C=`w2kinstall/w2kclean.img` (NTFS, shims baked
  in), D=`w2kinstall/payload.img` (FAT, ExWrapper installer + modules), E=`office_data.img`
  (FAT, Office source + batches). `-m 1024 -smp 2`, gdbstub `-s`, QMP `mon-fresh.sock`,
  COM1 → `w2krun-serial.log`.
- `drive.py` — QMP driver: `shot NAME` (screenshot → /tmp/claude-0/w2kshots/), `click X Y`,
  `type "STR"`, `key CHORD`. Desktop is 800×600.
- `fatput.py` / `fatread.py` — read/write files in a FAT image. **office_data.img / payload.img
  need `W2KIMG=<img> PART_OFF=1048576`.** (w2kclean.img C: is NTFS — not fatput-able.)
- `fix_w2k_bss.py`, `fix_forwarders.py` (in `w2k-shim/tools/`) — post-link W2K fixups.
- `pidkey_capture.py` — late-attach GDB capture at the PIDKEY handler (TCP gdbstub).

**On-image batches** (all on E: = office_data.img, FAT, editable offline)
- `GOFF4.BAT` — the Office install launcher (writes OIC.XML, relaxes loader gate for
  setup/ose/osppsvc, registers MSXML6, launches `setup.exe /config`). **Modified this session**
  to rename-then-copy the GPA ExRpcrt4 build (`EXRPCGPA.DLL`) into system32 before launch.
- `RECON.BAT` — stages all shim chunks `EXWSTG\F0000..F0064.BIN` → `C:\EXWSET\` (does NOT
  deploy to system32; ExWrapperSetup.exe does that).
- `SPPUP.BAT` / `OFFPREP.BAT` — per-boot SPP bring-up (stop+delete osppsvc, start the
  account-host watcher, SPPBASE, relax osppsvc gate, MKOSPPSV, start osppsvc).
- `EXRPCGPA.DLL` — the currently-staged GPA ExRpcrt4 build (= `build/ExRpcrt4-gpa2.dll`).

**RE tools** (`/home/claude/retools/`)
- `./rea decompile <bin> <addr> --snapshot <snap> --format json` — Ghidra-backed decompiler.
  Snapshots: `osppsvc.snap`, `osppobjs.snap` (created this session). OSPP binaries cached in
  `/tmp/claude-0/ospp/` and `.../scratchpad/ospp/`. OSPPOBJS ImageBase 0x6f000000.

---

## 5. RUN PROCEDURE (re-run the install + capture a trace)

1. Ensure VM is **off** (`pgrep -f w2kclean.img`); graceful stop via QMP `system_powerdown`
   to flush the NTFS FS (a hard kill leaves it dirty → autochk next boot, which is fine but
   slower).
2. (If changing the shim) build the variant, then **with the VM off** stage it on E::
   `cp build/ExRpcrt4-<v>.dll /tmp/.../EXRPCGPA.DLL` then
   `W2KIMG=…/office_data.img PART_OFF=1048576 python3 fatput.py …/EXRPCGPA.DLL EXRPCGPA.DLL`.
   Verify with fatread + cmp.
3. Boot with a **long timeout** (the install is ~45–55 min on TCG):
   `Bash run-office-dump.sh` with `run_in_background` and `timeout: 7200000` (2 h). The 30-min
   default WILL kill it mid-install.
4. Wait for the logon dialog (~2–3 min, autochk if dirty). Log in: `drive.py click 395 318`
   (Administrator, empty password).
5. **GOFF4.BAT does not auto-run this session** — launch it manually:
   Start (`click 26 586`) → Run (`click 83 517`) → `type "E:\GOFF4.BAT"` → OK (`click 137 537`).
   Confirm `GOFFICE-GPASWAP-rc=0` on the serial (the rename-then-copy swap worked).
6. Let it run. Arm a `Monitor` on `w2krun-serial.log` for `=0x00000000` and the install end
   (`25004`, `SETUP-RETURNED`); re-arm every 30 min until the config load.
7. Analyze: `tr -d '\000' < w2krun-serial.log | grep 'GPA '` — look for `=0x00000000` lines.

---

## 6. COMPLETION CHECKLIST (do when the fix works — Office installs clean)

- [ ] Implement the real fix (missing-export redirect, or reload/registration path) in the
      appropriate module, production-quality, all-locales, no patch/stub.
- [ ] Restore **production** ExRpcrt4 (rebuild with no `-D` flags) and re-stage the package:
      put the fix in the shipped binaries; re-run `RECON.BAT` chunking / `assemble_package.sh`.
- [ ] Full clean validation run (production shims, no diagnostic) → Office installs + activates.
- [ ] Snapshot a known-good image if disk allows.
- [ ] Update `README.md`, `DEFERRED_LOWLEVEL.md`, and this folder with the final mechanism.

---

## 7. GOTCHAS (don't re-learn these the hard way)

- **system32\ExRpcrt4.dll is locked at boot** (loaded early via AppInit/forwarders). A plain
  `copy` over it fails ("being used by another process"). W2K **does allow renaming a loaded
  DLL**, so: `ren ExRpcrt4.dll ExRpcrt4.gpabak` then `copy GPA build → ExRpcrt4.dll`; new loads
  (osppsvc, demand-started later) map the new file. GOFF4.BAT now does this.
- **Background QEMU needs `timeout: 7200000`.** The default 30 min killed a run mid-file-copy.
- **FAT stale-cache:** never stage to a FAT image while the VM has it mounted — the guest
  won't see the change. Stage with the VM off.
- **w2kclean.img C: is NTFS**; no offline NTFS write tools here. Reach system32 only via the
  running guest (boot-copy / rename-then-copy). The batches live on E: (FAT) and ARE editable
  offline.
- **Post-25004 rollback wipes the SPP state** (store dir + registry removed) — inspect during
  the run (or via a longer handler pause), not after.
- **GOFF4.BAT is launched manually** this session (Startup auto-run didn't fire).
- **OSPP is obfuscated** — don't sink time into static RE of `FUN_6f08241f` et al.; use
  runtime (GPA trace, GDB, RAM dump).
- The real All Users profile here is `All Users.WINNT` — always resolve via
  `%ALLUSERSPROFILE%` / `SHGetFolderPath`, never hardcode.
- The SPP store is at `%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform\` (directly
  under `...\Microsoft`, NOT under `Application Data`).

---

## 8. GPA RUN RESULT (2026-12-04) — missing-export hypothesis DISPROVEN; parse narrowed

The gpa2 run reached 25004 with a clean trace: **138 resolutions, ZERO misses.** Only:
- OSPP anti-tamper polling: `ZwQueryInformationProcess` (103×), `IsDebuggerPresent` (31×) — all
  resolve fine (non-zero).
- The SPP plugin interface: `SppPluginInitialize` (0x6f023ce9), `SppPluginCreateInstance`
  (0x6f0247ae), `SppPluginShutdown`, `SppPluginCanUnloadNow` — all resolve fine into OSPPOBJS.

So **the empty product-config collection is NOT caused by a missing GetProcAddress export.** The
config load uses statically-imported APIs and/or COM, which the GetProcAddress hook cannot see.

Followed the plugin entry points with `rea`:
- `SppPluginInitialize` → `FUN_6f02063b` (clean): walks a registration linked-list
  (`DAT_6f15e664`); each node holds an **EncodePointer-encoded** init-routine pointer, decoded
  via `DecodePointer` then called. OSPPOBJS imports BOTH `EncodePointer` and `DecodePointer`
  from kernel32 (→ ExKernel), so they share the per-process cookie and the round-trip is sound
  (verified: `RotLeft(RotRight(c^p,c),c)^c == p`, and ExKernel's cookie is set once per process).
  **Not the bug.**
- `SppPluginCreateInstance` → `FUN_6f029ab0`: the SAME obfuscated whitebox transform as
  `FUN_6f08241f` (LCG `*0x343fd+0x269ec3`, VirtualAlloc'd scratch pages, XOR-keyed byte
  permutation). Static RE walled off here.

In-guest at 25004 (pre-rollback):
- SPP registry `HKLM\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform` is **EMPTY** (0 keys)
  — it is populated at install completion, so it is not the config source at PIDKEY time.
- Token store is **present**: `tokens.dat` = 2,442,827 bytes (pkeyconfig + the three ltKMS
  product licenses) and `Cache\cache.dat` = 2,272 bytes (the SHA-256 digest index, not the
  product-configs). Both fresh this run.

**Narrowed root cause:** osppsvc has the pkeyconfig on disk (tokens.dat, 2.4 MB) but the
**in-memory parse that turns it into the product-config collection yields nothing on W2K**, and
NOT because of a missing dynamically-resolved export. The failing step is in the obfuscated
engine code, on a statically-imported API or a COM call (XrML is XML → likely MSXML), both
invisible to the GPA trace.

**Next diagnostics (runtime — static RE is walled off by the obfuscation):**
1. Trace osppsvc's COM activations via the ExOle shim (`CoCreateInstance`/`CoGetClassObject`):
   does it create an MSXML DOM to parse the pkeyconfig, and does that fail on W2K? (MSXML6 is
   registered by GOFF4.BAT, but a specific interface/version behavior may differ.)
2. Trace osppsvc's file reads (ExKernel `CreateFileW`/`ReadFile`): does it actually read the
   pkeyconfig blob out of tokens.dat, or bail before it?
3. GDB around `FUN_6f029ab0` / the product-config build, comparing a W2K run to an XP run
   (real-time XP debugging, per the user) to find the exact divergence.

The GPA diagnostic itself is validated and reusable — `build/ExRpcrt4-gpa2.dll`, deployed via
GOFF4.BAT's rename-then-copy. Restore production ExRpcrt4 before shipping.

### 8a. CoCreateInstance (COM) trace result (2026-12-04) — MSXML-over-COM ruled out

Built `build/ExRpcrt4-gpa3.dll`: gpa2 + an in-memory hook on OSPPOBJS's `ole32!CoCreateInstance`
import slot that logs each activation's CLSID and HRESULT (`ExCoCreateInstanceHook` /
`ExGpaLogGuid` in exrpcrt4.c, under `EXRPC_GPA_TRACE`). Ran a full install with it.

Result: reached 25004 with the **same 138-line GPA trace (anti-tamper + SppPlugin init) and
ZERO `GPA CoCreate` lines.** So OSPPOBJS does not call `CoCreateInstance` on the pkeyconfig path
— the parser is **custom code inside the obfuscated engine, not an MSXML DOM over COM.**
(Confirmed OSPPC.DLL imports no COM at all; only OSPPOBJS imports `CoCreateInstance`; OSPPSVC.EXE
imports ole32 but the config-build is in OSPPOBJS. Caveat not yet closed: OSPPOBJS could in
principle use `CoGetClassObject` instead of `CoCreateInstance` — not hooked by gpa3.)

**Where this leaves the root cause.** Two clean diagnostics have each eliminated a class of
cause: it is NOT a missing dynamically-resolved export (GPA), and NOT MSXML-over-COM (CoCreate).
The pkeyconfig → product-config build is a custom, obfuscated routine in OSPPOBJS that yields an
empty collection on W2K. With no missing export and no COM, the most probable remaining cause is
a **statically-imported shim function that returns a subtly different result on W2K than the XP
original** (OSPPOBJS statically imports msvcrt→ExMsvcrt, oleaut32→ExOleaut, ntdll→ExNtdll,
rpcrt4→ExRpcrt4, advapi32→ExAdvapi, kernel32→ExKernel — a wrong string/number/locale/GUID-parse
result there would silently drop every product-config), or a trusted-store read-format issue.
This is consistent with the user's standing emphasis on all-locale correctness.

**Recommended next diagnostics (each ~1 h per run on TCG):**
1. **Store/parse split** — hook ExKernel `CreateFileW`/`ReadFile`/`MapViewOfFile` (osppsvc) to
   confirm whether osppsvc even reads the pkeyconfig blob out of tokens.dat, or bails before it.
   (Store read may be memory-mapped, so include the mapping APIs.)
2. **Return-value trace of OSPPOBJS's static imports** on the config-build — especially the
   locale/number/string/GUID-parse calls (ExMsvcrt `wcstol`/`sscanf`/`_wcsicmp`, ExOleaut
   `VarBstr*`, rpcrt4 `UuidFromStringW`, ole32 `CLSIDFromString`) — to find the one that returns
   a W2K-wrong value. This is the likeliest path to the actual fix.
3. **Also extend the CoCreate hook to `CoGetClassObject` + OSPPSVC.EXE** to fully close the
   COM caveat before abandoning the MSXML angle.
4. **W2K-vs-XP GDB comparison** of the config-build if a reference XP+Office image is available.

The diagnostic ExRpcrt4 builds (gpa/gpa2/gpa3) are reusable; restore production ExRpcrt4 before
shipping. The reproduction is 100% reliable and the harness (rename-then-copy swap via GOFF4.BAT,
2 h run window, serial trace) is solid, so each new diagnostic is a one-line build change + a run.
