# Windows 2000 → XP Compatibility Wrappers (`w2k-xp-wrappers`)

Augmented Windows 2000 system DLLs plus an installer that let XP-targeted software —
notably **Microsoft Office 2010** — run on **Windows 2000 SP4 (+ Update Rollup 1)**,
*without patching any on-disk Microsoft binary*. The compatibility layer is delivered
through augmented system DLLs, in-memory IAT hooking, registry shims, and a small set
of helper services.

> **Status: work in progress.** The wrapper layer is substantial and Office 2010 setup
> now runs a long way on augmented Windows 2000, but **Office 2010 is not yet fully
> installable** — see the honest status below.

---

## Honest status — Microsoft Office 2010 on Windows 2000

| Area | State |
|---|---|
| Augmented system-DLL layer (542 exports, 19 DLLs) | ✅ Implemented |
| Loader-gate relax for XP-subsystem (5.1) images (in-memory) | ✅ Implemented |
| Service-account machinery (NetworkService / LocalService tokens) | ✅ Implemented |
| Service-start failure **error 1920** (`osppsvc`) | ✅ **Solved** |
| MSXML 6 registration + MSI 4.5 engine on W2K | ✅ Works |
| Office 2010 `setup.exe` reaches "Installing PIDKEY" | ✅ Yes |
| Product-key validation — **error 25004 / `0xC004F050`** | 🔴 **Open blocker** |
| Office 2010 fully installed & activatable | ❌ **Not yet** |

**What works today:** the augmented DLLs load; the XP-subsystem loader gate is relaxed
in memory; the helper services mint NetworkService/LocalService tokens so the SCM starts
account services; MSXML 6 registers; the MSI 4.5 engine runs; and Office 2010 `setup.exe`
proceeds through its sequence **up to the product-key step**.

**The remaining blocker is error 25004** at "Installing PIDKEY". The Office Software
Protection service (`osppsvc`) ends up with an **empty product-config collection**, so the
product key cannot be validated. Investigation (as of 2026-12-07) has **excluded**, with
evidence:

- a missing export — 138 `GetProcAddress` resolutions by the SPP modules, **0 misses**;
- MSXML-over-COM — `osppsvc` performs **no** `CoCreateInstance` in the proof-of-purchase handler;
- the OS version (**doubly** excluded) — the validator runs *inside* `OSPPSVC.EXE` (proven by a
  TEB→PEB→image-path walk at the breakpoint), and that process's PEB is **confirmed Windows XP
  5.1.2600** (frozen-RAM read); it sees XP and still builds an empty collection;
- **state pollution** — a full clean-state reinstall (entire SPP store + Office + registry wiped
  first, all paths run-time-derived) reproduces 25004 identically, so it is not a stale cache;
- **reload timing** — a freshly-started `osppsvc` booted with the plugin + key-config **already
  present** in its token store *still* builds an empty collection, so it is not a
  cache-at-startup / reload-order problem.

Also established: `CAInstallSppPlugin` **succeeds** and `CAInstallLicenses` installs the licenses
(the token store ends up with `tokens.dat` + `cache.dat`) **before** the proof-of-purchase fails
— so nothing is missing on disk. The config loader itself is **Microsoft Warbird**-obfuscated
(decrypts to RWX scratch at run time), so it cannot be read statically; diagnosis is by live GDB
+ RAM dumps.

**Current lead:** a Windows-2000 divergence in the SPP config **load/parse** itself — osppsvc
reads the installed configs but fails to materialize them into the collection. Prime suspects:
signature verification of the signed `.xrm-ms` configs (SHA-256/RSA via the `exbcrypt` CNG shim),
the XrML/XML parse, or a W2K-wrong return from a statically-imported shim on the enumerate path.
Full detail: [`HANDOFF/STATUS.md`](HANDOFF/STATUS.md) and
[`diagnostics/FINDINGS_25004.md`](diagnostics/FINDINGS_25004.md).

---

## Design principles

- **No patching of Microsoft binaries on disk** — neither the OS nor the installer.
  Everything is delivered via augmented system DLLs, in-memory IAT hooking, registry
  shims, and helper services.
- **Implemented from the foundations** — real, Windows-2000-correct implementations, not
  stubs that fake success.
- **Every Windows 2000 language / locale is supported.** All localized strings and
  locale-dependent data are derived from the **running system** (resource lookups,
  locale/geo APIs, `GetWindowsDirectory`, `SHGetFolderPath`, …) rather than hardcoded.
  No filesystem path is hardcoded — the Windows directory may be `WINNT` **or** `Windows`
  and the system drive is not always `C:`. The wrappers are built to work on any localized
  W2K, not only English.

---

## Implemented functions — 542 exports across 19 augmented system DLLs

Each `Ex*` module is an augmented build of the matching Windows 2000 system DLL: it
provides the XP-era surface that XP-targeted software needs — implementing from scratch
what Windows 2000 lacks and forwarding the rest to the genuine OS export so behaviour
stays correct.

| Augmented module | Emulates | Exports | Area |
|---|---|--:|---|
| `exntdll`   | NTDLL.DLL    | 122 | Native API / `Rtl*`, heap, sync, native calls |
| `exkernel`  | KERNEL32.DLL |  89 | Core Win32: version spoof, `Decode/EncodePointer`, geo, Wow64 |
| `exadvapi`  | ADVAPI32.DLL |  71 | Security, services (SCM), registry, tokens, LSA, crypto |
| `exuxtheme` | UXTHEME.DLL  |  50 | Visual styles / theming (XP-era) |
| `exmsvcrt`  | MSVCRT.DLL   |  37 | C runtime additions |
| `exshell`   | SHELL32.DLL  |  37 | Shell: `SHGetFolderPath` and friends |
| `exsetup`   | SETUPAPI.DLL |  27 | Setup/install device & INF APIs |
| `exshlwap`  | SHLWAPI.DLL  |  27 | Shell lightweight-utility / path APIs |
| `excomctl`  | COMCTL32.DLL |  26 | Common controls (v6) |
| `exbcrypt`  | BCRYPT.DLL   |  14 | CNG cryptography primitives |
| `exsvcauth` | MSV1_0 / LSA |   9 | Service-account token minting |
| `exuser`    | USER32.DLL   |   8 | Windowing additions |
| `exgdi`     | GDI32.DLL    |   7 | GDI additions |
| `exwsock`   | WS2_32.DLL   |   7 | Winsock additions |
| `exrpcrt4`  | RPCRT4.DLL   |   5 | RPC runtime additions |
| `exmsi`     | MSI.DLL      |   2 | Windows Installer additions |
| `exole`     | OLE32.DLL    |   2 | COM/OLE additions |
| `exdnsapi`  | DNSAPI.DLL   |   1 | DNS resolver additions |
| `exoleaut`  | OLEAUT32.DLL |   1 | OLE automation additions |
| **Total**   |              | **542** | |

**Status key** — ✅ **Implemented**: the export is provided by the shim layer on Windows
2000, either as a new W2K-correct implementation of XP-era behaviour, or as a verified
forward to the genuine OS export so behaviour stays correct. The complete per-function
list (all 542, grouped by module) is in **[`FUNCTIONS.md`](FUNCTIONS.md)**.

Beyond the exported APIs, the project ships several components/executables:
`ExCompat` (AppInit compatibility engine — in-memory loader-gate relax + PEB version spoof),
`ExSpoof` (per-process XP-version launcher), `ExSvcAcctd` (service-account daemon),
`ExSvcHost` / `ExW2kSvc` (helper service host), and `ExWrapperSetup` (the installer),
plus trace/diagnostic builds of several modules.

---

## Branches

- **`main`** — stable / "pro" line. Only reviewed, known-good states land here.
- **`dev`** — active development. **Every change is pushed to `dev` first;** `main` is
  updated from `dev` once a change is validated end-to-end.

---

## Repository layout

```
modules/        Source for each augmented DLL/EXE (C + .def), e.g. exkernel, exntdll,
                exadvapi, excompat, exrpcrt4, exspoof, exsvcacctd, exsvcauth, ...
include/        Shared headers.
core/           The ExCore runtime.
build/          Compiled Ex* shim binaries + import .def/.lib (the project's own output).
dist/           The ExWrapper installer package (installer EXE + the shim modules).
tools/          Build/packaging helpers (PE export extender, system-DLL augmenter, ...).
harness/        QEMU test harness + QMP automation (run-*.sh, drive.py, fat tools, ...).
diagnostics/    Investigation tools (GDB capture scripts, PEB/EPROCESS readers, batches)
                and FINDINGS_25004.md (the chronological investigation log).
ARCHITECTURE.md Full architecture + detailed status (start here for internals).
DEFERRED_LOWLEVEL.md   Deep technical log of every low-level item and finding.
OFFICE_INSTALL.md      The Office 2010 install procedure on augmented W2K.
HANDOFF/STATUS.md      Session-to-session status + the 25004 write-up.
```

---

## Building

Toolchain: **clang** targeting `i686-windows-msvc` + **lld-link**. Typical per module:

```
clang --target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
      -fno-stack-protector -fno-builtin -fms-extensions -Wall -I include <src.c>
lld-link /dll /base:<base> <obj> ...     # then post-process (bss/forwarder fixups)
```

See `ARCHITECTURE.md` for per-module build notes and the `tools/` helpers.

---

## The wrapper installer & Microsoft binaries (important)

`dist/ExWrapperSetup/ExWrapperSetup.exe` deploys the augmented DLLs and helper services.
To keep this repository free of Microsoft-copyrighted binaries, **two inputs are NOT
included here**:

- `dist/ExWrapperSetup/sysrepl/` — the *augmented system DLLs* (KERNEL32/ADVAPI32/… built
  by augmenting the genuine Windows 2000 DLLs). Generate these from **your own licensed
  Windows 2000 media** using the augmenter in `tools/`.
- `dist/ExWrapperSetup/msi45/` — the **Microsoft Windows Installer 4.5 redistributable**.
  Supply it yourself from Microsoft's redistributable package.

Each of those folders contains a `PLACEHOLDER.txt` describing exactly what to put there.

---

## License / legal

This repository contains **original compatibility-shim code**. It does **not** include
Microsoft Windows or Office binaries; those remain Microsoft's property and must be
supplied from your own licensed media. Use of Windows 2000, Windows XP components, and
Microsoft Office is subject to your own Microsoft licenses.
