# Office 2010 on Windows 2000 — 25004 / 0xC004F050 root-cause trace

## Status
- osppsvc-as-S-1-5-20 + SPP RPC chain: SOLVED (prior sessions).
- OSE install flakiness: SOLVED (in-boot retry, never retry on 25004).
- Error 1312 / stray PROPLUS file: RESOLVED (removed). Install now reaches PIDKEY.
- 25004 / 0xC004F050 at "Installing PIDKEY": CONFIRMED REPRODUCIBLE (every full-speed
  run that reaches it; serial marker setup-exit=25004-try1).
- CNG/bcrypt "crypto gap" hypothesis: DISPROVEN — now RUNTIME-CONFIRMED (2026-11-30).
  An instrumented Bcrypt.dll (COM1 trace, -DEXB_TRACE) deployed; across the whole 25004
  run there is ZERO ExRsaImportPublicKeyInfoEx2, ZERO BCryptVerifySignature, ZERO
  GetProcAddress(CryptImportPublicKeyInfoEx2) redirect; ExRpcrt4's GPA hook logs no
  by-name resolution through OSPPOBJS's patched slot during the handler. OSPPOBJS bails
  early, before any crypto. (It DOES contain BCrypt*/Ex2 import strings statically — the
  post-lookup signature verify — but the failing path never reaches it.)
- Token store: populates correctly & fresh each run. TOKENS.DAT (~2.4MB) + Cache\CACHE.DAT
  at C:\Documents and Settings\All Users\Microsoft\OfficeSoftwareProtectionPlatform\.
- Root cause: the pkey->SKU hint lookup returns EMPTY despite the populated store =>
  null descriptor => count 0 => 0xC004F050. A DATA/STATE/lookup issue, not missing-API.
- Test-harness bug fixed: install guard was C:\RPCRUNCLEAN.DON (11-char base => LFN +
  mangled 8.3 short name); fatdel.py matches only 8.3 short names, so it never deleted the
  guard and runs silently self-skipped (this confounded the earlier pidkey8 gdb capture,
  whose empty serial was the skip, not only gdb slowdown). Guard renamed to 8.3 RPCDONE.FLG.

## Late-attach gdb capture METHOD (works; install runs full speed)
Launch launch-office-gdb.sh (gdb stub, NO client => full TCG speed). ExRpcrt4 built with
-DEXRPC_HANDLER_PAUSE emits "EXRPC-PAUSE-READY" right after ExPatchGetProcSlot patches
OSPPOBJS, then idles ~40s (Sleep loop; g_exGdbRelease can early-exit). run_capture.sh
<gdbscript> polls serial every 2s; on the marker it runs `gdb -batch -x <gdbscript>` which
connects, sets HW breakpoints, captures, detaches. Only the handler runs under the
TB-chaining slowdown. (qemu = 4 HW bp max.)
NOTE: don't launch a separate serial watcher concurrently -- it races run_capture.sh's
`rm serial.log` and false-positives on stale markers. Guard is 8.3 RPCDONE.FLG now.

## CAPTURE RESULTS (pidkey8 + pidkey9), key = VYBBJ-TRJPB-QFQRF-QFT4D-H3GVB (legit ProPlus GVLK, web-confirmed)
pidkey8 (hint/method@0x80/descriptor):
- 0x64a60 hint: vt8 eax=0 (SUCCESS), hint[ebp-0x3c]=0 (EMPTY) -> method@0x80 path.
- 0x64ad1 method@0x80: [esi+0x30]=sub, vtbl, method=0x1097ec5 (not in OSPPOBJS range).
- 0x64ae3 method@0x80 RET: eax=0 (SUCCESS -- NOT failure; overturns old null-desc finding).
- 0x64c0f: descriptor NON-NULL=0x5df5e0, dwords {0x14, 2, dataPtr, 3, 3}. key=0xbb1c0.
pidkey9 (validator result):
- 0x64c0f desc=0x5df5e0 valid.
- 0x7be7f entry: this=0xcb9d0, a1=key, a2=0, a3=0, a5=0, cnt[this+0x58]=0.
- 0x64c23 validator internal result eax=0x80041023.
- 0x64c2b mapped eax=0xC004F050. => THIS handler mints 25004.

## CONFIRMED CALL CHAIN (static callers verified by scan)
handler 0x64c1e -> 0x7c204 -> 0x7c16d -> 0x7c056 -> (ver==2 dispatch @0x7c0c5) 0x7b32b
                                         0x7c056 -> (always, @0x7c14d) 0x7be7f(key,a2=0,a3=result-list,...)
0x7c16d @0x7c17c calls 0x8241f(&[ebp-0x4]) -> builds the validator 'this' (config cache obj),
  passed as ecx to 0x7c056. Its config collection is [this+0x48].
0x7b32b: loops key's candidate groups (count from descriptor), looks each up in [this+0x48]
  via 0x6f722; outputs result-list [ebp-0x4] and match-count [ebp-0x8]. CAPTURE: result-list=0
  (a3 at 0x7be7f = 0) => ZERO matches. 0x7be7f then count[this+0x58]=0 => 0x80041023.
0x8241f = global config-cache registry loader (hash tbl ds:0x6f1413f8, count ds:0x6f05a75c,
  LCG probe ds:0x6f15e6bc, lock cmpxchg lazy-init). If ds:0x6f05a75c==0 -> je 0x8252c (empty).

## ROOT CAUSE (confirmed category): valid GVLK + valid descriptor, but the validator's
in-memory product-config collection [this+0x48] does NOT contain the key's groups on W2K =>
empty match => 0x80041023 => 0xC004F050 => 25004. NOT crypto, NOT store-pop, NOT bad key.
Interesting: method@0x80 (different object) DID find the key's groups, but the validator's
collection (via 0x8241f) is empty/mismatched.

## NEXT: pidkey11 capture (RUNNING) -- in 0x7b32b loop, read al (found?) per group +
dump [this+0x48] collection header. Discriminates: collection EMPTY (configs not loaded on
W2K -> fix the config load/registration) vs POPULATED-but-mismatched (group-ID computed
differently on W2K -> fix the ID computation). Then examine 0x8241f populate path accordingly.

## MSI sequence (logs21/MSI344BC.LOG) — authoritative
CAInstallLicenses "Populating the Token Store":
  installs sl.RAC.*, sl.SPC.*, sl.ISSUANCE.CLIENT_*, **sl.PKEYCONFIG.SIGNED**,
  and product licenses _6F327760_* / _FDF3ECB9_* / _191301D3_* (.PL/.OOB/.PPDLIC/.RAC_*),
  then "Installing PIDKEY" -> **Error 25004 ... (System error: -1073418160 = 0xC004F050)**
  "CAInstallLicenses: Error: Failed to install proof of purchase. HResult: 0xc004f050."
ACID 6F327760 = ltKMS volume SKU. SLD_PID 82503-018-0000106-48811.

## OSPPOBJS failure chain (static RE, base 0x6f000000; file off = rva - 0xC00)
SLInstallProofOfPurchase RPC -> handler **0x64591** (ecx=this=esi; keyString=[ebx+8]):
  0x649b3  keyString=[ebx+8]  -> [ebp-0x48]
  0x64a33  descriptor = &[ebp-0x68] = {size=0x14, ver=2, f8, fc, kind} -> [ebp-0x4c]
  0x64a5d  call esi->vt[8]("SppPkeyHintSkuId", &[ebp-0x3c])   ; bp2 = hint lookup
  0x64a6a  cmp [ebp-0x3c],0 ; jz 0x64ad1    ; hint EMPTY -> method@0x80 path
     hint present -> 0x64a70 obj8->vt[6]("SppPkeyHintSkuId",..) ; 0x2f713 ; build desc ; jmp 0x64c0f
     hint empty   -> 0x64ad1 eax=esi->[0x30]; call [eax+0x80] (method@0x80) ; bp3
                     0x64ae5 jl 0x64c0b  -> **0x64c0b: and [ebp-0x4c],0  (DESCRIPTOR = NULL)**
  0x64c0f  call **0x7c204**(keyString=[ebp-0x48], descriptor=[ebp-0x4c], 0, &esi[0x5d4])   ; bp4
  0x64c26  error-mapper 0x5f884 : internal 0x80041023 -> 0xC004F050

0x7c204 -> 0x7c16d -> **0x7c056(keyString, descriptor, ...)**:
  0x7c063  edi=descriptor([ebp+0xc]); 0x7c077 jz 0x7c13a if descriptor==0  (locals stay 0)
  0x7c13a  call **0x7be7f**(arg1=[ebp-0x14]=0, arg2=ebx=0, arg3=[ebp-0x8]=0, ...)

0x7be7f:
  0x7beb9  cmp arg1,0 ; jz 0x7bf90   (arg1==0 -> degenerate)
  0x7bf90  cmp arg2,0 ; jz 0x7c033   (arg2==0)
  0x7c033  ecx=[esi+0x58]  (entry COUNT)
  0x7c043  cmp ecx,1 ; jnl 0x7bf39 (success if >=1)
  0x7c04c  **edi=0x80041023**  (count==0) -> mapped to 0xC004F050

## gdb3 (definitive): at 0x7be7f, esi=0xd7f88, [esi+0x50..0x5c]=0, arg1=0, arg3=0.
Matches the null-descriptor degenerate path exactly.

## Conclusion / open fork (gdb5 running: bp2 hint, bp3 method@0x80, bp4 desc+key)
The PoP descriptor arrives NULL at 0x7c056 because the handler took the
degenerate path: either esi->vt[8]("SppPkeyHintSkuId") returned EMPTY, or
esi->[0x30] method@0x80 FAILED (-> 0x64c0b nulls descriptor). Both mean the
key's product-config was NOT found. pkeyconfig IS copied to disk and
"installed" (sl.PKEYCONFIG.SIGNED) per MSI log, so the next test is whether
the SPP TOKEN STORE actually persisted those licenses on W2K
(%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform\{SAM,Cache}\,
cache.dat / Tokens3Params; located via ExpandEnvironmentStringsW — works on W2K).

## CRYPTO RULED OUT (static, OSPPCEXT.DLL import + call-site analysis)
The signed-license signature path lives in OSPPCEXT.DLL and uses the CLASSIC
CryptoAPI, all W2K-native — NOT CNG/bcrypt:
  CryptAcquireContextW(dwProvType=1 PROV_RSA_FULL, dwFlags=0xF0000000 VERIFYCONTEXT)
  CryptCreateHash(ALG_ID=0x8004 CALG_SHA1)   [both call sites]
  CryptHashData / CryptVerifySignatureW / CryptImportPublicKeyInfoEx (non-Ex2)
So signature verification is SHA-1 + RSA via PROV_RSA_FULL, fully supported on
Windows 2000. The prior "CNG/SHA-256 gap" theory is DISPROVEN from both ends:
OSPPOBJS makes zero bcrypt calls during PIDKEY, AND OSPPCEXT's verify path is
CAPI/SHA-1, not SHA-256/PROV_RSA_AES. The ExBcrypt CNG shim is not the fix.
OSPPOBJS/OSPPCEXT/OSPPC all load on W2K (confirmed prior runs: OSPPOBJS base
0x6f000000, OSPPCEXT IAT patched), so no statically-missing import.

## Still-open discriminator (gdb6 bp2/bp4)
- bp2 @0x64a60: hint-lookup HRESULT (eax) + hint value [ebp-0x3c] + key bytes.
  valid hint => pkeyconfig IS in the store (licenses installed) => matching-stage issue.
  empty/fail => pkeyconfig NOT accessible => license-install or store issue (but NOT crypto).
- bp4 @0x64c0f: descPtr [ebp-0x4c] null (method@0x80 failed) vs valid, + key bytes.

## Store location (from OSPPSVC.EXE strings)
%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform\SAM\
%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform\Cache\  (cache.dat)
Regkeys: SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform[...\Policies, \Plugins]

## 2026-12-01: HARNESS DEGRADED + REPRO STRATEGY
Full-install repro became unreliable: pidkey11 run failed at setup-exit=1704 (attempt1,
"install suspended") then 1603 (attempt2), WITHOUT reaching PIDKEY. OSetup log: both
attempts die at "Failed to configure {90140000-006E-0409-0000-0000000FF1CE} 1603" during the
package chain (while on OfficeMUI.en-us). The "OptionDependency: Indirect dependencies ...
WISPHidden/WISPFiles" line is a known-benign Office setup warning (present in PIDKEY-reaching
runs too), NOT the blocker.
Cause = harness drift / FS corruption, not a product bug:
- C:\Config.Msi is CORRUPTED: 10829 bogus dir entries, garbage names, impossible dates
  (1980-01-00). Cross-linked cluster chain.
- C:\FOUND.000..006 + BOOTEX.LOG (this run's boot) => autochk/CHKDSK runs at boot and keeps
  finding orphaned clusters. Progressive FAT corruption over many sessions (forced power-offs
  and/or repeated live-image fatput/fatdel writes).
- 1704 => MSI suspended-install state. C:\CLNMSI.REG already exists and is the right cleanup:
  deletes HKLM\...\Installer\InProgress, HKLM\...\Office\14.0, HKLM\...\Office\Delivery.
- C: free 0.83GB (not full). Partial Office install present in C:\Program Files\Microsoft Office.
No clean w2koffice snapshot exists (only base w2k.img/w2kclean.img w/o Office). Host disk 96%
full (2.1GB free) so a 2GB backup copy is risky without first freeing space.

Standalone repro (test/slpop.c) is NON-destructive and fast but NOT yet faithful:
  SLInitialize=0, SLOpen=0, but SLInstallProofOfPurchase=0xC004F016 and SLGetPKeyId=0xC004F014
  -- both CLIENT-side (OSPPCEXT) rejections, BEFORE the osppsvc handler (which mints 0xC004F050).
  Even SLGetPKeyId (decode-only) fails => slpop's SLC context lacks the pkeyconfig/algorithm
  registration the installer's context has. Making slpop faithful needs replicating that
  context (e.g. SLInstallLicense(pkeyconfig) first, or the right app GUID / plugin load).
  OSPPCEXT base 0x6bed0000; client-side error sites ~0x6bfbf4d0 (F016) / 0x6bfbebb8 (F014).

## PLAN (prioritized)
1. Do NOT keep hammering full installs (destructive; worsens FS corruption).
2. Make slpop faithful (reach the server handler) => fast non-destructive repro + fix test rig.
   Investigate OSPPCEXT client-side checks @0xEF4D0/0xEEBB8 (RVA) to see what context is needed.
3. With a faithful repro, determine collection-empty vs group-mismatch and implement the
   W2K fix (likely in the config LOAD/registration path, shim-based, no binary patch).
4. For FINAL validation only: a clean full install (needs CLNMSI.REG cleanup + FS repair, or a
   rebuilt image). Consider freeing disk (old w2k.img) to snapshot a good state first.

## 2026-12-01 (cont): repro options exhausted for now
- No prior standalone SPP tool reached server-side 0xC004F050. All (slopentr/slopenx/slpop,
  OTR*.TXT) show SLInitialize=0xC004F07B (benign), SLOpen=0, then pkey calls fail CLIENT-side
  (slpop: SLInstallProofOfPurchase=0xC004F016, SLGetPKeyId=0xC004F014). So the client context
  lacks the SPP plugin + pkeyconfig the installer has. CLRSPP.REG (batch step 0) WIPES
  HKLM\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform, removing plugin registration.
- 0x8241f re-examined: ds:0x6f05a75c=10 (CONSTANT, not a config count), ds:0x6f1413f8=0x1000
  (hash table size). 0x8252c is a VirtualAlloc init path. So 0x8241f is a generic interning/
  cache helper, NOT the config loader. Static RE of the empty-collection cause is blocked
  without a runtime repro to ground it.
- Faithful standalone repro (the right long-term rig) needs: osppsvc running as S-1-5-20
  (shim setup) + SPP plugin registered (CAInstallSppPlugin equivalent) + pkeyconfig loaded,
  THEN slpop's SLInstallProofOfPurchase would reach the server and (hypothesis) return
  0xC004F050. Replicating that setup standalone is a sub-project (prior full-install batch is
  the only thing that currently assembles it).

## DECISION POINT (needs user steer; image is irreplaceable, no clean snapshot, disk 96% full)
Reliable repro is blocked two ways: full-install is destructive + now corrupts the FS
(Config.Msi cross-linked, CHKDSK every boot); standalone slpop needs the SPP plugin/pkeyconfig
context assembled. Options for next session:
  (A) Free ~1.4GB (old w2k.img/w2kclean.img) and snapshot w2koffice.img, THEN it's safe to do
      a few more cleanup+full-install runs (add CLNMSI.REG + rd Config.Msi to the batch) to get
      the pidkey11 collection-empty-vs-mismatch data and test fixes.
  (B) Build a faithful standalone slpop rig (register SPP plugin + pkeyconfig, keep osppsvc up),
      non-destructive, reusable. More upfront work but sustainable.
  (C) Rebuild a fresh Office image from w2kclean.img (clean baseline) — most work.
Recommended: (A) then iterate; keep (B) as the durable rig.

## 2026-12-01 (cont 2): standalone slpop now installs plugin+pkeyconfig, pkey STILL fails client-side
Made slpop faithful step 1: it now SLInstallLicense's BOTH the signed plugin manifest AND the
~716 KB pkeyconfig-office.xrm-ms (read from the Office source mounted as E:) before the pkey
calls -- the two halves of CAInstallLicenses. RESULT (runslpop3):
    SLInitialize => 0xC004F07B (benign)   SLOpen => 0x00000000
    SLInstallLicense(plugin-manifest,11646)=> 0x00000000   <-- installs OK
    SLInstallLicense(pkeyconfig,715834)    => 0x00000000   <-- installs OK
    SLInstallProofOfPurchase => 0xC004F016   SLGetPKeyId => 0xC004F014  (BOTH keys)
=> "pkeyconfig missing" DISPROVEN as the cause. Both blobs install cleanly into the store, yet
the already-running osppsvc still cannot DECODE the key (SLGetPKeyId 0xC004F014 "pkey not
available"). Leading hypothesis: osppsvc caches its pkey-algorithm/plugin + pkeyconfig registry
at STARTUP and does not pick up licenses installed mid-session until it is RESTARTED (the full
installer either registers the plugin before osppsvc first starts, or restarts it). Testing now
via SLPOPRUN2: install -> net stop/start osppsvc -> retry pkey calls. If the pkey calls then
reach the server (0xC004F050) or succeed (0x0), restart/reload was the missing step; if they
still fail client-side, the plugin is not registered in a way osppsvc loads (check HKLM\...\
OfficeSoftwareProtectionPlatform\Plugins) -- CLRSPP.REG (run by the full-install batch) wipes
that key and SLInstallLicense(plugin manifest) may not recreate the registry registration.

TOOLING GOTCHA (cost one wasted run): fatput.py / fatlib.py default to IMG=w2k.img (the BASE
image). The Office image MUST be addressed with W2KIMG=/home/claude/vm/w2koffice.img. The run_*.sh
scripts export it; ad-hoc `python3 fatput.py ...` calls MUST set it too or they silently write to
the wrong image (symptom: on-image file unchanged, deployed file has stale content). fatscan.py in
scratchpad takes the image + partition offset as args (office_data.img uses offset 1048576).

ACCOUNT VERIFICATION (user asked 2026-12-01): confirming NetworkService/LocalService explicitly,
not just inferring from SLOpen=0. SLPOPRUN2 runs svcprobe.exe (proves BOTH S-1-5-20 and S-1-5-19
log a service on end-to-end to RUNNING with the correct token) and svctok.exe OSPPSVC.EXE (dumps
the running osppsvc process token user SID; expect S-1-5-20) before and after the restart.

## Deployed diagnostic builds (RESTORE to production before final validation)
- system32\BCRYPT.DLL = diagnostic (-DEXB_TRACE, COM1 sink). Source: modules/exbcrypt (trace
  code is gated by EXB_TRACE / EXB_TRACE_HASH; production build = no -D flags).
- system32\EXRPCRT4.DLL = diagnostic (-DEXRPC_SERVER_TRACE -DEXRPC_HANDLER_PAUSE; the PAUSE
  idles ~40s whenever osppobjs loads -> will slow any future SPP op until restored).
  Rebuild both via build/build.sh (no -D) and redeploy via deploy_office_sys.sh for a clean image.

## 2026-12-01 (cont 3): DEFINITIVE BASE INSTALLER + account verification + per-boot model
Built /home/claude/vm/spp-base-install.sh -- a one-shot installer that establishes the
persistent W2K SPP base on w2koffice.img: (0) rebuild PRODUCTION shims via build.sh (restores
the diagnostic BCRYPT/EXRPCRT4 to production -- addresses the RESTORE note above), (2)
deploy_office_sys.sh (all _ext system DLLs + all 18 Ex*.dll shims), (3) deploy setup tools to C:
(SPPBASE/SVCTOK/SVCPROBE/MKOSPPSV/SVCDEL/EXSVCACC/EXCCFG), (4) deploy canonical bring-up
C:\SPPUP.BAT + first-boot SPPBASE.bat, (5-6) boot + run SPPBASE + VERIFY.

New tool test/sppbase.c (SPPBASE.EXE): one-shot, idempotent; calls ExAdvapi
ExRegisterServiceAccounts (rights+ProfileList) + ExMountServiceAccountHives (optional; now
exported -- added ExMountServiceAccountHives to exadvapi.def, ordinal 28) +
ExRewriteAccountServicesToDotForm. Mount is OPTIONAL (skipped-not-failed if unexported).

ACCOUNT VERIFICATION (answers user question, confirmed on-image):
- svctok OSPPSVC.EXE => PID live, token user SID = S-1-5-20 => NetworkService CONFIRMED.
  (Fixed a svctok SID-print bug: it built the identifier-authority from sid[2..5] and dropped
   sid[6..7], printing NT authority as 0 -> "S-1-0-20"; now uses the low 4 of the 6 BE bytes
   -> correct "S-1-5-20". Token was always correct; display only.)
- svcprobe: LocalSystem RUNNING, .\LocalService (S-1-5-19) RUNNING. .\NetworkService probe
  returned 1069 ONLY when osppsvc already held the NetworkService session (concurrent
  same-account limit) -- not a failure of the account; osppsvc itself runs as S-1-5-20.

PERSISTENCE MODEL (clean-boot tests cbdiag/cbtest):
- PERSISTENT across reboot: shims (system32), SeServiceLogonRight, ProfileList S-1-5-19/20,
  and the osppsvc service registration -- svcverify on a fresh boot shows
  osppsvc StartName='.\NetworkService' (demand-start) BEFORE any setup. So ObjectName persists.
- NOT sufficient alone: a bare "net start osppsvc" on a clean boot => net exit 2 (fails),
  even with SPPBASE run, because the loader-gate relax (EXCCFG /relax osppsvc.exe) and the
  ExSvcAcctd watcher are PER-BOOT prerequisites. (CBDIAG omitted EXCCFG+watcher -> fail.)
- SOLUTION: canonical per-boot bring-up C:\SPPUP.BAT = EXCCFG /relax + start ExSvcAcctd +
  SPPBASE.EXE + net start osppsvc. Any test does "call C:\SPPUP.BAT" first (deterministic,
  synchronous, proven), then its payload. Replaces the ad-hoc per-test bring-up that was the
  source of orchestration fragility (self-kill, wrong-image, stale-guard).

TOOLING/8.3 NOTE: fatput writes only 8.3 short names, so a deployed EXE/flag MUST have an
8.3-valid name (<=8 base chars). SVCVERIFY.EXE (9 chars) deployed via fatput was "not
recognized"; deploy as SVCVERFY.EXE. (Files CREATED in-guest via Win32 get proper LFNs and
are fine.) Also: my COM1-direct tools (SPPBASE/SVCTOK/SVCPROBE open COM1 exclusively) must be
called WITHOUT ">COM1" in a batch or the redirect steals the port and their output vanishes;
EXCCFG/MKOSPPSV/NET use stdout and keep ">COM1".

FORWARDER COVERAGE (answers user question re: "any program can use the 500+"):
- 520 functions implemented+validated across 18 Ex* modules (ExNtdll 126, ExKernel 85,
  ExAdvapi 70, ExUxtheme 50, ExMsvcrt 37, ExShell 35, ExShlwap/ExSetup 27, ExComctl 26, ...).
- But the augmented SYSTEM DLLs currently forward only a CURATED ~22 under standard names
  (kernel32:17, user32:1, msvcrt:3, dnsapi:1) + advapi32/rpcrt4/msv1_0 redirects -- the set
  Office needed. The other ~498 are present as Ex* exports but NOT surfaced under their home
  DLL names (ntdll/shlwapi/comctl32/shell32/gdi32/ws2_32/setupapi/ole32 aren't augmented yet).
- TO MAKE ALL 520 USABLE BY ANY PROGRAM: extend augment_system_dlls.sh to forward every Ex*
  export under its real home DLL (via tools/extend_pe_exports.py: Name=ExMod.Name), for names
  W2K lacks only. Needs the pristine W2K ntdll/shlwapi/... extracted from the image. OFFERED
  to user; awaiting go-ahead.

================================================================================
2026-12-01  ROOT CAUSE of the Office-install 1603/006E failure  (MAJOR)
================================================================================
Prior theory ("image degradation / reconfigure of a half-install") was WRONG.
The real failure, from the on-image logs (C:\MSILOGS\MSI6984B.LOG + OSetup logs):

  Install chains through EVERY package OK and fails ONLY on the last one,
  {90140000-006E-0409} "Office Shared MUI (English)", inside one deferred CA:

    Doing action: CA_ExportTempHxDs...  (DLL C:\WINNT\Installer\MSI4.tmp)
    Created Custom Action Server with PID NNN
    Running as a service.
    Custom Action Server rejected - Unknown Process.   <-- the real failure
    CA Server Process has terminated.
    Error 1719. The Windows Installer Service could not be accessed.
    Action ended: INSTALL. Return value 3.   => catalyst 1603 => setup rollback

  Mechanism: the install runs as the LocalSystem MSI *service* ("MSI (s)";
  log line 7 "Client-side and UI is none or basic: Running entire install on
  the server" -- forced by OIC.XML Display Level=none). A service-hosted MSI
  runs every execute-sequence custom action in a separate CA-server child
  process. The service spawns its child, the child connects back, and the
  service REJECTS ITS OWN CHILD as "Unknown Process" -- every time (3 PIDs all
  rejected). So ANY package with an execute-sequence CA dies; 006E is just the
  first one that has one (ExportTempHxDs).

ROOT CAUSE = MSI VERSION MISMATCH that WE introduced:
  system32 after our base deploy had:
     msi.dll     2.0.2600.1183   <-- deploy_office_sys.sh overwrites msi.dll
                                      with /tmp/claude-0/msi_ext.dll, a 2.0
                                      engine + an added ordinal-264 forwarder
     msihnd.dll  3.1.4000.1823   (system's real MSI 3.1)
     msiexec.exe 3.1.4000.1823   (system's real MSI 3.1)
  A 3.1 launcher/host driving a 2.0 engine's CA-server protocol => the service
  cannot recognise the child it spawned => "Unknown Process". (dllcache had the
  correct 3.1 msi.dll 3.1.4000.2435 all along.)

WHY the 2.0 downgrade was there, and why it's now POINTLESS:
  The only reason msi_ext.dll was based on 2.0 was to add ordinal 264
  (MsiSourceListEnumSourcesW), which osetup.dll imports BY ORDINAL and W2K's
  stock MSI 2.0 lacked. But MSI 3.1 EXPORTS ordinal 264 natively, and 3.1
  covers ALL 42 msi ordinals osetup imports (verified: MISSING = NONE). So the
  2.0 build is unnecessary and actively harmful.

FIX (no binary patching -- this is making the real binaries version-consistent,
     i.e. completing the MSI 3.1 prerequisite the half-applied upgrade left):
  Deploy the 3.1 engine (dllcache msi.dll 3.1.4000.2435) as system32\msi.dll so
  the whole MSI stack is 3.1. Saved durably as build/msi_consistent_31.dll;
  /tmp/claude-0/msi_ext.dll replaced with the 3.1 copy (2.0 backup:
  build/msi_ext_20_orig.bak). Image system32\msi.dll swapped + verified 3.1.4000.2435.
  Under test: re-run setup (skip uninstall; all packages but 006E installed, so
  setup fast-forwards to 006E) with MINIMAL bringup (loader-relax only, NO
  service-account machinery) to confirm consistent-MSI alone passes 006E.

--------------------------------------------------------------------------------
2026-12-01 (cont)  FIX CONFIRMED for the CA-server handshake; new 2nd-order blocker
--------------------------------------------------------------------------------
Deployed the consistent 3.1 msi.dll and re-ran the 006E configure directly
(msiexec /fvomus {90140000-006E-0409-0000-0000000FF1CE} /qn /l*v C:\MUI.LOG,
minimal bringup, no account machinery). RESULT:

  * CA-SERVER HANDSHAKE NOW WORKS. The log shows both CA servers connecting
    cleanly -- "Hello, I'm your 32bit Impersonated custom action server." and
    "...Elevated custom action server." -- no more "Unknown Process". The
    previously-fatal CA_ExportTempHxDs returns 1. => the MSI 2.0/3.1 version
    mismatch WAS the cause of the install failure, and the 3.1 consistency fix
    resolves it. (Permanent: baked into deploy_office_sys.sh.)

  * NEW 2nd-order blocker (NOT the same bug): 006E now fails later, inside
    CA_BeginHelpTransaction (MS Help 2.0 / HxDs runtime):
      IHxRegisterSession::CreateTransaction() returned 8004036e
      "another transaction was running"
      ContinueTransaction() returned 80004005  => InstallExecute ret 3 => 1603
    The install's own rollback then logged:
      RollbackTransaction()->"Found and removed Registration token"
    So a STALE HxDs "Registration token" (leftover from a prior failed attempt
    on this heavily-reused image) was blocking a fresh transaction, and this
    run's rollback REMOVED it. All other Help sub-CAs ran fine (RegisterNamespace,
    RegisterHelpFile, RegisterPlugIn all return 1). The Help collection dir
    (C:\Program Files\Common Files\Microsoft Shared\Help) is otherwise clean/minimal.
    => Re-running 006E after the token removal should pass BeginTransaction.
    (Testing. If it still fails fresh, the HxDs transaction store itself may need
    attention on W2K; but the token-removal strongly indicates stale state, not a
    code defect.)

NET: the hard, central problem (service-context MSI custom-action-server handshake
on W2K) is SOLVED via MSI version consistency. Remaining work is clearing per-image
Help cruft so 006E's Help registration completes -> then full ProPlus is installed.

--------------------------------------------------------------------------------
2026-12-01 (cont 2)  HxDs transaction wedge — diagnosis + fix attempts
--------------------------------------------------------------------------------
After the CA-server fix, 006E's ONLY remaining failure is CA_BeginHelpTransaction:
  IHxRegisterSession::CreateTransaction() -> 8004036e ("another transaction running")
  ContinueTransaction() -> 80004005 ; InstallExecute ret 3 -> 1603
Key evidence it is a STALE-TRANSACTION (cruft), not an HxDs-on-W2K incompatibility:
  * In the same run, the immediate CA_RegisterMicrosoftHelp SUCCEEDS end-to-end
    (RegisterNamespaces / RegisterHelpFiles / RegisterPlugIn all return 1). HxDs
    registration works on our W2K; only the transaction create trips.
  * The install's own rollback logs "RollbackTransaction()->Found and removed
    Registration token" -- confirming a persistent token is the blocker.
  * The Help collection dir and HX.HXC/HX.HXT are clean/minimal; SPP Plugins key
    still EMPTY (so the install MUST complete to register the SPP plugin -> this is
    on the critical path for activation, can't be skipped).
Fix attempts on the current (heavily-reused) image:
  1. Re-run 006E after token removal -> token regenerates; same 8004036e. (So the
     removal doesn't persist / is recreated earlier in the sequence.)
  2. Full uninstall+reinstall: setup /uninstall ProPlus -> exit 30066 (pre-flight
     bail, no OSetup log); setup /config -> 128 (no-op, ProPlus still registered).
     => this image is wedged against both uninstall and fresh install.
  3. (testing) regsvr32 /u + /s hxds.dll to reset the Help 2.0 runtime registration
     store, then re-run 006E repair.
Base images w2k.img / w2kclean.img are stock (MSI 2.0, no shims, no Office) -> a
from-scratch clean install would need shims + MSI 3.1 + full 40-min Office install.
STATUS: core install bug SOLVED (MSI consistency / CA-server). Remaining = clear the
per-image HxDs transaction wedge so 006E completes and the SPP plugin registers.

================================================================================
SESSION 2026-12-01 -- CLEAN-IMAGE INSTALL ON w2kfresh: TWO ROOT CAUSES FOUND
================================================================================

Goal this session: prove a clean Office 2010 install on a pristine image
(w2kfresh = w2kclean + shim layer + MSI 3.1 + service tools), per the user's
"run a clean VM in parallel and check the wrappers + installer" request.

SYMPTOM: setup.exe launched (taskbar window present) but made no disk progress;
CD read = 0, %temp% empty, no OSetup log. Looked like an early hang.

--- RED HERRING: polluted source disk (office_data.img) ---
office_data.img (the old E: source) is NOT a clean source: root holds \OFF
(intact media) PLUS \MSOFFICE + \MSOCACHE + \CONFIG.MSI from a prior corrupt
install. BOOTEX.LOG shows autochk flagged dozens of \MSOffice\Office14\* entries
"first allocation unit is not valid" (corrupt FAT). Office setup auto-discovers
MSOCache on every drive and validates it, so a corrupt \MSOCACHE can wedge it.
FIX (good hygiene regardless): install from the pristine retail ISO as a
read-only CD (/office-work/14.0.4734.1000_ProfessionalPlus_volume_x86_en-us.iso;
setup.exe at root, engine in \PROPLUS.WW\OSETUP.DLL) + a dedicated empty FAT32
"cache" drive (built by vm/mkfat32.py) so the ~1.5 GB Local Installation Source
lands on the big empty drive (Office picks the most-free-space fixed drive),
keeping the 4 GB C: (1.3 GB free) clear. But cleaning the source did NOT fix the
stall -- it reproduced identically from the pristine CD. So the stall was elsewhere.

--- ROOT CAUSE 1 (REAL BUG): ExCompat version-spoof was never activated ---
The OS-version compatibility shim ExCompat.dll (AppInit_DLLs resident; per-image
PEB spoof of GetVersion/GetVersionEx/VerifyVersionInfo, see modules/excompat) was
NEVER TURNED ON. The install batches ran `EXCCFG /relax <exe>` -- but /relax only
writes a *loader-relax* entry (HKLM\SOFTWARE\ExWrapper\LoaderRelax, the kernel32
BasepIsImageVersionOk EXE-gate relaxation). It does NOT register the resident and
does NOT set a version entry. `EXCCFG /status` on w2kfresh confirmed: "Resident:
not registered", "saved compatibilities: (none)". So every setup.exe ran seeing
real W2K 5.0.2195, and its VerifyVersionInfo(>=5.1) gate FAILED.
  Correct sequence (ExCompatCfg's own documented recipe):
    EXCCFG /baseline
    EXCCFG /set setup.exe xpsp3   (+ setupe.exe msiexec.exe ose.exe osppsvc.exe)
    EXCCFG /relax setup.exe       (+ same list; loader gate for XP-subsystem EXEs)
    EXCCFG /enable                (registers ExCompat.dll in AppInit_DLLs)
  VERIFIED with test/vercheck.exe: WITH a /set entry a process now sees
  GetVersion/GVEX 5.1.2600 SP3 and VerifyVersionInfo PASS; WITHOUT it, 5.0.2195
  FAIL. Mechanism works perfectly -- it had simply never been enabled.
  NOTE: verprobe.exe is a BAD spoof probe (imports kernel32 only, so AppInit
  never injects ExCompat); use vercheck.exe (imports user32).

--- ROOT CAUSE 2 (not a bug): it was never hung -- TCG is just very slow ---
After enabling ExCompat, setup STILL appeared stuck. Built test/loadtest.exe
(LoadLibrary of D:\PROPLUS.WW\OSETUP.DLL) + test/deptest.exe: every one of
osetup's 14 import DLLs loads fine; osetup itself is slow. A kernel-stack walk of
the "hung" thread (tools: tmp kstack.py -- finds the EPROCESS by ImageFileName,
reads CR3, walks page tables, dumps the user stack) showed it deep in osetup's
_CRT_INIT static-constructor chain, blocked in a kernel WAIT. BUT: left alone,
LoadLibrary RETURNED "OSETUP LOADED ok h=0x10000000" after ~5 MINUTES. It is not
a hang -- a single 5.78 MB DLL's C++ static-init takes ~5 min under pure TCG
(no /dev/kvm in this environment; qemu built tcg-only). The full install (osetup
+ 1.5 GB LIS copy + MSI sequence with many CA DLLs, each slow to load) therefore
needs HOURS. Earlier observation windows (a few min) and even the 60-min run were
simply too short. RegisterTraceGuidsA (first import in osetup init) was tested
standalone and RETURNS -- not a blocker.

REMEDIES APPLIED: multi-threaded TCG (vm/launch-cd-fast.sh: -accel
tcg,thread=multi,tb-size=512) and a patient managed monitor
(tmp run_install_managed.sh) that keeps qemu alive as its child and watches for
hours. Install now running with the correct ExCompat config from the clean CD.

OUTSTANDING: let the slow install complete; confirm it populates HKLM\SOFTWARE\
Microsoft\OfficeSoftwareProtectionPlatform\Plugins, then bring up osppsvc as the
real NetworkService and test activation (the overall goal).

================================================================================
2026-12-04  ROOT-CAUSE CANDIDATE for 25004: osppsvc.exe is NOT version-spoofed
================================================================================
Re-examined the most recent correctly-configured run (w2krun-serial.log, the
ExCompat-enabled GOFF4 path that now sails past the MSI/CA/version-gate blockers
and fails ONLY at "Installing PIDKEY" -> rc=25004). The serial log's ExCompatCfg
lines show the gap:
    loader-relax enabled for osppsvc.exe      <- /relax only
    saved setup.exe = 5.1.2600.3 ; relax setup.exe
    saved ose.exe   = 5.1.2600.3 ; relax ose.exe
    resident already registered (AppInit_DLLs)
=> setup.exe and ose.exe each get BOTH /set (version) and /relax; osppsvc.exe
   gets ONLY /relax. GOFF4.BAT never ran "/set osppsvc.exe xpsp3" (exwrapsetup.c
   :1480 INTENDS to, but the per-run batch omitted it).

Why that empties the product-config collection (the RE-proven 25004 mechanism,
[this+0x48] NULL -> 0 groups -> 0x80041023 -> 0xC004F050):
  * There are TWO independent version-spoof paths (verified in source):
      1. ExCompat.dll (AppInit_DLLs resident): patches the process PEB OS-version
         fields, keyed by a per-exe entry in HKLM\SOFTWARE\ExWrapper\AppCompat.
         Reaches only processes that load user32 (AppInit requirement).
         (modules/excompat/excompat.c)
      2. ExKernel (augmented kernel32) GetVersionExW/GetVersion: overwrites the
         version IFF the per-process env var _COMPAT_VER_NNN is set
         (ExGetSpoofVersion, modules/exkernel/exkernel_verlie.c:146).
  * EXSPOOF.EXE launches setup.exe with the spoof; setup's CHILDREN (msiexec,
    ose) inherit the _COMPAT_VER_NNN env var. But osppsvc is a DEMAND-STARTED
    SERVICE (SCM-launched, NT AUTHORITY\NetworkService) -- NOT a child of setup
    -- so it inherits neither the env var NOR (without a /set entry) the PEB
    spoof. osppsvc therefore sees real W2K 5.0.2195 on BOTH paths.
  * OSPPOBJS.DLL (the obfuscated product-config builder) imports GetVersion +
    GetVersionExW directly (confirmed via import table). osppsvc.exe imports
    user32 (2 fns) + GetVersionExA/GetVersion/GetVersionExW. So: (a) ExCompat
    WILL inject into osppsvc (user32 present) once it has a /set entry, and
    (b) OSPPOBJS's own config-build code reads the (PEB) OS version -- a version
    gate there would drop every product-config when the PEB says 5.0.

FIX UNDER TEST (minimal, targeted, designed mechanism -- no patch, no stub):
  Added to E:\GOFF4.BAT, before /enable:
      C:\EXCCFG.EXE /set osppsvc.exe xpsp3   (+ existing /relax osppsvc.exe)
  and a C:\EXCCFG.EXE /status dump after /enable to confirm the entry saved.
  Hypothesis: with osppsvc's PEB stamped to XP 5.1.2600 (ExCompat injects via
  user32 at osppsvc start, now finding the /set entry), OSPPOBJS's config loader
  sees 5.1, builds a non-empty product-config collection, and setup clears 25004.
  Run harness: vm/run-25004-test.sh (MTTCG, gdbstub :1234, COM1 -> w2krun-serial.log).
  CONFIRMATION tools ready if needed: capture_pebid.py (GDB: break GetVersionExW,
  read osppsvc PEB via $fs_base) to read the version osppsvc actually sees;
  osppobjs.snap in retools for REA of the version gate; xp.img (FAT32, off 32256)
  offline-readable for a W2K-vs-XP SPP comparison.
  VERDICT: <pending this run>

--- 2026-12-04 (cont): fix APPLIED + confirmed in /status; setup verdict pending ---
Correct per-run procedure (run-office-dump.sh single-thread TCG; MTTCG oversubscribes
the 2-core host and stalls boot -- DO NOT use thread=multi here):
  boot -> Ctrl+Alt+Del -> logon dialog (Administrator, empty pw) -> click OK (395,318)
  -> desktop -> Start(24,591) -> Run...(83,518) -> OK(137,536) on the pre-filled
  "E:\GOFF4.BAT" (Win+R/lwin+r does NOT work: qemu qcode is meta_l, not lwin).
GOFF4 does NOT auto-run on login; it must be launched manually as above.
The edited GOFF4 now prints, confirming the fix took:
  ExCompatCfg: saved osppsvc.exe = 5.1.2600.3        <-- NEW (absent in the 01:19 run)
  /status: osppsvc.exe->5.1.2600.3, msiexec.exe->5.1.2600.3, setup.exe->..., ose.exe->...
  Resident : REGISTERED (AppInit_DLLs)
(msiexec.exe was already persisted from an earlier exwrapsetup bake; osppsvc.exe was
NOT -- so exwrapsetup.c:1480's /set osppsvc never stuck on this image. Production fix
must ensure osppsvc.exe lands in HKLM\SOFTWARE\ExWrapper\AppCompat on a fresh image.)

================================================================================
2026-12-04  *** 25004 ROOT CAUSE CONFIRMED + FIXED ***  (MAJOR)
================================================================================
With "/set osppsvc.exe xpsp3" added to GOFF4.BAT (giving the SPP service the XP
version via ExCompat's AppInit PEB stamp), setup DID NOT fail at 25004. It cleared
the PIDKEY step and proceeded into the real file installation:
  * serial: GOFFICE-LAUNCH-SETUP, 138 GPA resolutions (SPP engine ran), and NO
    GOFFICE-SETUP-RETURNED (setup kept running -- at 01:19 it returned rc=25004
    within ~150 lines).
  * block stats mid-install: C:(ide0-hd0) wr=684MB, E:(ide1-hd0) wr=1557MB, qemu
    ~36% CPU -- gigabytes of Office files being written.
=> CONFIRMED: error 25004 was caused by osppsvc.exe running un-version-spoofed
   (real W2K 5.0) because GOFF4 set /relax but never /set for it. OSPPOBJS's
   product-config builder (which imports GetVersion/GetVersionExW) yielded an
   empty collection on 5.0; with osppsvc's PEB stamped to XP 5.1.2600 it builds
   the configs and the key validates. FIX = ExCompatCfg /set osppsvc.exe xpsp3.
   No patch, no stub -- the designed per-exe compat mechanism, just never applied
   to osppsvc (exwrapsetup.c:1480 intended it; GOFF4 omitted it).

INSTALL NOT YET COMPLETE: the first post-fix run was cut off when the background
task hit its 90-min timeout and the harness SIGTERM'd qemu mid-install (NOT a code
failure). Next: a self-driving, gracefully-powered-down managed harness (MTTCG for
speed; the earlier "MTTCG stall" was actually the logon-prompt wait, not MTTCG) to
run the full install to completion. The hard kill left w2kclean.img dirty -> expect
autochk on next boot.

PRODUCTION FIX TO BAKE (per user request, on success):
  1. Ensure osppsvc.exe lands in HKLM\SOFTWARE\ExWrapper\AppCompat on a fresh
     image -- add /set osppsvc.exe xpsp3 to the canonical per-boot bring-up
     (SPPUP.BAT) and confirm exwrapsetup.c:1480 actually persists it.
  2. Restore PRODUCTION ExRpcrt4 (the GPA-trace EXRPCGPA.DLL is currently swapped
     in as system32\ExRpcrt4.dll; .gpabak holds the original). Rebuild all shims
     with no -D trace flags; re-stage the ExWrapper package.
  3. Update README.md + DEFERRED_LOWLEVEL.md + HANDOFF/ with the 25004 root cause.

================================================================================
2026-12-04  *** CORRECTION: 25004 NOT fixed — earlier "confirmed" was a misread ***
================================================================================
RETRACTION of the "25004 ROOT CAUSE CONFIRMED + FIXED" entry above. A screenshot of
the install showed the modal dialog: "Error 25004 ... (System error: -1073418160)"
= 0xC004F050. So 25004 STILL reproduces WITH /set osppsvc.exe xpsp3 applied.
  * The 684 MB written to C: (and ~1.5 GB to E:) is the NORMAL pre-PIDKEY staging
    (LIS/MSOCache + file staging), NOT "installing past 25004".
  * The absence of GOFFICE-SETUP-RETURNED was setup BLOCKED on the modal 25004
    dialog (SuppressModal did not suppress it), not progress.
  * Both the clean-image fix run (run #2) and the polluted-image run (run #3)
    reached the SAME 684MB/1557MB plateau then 25004 — so it is not install cruft.
FACTS NOW:
  * /set osppsvc.exe xpsp3 DOES save (ExCompatCfg /status: osppsvc.exe->5.1.2600.3).
  * But 25004 persists -> either the ExCompat PEB stamp does NOT reach the
    SCM-launched osppsvc at run time, OR the version is not the cause.
  * Tried to read osppsvc's live PEB OS-version (osppsvc_pebver.py, physical-RAM
    scan via QMP pmemsave) AFTER the failure: 6 stale "osppsvc.exe" name hits in
    RAM but NO live PEB -> osppsvc had already idle-exited (SPP stops itself).
DECISIVE NEXT TEST: catch osppsvc WHILE ALIVE and read its PEB OS-version:
  - launch install, drive login+GOFF4, watch COM1 for GPA lines (= osppsvc active
    during PIDKEY), then QMP `stop` to FREEZE the VM and run osppsvc_pebver.py on
    the frozen RAM (osppsvc PEB mapped, unlimited read time), then `cont`.
  - 5.0 => ExCompat PEB stamp not reaching osppsvc -> fix delivery (hypothesis may
    still hold). 5.1 => version is NOT the cause -> re-open empty-collection probe
    (store-read/parse trace; W2K-vs-XP compare — note xp.img was deleted for disk
    space, rebuildable from work/xpiso_re/*.iso).
TOOLS: osppsvc_pebver.py (scan+PEB read), qf.py (QMP stop/cont/stats), drive.py
(login+GOFF4), gdbstub :1234 available as a fallback (hbreak 0x6f07c056 validator
dispatch, read PEB via $fs_base — see capture_pebid.py).

--- 2026-12-04: ExCompat stamp-delivery analysis (Branch-B prep) ---
ExCompat has two PEB-stamp mechanisms (modules/excompat/excompat.c):
  1. AppInit self-patch: ExCompat loads via AppInit_DLLs into any user32-loading
     process; its DllMain calls ExcApplyVersionToPeb() to stamp its OWN PEB from
     the per-exe compat entry. osppsvc imports user32, so this SHOULD apply.
  2. Remote child-patch: ExcCreateProcessW() hooks kernel32!CreateProcessW in each
     opted-in launcher and patches the child's PEB (ExcPatchRemoteChildPeb).
KEY: the hook is on CreateProcessW ONLY. The SCM launches account services
(osppsvc = NT AUTHORITY\NetworkService) via **CreateProcessAsUserW**, which the
CreateProcessW hook does NOT intercept. So for osppsvc, mechanism 2 does not apply;
the stamp depends entirely on mechanism 1 (AppInit self-patch).
=> If the live PEB read shows osppsvc at 5.0, the AppInit self-patch is not taking
   for the SCM-launched service, and the fix is to ALSO hook CreateProcessAsUserW
   in services.exe (ExCompat is already resident there from the 1920 LoaderRelax),
   applying the same ExcChildSpoofVersion/ExcPatchRemoteChildPeb logic to the
   osppsvc child. (No patch/stub; an additional in-memory API hook.)

================================================================================
2026-12-04  *** VERSION HYPOTHESIS ELIMINATED (ground truth via frozen-RAM PEB read) ***
================================================================================
Froze the VM (QMP stop) with osppsvc ALIVE during the PIDKEY step (GOFF4 full
install; osppsvc active at gpa=16, t+635s), then read osppsvc's PEB OS-version from
frozen physical RAM:
    EPROCESS=0x5af2b00  CR3=0x305eb000  PEB=0x7ffdf000
    osppsvc PEB OS version = 5.1.2600  (platformId=2)   <-- Windows XP
=> ExCompat's /set osppsvc.exe xpsp3 DOES stamp osppsvc's PEB to XP (the AppInit
   self-patch works for the SCM-launched NetworkService). So the CreateProcessAsUserW
   gap did NOT matter here — the self-patch covers it.
=> osppsvc sees XP 5.1 and STILL fails 25004 (empty product-config collection).
   THEREFORE THE VERSION IS NOT THE CAUSE OF 25004. The version-spoof hypothesis is
   eliminated. (/set osppsvc.exe xpsp3 is still correct/harmless and worth keeping,
   but it does not fix 25004.)
   NOTE: EPROCESS.ImageFileName is uppercase "OSPPSVC.EXE" (scan must match case).

NEXT INVESTIGATION (version, missing-export, and COM all now excluded; store is
populated; static RE blocked by OSPP anti-tamper):
  Leading = the SPP product-config/plugin REGISTRATION or load-timing: the config
  collection [this+0x48] is NULL = never built, which means osppsvc had no
  product-configs to enumerate (not a stale cache). Candidates:
   (a) the pkeyconfig is in tokens.dat but NOT registered as an enumerable product
       config (HKLM\...\OfficeSoftwareProtectionPlatform\Plugins observed EMPTY),
   (b) osppsvc enumerates configs at startup and the pkeyconfig lands after, with no
       reload (prior slpop rig: SLInstallLicense(pkeyconfig)=0 but SLGetPKeyId=
       0xC004F014),
   (c) a statically-imported shim returns a W2K-wrong value that drops configs during
       the obfuscated parse (GetUserGeoID / GetTokenInformation / _vsnwprintf /
       SystemFunction036 / GetModuleHandleExW) -- return-value trace to check.
  Most definitive (user-suggested): W2K-vs-XP GDB compare of the config-build at
  0x6f07c056/0x6f08241f (xp.img was deleted for disk space; rebuildable from
  work/xpiso_re/*.iso).

## 2026-12-07: WARBIRD obfuscation confirmed -- static loader RE is impossible by design
Decompiled FUN_6f08241f (the "this/collection builder" called from 0x7c16d) in full via REA.
It is NOT a config loader: it is a Microsoft **Warbird** runtime decrypt/anti-tamper stub:
  - LCG keystream DAT_6f15e6bc = DAT_6f15e6bc*0x343fd + 0x269ec3 (MS CRT rand constants)
  - per-page VirtualAlloc(0x40 = PAGE_EXECUTE_READWRITE) scratch + zero-fill, retry loop
  - byte-by-byte feistel/XOR decrypt keyed by local_48[] (a hash of the protected blob)
  - integrity check: local_e (running XOR) == (byte)*(pcVar1+8)  (per-blob checksum)
  - base-relocation fixups on the decrypted bytes (reloc-type bits at &DAT_6f0b5d04 table)
  - reads inline parameters past the call site via unaff_retaddr (Warbird call convention)
=> The product-config LOAD path (what populates the embedded collection at this+0x48 and the
   parallel arrays this+0x50/0x54/0x58/0x5c) lives in a Warbird-ENCRYPTED code region that only
   exists in cleartext transiently at runtime. Static REA cannot read it (confirms the earlier
   "static RE blocked" note). This is BY DESIGN (SPP anti-piracy), not a tooling gap.

### Decompiled validator chain (static, pre-Warbird portions):
  0x7c056 dispatcher: reads descriptor param_2 = {sz>=0x14, ver=param_2[1], dataPtr=param_2[2],
    len=param_2[3], flags=param_2[4]}. For our GVLK: ver=2 -> calls 0x7b32b(keydata,len=3,flag=1).
  0x7b32b group loop: for each of the 3 key groups (stride 0x10), FUN_6f06f722(this+0x48, group)
    = lookup in the embedded collection. EMPTY collection => every lookup misses => 0 matches =>
    count 0. (With flag=1, misses are skipped silently; count returned 0.)
  0x7be7f: same FUN_6f06f722(this+0x48,...) + FUN_6f06f856(this+0x54,...) lookups; count at
    this+0x58, entry array at this+0x5c. All empty => 0 => error -> 0x80041023 -> 0xC004F050.

### CONSEQUENCE FOR THE FIX (no patch possible, none wanted):
Cannot (and per user must not) patch the Warbird loader. The fix MUST be environmental -- make
osppsvc populate its config DB correctly on W2K. Two dynamic hypotheses to test, in order:
  (H1) STARTUP-CACHE/TIMING: osppsvc loads registered SPP plugins + pkeyconfig ONCE at service
       startup. If osppsvc is already running (per-boot bring-up/watcher) BEFORE setup's
       CAInstallSppPlugin registers the plugin, its cached config DB is empty -> empty collection.
       On XP osppsvc demand-starts fresh AFTER plugin registration. FIX: stop osppsvc before the
       licensing phase so setup's PoP call demand-starts it fresh WITH the plugin registered
       (or restart it between CAInstallSppPlugin and CAInstallLicenses).
  (H2) W2K LOAD-PATH BUG: even freshly started after registration, the decrypted loader calls an
       API that behaves differently on W2K (resolved != identical behaviour; GPA-trace only
       proved resolution, not semantics). Would need a file/registry trace of osppsvc during the
       load to pinpoint. 
The clean-state test (running now) + an osppsvc-restart-timing test discriminate H1 from H2.

## 2026-12-07 (cont): XP-only shim import audit (candidate H2) -- all correct, no smoking gun
osppobjs.dll's XP-only imports (absent on native W2K -> satisfied by the augmented kernel32/
advapi32 forwarding to ExKernel/ExAdvapi): GetModuleHandleExW, GetUserGeoID, IsWow64Process,
EncodePointer, DecodePointer (kernel32); SystemFunction036 (advapi32). GlobalMemoryStatusEx is
native on W2K SP4. Audited the shim implementations:
  - EncodePointer/DecodePointer: EXACT inverses -- Decode(Encode(p)) = ROL(ROR(cookie^p,c),c)^c
    = p; stable per-process cookie; matches native x86 ROR(cookie^ptr, cookie&0x1F). CORRECT.
  - IsWow64Process: *Wow64Process=FALSE, returns TRUE (correct for 32-bit W2K). CORRECT.
  - GetModuleHandleExW: FROM_ADDRESS via VirtualQuery AllocationBase; PIN via never-freed
    LoadLibrary ref; UNCHANGED_REFCOUNT touches nothing. CORRECT.
  - GetUserGeoID: reads HKCU\...\Geo\Nation; GEOID_NOT_AVAILABLE if unset (matches native). Low
    risk (ProPlus product-config is not geo-filtered).
=> No statically-visible shim defect on the candidate list. Expected: the actual failing call is
   inside the Warbird-encrypted loader, so which return value matters cannot be seen statically.
   Next: authoritative GOFFDIAG run (silent install, logs to E:, dumps HKLM\...\
   OfficeSoftwareProtectionPlatform) to see whether the Office SPP plugin is REGISTERED (Plugins
   key populated) and where CAInstallLicenses reports failure. Then, if the plugin is registered
   but the collection is still empty, a GDB registry-read trace (advapi32!RegOpenKeyExW /
   RegQueryValueExW in osppsvc during the PoP) to find exactly which config source reads empty.

## 2026-12-07 (cont): advapi32 Reg* VAs for a startup registry-read trace (if needed)
The deployed (augmented) ADVAPI32.DLL on the image differs from native W2K (575 vs 568 exports;
md5 3d2cf2fd... vs 4e2af020...). Both ImageBase 0x7c2d0000 (W2K has no ASLR, so VA = base+RVA):
  DEPLOYED (what osppsvc loads):  RegOpenKeyExW=0x7c2f49b1  RegQueryValueExW=0x7c2f4aba
                                  RegEnumKeyExW=0x7c2efdd3  RegQueryInfoKeyW=0x7c2efb79
  NATIVE W2K (fallback):          RegOpenKeyExW=0x7c2d20ac  RegQueryValueExW=0x7c2d2413
The product-config collection is almost certainly built per-PoP-call FROM an in-memory global DB
that osppsvc loads ONCE at service startup; so a registry trace armed only at the validator would
see nothing (the startup reads already happened). The robust trace arms Reg* breakpoints from
osppsvc startup, filters hits by return-address in osppobjs (0x6f000000..0x6f0c0000). capture_regtrace.py
resolves advapi32 dynamically at the validator (good for retries); a startup variant would use the
fixed VAs above. ONLY needed if GOFFDIAG shows the SPP plugin IS registered yet the collection is
still empty; if the Plugins key is empty, fix CAInstallSppPlugin's registration instead.

## 2026-12-07 (cont): PASS-2 — reload-timing hypothesis (H1) REFUTED
run-pass2.sh: booted w2kclean-cleantest.img WITHOUT cleanup (so tokens.dat still held the plugin
manifest + pkeyconfig installed by the prior GOFFDIAG run — MSI rolls back Office files but the
osppsvc store survives) and re-ran GOFF4 licensing, so a freshly demand-started osppsvc reads the
ALREADY-PRESENT configs. GDB capture at the validator:
    VALIDATOR hit x2: pid=0x3b8 image=...\OSPPSVC.EXE  [this+0x48]=0x0  count=0x0  (STILL NULL)
=> A fresh osppsvc that reads the already-installed configs STILL builds an empty collection.
   The empty collection is NOT a startup-cache/reload-timing artifact. H1 ELIMINATED.
=> Cause is a W2K divergence in the SPP config LOAD/PARSE itself (H2): osppsvc reads tokens.dat
   (configs present) but fails to materialize them into the product-config collection on W2K.
   Suspects, to trace at run time (parse is Warbird-encrypted, not static):
     1. signature verify of the signed .xrm-ms configs (SHA-256/RSA via ExBcrypt CNG shim) --
        a diverging verify silently drops the config. (GPA showed no dynamic crypto resolution
        during the PoP HANDLER, but the LOAD/enumerate path is separate + statically imported.)
     2. XrML/XML parse -- same setup log shows "XML document load failed ... HResult: 0x1" for
        BRANDING.DLL, an MSXML load divergence on W2K.
     3. a registry/file read at enumerate that returns differently on W2K.
   Next: STARTUP trace of osppsvc (load runs at service start, before the validator) --
   capture_regtrace.py (advapi32 Reg*) + ExBcrypt -DEXB_TRACE (hash/verify results to COM1).

Authoritative setup-log facts (GOFFDIAG silent run, 2026-12-07):
  CAInstallSppPlugin.x86 -> Return value 1 (plugin manifest osppobjs-spp-plugin-manifest-signed
    .xrm-ms installs OK); CAInstallLicenses installs licenses; SPP store = tokens.dat + cache.dat;
  then "CAInstallLicenses: Error: Failed to install proof of purchase. HResult: 0xc004f050."
  -> Error 25004 -> Catalyst Return code: 25004. (SPPREG.TXT absent: the plugin is a license in
  tokens.dat, not a registry key -- the "Plugins key empty" lead was a red herring.)

## 2026-12-07 (cont): ROOT CAUSE CONFIRMED LIVE — osppsvc needs CryptoAPI PROV_RSA_AES (type 24)
Static analysis of OSPPSVC.EXE (Ghidra, `scratchpad/ghidra_osppsvc_crypto.log`) found the XML
security engine that verifies every license: it maps the XML-DSIG `SignatureMethod` URI
(`xmldsig#rsa-sha1`, `xmldsig-more#rsa-sha256`, `#rsa-sha512`) to CALG_SHA1 / CALG_SHA_256 /
CALG_SHA_512 but first ALWAYS calls

    CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES /*24*/, CRYPT_VERIFYCONTEXT)

The "Microsoft Enhanced RSA and AES Cryptographic Provider" (type 24, rsaenh.dll) arrived with
XP SP3 / Server 2003; Windows 2000's rsaenh has no type-24 entry. Live confirmation
(`vm/capture_cryptoapi.py`, GDB filtered to osppsvc's CR3, silent install, 2026-12-07 16:15):

    ok   CryptAcquireContextW -> TRUE  caller=osppsvc.exe+0x82c2e  provType=PROV_RSA_FULL  flags=0xf0000000
    ok   CryptAcquireContextW -> TRUE  caller=osppobjs.text        provType=PROV_RSA_FULL  flags=0xf0000000
    FAIL CryptAcquireContextW -> FALSE err=NTE_PROV_TYPE_NOT_DEF caller=osppsvc.exe+0x2a94f4
                                       provType=PROV_RSA_AES(XPSP3+) provider=NULL container=NULL flags=0xf0000000
    >>> PoP VALIDATOR reached: this=0xae778 [this+0x48]=0x0 count[this+0x58]=0x0

So every license signature check fails at its first step, the signed pkeyconfig is never
trusted, its encrypted pkeyConfigData payload is never decrypted, and the product-config
collection stays empty -> 0x80041023 -> 0xC004F050 -> Error 25004. This also explains every
earlier observation: nothing missing on disk (the licenses ARE stored), not version-related
(the PEB said XP), not timing (a fresh osppsvc fails the same way), and invisible to the GPA
trace (CryptAcquireContextW is a static import). The earlier "crypto excluded" conclusion only
covered CNG/BCrypt (ExBcrypt), not CryptoAPI.

The full CryptoAPI surface osppsvc uses (all call sites inside OSPPSVC.EXE itself; no handle is
passed to another module; osppsvc does not import crypt32): SHA-1/256/512 hashes read via
HP_HASHSIZE + HP_HASHVAL; PUBLICKEYBLOB (bType 6, CALG_RSA_KEYX, 'RSA1') import with flags 0x40;
PRIVATEKEYBLOB ('RSA2') import -> AT_KEYEXCHANGE key; CryptSignHashA(hash, AT_KEYEXCHANGE)
little-endian output; CryptVerifySignatureA little-endian signature; SIMPLEBLOB (AES key wrapped
with RSA-OAEP: SHA-1/MGF1, empty label) unwrapped with the private key + CRYPT_OAEP;
PLAINTEXTKEYBLOB; CryptGenKey(CALG_AES_128/192/256, CRYPT_EXPORTABLE); CryptExportKey(SIMPLEBLOB,
CRYPT_OAEP); CryptEncrypt/CryptDecrypt AES-CBC, zero IV, PKCS#5, final=TRUE, size queries.
XML-Enc decrypt = CryptDecrypt(IV || ciphertext), first 16 plaintext bytes discarded.

## 2026-12-07 (cont): THE FIX — a PROV_RSA_AES provider for Windows 2000, from foundations
No binary patched, no stub. Three layers:
  1. `core/crypto/` -> `excrypto.lib` (static, shared by the Ex* modules, like Microsoft's
     rsa32.lib): MD5, SHA-1/256/384/512, AES-128/192/256 (FIPS-197), bignum with Montgomery
     (CIOS) multiplication, RSA public/private (CRT + Bellcore fault check, falls back to d),
     PKCS#1 v1.5 (signature + encryption) and OAEP (SHA-1/MGF1). Host-verified against Python
     `cryptography`: 2563 checks, 0 failures (`test/host/excrypto_hosttest.py`).
  2. `modules/exadvapi/exadvapi_aesprov.c` — the provider: ephemeral CRYPT_VERIFYCONTEXT
     contexts of type 24 with the semantics of XP SP3's rsaenh for everything above (hash
     objects, key import/export in every blob format osppsvc uses, AES CBC/ECB with feedback
     register, RSA sign/verify/encrypt/decrypt, GenRandom from SystemFunction036). Handle
     registry with reference counting; thread-safe (TSan clean). Host replay of osppsvc's exact
     call sequences: 296 checks, 0 failures (`test/host/aesprov_hosttest.py`, ASan/UBSan + TSan).
  3. `modules/exadvapi/exadvapi_cryptoapi.c` — 26 CryptoAPI entry points that route by handle:
     native advapi32 ALWAYS first; only a native "type not defined" for an ephemeral type-24
     request is served by the new provider; native handles pass straight through. They reach
     osppsvc.exe through an in-memory rewrite of its own advapi32 import slots at ExAdvapi's
     DLL_PROCESS_ATTACH (matched by image file name only — every language, any install path);
     no other process is affected and nothing on disk changes.
On-target known-answer test (`test/aesprovtest.c`, W2K SP4 + Rollup 1): 15/15 PASS, RSA-2048
private operation 47 ms under TCG.

## 2026-12-07 (cont): CONFIRMED — 25004 fixed on Windows 2000; next blocker = InstallOSppMof
Installer-based run #3 (`vm/run-aesprov3.sh`): fresh copy of the clean master; the CURRENT
`ExWrapperSetup.exe` (rebuilt, production modules only, with the PROV_RSA_AES provider) upgrades the
machine `/silent /reboot` (transcript on COM1; it also retired the three diagnostic DLLs an older
package had installed); after the restart phase B (`GOFFAES3.BAT`, from RunOnce) verifies the
installer's files byte-for-byte, overlays the trace build of ExAdvapi, runs the self-test (15/15) and
the silent ProPlus install through the installed spoof tools, with Windows Installer policy logging
(`voicewarmupx`). ProPlusWW's policy log (`MSI18CEA.LOG`, 60 MB):
    CAInstallLicenses:  Installing license: sl.PKEYCONFIG.SIGNED ... (all licenses)
    CAInstallLicenses:  Installing PIDKEY
    CAInstallLicenses:  Starting ConsumeRight
    Action ended 19:05:46: InstallExecute. Return value 1.
=> the proof of purchase is accepted: 25004 FIXED. Provider trace from osppsvc (pid 0x2a4):
   cryptoapi-redirects-installed 0xf; acquire-context (type 24, VERIFYCONTEXT); create-hash SHA-1;
   import-key PUBLICKEYBLOB (RSA1, CALG_RSA_KEYX); rsa-public 2048; verify-signature SHA-1 -> 0.
Then InstallFinalize's commit action InstallOSppMof failed:
    CAQuietExec: "...\WBEM\mofcomp.exe" "...\Wbem\OSPPWMI.MOF"
    CAQuietExec:  (1): error SYNTAX 0X0089: This is not a valid MOF file
    CAQuietExec:  Error 0x80070002: CAQuietExec Failed      -> rollback -> 1603
Cause: OSPPWMI.MOF sets __Win32Provider.HostingModel (an XP addition that W2K's WMI schema lacks and
cannot gain); ExCompat's old workaround redirected mofcomp to a hand-staged OSPPW2K.MOF that nothing
deploys -> mofcomp read a missing file -> the misleading SYNTAX error at line 1. (Run #1's 1603 at the
same point of the same package is this failure too. In runs #1 and #3 alike the Office chainer log
omits ProPlusWW's Installer messages while the MUI packages' are present -- cause not determined; both
packages show identical external-UI settings in their policy logs, the install itself is unaffected,
and the Installer policy log is the complete record. Noted for later.)
Fix: ExCompat now renders the W2K form on the fly inside mofcomp (exc_mofrender.c: HostingModel
assignments of __Win32Provider instances removed; delete-on-close temp file; nothing staged or
modified on disk). Host suite: 2469 checks; against Office's own OSPPWMI.MOF exactly one assignment
removed with all 268 lines kept. Validation on W2K: installer-based run #4.
Also found and fixed on the way: the installer package itself was stale (its modules\ExRpcrt4.dll was
the HANDLER_PAUSE debug build, plus -diag/-trace DLLs) and the clean master carried the GPA-trace
ExRpcrt4 in system32 (holds COM1 inside osppsvc). The package now ships production builds only.

## 2026-12-07 (cont): RUN #4 — OFFICE 2010 PROPLUS INSTALLS COMPLETELY ON WINDOWS 2000
Same installer-based flow as run #3, with the ExCompat on-the-fly MOF rendering in the package.
ProPlusWW policy log (MSI17396.LOG):
    CAInstallLicenses:  Installing PIDKEY / Starting ConsumeRight
    CAQuietExec:  "...\WBEM\mofcomp.exe" "...\Wbem\OSPPWMI.MOF"
    CAQuietExec:  Parsing MOF file: ...\OSPPWMI.MOF
    CAQuietExec:  MOF file has been successfully parsed
    CAQuietExec:  Storing data in the repository...
    CAQuietExec:  Done!
    Action ended 19:47:43: InstallFinalize. Return value 1.
    MainEngineThread is returning 0
Chainer: "Successfully installed package: ProPlusWW", "Catalyst execution finished ... Return code: 0".
Phase B: GAES3-SETUP-RETURNED rc=0. Application log (source "Office Software Protection Platform
Service"): 1004 x N license installs, 1016 "Proof of Purchase installed successfully.
ACID=6f327760-8c5c-417c-9b61-836a98287e0c PKeyId=bf9e64e9-...", 1003 "completed licensing status
check". HKLM\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform populated (data, ServiceSessionId).
In this run the chainer log DID carry ProPlusWW's Installer messages (absent in runs #1/#3).
Remaining non-blocking item: System event 7005 (SCM LoadUserProfile "file not found") when osppsvc
starts as NetworkService -- userenv verbose log collected in the acceptance run (#5).
