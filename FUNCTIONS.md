# Implemented function inventory

The augmented W2K shim layer exports **817 functions** across **27 system-DLL replacements**. Each `Ex*` module is an
augmented build of the corresponding Windows 2000 system DLL: it provides the
XP-era surface Office 2010 (and other XP-targeted software) needs, implementing
from scratch what Windows 2000 lacks and forwarding the rest to the genuine OS
export so behaviour stays correct. All strings/locale data are derived from the
running system so the wrappers work on **every localized Windows 2000**.

Status key:  **✓ provided** — the export is served by the shim layer on W2K
(either a new W2K-correct implementation or a verified pass-through forward).

A program reaches a module's function by importing it from the system DLL, so
what every program can import by name is what the augmented system DLLs export
(`build/sysdlls.recipe`): the forwarders to these modules, and Windows XP's
names for functions Windows 2000 itself exports by ordinal only (111 in
shell32, 11 in shlwapi, 25 in comctl32). Since 2026-12-09 that includes, for
every XP-era program, msvcrt's `__iob_func` and locale accessors, `_strtoi64`/
`_strtoui64`, the `_aligned_*` family and `_scprintf` & co., and kernel32's
`GetSystemTimes`, `GetProcessHandleCount` and `CheckRemoteDebuggerPresent`
(DEFERRED_LOWLEVEL.md, "Every XP-era program, not only Office"), and -- found
by auditing the imports of XP-era programs (Git for Windows 2.10, MPC-HC
1.7.13, ...) -- ntdll's `bsearch` and `RtlGetNtVersionNumbers`, user32's
`DisableProcessWindowsGhosting` and iphlpapi's ICMP echo functions
(DEFERRED_LOWLEVEL.md, "What XP-era programs import"); and -- for the last
Windows XP Steam -- Winsock's ConnectEx / DisconnectEx in the TCP/IP provider
(msafd.dll's WSPStartup redirected to ExWsock), iphlpapi's TCP/UDP owner tables
(GetExtendedTcpTable & co.), kernel32's GetGeoInfoA and advapi32's
StopTrace / QueryTrace / UpdateTrace / FlushTrace shorthands, user32's raw
input and GetLayeredWindowAttributes, iphlpapi's
NhGetInterfaceNameFromDeviceGuid, ws2_32's getaddrinfo / getnameinfo family
and ntdll's IPv4 / IPv6 text routines rebuilt from Windows XP's code, and the
functions Steam looks up by name at run time: hid.dll's three report
functions, ntdll's NtOpenProcessTokenEx / NtOpenThreadTokenEx (and Zw),
kernel32's DEP policy functions, psapi's GetPerformanceInfo and iphlpapi's
CancelIPChangeNotify (DEFERRED_LOWLEVEL.md, "Steam on Windows 2000"). A
module export not forwarded there is reachable only by loading the module
itself. COM classes are reached through their registration instead: WMI's
locator (CLSID_WbemLocator) is ExWbem's while ExWrapper is installed (the
last section; it exports no functions of its own).

Some of Windows XP's behaviours live outside the modules' exports: ntdll's own
`NtWaitForMultipleObjects` / `ZwWaitForMultipleObjects` are rerouted to a
routine inside the augmented ntdll (`tools/sysdll_routines.py`) that answers a
satisfied wait for all objects as Windows XP's kernel does; ntdll's own
`NtQuerySystemInformation` / `ZwQuerySystemInformation` are rerouted to a
routine that asks ExWrapper's kernel driver `ExNtos.sys` for Windows XP's
answers only the kernel has -- SystemProcessInformation (class 5) as XP
gives it (the size its answer needs when the caller's buffer is too small,
and every process's image name whole, as the file system names the image
file), SystemExtendedProcessInformation (class 57) and
SystemExtendedHandleInformation (class 64); ntdll's own
`NtQueryInformationProcess` / `ZwQueryInformationProcess` are rerouted to a
routine that asks the same driver for Windows XP's ProcessImageFileName
(class 27: the whole "\Device\HarddiskVolume1\..." name of a process's image
file) and leaves every other class to Windows 2000's own service; and the
driver sets the processor feature SSE2
(`IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE)`) by Windows XP's
rule (DEFERRED_LOWLEVEL.md, A8, A9, A11, A12, A13 and A14). None adds an
export.

## `exntdll` — NTDLL.DLL  (124 exports)

Native API / RtlXxx, heap, sync, native calls; the sixteen IPv4 / IPv6 text
routines (`RtlIpv4StringToAddress*`, `RtlIpv6StringToAddress*`,
`RtlIpv4AddressToString*`, `RtlIpv6AddressToString*`) are Windows XP SP3's
code, held to XP's ntdll byte for byte in the CPU emulator
(exntdll_iptext.c), and the augmented ntdll forwards them by name;
`NtOpenProcessTokenEx` / `NtOpenThreadTokenEx` (and their Zw names, also
forwarded) are Windows XP's services as a user-mode caller meets them:
HandleAttributes may hold OBJ_KERNEL_HANDLE and nothing else
(STATUS_INVALID_PARAMETER first), then the old service opens the token
(exntdll_tokenex.c)

- ✓ `LdrLockLoaderLock`
- ✓ `LdrUnlockLoaderLock`
- ✓ `NtCreateKeyedEvent`
- ✓ `NtOpenKeyedEvent`
- ✓ `NtOpenProcessTokenEx`
- ✓ `NtOpenThreadTokenEx`
- ✓ `NtQuerySystemInformation`
- ✓ `NtReleaseKeyedEvent`
- ✓ `NtResumeProcess`
- ✓ `NtSuspendProcess`
- ✓ `NtWaitForKeyedEvent`
- ✓ `RtlActivateActivationContext`
- ✓ `RtlAddRefActivationContext`
- ✓ `RtlAddRefMemoryStream`
- ✓ `RtlAddVectoredExceptionHandler`
- ✓ `RtlAddressInSectionTable`
- ✓ `RtlCaptureContext`
- ✓ `RtlCaptureStackBackTrace`
- ✓ `RtlCloneMemoryStream`
- ✓ `RtlCommitMemoryStream`
- ✓ `RtlComputeCrc32`
- ✓ `RtlComputePrivatizedDllName_U`
- ✓ `RtlCopyMemoryStreamTo`
- ✓ `RtlCopyOutOfProcessMemoryStreamTo`
- ✓ `RtlCreateActivationContext`
- ✓ `RtlDeactivateActivationContext`
- ✓ `RtlDecodePointer`
- ✓ `RtlDecodeSystemPointer`
- ✓ `RtlDeleteElementGenericTableAvl`
- ✓ `RtlDllShutdownInProgress`
- ✓ `RtlDowncaseUnicodeChar`
- ✓ `RtlDuplicateUnicodeString`
- ✓ `RtlEncodePointer`
- ✓ `RtlEncodeSystemPointer`
- ✓ `RtlEnumerateGenericTableAvl`
- ✓ `RtlEnumerateGenericTableLikeADirectory`
- ✓ `RtlEnumerateGenericTableWithoutSplayingAvl`
- ✓ `RtlFindActivationContextSectionGuid`
- ✓ `RtlFindActivationContextSectionString`
- ✓ `RtlFindCharInUnicodeString`
- ✓ `RtlFirstEntrySList`
- ✓ `RtlGetActiveActivationContext`
- ✓ `RtlGetCurrentPeb`
- ✓ `RtlGetElementGenericTableAvl`
- ✓ `RtlGetFrame`
- ✓ `RtlGetLastNtStatus`
- ✓ `RtlGetLastWin32Error`
- ✓ `RtlGetLengthWithoutTrailingPathSeperators`
- ✓ `RtlGetNativeSystemInformation`
- ✓ `RtlGetNtVersionNumbers`
- ✓ `RtlHashUnicodeString`
- ✓ `RtlInitMemoryStream`
- ✓ `RtlInitUnicodeStringEx`
- ✓ `RtlInitializeGenericTableAvl`
- ✓ `RtlInitializeSListHead`
- ✓ `RtlInsertElementGenericTableAvl`
- ✓ `RtlInterlockedFlushSList`
- ✓ `RtlInterlockedPopEntrySList`
- ✓ `RtlInterlockedPushEntrySList`
- ✓ `RtlInterlockedPushListSList`
- ✓ `RtlIpv4AddressToStringA`
- ✓ `RtlIpv4AddressToStringExA`
- ✓ `RtlIpv4AddressToStringExW`
- ✓ `RtlIpv4AddressToStringW`
- ✓ `RtlIpv4StringToAddressA`
- ✓ `RtlIpv4StringToAddressExA`
- ✓ `RtlIpv4StringToAddressExW`
- ✓ `RtlIpv4StringToAddressW`
- ✓ `RtlIpv6AddressToStringA`
- ✓ `RtlIpv6AddressToStringExA`
- ✓ `RtlIpv6AddressToStringExW`
- ✓ `RtlIpv6AddressToStringW`
- ✓ `RtlIpv6StringToAddressA`
- ✓ `RtlIpv6StringToAddressExA`
- ✓ `RtlIpv6StringToAddressExW`
- ✓ `RtlIpv6StringToAddressW`
- ✓ `RtlIsActivationContextActive`
- ✓ `RtlIsGenericTableEmptyAvl`
- ✓ `RtlLockMemoryStreamRegion`
- ✓ `RtlLookupElementGenericTableAvl`
- ✓ `RtlMapSecurityErrorToNtStatus`
- ✓ `RtlMultiAppendUnicodeStringBuffer`
- ✓ `RtlNtStatusToDosErrorNoTeb`
- ✓ `RtlNumberGenericTableElementsAvl`
- ✓ `RtlPopFrame`
- ✓ `RtlPushFrame`
- ✓ `RtlQueryDepthSList`
- ✓ `RtlQueryInformationActivationContext`
- ✓ `RtlQueryInterfaceMemoryStream`
- ✓ `RtlRandomEx`
- ✓ `RtlReadMemoryStream`
- ✓ `RtlReleaseActivationContext`
- ✓ `RtlReleaseMemoryStream`
- ✓ `RtlRemoveVectoredExceptionHandler`
- ✓ `RtlRestoreLastWin32Error`
- ✓ `RtlRevertMemoryStream`
- ✓ `RtlSeekMemoryStream`
- ✓ `RtlSetLastWin32Error`
- ✓ `RtlSetLastWin32ErrorAndNtStatusFromNtStatus`
- ✓ `RtlSetMemoryStreamSize`
- ✓ `RtlStatMemoryStream`
- ✓ `RtlUnlockMemoryStreamRegion`
- ✓ `RtlValidateUnicodeString`
- ✓ `RtlWriteMemoryStream`
- ✓ `RtlZombifyActivationContext`
- ✓ `RtlpEnsureBufferSize`
- ✓ `SymFromAddr`
- ✓ `ZwCreateKeyedEvent`
- ✓ `ZwOpenKeyedEvent`
- ✓ `ZwOpenProcessTokenEx`
- ✓ `ZwOpenThreadTokenEx`
- ✓ `ZwQuerySystemInformation`
- ✓ `ZwReleaseKeyedEvent`
- ✓ `ZwResumeProcess`
- ✓ `ZwSuspendProcess`
- ✓ `ZwWaitForKeyedEvent`
- ✓ `_CIcos`
- ✓ `_CIlog`
- ✓ `_CIsin`
- ✓ `_CIsqrt`
- ✓ `_lfind`
- ✓ `_ui64tow`
- ✓ `_vsnwprintf`
- ✓ `bsearch`

## `exkernel` — KERNEL32.DLL, PSAPI.DLL  (94 exports)

Core Win32: version spoof, Decode/EncodePointer, geo, Wow64, etc.;
`GetSystemDEPPolicy`, `GetProcessDEPPolicy` and `SetProcessDEPPolicy` are
Windows XP SP3's code with Windows 2000's answers -- the AlwaysOff policy read
from the shared user data, execution allowed and permanent, a change refused
with ERROR_ACCESS_DENIED after XP's own flag checks (exkernel_dep.c);
`GetPerformanceInfo` is Windows XP's psapi function over the same four system
information classes, forwarded by the augmented psapi.dll (exkernel_psapi.c);
`GetProcessImageFileNameW` / `GetProcessImageFileNameA` are Windows XP's psapi
functions over NtQueryInformationProcess class 27 (ExNtos.sys, A14): the
"\Device\HarddiskVolume1\..." name, XP's buffer and error rules, the ANSI
form converted and counted exactly as XP's psapi does (exkernel_psapi.c);
`SetInformationJobObject` and `QueryInformationJobObject` carry Windows XP's
**JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE** (the augmented kernel32 forwards both
here; the genuine routines, kept at kernel32 ordinals 1137/1138, keep every
other limit): the flag set, reported and cleared as XP's kernel does it, XP's
refusals, and -- kept by the ExSvcHost service -- every process of the job
ended with exit code 0 when its last handle is closed. Chromium's sandbox
(Steam's web helper) sets it on every sandboxed process's job; Windows 2000's
kernel refuses it (exkernel_jobclose.c, exsvchost_jobclose.c,
include/exjobclose.h; `test/jobclosetest.c`)

- ✓ `ActivateActCtx`
- ✓ `AddRefActCtx`
- ✓ `AddVectoredExceptionHandler`
- ✓ `AttachConsole`
- ✓ `CheckNameLegalDOS8Dot3A`
- ✓ `CheckNameLegalDOS8Dot3W`
- ✓ `CheckRemoteDebuggerPresent`
- ✓ `ConvertFiberToThread`
- ✓ `CopyLZFile`
- ✓ `CreateActCtxA`
- ✓ `CreateActCtxW`
- ✓ `DeactivateActCtx`
- ✓ `DebugBreakProcess`
- ✓ `DecodePointer`
- ✓ `DecodeSystemPointer`
- ✓ `EncodePointer`
- ✓ `EncodeSystemPointer`
- ✓ `FindActCtxSectionGuid`
- ✓ `FindActCtxSectionStringA`
- ✓ `FindActCtxSectionStringW`
- ✓ `GetCPFileNameFromRegistry`
- ✓ `GetCurrentActCtx`
- ✓ `GetDllDirectoryA`
- ✓ `GetDllDirectoryW`
- ✓ `GetExpandedNameA`
- ✓ `GetExpandedNameW`
- ✓ `GetFirmwareEnvironmentVariableA`
- ✓ `GetFirmwareEnvironmentVariableW`
- ✓ `GetGeoInfoA`
- ✓ `GetGeoInfoW`
- ✓ `GetLogicalProcessorInformation`
- ✓ `GetModuleHandleExA`
- ✓ `GetModuleHandleExW`
- ✓ `GetNativeSystemInfo`
- ✓ `GetNumaAvailableMemory`
- ✓ `GetNumaAvailableMemoryNode`
- ✓ `GetNumaHighestNodeNumber`
- ✓ `GetNumaNodeProcessorMask`
- ✓ `GetNumaProcessorMap`
- ✓ `GetNumaProcessorNode`
- ✓ `GetPerformanceInfo` (psapi.dll's: STATUS_INFO_LENGTH_MISMATCH -> ERROR_BAD_LENGTH below 56 bytes; the page size and physical pages, the available, committed, commit-limit and peak-commit pages, the paged and nonpaged pool, the system cache with its transition pages, and the processes, threads and handles counted with Windows XP's walk of the process list)
- ✓ `GetProcessDEPPolicy`
- ✓ `GetProcessHandleCount`
- ✓ `GetProcessId`
- ✓ `GetProcessImageFileNameA`
- ✓ `GetProcessImageFileNameW`
- ✓ `GetSystemDEPPolicy`
- ✓ `GetSystemRegistryQuota`
- ✓ `GetSystemTimes`
- ✓ `GetSystemWindowsDirectoryA`
- ✓ `GetSystemWindowsDirectoryW`
- ✓ `GetSystemWow64DirectoryA`
- ✓ `GetSystemWow64DirectoryW`
- ✓ `GetThreadIOPendingFlag`
- ✓ `GetUserGeoID`
- ✓ `GetVersion`
- ✓ `GetVersionExA`
- ✓ `GetVersionExW`
- ✓ `HeapQueryInformation`
- ✓ `HeapSetInformation`
- ✓ `InitializeSListHead`
- ✓ `InterlockedFlushSList`
- ✓ `InterlockedPopEntrySList`
- ✓ `InterlockedPushEntrySList`
- ✓ `IsWow64Process`
- ✓ `LZClose`
- ✓ `LZCloseFile`
- ✓ `LZCopy`
- ✓ `LZCreateFileW`
- ✓ `LZDone`
- ✓ `LZInit`
- ✓ `LZOpenFileA`
- ✓ `LZOpenFileW`
- ✓ `LZRead`
- ✓ `LZSeek`
- ✓ `LZStart`
- ✓ `NumaVirtualQueryNode`
- ✓ `QueryActCtxW`
- ✓ `QueryDepthSList`
- ✓ `QueryInformationJobObject`
- ✓ `ReleaseActCtx`
- ✓ `RemoveVectoredExceptionHandler`
- ✓ `RestoreLastError`
- ✓ `SetDllDirectoryA`
- ✓ `SetDllDirectoryW`
- ✓ `SetFirmwareEnvironmentVariableA`
- ✓ `SetFirmwareEnvironmentVariableW`
- ✓ `SetInformationJobObject`
- ✓ `SetProcessDEPPolicy`
- ✓ `SetUserGeoID`
- ✓ `TzSpecificLocalTimeToSystemTime`
- ✓ `VerifyVersionInfoW`
- ✓ `WTSGetActiveConsoleSessionId`
- ✓ `ZombifyActCtx`

## `exadvapi` — ADVAPI32.DLL  (73 exports)

Security, services (SCM), registry, token, LSA, crypto

- ✓ `A_SHAFinal`
- ✓ `A_SHAInit`
- ✓ `A_SHAUpdate`
- ✓ `CloseCodeAuthzLevel`
- ✓ `CreateCodeAuthzLevel`
- ✓ `CreateWellKnownSid`
- ✓ `CredDeleteA`
- ✓ `CredDeleteW`
- ✓ `CredEnumerateA`
- ✓ `CredEnumerateW`
- ✓ `CredFree`
- ✓ `CredIsMarshaledCredentialA`
- ✓ `CredIsMarshaledCredentialW`
- ✓ `CredMarshalCredentialA`
- ✓ `CredMarshalCredentialW`
- ✓ `CredReadA`
- ✓ `CredReadW`
- ✓ `CredRenameA`
- ✓ `CredRenameW`
- ✓ `CredUnmarshalCredentialA`
- ✓ `CredUnmarshalCredentialW`
- ✓ `CredWriteA`
- ✓ `CredWriteW`
- ✓ `CredpConvertCredential`
- ✓ `CredpConvertTargetInfo`
- ✓ `CredpDecodeCredential`
- ✓ `CredpEncodeCredential`
- ✓ `ExCreateServiceAccountToken`
- ✓ `ExInstallServiceAccountHostW`
- ✓ `ExIsServiceAccountNameW`
- ✓ `ExMountServiceAccountHives`
- ✓ `ExQueryServiceAccountTokenLayout`
- ✓ `ExRegisterServiceAccounts`
- ✓ `ExRewriteAccountServicesToDotForm`
- ✓ `ExServiceAccountHostEnumEntryW`
- ✓ `ExServiceAccountHostLaunchAll`
- ✓ `ExServiceAccountHostServiceName`
- ✓ `ExUninstallServiceAccountHost`
- ✓ `ExWatchServiceAccountNames`
- ✓ `FlushTraceA`
- ✓ `FlushTraceW`
- ✓ `GetInformationCodeAuthzLevelW`
- ✓ `GetTokenInformation`
- ✓ `IsTokenUntrusted`
- ✓ `IsWellKnownSid`
- ✓ `LogonUserA`
- ✓ `LogonUserExA`
- ✓ `LogonUserExW`
- ✓ `LogonUserW`
- ✓ `LookupAccountNameA`
- ✓ `LookupAccountNameW`
- ✓ `LookupAccountSidA`
- ✓ `LookupAccountSidW`
- ✓ `LsaLookupNames`
- ✓ `MD4Final`
- ✓ `MD4Init`
- ✓ `MD4Update`
- ✓ `MD5Final`
- ✓ `MD5Init`
- ✓ `MD5Update`
- ✓ `QueryTraceA`
- ✓ `QueryTraceW`
- ✓ `RegSaveKeyExA`
- ✓ `RegSaveKeyExW`
- ✓ `SaferCloseLevel`
- ✓ `SaferCreateLevel`
- ✓ `SaferGetLevelInformation`
- ✓ `StopTraceA`
- ✓ `StopTraceW`
- ✓ `SystemFunction036`
- ✓ `TraceMessage`
- ✓ `UpdateTraceA`
- ✓ `UpdateTraceW`

## `exuxtheme` — UXTHEME.DLL  (53 exports: 48 named, 5 by ordinal only)

Windows XP SP3's uxtheme as it runs with the Windows Classic style (no visual style loaded) --
Windows 2000's look stays the default. Every export at XP's ordinal; XP's own code on that path
(`modules/exuxtheme/exuxtheme.c`), held to XP's uxtheme.dll by `test/host/exuxtheme_hosttest.py`
and on the target by `test/uxthemetest.c`.

- ✓ `CloseThemeData`
- ✓ `DrawThemeBackground`
- ✓ `DrawThemeBackgroundEx`
- ✓ `DrawThemeEdge`
- ✓ `DrawThemeIcon`
- ✓ `DrawThemeParentBackground`
- ✓ `DrawThemeText`
- ✓ `EnableThemeDialogTexture`
- ✓ `EnableTheming`
- ✓ `GetCurrentThemeName`
- ✓ `GetThemeAppProperties`
- ✓ `GetThemeBackgroundContentRect`
- ✓ `GetThemeBackgroundExtent`
- ✓ `GetThemeBackgroundRegion`
- ✓ `GetThemeBool`
- ✓ `GetThemeColor`
- ✓ `GetThemeDocumentationProperty`
- ✓ `GetThemeEnumValue`
- ✓ `GetThemeFilename`
- ✓ `GetThemeFont`
- ✓ `GetThemeInt`
- ✓ `GetThemeIntList`
- ✓ `GetThemeMargins`
- ✓ `GetThemeMetric`
- ✓ `GetThemePartSize`
- ✓ `GetThemePosition`
- ✓ `GetThemePropertyOrigin`
- ✓ `GetThemeRect`
- ✓ `GetThemeString`
- ✓ `GetThemeSysBool`
- ✓ `GetThemeSysColor`
- ✓ `GetThemeSysColorBrush`
- ✓ `GetThemeSysFont`
- ✓ `GetThemeSysInt`
- ✓ `GetThemeSysSize`
- ✓ `GetThemeSysString`
- ✓ `GetThemeTextExtent`
- ✓ `GetThemeTextMetrics`
- ✓ `GetWindowTheme`
- ✓ `HitTestThemeBackground`
- ✓ `IsAppThemed`
- ✓ `IsThemeActive`
- ✓ `IsThemeBackgroundPartiallyTransparent`
- ✓ `IsThemeDialogTextureEnabled`
- ✓ `IsThemePartDefined`
- ✓ `OpenThemeData`
- ✓ `SetThemeAppProperties`
- ✓ `SetWindowTheme`
- ✓ `#43` ClassicGetSystemMetrics (ordinal only)
- ✓ `#44` ClassicSystemParametersInfoA (ordinal only)
- ✓ `#45` ClassicSystemParametersInfoW (ordinal only)
- ✓ `#46` ClassicAdjustWindowRectEx (ordinal only)
- ✓ `#61` OpenThemeDataEx (ordinal only, as in XP)

## `exmsvcrt` — MSVCRT.DLL  (37 exports)

C runtime additions

- ✓ `___lc_codepage_func`
- ✓ `___lc_handle_func`
- ✓ `___mb_cur_max_func`
- ✓ `___setlc_active_func`
- ✓ `___unguarded_readlc_active_add_func`
- ✓ `__crtCompareStringW`
- ✓ `__crtGetStringTypeW`
- ✓ `__crtLCMapStringW`
- ✓ `__iob_func`
- ✓ `__pctype_func`
- ✓ `__wcserror`
- ✓ `_aligned_free`
- ✓ `_aligned_malloc`
- ✓ `_aligned_offset_malloc`
- ✓ `_aligned_offset_realloc`
- ✓ `_aligned_realloc`
- ✓ `_cgetws`
- ✓ `_cputws`
- ✓ `_cwprintf`
- ✓ `_cwscanf`
- ✓ `_getwch`
- ✓ `_getwche`
- ✓ `_putwch`
- ✓ `_scprintf`
- ✓ `_scwprintf`
- ✓ `_set_SSE2_enable`
- ✓ `_snscanf`
- ✓ `_snwscanf`
- ✓ `_strtoi64`
- ✓ `_strtoui64`
- ✓ `_ungetwch`
- ✓ `_vscprintf`
- ✓ `_vscwprintf`
- ✓ `_wcserror`
- ✓ `_wcstoi64`
- ✓ `_wcstoui64`
- ✓ `_wtof`

## `exshell` — SHELL32.DLL  (37 exports)

Shell: SHGetFolderPath and friends

- ✓ `DriveType`
- ✓ `ILAppendID`
- ✓ `ILClone`
- ✓ `ILCloneFirst`
- ✓ `ILCombine`
- ✓ `ILCreateFromPath`
- ✓ `ILCreateFromPathA`
- ✓ `ILCreateFromPathW`
- ✓ `ILFindChild`
- ✓ `ILFindLastID`
- ✓ `ILFree`
- ✓ `ILGetNext`
- ✓ `ILGetSize`
- ✓ `ILIsEqual`
- ✓ `ILIsParent`
- ✓ `ILLoadFromStream`
- ✓ `ILRemoveLastID`
- ✓ `ILSaveToStream`
- ✓ `IsLFNDriveA`
- ✓ `IsLFNDriveW`
- ✓ `IsNetDrive`
- ✓ `IsUserAnAdmin`
- ✓ `OpenRegStream`
- ✓ `PathIsExe`
- ✓ `RealDriveType`
- ✓ `SHAlloc`
- ✓ `SHAllocShared`
- ✓ `SHCLSIDFromString`
- ✓ `SHCreateDirectory`
- ✓ `SHFree`
- ✓ `SHFreeShared`
- ✓ `SHLockShared`
- ✓ `SHOpenFolderAndSelectItems`
- ✓ `SHParseDisplayName`
- ✓ `SHTestTokenMembership`
- ✓ `SHUnlockShared`
- ✓ `Win32DeleteFile`

## `exsetup` — SETUPAPI.DLL  (27 exports)

Setup/install device & INF APIs

- ✓ `SetupGetNonInteractiveMode`
- ✓ `SetupSetNonInteractiveMode`
- ✓ `pSetupConcatenatePaths`
- ✓ `pSetupDoesUserHavePrivilege`
- ✓ `pSetupDuplicateString`
- ✓ `pSetupEnablePrivilege`
- ✓ `pSetupFree`
- ✓ `pSetupFreeStringArray`
- ✓ `pSetupGetFileTitle`
- ✓ `pSetupGetRealSystemTime`
- ✓ `pSetupIsUserAdmin`
- ✓ `pSetupMalloc`
- ✓ `pSetupMultiByteToUnicode`
- ✓ `pSetupRealloc`
- ✓ `pSetupStringTableAddString`
- ✓ `pSetupStringTableAddStringEx`
- ✓ `pSetupStringTableDestroy`
- ✓ `pSetupStringTableDuplicate`
- ✓ `pSetupStringTableGetExtraData`
- ✓ `pSetupStringTableInitialize`
- ✓ `pSetupStringTableInitializeEx`
- ✓ `pSetupStringTableLookUpString`
- ✓ `pSetupStringTableLookUpStringEx`
- ✓ `pSetupStringTableSetExtraData`
- ✓ `pSetupStringTableStringFromId`
- ✓ `pSetupStringTableStringFromIdEx`
- ✓ `pSetupUnicodeToMultiByte`

## `exshlwap` — SHLWAPI.DLL  (27 exports)

Shell lightweight utility / path APIs

- ✓ `GetAcceptLanguagesA`
- ✓ `GetAcceptLanguagesW`
- ✓ `IsCharSpaceA`
- ✓ `IsCharSpaceW`
- ✓ `SHAllocShared`
- ✓ `SHCreateStreamOnFileEx`
- ✓ `SHCreateThreadRef`
- ✓ `SHFreeShared`
- ✓ `SHLoadIndirectString`
- ✓ `SHLockShared`
- ✓ `SHRegGetValueA` (Windows XP SP3's algorithm, `exshlwap_regget.c`; held to XP's shlwapi.dll by `test/host/exshlwap_hosttest.py`)
- ✓ `SHRegGetValueW` (likewise)
- ✓ `SHReleaseThreadRef`
- ✓ `SHUnlockShared`
- ✓ `StrCatChainW`
- ✓ `StrChrNIW`
- ✓ `StrChrNW`
- ✓ `StrCmpCA`
- ✓ `StrCmpCW`
- ✓ `StrCmpICA`
- ✓ `StrCmpICW`
- ✓ `StrCmpLogicalW`
- ✓ `StrRetToBSTR`
- ✓ `StrStrNIW`
- ✓ `StrStrNW`
- ✓ `StrToInt64ExA`
- ✓ `StrToInt64ExW`

## `excomctl` — COMCTL32.DLL  (26 exports)

Common controls: **forwarders to Windows 2000's own comctl32.dll**, by the ordinals comctl32 has
always exported these functions under. Windows 2000's comctl32 5.81 contains every one of them;
Windows XP's comctl32 5.82 exports the same ordinals and gives 25 of them names
(SetWindowSubclass is ordinal 410 on both), which the augmented comctl32 now exports itself,
pointing at its own code (`tools/augment_sysrepl_office.py` ORDINAL_NAMES; `test/xpnamestest.c`).
ExComctl's earlier implementations of the same functions are gone, so a process has one of
each (see `modules/excomctl/excomctl.c`).

- ✓ `AddMRUStringW`
- ✓ `CreateMRUListW`
- ✓ `DPA_Create`
- ✓ `DPA_DeleteAllPtrs`
- ✓ `DPA_DeletePtr`
- ✓ `DPA_Destroy`
- ✓ `DPA_DestroyCallback`
- ✓ `DPA_EnumCallback`
- ✓ `DPA_GetPtr`
- ✓ `DPA_InsertPtr`
- ✓ `DPA_Search`
- ✓ `DPA_SetPtr`
- ✓ `DPA_Sort`
- ✓ `DSA_Create`
- ✓ `DSA_DeleteAllItems`
- ✓ `DSA_Destroy`
- ✓ `DSA_DestroyCallback`
- ✓ `DSA_GetItemPtr`
- ✓ `DSA_InsertItem`
- ✓ `DefSubclassProc`
- ✓ `EnumMRUListW`
- ✓ `FreeMRUList`
- ✓ `GetWindowSubclass`
- ✓ `RemoveWindowSubclass`
- ✓ `SetWindowSubclass`
- ✓ `Str_SetPtrW`

## `exbcrypt` — BCRYPT.DLL  (14 exports)

CNG cryptography primitives

- ✓ `BCryptCloseAlgorithmProvider`
- ✓ `BCryptCreateHash`
- ✓ `BCryptDestroyHash`
- ✓ `BCryptDestroyKey`
- ✓ `BCryptDuplicateHash`
- ✓ `BCryptFinishHash`
- ✓ `BCryptFreeBuffer`
- ✓ `BCryptGenRandom`
- ✓ `BCryptGetProperty`
- ✓ `BCryptHash`
- ✓ `BCryptHashData`
- ✓ `BCryptOpenAlgorithmProvider`
- ✓ `BCryptVerifySignature`
- ✓ `ExRsaImportPublicKeyInfoEx2`

## `exsvcauth` — MSV1_0 / LSA  (10 exports)

Service-account token minting (NetworkService/LocalService)

- ✓ `ExLogonServiceAccount`
- ✓ `ExMsvInitializePackage`
- ✓ `ExMsvLogonUserEx2`
- ✓ `ExRegisterServiceAuthPackage`
- ✓ `ExRunAsServiceAccount`
- ✓ `ExUnregisterServiceAuthPackage`
- ✓ `LsaApCallPackage`
- ✓ `LsaApInitializePackage`
- ✓ `LsaApLogonTerminated`
- ✓ `LsaApLogonUser`

## `exuser` — USER32.DLL  (43 exports)

Windowing additions, Windows XP's raw input and layered-window getter, and
Windows XP's window styles WS_EX_COMPOSITED and CS_DROPSHADOW (with the drop
shadow XP's win32k draws). The functions marked "repointed" are Windows 2000's
own user32 exports: the augmented user32.dll points their names to ExUser and
keeps Windows 2000's routines at ordinal-only aliases (`exuser_native.h`), so
every program gets Windows XP's rules for these styles.

- ✓ `BroadcastSystemMessageExA`
- ✓ `BroadcastSystemMessageExW`
- ✓ `CreateWindowExA`, `CreateWindowExW` (repointed: WS_EX_COMPOSITED accepted and kept as XP keeps it, `exuser_composited.c`)
- ✓ `DefRawInputProc`
- ✓ `DisableProcessWindowsGhosting`
- ✓ `GetClassInfoA`, `GetClassInfoW`, `GetClassInfoExA`, `GetClassInfoExW` (repointed: CS_DROPSHADOW reported where XP reports it, `exuser_dropshadow.c`)
- ✓ `GetClassLongA`, `GetClassLongW`, `SetClassLongA`, `SetClassLongW` (repointed: GCL_STYLE with CS_DROPSHADOW)
- ✓ `GetLayeredWindowAttributes`
- ✓ `GetRawInputBuffer`
- ✓ `GetRawInputData`
- ✓ `GetRawInputDeviceInfoA`
- ✓ `GetRawInputDeviceInfoW`
- ✓ `GetRawInputDeviceList`
- ✓ `GetRegisteredRawInputDevices`
- ✓ `GetWindowInfo` (repointed: dwExStyle with WS_EX_COMPOSITED)
- ✓ `GetWindowLongA`, `GetWindowLongW`, `SetWindowLongA`, `SetWindowLongW` (repointed: GWL_EXSTYLE with WS_EX_COMPOSITED, XP's rules for setting it)
- ✓ `GetWindowRgnBox`
- ✓ `ImmDisableTextFrameService` (imm32's Windows XP switch for the Text Services Framework, `exuser_textservices.c`)
- ✓ `IsWinEventHookInstalled`
- ✓ `PrintWindow`
- ✓ `RegisterClassA`, `RegisterClassW`, `RegisterClassExA`, `RegisterClassExW` (repointed: CS_DROPSHADOW accepted, the class's top-level windows get XP's drop shadow)
- ✓ `RegisterRawInputDevices`
- ✓ `SetLayeredWindowAttributes` (user32's own export, redirected: Windows 2000's routine, plus the record `GetLayeredWindowAttributes` reads)
- ✓ `SetParent` (repointed: XP's rule for WS_EX_COMPOSITED when a window becomes a child)
- ✓ `UnregisterClassA`, `UnregisterClassW` (repointed: the class's CS_DROPSHADOW record is dropped)
- ✓ `WTSRegisterSessionNotification`
- ✓ `WTSUnRegisterSessionNotification`

## `exgdi` — GDI32.DLL  (63 exports)

GDI additions

- ✓ `ClearBitmapAttributes`
- ✓ `ClearBrushAttributes`
- ✓ `GdiGetBitmapBitsSize`
- ✓ `GetBitmapAttributes`
- ✓ `GetBrushAttributes`
- ✓ `SetBitmapAttributes`
- ✓ `SetBrushAttributes`

Windows XP's DirectDraw / Direct3D kernel entry points (`modules/exgdi/exgdi_ddentry.c`), which
Windows XP's `d3d8thk.dll` imports -- the road from Windows XP's DirectX 9.0c core (`d3d9.dll`,
`d3d8.dll`, installed from the user's XP SP3 media) to the display driver. The augmented gdi32
forwards the 56 names. Each enters Windows 2000 gdi32's own system-call stub of the same win32k
service (`int 2Eh`), the caller's stack untouched, so the kernel and the display driver answer
exactly as on Windows XP; Windows 2000's number of each service is Windows XP's minus 2. Before
the first call the loaded gdi32 is checked once -- all 56 stubs with the table's numbers and
argument bytes, and fifteen exports that must reach the services the table expects -- and when it
differs every entry returns 0 (the kernel's "failed") instead of calling an unknown service. Held
to Windows XP SP3's gdi32 in one emulator by `test/host/exgdi_ddentry_hosttest.py`, and on the
target by `test/d3d9test.c`. DdEntry0 (NtGdiDxgGenericThunk, a Windows XP kernel service with no
Windows 2000 counterpart) is not imported by `d3d8thk.dll` and not exported.

- ✓ `DdEntry1` (NtGdiD3dContextCreate, Windows 2000 service 0x102B, 16 argument bytes)
- ✓ `DdEntry2` (NtGdiD3dContextDestroy, Windows 2000 service 0x102C, 4 argument bytes)
- ✓ `DdEntry3` (NtGdiD3dContextDestroyAll, Windows 2000 service 0x102D, 4 argument bytes)
- ✓ `DdEntry4` (NtGdiD3dValidateTextureStageState, Windows 2000 service 0x102E, 4 argument bytes)
- ✓ `DdEntry5` (NtGdiD3dDrawPrimitives2, Windows 2000 service 0x102F, 28 argument bytes)
- ✓ `DdEntry6` (NtGdiDdGetDriverState, Windows 2000 service 0x1030, 4 argument bytes)
- ✓ `DdEntry7` (NtGdiDdAddAttachedSurface, Windows 2000 service 0x1031, 12 argument bytes)
- ✓ `DdEntry8` (NtGdiDdAlphaBlt, Windows 2000 service 0x1032, 12 argument bytes)
- ✓ `DdEntry9` (NtGdiDdAttachSurface, Windows 2000 service 0x1033, 8 argument bytes)
- ✓ `DdEntry10` (NtGdiDdBeginMoCompFrame, Windows 2000 service 0x1034, 8 argument bytes)
- ✓ `DdEntry11` (NtGdiDdBlt, Windows 2000 service 0x1035, 12 argument bytes)
- ✓ `DdEntry12` (NtGdiDdCanCreateSurface, Windows 2000 service 0x1036, 8 argument bytes)
- ✓ `DdEntry13` (NtGdiDdCanCreateD3DBuffer, Windows 2000 service 0x1037, 8 argument bytes)
- ✓ `DdEntry14` (NtGdiDdColorControl, Windows 2000 service 0x1038, 8 argument bytes)
- ✓ `DdEntry15` (NtGdiDdCreateDirectDrawObject, Windows 2000 service 0x1039, 4 argument bytes)
- ✓ `DdEntry16` (NtGdiDdCreateSurface, Windows 2000 service 0x103A, 32 argument bytes)
- ✓ `DdEntry17` (NtGdiDdCreateD3DBuffer, Windows 2000 service 0x103B, 32 argument bytes)
- ✓ `DdEntry18` (NtGdiDdCreateMoComp, Windows 2000 service 0x103C, 8 argument bytes)
- ✓ `DdEntry19` (NtGdiDdCreateSurfaceObject, Windows 2000 service 0x103D, 24 argument bytes)
- ✓ `DdEntry20` (NtGdiDdDeleteDirectDrawObject, Windows 2000 service 0x103E, 4 argument bytes)
- ✓ `DdEntry21` (NtGdiDdDeleteSurfaceObject, Windows 2000 service 0x103F, 4 argument bytes)
- ✓ `DdEntry22` (NtGdiDdDestroyMoComp, Windows 2000 service 0x1040, 8 argument bytes)
- ✓ `DdEntry23` (NtGdiDdDestroySurface, Windows 2000 service 0x1041, 8 argument bytes)
- ✓ `DdEntry24` (NtGdiDdDestroyD3DBuffer, Windows 2000 service 0x1042, 4 argument bytes)
- ✓ `DdEntry25` (NtGdiDdEndMoCompFrame, Windows 2000 service 0x1043, 8 argument bytes)
- ✓ `DdEntry26` (NtGdiDdFlip, Windows 2000 service 0x1044, 20 argument bytes)
- ✓ `DdEntry27` (NtGdiDdFlipToGDISurface, Windows 2000 service 0x1045, 8 argument bytes)
- ✓ `DdEntry28` (NtGdiDdGetAvailDriverMemory, Windows 2000 service 0x1046, 8 argument bytes)
- ✓ `DdEntry29` (NtGdiDdGetBltStatus, Windows 2000 service 0x1047, 8 argument bytes)
- ✓ `DdEntry30` (NtGdiDdGetDC, Windows 2000 service 0x1048, 8 argument bytes)
- ✓ `DdEntry31` (NtGdiDdGetDriverInfo, Windows 2000 service 0x1049, 8 argument bytes)
- ✓ `DdEntry32` (NtGdiDdGetDxHandle, Windows 2000 service 0x104A, 12 argument bytes)
- ✓ `DdEntry33` (NtGdiDdGetFlipStatus, Windows 2000 service 0x104B, 8 argument bytes)
- ✓ `DdEntry34` (NtGdiDdGetInternalMoCompInfo, Windows 2000 service 0x104C, 8 argument bytes)
- ✓ `DdEntry35` (NtGdiDdGetMoCompBuffInfo, Windows 2000 service 0x104D, 8 argument bytes)
- ✓ `DdEntry36` (NtGdiDdGetMoCompGuids, Windows 2000 service 0x104E, 8 argument bytes)
- ✓ `DdEntry37` (NtGdiDdGetMoCompFormats, Windows 2000 service 0x104F, 8 argument bytes)
- ✓ `DdEntry38` (NtGdiDdGetScanLine, Windows 2000 service 0x1050, 8 argument bytes)
- ✓ `DdEntry39` (NtGdiDdLock, Windows 2000 service 0x1051, 12 argument bytes)
- ✓ `DdEntry40` (NtGdiDdLockD3D, Windows 2000 service 0x1052, 8 argument bytes)
- ✓ `DdEntry41` (NtGdiDdQueryDirectDrawObject, Windows 2000 service 0x1053, 44 argument bytes)
- ✓ `DdEntry42` (NtGdiDdQueryMoCompStatus, Windows 2000 service 0x1054, 8 argument bytes)
- ✓ `DdEntry43` (NtGdiDdReenableDirectDrawObject, Windows 2000 service 0x1055, 8 argument bytes)
- ✓ `DdEntry44` (NtGdiDdReleaseDC, Windows 2000 service 0x1056, 4 argument bytes)
- ✓ `DdEntry45` (NtGdiDdRenderMoComp, Windows 2000 service 0x1057, 8 argument bytes)
- ✓ `DdEntry46` (NtGdiDdResetVisrgn, Windows 2000 service 0x1058, 8 argument bytes)
- ✓ `DdEntry47` (NtGdiDdSetColorKey, Windows 2000 service 0x1059, 8 argument bytes)
- ✓ `DdEntry48` (NtGdiDdSetExclusiveMode, Windows 2000 service 0x105A, 8 argument bytes)
- ✓ `DdEntry49` (NtGdiDdSetGammaRamp, Windows 2000 service 0x105B, 12 argument bytes)
- ✓ `DdEntry50` (NtGdiDdCreateSurfaceEx, Windows 2000 service 0x105C, 12 argument bytes)
- ✓ `DdEntry51` (NtGdiDdSetOverlayPosition, Windows 2000 service 0x105D, 12 argument bytes)
- ✓ `DdEntry52` (NtGdiDdUnattachSurface, Windows 2000 service 0x105E, 8 argument bytes)
- ✓ `DdEntry53` (NtGdiDdUnlock, Windows 2000 service 0x105F, 8 argument bytes)
- ✓ `DdEntry54` (NtGdiDdUnlockD3D, Windows 2000 service 0x1060, 8 argument bytes)
- ✓ `DdEntry55` (NtGdiDdUpdateOverlay, Windows 2000 service 0x1061, 12 argument bytes)
- ✓ `DdEntry56` (NtGdiDdWaitForVerticalBlank, Windows 2000 service 0x1062, 8 argument bytes)

## `exwsock` — WS2_32.DLL, IPHLPAPI.DLL, MSAFD.DLL  (44 exports)

Winsock and IP Helper additions; the ICMP echo functions are Windows XP SP3's
iphlpapi code (exwsock_icmp.c); the TCP/UDP owner tables and the statistics
functions with an address family are Windows XP SP3's iphlpapi code over
Windows 2000's TCP/IP stack, with the owning processes Windows 2000's stack
records but does not report found through the handle tables
(exwsock_tcptables.c, exwsock_tcpstack.c, exwsock_tcpowner.c); `WSPStartup`
is the TCP/IP provider's entry point, which the augmented msafd.dll forwards
here to add Windows XP's ConnectEx, DisconnectEx and SO_UPDATE_CONNECT_CONTEXT
(exwsock_extensions.c); `GetAdaptersAddresses` and
`NhGetInterfaceNameFromDeviceGuid` are Windows XP SP3's iphlpapi algorithm
over Windows 2000's adapter list, address table, interface rows, IGMP groups,
LAN connection names and TCP/IP registry keys -- the loopback interface
included, as Windows XP always lists it (exwsock_adapters.c); `getaddrinfo`,
`GetAddrInfoW`, `freeaddrinfo`, `FreeAddrInfoW`, `getnameinfo` and
`GetNameInfoW` are Windows XP SP3's ws2_32 algorithm -- its argument checks
and error codes, the services database, numeric hosts read by Windows XP's
RtlIpv4StringToAddress, IPv6 literal names, lookups through Windows 2000's
name space providers (exwsock_addrinfo.c); `CancelIPChangeNotify` is Windows
XP's request to the IP driver on a change-notification handle opened as
iphlpapi opens it (exwsock_notify.c) -- Windows 2000's IP driver does not
know the request and answers ERROR_INVALID_FUNCTION, which the function
returns as Windows XP returns its driver's answer; `NSPStartup` is Windows
XP's Network Location Awareness name space provider (NS_NLA), which the
installer registers in Winsock's catalog as XP has it ("Network Location
Awareness (NLA) Namespace", ExWsock.dll) -- XP's mswsock.dll provider
rebuilt: the networks the machine is connected to from the NLA service in
ExSvcHost (exsvchost_nla.c) over XP's LPC protocol (include/exnla.h), what
changed since the last enumeration, friendly names for the user and for all
users (exwsock_nla.c); `WSANSPIoctl` is Windows XP's ws2_32 function over
Windows 2000's own name space queries -- its argument checks, the one provider
with an NSPIoctl, and XP's mark on the lookup, after which a lookup that
reported everything goes back to that provider: kept on Windows 2000's own
lookup object by the provider (exwsock_nsquery.c), since ws2_32's own exports
may not be repointed (WSAStartup checks that 106 of them, the
WSALookupService functions among them, are its own); `test/nlatest.c`

- ✓ `AllocateAndGetTcpExTable2FromStack`
- ✓ `AllocateAndGetTcpExTableFromStack`
- ✓ `AllocateAndGetUdpExTable2FromStack`
- ✓ `AllocateAndGetUdpExTableFromStack`
- ✓ `CancelIPChangeNotify`
- ✓ `FreeAddrInfoW`
- ✓ `GetAdaptersAddresses`
- ✓ `GetAddrInfoW`
- ✓ `GetBestInterfaceEx`
- ✓ `GetExtendedTcpTable`
- ✓ `GetExtendedUdpTable`
- ✓ `GetIcmpStatisticsEx`
- ✓ `GetIcmpStatsFromStackEx`
- ✓ `GetIpStatisticsEx`
- ✓ `GetIpStatsFromStackEx`
- ✓ `GetNameInfoW`
- ✓ `GetOwnerModuleFromTcp6Entry`
- ✓ `GetOwnerModuleFromTcpEntry`
- ✓ `GetOwnerModuleFromUdp6Entry`
- ✓ `GetOwnerModuleFromUdpEntry`
- ✓ `GetTcpExTable2FromStack`
- ✓ `GetTcpStatisticsEx`
- ✓ `GetTcpStatsFromStackEx`
- ✓ `GetUdpExTable2FromStack`
- ✓ `GetUdpStatisticsEx`
- ✓ `GetUdpStatsFromStackEx`
- ✓ `Icmp6CreateFile`
- ✓ `Icmp6ParseReplies`
- ✓ `Icmp6SendEcho2`
- ✓ `IcmpCloseHandle`
- ✓ `IcmpCreateFile`
- ✓ `IcmpParseReplies`
- ✓ `IcmpSendEcho`
- ✓ `IcmpSendEcho2`
- ✓ `NSPStartup` (the NLA name space provider's entry point)
- ✓ `NhGetInterfaceNameFromDeviceGuid`
- ✓ `WSANSPIoctl`
- ✓ `WSPStartup` (msafd.dll's, wrapped: ConnectEx, DisconnectEx, SO_UPDATE_CONNECT_CONTEXT)
- ✓ `do_echo_rep`
- ✓ `do_echo_req`
- ✓ `freeaddrinfo`
- ✓ `getaddrinfo`
- ✓ `getnameinfo`
- ✓ `register_icmp`

## `exrpcrt4` — RPCRT4.DLL  (5 exports)

RPC runtime additions

- ✓ `I_RpcBindingInqLocalClientPID`
- ✓ `I_RpcExceptionFilter`
- ✓ `RpcBindingSetAuthInfoExW`
- ✓ `RpcServerInqCallAttributesW`
- ✓ `RpcServerRegisterIfEx`

## `exmsi` — MSI.DLL  (2 exports)

Windows Installer additions

- ✓ `MsiMessageBoxExW`
- ✓ `MsiSourceListEnumSourcesW`

## `exole` — OLE32.DLL  (6 exports)

COM/OLE additions. The augmented ole32 forwards the new names here; the redirected exports are
existing ole32 exports that lead here and call the genuine Windows 2000 routine (kept at the
ordinal-only aliases 1100 / 1101).

- ✓ `CoFreeUnusedLibrariesEx`
- ✓ `CoGetProcessIdentifier`
- ✓ `CoRegisterInitializeSpy` (XP's per-thread IInitializeSpy chain)
- ✓ `CoRevokeInitializeSpy`

Redirected (the genuine routines at the ordinal-only aliases 1100 / 1101):

- ✓ `StgCreateStorageEx` (Windows XP's STGOPTIONS version 2: checked in XP's order, then the
  genuine routine with the version-1 equivalent; a template file's EFS encryption carried over)
- ✓ `StgOpenStorageEx` (STGOPTIONS version 2; the sector size reported back into the block)

## `exdnsapi` — DNSAPI.DLL  (1 exports)

DNS resolver additions

- ✓ `DnsFree`

## `exoleaut` — OLEAUT32.DLL  (79 exports)

OLE Automation additions of Windows XP: the 64-bit integer VARIANT types VT_I8 / VT_UI8
and SetOaNoCache. The augmented oleaut32 forwards the XP-only entry points here by name
and at XP's own ordinals; the redirected ones are existing oleaut32 exports that lead
here and hand every request without a 64-bit integer to the genuine Windows 2000 routine
(SafeArrayCreateVector then records the vector's element type, as XP's does for every
vector).

- ✓ `SetOaNoCache` (ordinal 327)
- ✓ `VarCyMulI8`
- ✓ `VarI8FromUI1`
- ✓ `VarI8FromI2`
- ✓ `VarI8FromR4`
- ✓ `VarI8FromR8`
- ✓ `VarI8FromCy`
- ✓ `VarI8FromDate`
- ✓ `VarI8FromStr`
- ✓ `VarI8FromDisp`
- ✓ `VarI8FromBool`
- ✓ `VarI8FromI1`
- ✓ `VarI8FromUI2`
- ✓ `VarI8FromUI4`
- ✓ `VarI8FromDec`
- ✓ `VarI8FromUI8`
- ✓ `VarI2FromI8`
- ✓ `VarI2FromUI8`
- ✓ `VarI4FromI8`
- ✓ `VarI4FromUI8`
- ✓ `VarR4FromI8`
- ✓ `VarR4FromUI8`
- ✓ `VarR8FromI8`
- ✓ `VarR8FromUI8`
- ✓ `VarDateFromI8`
- ✓ `VarDateFromUI8`
- ✓ `VarCyFromI8`
- ✓ `VarCyFromUI8`
- ✓ `VarBstrFromI8`
- ✓ `VarBstrFromUI8`
- ✓ `VarBoolFromI8`
- ✓ `VarBoolFromUI8`
- ✓ `VarUI1FromI8`
- ✓ `VarUI1FromUI8`
- ✓ `VarDecFromI8`
- ✓ `VarDecFromUI8`
- ✓ `VarI1FromI8`
- ✓ `VarI1FromUI8`
- ✓ `VarUI2FromI8`
- ✓ `VarUI2FromUI8`
- ✓ `VarUI4FromI8`
- ✓ `VarUI4FromUI8`
- ✓ `VarUI8FromI8`
- ✓ `VarUI8FromUI1`
- ✓ `VarUI8FromI2`
- ✓ `VarUI8FromR4`
- ✓ `VarUI8FromR8`
- ✓ `VarUI8FromCy`
- ✓ `VarUI8FromDate`
- ✓ `VarUI8FromStr`
- ✓ `VarUI8FromDisp`
- ✓ `VarUI8FromBool`
- ✓ `VarUI8FromI1`
- ✓ `VarUI8FromUI2`
- ✓ `VarUI8FromUI4`
- ✓ `VarUI8FromDec`

Redirected (Windows XP's handling of VT_I8 / VT_UI8; the genuine routines at the
ordinal-only aliases 1100..1122):

- ✓ `VariantClear`
- ✓ `VariantCopy`
- ✓ `VariantCopyInd`
- ✓ `VariantChangeType`
- ✓ `VariantChangeTypeEx`
- ✓ `SafeArrayCreate`
- ✓ `SafeArrayCreateEx`
- ✓ `SafeArrayCreateVector` (every vector records its element type, as on XP)
- ✓ `SafeArrayCreateVectorEx`
- ✓ `SafeArrayDestroy`
- ✓ `SafeArrayDestroyData`
- ✓ `SafeArrayCopy`
- ✓ `SafeArrayCopyData`
- ✓ `SafeArrayPutElement`
- ✓ `SafeArrayGetElement`
- ✓ `SafeArrayRedim`
- ✓ `SysAllocString`
- ✓ `SysAllocStringLen`
- ✓ `SysAllocStringByteLen`
- ✓ `SysReAllocString`
- ✓ `SysReAllocStringLen`
- ✓ `SysFreeString`
- ✓ `DispCallFunc` (64-bit integer arguments and results, as on XP)

## `excrypt` — CRYPT32.DLL  (5 exports)

Windows XP's crypt32 behaviour (reverse-engineered from XP SP3's crypt32 5.131.2600.5512). The
augmented crypt32 forwards the conversions XP added here by name and at XP's own ordinals; the
redirected export is an existing crypt32 export that leads here and calls the genuine Windows
2000 routine (kept at the ordinal-only alias 1100) the way XP's does.

- ✓ `CryptBinaryToStringA` (ordinal 1131; Base64 with or without PEM headers, hex dumps)
- ✓ `CryptBinaryToStringW` (ordinal 1132)
- ✓ `CryptStringToBinaryA` (ordinal 1218; Base64 / PEM / hex dump / binary, the "any" formats)
- ✓ `CryptStringToBinaryW` (ordinal 1219)

Redirected (the genuine routine at the ordinal-only alias 1100):

- ✓ `CryptProtectData` (the description is optional, as on XP: a NULL one is stored empty)

Windows XP SP3's SHA-2 certificate signatures need no crypt32 function: Windows 2000's crypt32
verifies a signature with the same code as XP SP3's, and what XP SP3 added is ten entries of its
algorithm table (sha256 / sha384 / sha512, their NoSign and RSA signatures with the provider type
PROV_RSA_AES, and the SERIALNUMBER attribute). The installer registers exactly those through
crypt32's own `CryptRegisterOIDInfo` (`modules/exsetupgui/exoidinfo.c`), and crypt32 then verifies
through ExAdvapi's PROV_RSA_AES provider -- `test/certsha2test.c`, the same answers as XP SP3.

## `exnls` — KERNEL32.DLL locale functions  (30 exports)

Windows XP's invariant locale (`LOCALE_INVARIANT`, LCID 0x007F). The augmented kernel32
redirects these existing exports here (originals at its ordinal-only aliases 1102..1131);
every locale but the invariant one passes through to the genuine Windows 2000 routine.

- ✓ `CompareStringA`
- ✓ `CompareStringW`
- ✓ `EnumCalendarInfoA`
- ✓ `EnumCalendarInfoExA`
- ✓ `EnumCalendarInfoExW`
- ✓ `EnumCalendarInfoW`
- ✓ `EnumDateFormatsA`
- ✓ `EnumDateFormatsExA`
- ✓ `EnumDateFormatsExW`
- ✓ `EnumDateFormatsW`
- ✓ `EnumTimeFormatsA`
- ✓ `EnumTimeFormatsW`
- ✓ `GetCalendarInfoA`
- ✓ `GetCalendarInfoW`
- ✓ `GetCurrencyFormatA`
- ✓ `GetCurrencyFormatW`
- ✓ `GetDateFormatA`
- ✓ `GetDateFormatW`
- ✓ `GetLocaleInfoA`
- ✓ `GetLocaleInfoW`
- ✓ `GetNumberFormatA`
- ✓ `GetNumberFormatW`
- ✓ `GetStringTypeA`
- ✓ `GetStringTypeExA`
- ✓ `GetStringTypeExW` (Windows 2000's validates its locale, unlike GetStringTypeW, and refused 0x007F)
- ✓ `GetTimeFormatA`
- ✓ `GetTimeFormatW`
- ✓ `IsValidLocale`
- ✓ `LCMapStringA` (flags untouched, `LCMAP_LINGUISTIC_CASING` included: Windows 2000 implements it as XP does)
- ✓ `LCMapStringW` (likewise)

## `exurlmon` — URLMON.DLL  (4 exports)

Internet Explorer's feature control, which came with Windows XP SP2 (Internet Explorer 6 SP2)
and which no Internet Explorer for Windows 2000 has -- not even 6 SP1, the last one, which
ExWrapper's setup requires. Reverse engineered from XP SP3's urlmon.dll 6.0.2900.5512 and held
to it in an emulator (`test/host/exurlmon_hosttest.py`); the augmented urlmon forwards the names
here by name. Outlook's Social Connector imports `CoInternetSetFeatureEnabled` statically.

- ✓ `CoInternetSetFeatureEnabled` (per process, per thread, per zone; E_FAIL for features 19 and later, as XP SP3)
- ✓ `CoInternetIsFeatureEnabled` (the four FeatureControl registry keys in XP's order, Security_HKLM_only)
- ✓ `CoInternetIsFeatureEnabledForUrl` (the feature's URL action asked of the machine's own security manager)
- ✓ `CoInternetFeatureSettingsChanged` (the next call reloads the registry settings)

(`CreateURLMonikerEx`, which InfoPath imports, is Internet Explorer 6 SP1's own.)

## `exdbghelp` — DBGHELP.DLL minidumps  (2 exports)

Windows XP's minidump writer and reader, which Windows 2000's dbghelp.dll (5.0.2195) lacks:
Windows XP's error reporting (`faultrep.dll`) and Office 2010's crash reporter (`DW20.EXE`) look
both up in the system's dbghelp.dll and send their reports without a minidump when they are
missing. Reverse engineered from XP SP3's dbghelp.dll 5.1.2600.5512 together with the
live-system provider it uses on Windows 2000 (threads from a Toolhelp snapshot, modules from
psapi); the augmented dbghelp forwards both names here. Given the same process and arguments it
writes the same file, byte for byte, as Windows XP's dbghelp.dll on Windows 2000
(`test/minidumptest.c` compares the two on the target; `test/host/exdbghelp_hosttest.py` holds
every dump type, the callbacks and the failure paths to a model of XP's rules).

- ✓ `MiniDumpWriteDump` (every MINIDUMP_TYPE XP's writer knows, 0x7FF; exceptions from the caller or the target; user streams; the include, module, thread and memory callbacks)
- ✓ `MiniDumpReadDumpStream`

## `exspool` — WINSPOOL.DRV  (2 exports)

Windows XP's printer DEVMODE check, which Windows 2000's winspool.drv lacks: Office 2010's
MSO.DLL looks `IsValidDevmodeW` up in winspool.drv (Word, Excel, PowerPoint, Publisher) and checks
the printer DEVMODE stored in a document with it before printing. Reverse engineered from XP
SP3's winspool.drv 5.1.2600.5512 (its field table byte for byte); the augmented winspool.drv
forwards both names here. Held to XP's own functions by `test/host/exspool_hosttest.py` (result,
last error and the whole buffer, in one emulator) and on Windows XP and Windows 2000 by
`test/devmodetest.c`.

- ✓ `IsValidDevmodeW` (the fixed header, dmSize + dmDriverExtra inside the buffer, a DWORD-aligned public part before driver data, every field in dmFields inside dmSize -- else FALSE, ERROR_INVALID_DATA; a device or form name without a NUL gets one in its last character; unreadable or read-only names: FALSE, STATUS_ACCESS_VIOLATION, as XP's exception handler answers)
- ✓ `IsValidDevmodeA` (the same over DEVMODEA)

## `exversion` — KERNEL32.DLL version functions  (5 exports)

kernel32's version functions, answered by the module that asks. The augmented kernel32 forwards
the five names here and keeps Windows 2000's own at the ordinal-only aliases 1132..1136. A module
whose version resource gives the product the module entry `*` of
`HKLM\SOFTWARE\ExWrapper\AppCompat` names (`5.1.2600.3 product=14`, `ExCompatCfg /preset
office2010`: Office 2010's MSO.DLL, GROOVEEX.DLL and the rest) sees that version -- Windows XP SP3
-- in any program, while the program and its other modules keep Windows 2000's; a program ExCompat
or ExSpoof gave another version keeps it in every module; everything else is passed to Windows
2000's own function. The one exception in a program given another version is the Direct3D
runtime -- a module whose export directory names it `d3d9.dll` or `d3d8.dll` -- which picks its
kernel paths by the version it is told: it is answered the running system's own version (the
shared user data's major and minor, ntdll.dll's build, the kernel's CSDVersion DWORD;
`exversion_system.c`). Where the answer is not Windows 2000's it is Windows XP SP3's own code,
ported from its kernel32 and ntdll (`modules/exversion/exversion_verify.c`, which ExCompat
shares). Held to Windows XP's ntdll and, as the shipped DLL, to Windows XP's and Windows 2000's
kernel32 in one emulator by `test/host/exversion_hosttest.py`; on the target by
`test/versiontest.c`.

- ✓ `GetVersion` (XP's packing of major, minor, build and platform: 0x0A280105 for Windows XP SP3)
- ✓ `GetVersionExW` (OSVERSIONINFOW / OSVERSIONINFOEXW, else ERROR_INSUFFICIENT_BUFFER; the policy's -- or, for the Direct3D runtime in a program given another version, the running system's -- version and "Service Pack N", written over the caller's own bytes as XP's RtlGetVersion writes; an empty service-pack text where the system has none; no Terminal Server suite on a workstation; the machine's platform, suite and product type)
- ✓ `GetVersionExA` (OSVERSIONINFOA / OSVERSIONINFOEXA over GetVersionExW, the text through RtlUnicodeStringToAnsiString; TRUE when that conversion succeeds)
- ✓ `VerifyVersionInfoW` (RtlVerifyVersionInfo: the suite only when the type mask asks, VER_AND / VER_OR; major, minor, service-pack major and minor in order with the condition handed down; the minor version and service-pack minor compared as decimal text; build, platform and product type each on its own; marked and unmarked condition masks; STATUS_INVALID_PARAMETER -> ERROR_BAD_ARGUMENTS, STATUS_REVISION_MISMATCH -> ERROR_OLD_WIN_VERSION)
- ✓ `VerifyVersionInfoA` (the members -- not the text -- copied into an OSVERSIONINFOEXW for VerifyVersionInfoW)

## `exads` — ACTIVEDS.DLL  (2 exports)

Windows XP's conversions between a binary security descriptor and ADSI's security-descriptor
object, which Windows 2000's activeds.dll does not have; the augmented activeds.dll forwards both,
by name and at Windows XP's ordinals 29 and 30 (InfoPath imports #30 by ordinal). Windows XP's own
code, ported from activeds 5.1.2600.5512 on its Active Directory path (the one both exports take):
trustee names to SIDs with XP's order of lookups (this machine for unqualified, BUILTIN and NT
AUTHORITY names; a domain controller for other domains and for the BUILTIN groups only domain
controllers have; then the caller's server, the machine's own domain, a rediscovered controller,
and the name read as a SID), the built-in group names read from the machine's activeds.dll (so in
its language), the ACE builder (object ACEs with their GUIDs and XP's sizes), XP's canonical ACE
order, and the ACEs of an ACL named in one LsaLookupSids. The objects are ADSI's own classes. Held
to Windows XP SP3's own activeds on the target by `test/adssdtest.c` (31 conversions, the hashes in
`test/adssd_xp.h`).

- ✓ `BinarySDToSecurityDescriptor` (#29: a binary SD -- self-relative or absolute -- as a new SecurityDescriptor in a VT_DISPATCH VARIANT: owner and group named with LookupAccountSidW, "DOMAIN\name" or the name alone, else the SID's text; Revision, Control; the DACL and SACL as AccessControlLists of AccessControlEntries in the ACL's order, named together, an unnamed SID as its text; E_FAIL for no SD or an ACL with a compound ACE)
- ✓ `SecurityDescriptorToBinarySD` (#30: an IADsSecurityDescriptor in a VT_DISPATCH VARIANT as a self-relative SD from AllocADsMem: the object's revision and settable control bits, owner and group (none when empty, the defaulted flag when "defaulted"), the DACL -- an empty one for DaclDefaulted without a list -- and the SACL in canonical order; E_INVALIDARG for alarm and compound ACEs, ERROR_INVALID_ACL for unknown types, ERROR_INVALID_SID for a trustee that is neither a known name nor a SID, E_FAIL for anything but an object)

## `exhid` — HID.DLL  (3 exports)

Windows XP's three HID report functions, which Windows 2000's hid.dll does not
have; the augmented hid.dll forwards them by name. SDL (Steam's controller
support) looks up every HidD_ function it uses and gives HID up -- unloading
hid.dll -- when one is missing. Windows XP's code (hid.dll 5.1.2600.5512):
one synchronous request to the HID class driver on the caller's handle, 1 or
0 in EAX, the driver's error as the last error. Windows 2000's HID class
driver does not know the three requests and answers ERROR_INVALID_FUNCTION, as
Windows XP's answers for a device without such reports (exhid.c).

- ✓ `HidD_GetInputReport` (IOCTL_HID_GET_INPUT_REPORT, 0xB01A2: the report into the caller's buffer)
- ✓ `HidD_SetOutputReport` (IOCTL_HID_SET_OUTPUT_REPORT, 0xB0195: the caller's report to the device)
- ✓ `HidD_GetMsGenreDescriptor` (IOCTL_HID_GET_MS_GENRE_DESCRIPTOR, 0xB01E6: the descriptor into the caller's buffer)

## `exwbem` — WMI's locator class (CLSID_WbemLocator), a COM server in system32\wbem

No exported API functions: programs reach it through COM (`CoCreateInstance`
of CLSID_WbemLocator, or WbemScripting's SWbemLocator, which creates it).
ExWbem.dll is the class's registered server while ExWrapper is installed and
wraps Windows 2000's own locator (the wbemprox.dll registered before).

- ✓ `IWbemLocator::ConnectServer` with Windows XP SP3's CLocator::ConnectServer around Windows 2000's: WBEM_E_INVALID_PARAMETER for a missing namespace or result pointer; one retry 5 s after RPC_S_CALL_FAILED; **WBEM_FLAG_CONNECT_USE_MAX_WAIT** (0x80) -- refused by Windows 2000's locator -- accepted as on XP: the connection's outstanding call cancelled after 60 s (CoEnableCallCancellation, a timeout thread, CoGetCancelObject / ICancelMethodCalls::Cancel), the flag not passed on; WBEM_FLAG_CONNECT_REPOSITORY_ONLY / WBEM_FLAG_CONNECT_PROVIDERS answered by Windows 2000's locator (its WMI service has no such modes)
- ✓ `QueryInterface` (IUnknown, IWbemLocator), the class factory (CLASS_E_NOAGGREGATION, LockServer), `DllCanUnloadNow`, `DllRegisterServer` / `DllUnregisterServer` (the class's previous server kept in `ExWrapperPreviousServer` and put back)
