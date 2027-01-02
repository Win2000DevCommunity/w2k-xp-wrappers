# Implemented function inventory

ExWrapper gives Windows 2000 the functions Windows XP added, in Windows 2000's
own system DLLs: the installer applies the recipe (`build/sysdlls.recipe`) to the
machine's DLLs -- new exports forwarded to ExWrapper's modules (`Ex*.dll`) or
served by routines inside the DLL, Windows XP's names for functions Windows 2000
exports by ordinal only, and existing exports repointed to Windows XP's
behaviour -- and installs the DLLs Windows XP has and Windows 2000 lacks
(uxtheme.dll, bcrypt.dll, WMI's wmiutils.dll). All strings and locale data come
from the running system, so it works on **every localized Windows 2000**.

The counts below are taken from what the installer package ships, by
`tools/function_inventory.py` (run it with `--update` after a change; `--check`
says whether this file, README.md and ARCHITECTURE.md are up to date):

<!-- function-inventory:summary:begin (written by tools/function_inventory.py) -->
**1222 functions programs reach on Windows 2000 with ExWrapper**: 702 new exports of Windows 2000's own system DLLs (forwarders to the modules and routines inside the DLLs), 181 Windows XP names for functions Windows 2000 exports by ordinal only or under another name, 257 existing exports repointed to Windows XP's behaviour, and the 82 exports of the new DLLs (uxtheme.dll, bcrypt.dll, ncobjapi.dll) -- across 31 system DLLs. The 36 module DLLs export 1253 functions in all: 998 reached by programs, 84 ExWrapper's own interfaces between its parts, 10 entry points Windows calls (COM, LSA, Winsock, a co-installer), 87 superseded (the system DLL now serves the function itself: Windows XP's name on its own export, or a routine inside it) and 74 implemented but not exported by their system DLL.

| System DLL | New exports | XP names for Windows 2000's own functions | Repointed to Windows XP's behaviour |
|---|---|---|---|
| activeds.dll | 2 | 0 | 0 |
| advapi32.dll | 79 | 0 | 79 |
| comctl32.dll | 0 | 25 | 0 |
| crypt32.dll | 5 | 0 | 1 |
| dbghelp.dll | 3 | 0 | 0 |
| dnsapi.dll | 5 | 0 | 1 |
| gdi32.dll | 57 | 0 | 0 |
| hid.dll | 3 | 0 | 0 |
| imm32.dll | 1 | 0 | 0 |
| iphlpapi.dll | 35 | 0 | 0 |
| kernel32.dll | 168 | 0 | 41 |
| msafd.dll | 0 | 0 | 1 |
| msv1_0.dll | 0 | 0 | 2 |
| msvcrt.dll | 79 | 0 | 14 |
| netapi32.dll | 1 | 0 | 0 |
| ntdll.dll | 111 | 0 | 9 |
| ole32.dll | 3 | 0 | 2 |
| oleaut32.dll | 56 | 0 | 23 |
| psapi.dll | 5 | 0 | 0 |
| rpcrt4.dll | 10 | 0 | 2 |
| setupapi.dll | 13 | 34 | 11 |
| shell32.dll | 12 | 111 | 2 |
| shlwapi.dll | 16 | 11 | 0 |
| urlmon.dll | 5 | 0 | 0 |
| user32.dll | 15 | 0 | 59 |
| winspool.drv | 2 | 0 | 2 |
| winsrv.dll | 0 | 0 | 1 |
| winsta.dll | 4 | 0 | 0 |
| wintrust.dll | 2 | 0 | 3 |
| ws2_32.dll | 7 | 0 | 0 |
| wtsapi32.dll | 3 | 0 | 4 |

| Module DLL | Exports | Reached by programs | ExWrapper interfaces | Entry points Windows calls | Superseded | Not yet exported by the system DLL |
|---|---|---|---|---|---|---|
| Bcrypt.dll | 14 | 14 | 0 | 0 | 0 | 0 |
| ExAds.dll | 2 | 2 | 0 | 0 | 0 | 0 |
| ExAdvapi.dll | 213 | 166 | 43 | 0 | 4 | 0 |
| ExComctl.dll | 27 | 0 | 1 | 0 | 25 | 1 |
| ExCompat.dll | 0 | 0 | 0 | 0 | 0 | 0 |
| ExConsrv.dll | 1 | 0 | 0 | 0 | 0 | 1 |
| ExCore.dll | 19 | 0 | 19 | 0 | 0 | 0 |
| ExCrypt.dll | 6 | 6 | 0 | 0 | 0 | 0 |
| ExDbghelp.dll | 2 | 2 | 0 | 0 | 0 | 0 |
| ExDnsapi.dll | 6 | 6 | 0 | 0 | 0 | 0 |
| ExGdi.dll | 63 | 57 | 0 | 0 | 0 | 6 |
| ExHid.dll | 3 | 3 | 0 | 0 | 0 | 0 |
| ExKernel.dll | 128 | 120 | 2 | 0 | 4 | 2 |
| ExMsi.dll | 3 | 0 | 1 | 0 | 2 | 0 |
| ExMsvcrt.dll | 93 | 93 | 0 | 0 | 0 | 0 |
| ExNls.dll | 59 | 59 | 0 | 0 | 0 | 0 |
| ExNtdll.dll | 181 | 105 | 8 | 0 | 6 | 62 |
| ExOle.dll | 6 | 5 | 0 | 0 | 1 | 0 |
| ExOleaut.dll | 79 | 79 | 0 | 0 | 0 | 0 |
| ExRpcrt4.dll | 13 | 12 | 1 | 0 | 0 | 0 |
| ExSetup.dll | 25 | 24 | 0 | 1 | 0 | 0 |
| ExShell.dll | 48 | 14 | 0 | 0 | 34 | 0 |
| ExShlwap.dll | 27 | 16 | 0 | 0 | 11 | 0 |
| ExSpool.dll | 4 | 4 | 0 | 0 | 0 | 0 |
| ExTrust.dll | 5 | 5 | 0 | 0 | 0 | 0 |
| ExUrlmon.dll | 5 | 5 | 0 | 0 | 0 | 0 |
| ExUser.dll | 81 | 79 | 0 | 0 | 0 | 2 |
| ExVersion.dll | 5 | 5 | 0 | 0 | 0 | 0 |
| ExW2kSvc.dll | 10 | 2 | 4 | 4 | 0 | 0 |
| ExWbem.dll | 4 | 0 | 0 | 4 | 0 | 0 |
| ExWinlogon.dll | 5 | 0 | 5 | 0 | 0 | 0 |
| ExWsock.dll | 44 | 43 | 0 | 1 | 0 | 0 |
| ncobjapi.dll | 10 | 10 | 0 | 0 | 0 | 0 |
| uxtheme.dll | 53 | 53 | 0 | 0 | 0 | 0 |
| wmicookr.dll | 5 | 5 | 0 | 0 | 0 | 0 |
| wmiutils.dll | 4 | 4 | 0 | 0 | 0 | 0 |
<!-- function-inventory:summary:end -->

Below, module by module, every export the module implements (**✓**), and, in
‹ ›, how programs reach it: the system DLL that exports it -- new, or repointed
to Windows XP's behaviour --, or that it is one of ExWrapper's own interfaces,
an entry point Windows itself calls, superseded (the system DLL now serves the
function itself), or implemented but not yet exported by its system DLL (listed
so that none is mistaken for a function programs already have).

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
StopTrace / QueryTrace / UpdateTrace / FlushTrace shorthands (since 2026-12-28
all of Windows XP's event tracing and its WMI client functions,
DEFERRED_LOWLEVEL.md B5), user32's raw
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
file), SystemExtendedProcessInformation (class 57),
SystemExtendedHandleInformation (class 64) and the NUMA classes
SystemNumaProcessorMap (55) and SystemNumaAvailableMemory (60), which
Windows XP's kernel32 NUMA functions read; ntdll's own
`NtQueryInformationProcess` / `ZwQueryInformationProcess` are rerouted to a
routine that asks the same driver for Windows XP's ProcessImageFileName
(class 27: the whole "\Device\HarddiskVolume1\..." name of a process's image
file) and leaves every other class to Windows 2000's own service; and the
driver sets the processor feature SSE2
(`IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE)`) by Windows XP's
rule (DEFERRED_LOWLEVEL.md, A8, A9, A11, A12, A13, A14 and A18). None adds an
export. One routine is an export of its own: ntdll's `DbgUiRemoteBreakin`,
the thread Windows XP's DebugBreakProcess starts in another process, which may
have no ExWrapper module (A2).

## `exntdll` — NTDLL.DLL  (181 exports: 105 reached by programs; 8 ExWrapper interfaces; 6 superseded; 62 not yet exported by the system DLL)

Native API / RtlXxx, heap, sync, native calls; the sixteen IPv4 / IPv6 text
routines (`RtlIpv4StringToAddress*`, `RtlIpv6StringToAddress*`,
`RtlIpv4AddressToString*`, `RtlIpv6AddressToString*`) are Windows XP SP3's
code, held to XP's ntdll byte for byte in the CPU emulator
(exntdll_iptext.c), and the augmented ntdll forwards them by name;
`NtOpenProcessTokenEx` / `NtOpenThreadTokenEx` (and their Zw names, also
forwarded) are Windows XP's services as a user-mode caller meets them:
HandleAttributes may hold OBJ_KERNEL_HANDLE and nothing else
(STATUS_INVALID_PARAMETER first), then the old service opens the token
(exntdll_tokenex.c); **Windows Vista's slim reader/writer locks, condition
variables and one-time initialization** (`RtlInitializeSRWLock`,
`RtlAcquire/ReleaseSRWLockExclusive/Shared`, Windows 7's
`RtlTryAcquireSRWLockExclusive/Shared`, `RtlUpdateClonedSRWLock`,
`RtlInitializeConditionVariable`, `RtlWake(All)ConditionVariable`,
`RtlSleepConditionVariableCS/SRW`, `RtlRunOnceInitialize/BeginInitialize/
Complete/ExecuteOnce`) are Windows Vista SP2's own algorithms, read from its
ntdll with Microsoft's symbols -- the same words, wait blocks on the waiters'
stacks, spinning before parking (none on one processor) -- parked on the
process's keyed event (exntdll_vistasync.c over exntdll_keyedevent.c); held
to Vista's ntdll in the CPU emulator over 10,900 states (every word, wait
block and keyed-event call the same) and stressed from many threads on the
host (ThreadSanitizer, AddressSanitizer) and on Windows 2000 with one and two
processors (`test/vistasynctest.c`)

- ✓ `LdrLockLoaderLock` ‹ntdll.dll (new)›
- ✓ `LdrUnlockLoaderLock` ‹ntdll.dll (new)›
- ✓ `NtCreateKeyedEvent` ‹ntdll.dll (new)›
- ✓ `NtOpenKeyedEvent` ‹ntdll.dll (new)›
- ✓ `NtOpenProcessTokenEx` ‹superseded: a routine inside ntdll.dll serves it›
- ✓ `NtOpenThreadTokenEx` ‹superseded: a routine inside ntdll.dll serves it›
- ✓ `NtQuerySystemInformation` ‹superseded: a routine inside ntdll.dll serves it›
- ✓ `NtReleaseKeyedEvent` ‹ntdll.dll (new)›
- ✓ `NtResumeProcess` ‹ntdll.dll (new)›
- ✓ `NtSuspendProcess` ‹ntdll.dll (new)›
- ✓ `NtWaitForKeyedEvent` ‹ntdll.dll (new)›
- ✓ `RtlActivateActivationContext` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlAddRefActivationContext` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlAddRefMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlAddVectoredExceptionHandler` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlAddressInSectionTable` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlCaptureContext` ‹ntdll.dll (new)›
- ✓ `RtlCaptureStackBackTrace` ‹kernel32.dll (new), ntdll.dll (Windows XP's behaviour, repointed)›
- ✓ `RtlCloneMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlCommitMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlComputeCrc32` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlComputePrivatizedDllName_U` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlCopyMemoryStreamTo` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlCopyOutOfProcessMemoryStreamTo` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlCreateActivationContext` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlDeactivateActivationContext` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlDecodePointer` ‹ntdll.dll (new)›
- ✓ `RtlDecodeSystemPointer` ‹ntdll.dll (new)›
- ✓ `RtlDeleteElementGenericTableAvl` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlDllShutdownInProgress` ‹ntdll.dll (new)›
- ✓ `RtlDowncaseUnicodeChar` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlDuplicateUnicodeString` ‹ntdll.dll (new)›
- ✓ `RtlEncodePointer` ‹ntdll.dll (new)›
- ✓ `RtlEncodeSystemPointer` ‹ntdll.dll (new)›
- ✓ `RtlEnumerateGenericTableAvl` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlEnumerateGenericTableLikeADirectory` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlEnumerateGenericTableWithoutSplayingAvl` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlFindActivationContextSectionGuid` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlFindActivationContextSectionString` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlFindCharInUnicodeString` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlFirstEntrySList` ‹ntdll.dll (new)›
- ✓ `RtlGetActiveActivationContext` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlGetCurrentPeb` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlGetElementGenericTableAvl` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlGetFrame` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlGetLastNtStatus` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlGetLastWin32Error` ‹ntdll.dll (new)›
- ✓ `RtlGetLengthWithoutTrailingPathSeperators` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlGetNativeSystemInformation` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlGetNtVersionNumbers` ‹ntdll.dll (new)›
- ✓ `RtlHashUnicodeString` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlInitMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlInitUnicodeStringEx` ‹ntdll.dll (new)›
- ✓ `RtlInitializeGenericTableAvl` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlInitializeSListHead` ‹ntdll.dll (new)›
- ✓ `RtlInsertElementGenericTableAvl` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlInterlockedFlushSList` ‹ntdll.dll (new)›
- ✓ `RtlInterlockedPopEntrySList` ‹ntdll.dll (new)›
- ✓ `RtlInterlockedPushEntrySList` ‹ntdll.dll (new)›
- ✓ `RtlInterlockedPushListSList` ‹ntdll.dll (new)›
- ✓ `RtlIpv4AddressToStringA` ‹ntdll.dll (new)›
- ✓ `RtlIpv4AddressToStringExA` ‹ntdll.dll (new)›
- ✓ `RtlIpv4AddressToStringExW` ‹ntdll.dll (new)›
- ✓ `RtlIpv4AddressToStringW` ‹ntdll.dll (new)›
- ✓ `RtlIpv4StringToAddressA` ‹ntdll.dll (new)›
- ✓ `RtlIpv4StringToAddressExA` ‹ntdll.dll (new)›
- ✓ `RtlIpv4StringToAddressExW` ‹ntdll.dll (new)›
- ✓ `RtlIpv4StringToAddressW` ‹ntdll.dll (new)›
- ✓ `RtlIpv6AddressToStringA` ‹ntdll.dll (new)›
- ✓ `RtlIpv6AddressToStringExA` ‹ntdll.dll (new)›
- ✓ `RtlIpv6AddressToStringExW` ‹ntdll.dll (new)›
- ✓ `RtlIpv6AddressToStringW` ‹ntdll.dll (new)›
- ✓ `RtlIpv6StringToAddressA` ‹ntdll.dll (new)›
- ✓ `RtlIpv6StringToAddressExA` ‹ntdll.dll (new)›
- ✓ `RtlIpv6StringToAddressExW` ‹ntdll.dll (new)›
- ✓ `RtlIpv6StringToAddressW` ‹ntdll.dll (new)›
- ✓ `RtlIsActivationContextActive` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlIsGenericTableEmptyAvl` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlLockMemoryStreamRegion` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlLookupElementGenericTableAvl` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlMapSecurityErrorToNtStatus` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlMultiAppendUnicodeStringBuffer` ‹ntdll.dll (new)›
- ✓ `RtlNtStatusToDosErrorNoTeb` ‹ntdll.dll (new)›
- ✓ `RtlNumberGenericTableElementsAvl` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlPopFrame` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlPushFrame` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlQueryDepthSList` ‹ntdll.dll (new)›
- ✓ `RtlQueryInformationActivationContext` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlQueryInterfaceMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlRandomEx` ‹ntdll.dll (new)›
- ✓ `RtlReadMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlReleaseActivationContext` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlReleaseMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlRemoveVectoredExceptionHandler` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlRestoreLastWin32Error` ‹ntdll.dll (new)›
- ✓ `RtlRevertMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlSeekMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlSetLastWin32Error` ‹ntdll.dll (new)›
- ✓ `RtlSetLastWin32ErrorAndNtStatusFromNtStatus` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlSetMemoryStreamSize` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlStatMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlUnlockMemoryStreamRegion` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlValidateUnicodeString` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlWriteMemoryStream` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlZombifyActivationContext` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `RtlpEnsureBufferSize` ‹ntdll.dll (new)›
- ✓ `SymFromAddr` ‹dbghelp.dll (new)›
- ✓ `ZwCreateKeyedEvent` ‹ntdll.dll (new)›
- ✓ `ZwOpenKeyedEvent` ‹ntdll.dll (new)›
- ✓ `ZwOpenProcessTokenEx` ‹superseded: a routine inside ntdll.dll serves it›
- ✓ `ZwOpenThreadTokenEx` ‹superseded: a routine inside ntdll.dll serves it›
- ✓ `ZwQuerySystemInformation` ‹superseded: a routine inside ntdll.dll serves it›
- ✓ `ZwReleaseKeyedEvent` ‹ntdll.dll (new)›
- ✓ `ZwResumeProcess` ‹ntdll.dll (new)›
- ✓ `ZwSuspendProcess` ‹ntdll.dll (new)›
- ✓ `ZwWaitForKeyedEvent` ‹ntdll.dll (new)›
- ✓ `_CIcos` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `_CIlog` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `_CIsin` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `_CIsqrt` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `_lfind` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `_ui64tow` ‹implemented here, not yet exported by ntdll.dll›
- ✓ `_vsnwprintf` ‹ntdll.dll (new)›
- ✓ `bsearch` ‹ntdll.dll (new)›
- ✓ `ExNtdllGetProcessDefaultActivationContext` ‹ExWrapper interface›
- ✓ `ExNtdllGetSystemDefaultActivationContext` ‹ExWrapper interface›
- ✓ `ExNtdllNoteLoaderShutdown` ‹ExWrapper interface›
- ✓ `ExNtdllSetProcessDefaultActivationContext` ‹ExWrapper interface›
- ✓ `ExNtdllSetSystemDefaultActivationContext` ‹ExWrapper interface›
- ✓ `RtlWalkFrameChain` ‹ntdll.dll (Windows XP's behaviour, repointed)›
- ✓ `ExNtdllReleaseProcessKeyedEvent` ‹ExWrapper interface›
- ✓ `ExNtdllWaitForProcessKeyedEvent` ‹ExWrapper interface›
- ✓ `RtlAcquireSRWLockExclusive` ‹ntdll.dll (new)›
- ✓ `RtlAcquireSRWLockShared` ‹ntdll.dll (new)›
- ✓ `RtlInitializeConditionVariable` ‹ntdll.dll (new)›
- ✓ `RtlInitializeSRWLock` ‹ntdll.dll (new)›
- ✓ `RtlReleaseSRWLockExclusive` ‹ntdll.dll (new)›
- ✓ `RtlReleaseSRWLockShared` ‹ntdll.dll (new)›
- ✓ `RtlRunOnceBeginInitialize` ‹ntdll.dll (new)›
- ✓ `RtlRunOnceComplete` ‹ntdll.dll (new)›
- ✓ `RtlRunOnceExecuteOnce` ‹ntdll.dll (new)›
- ✓ `RtlRunOnceInitialize` ‹ntdll.dll (new)›
- ✓ `RtlSleepConditionVariableCS` ‹ntdll.dll (new)›
- ✓ `RtlSleepConditionVariableSRW` ‹ntdll.dll (new)›
- ✓ `RtlTryAcquireSRWLockExclusive` ‹ntdll.dll (new)›
- ✓ `RtlTryAcquireSRWLockShared` ‹ntdll.dll (new)›
- ✓ `RtlUpdateClonedSRWLock` ‹ntdll.dll (new)›
- ✓ `RtlWakeAllConditionVariable` ‹ntdll.dll (new)›
- ✓ `RtlWakeConditionVariable` ‹ntdll.dll (new)›
- ✓ `DbgUiIssueRemoteBreakin` ‹ntdll.dll (new)›
- ✓ `NtQuerySystemEnvironmentValueEx` ‹ntdll.dll (new)›
- ✓ `NtSetSystemEnvironmentValueEx` ‹ntdll.dll (new)›
- ✓ `ZwQuerySystemEnvironmentValueEx` ‹ntdll.dll (new)›
- ✓ `ZwSetSystemEnvironmentValueEx` ‹ntdll.dll (new)›
- ✓ `DbgPrintEx` ‹ntdll.dll (new)›
- ✓ `DbgQueryDebugFilterState` ‹ntdll.dll (new)›
- ✓ `DbgSetDebugFilterState` ‹ntdll.dll (new)›
- ✓ `NtQueryDebugFilterState` ‹ntdll.dll (new)›
- ✓ `NtSetDebugFilterState` ‹ntdll.dll (new)›
- ✓ `vDbgPrintEx` ‹ntdll.dll (new)›
- ✓ `vDbgPrintExWithPrefix` ‹ntdll.dll (new)›
- ✓ `ZwQueryDebugFilterState` ‹ntdll.dll (new)›
- ✓ `ZwSetDebugFilterState` ‹ntdll.dll (new)›
- ✓ `RtlUnhandledExceptionFilter` (Windows XP's: RtlUnhandledExceptionFilter2 with an empty description -- the exception filter XP's system components put on their own __except blocks; Windows XP's Text Services Framework, msctf.dll, imports it) ‹ntdll.dll (new)›
- ✓ `RtlUnhandledExceptionFilter2` (Windows XP's: with a debugger present -- the process's or the kernel's -- the exception described word for word as XP describes it and the debugger entered; EXCEPTION_CONTINUE_EXECUTION for STATUS_POSSIBLE_DEADLOCK, EXCEPTION_CONTINUE_SEARCH otherwise, a /GS failure handed to kernel32's UnhandledExceptionFilter first) ‹ntdll.dll (new)›
- ✓ `NtCompareTokens` (Windows XP's kernel service's rules over Windows 2000's NtQueryInformationToken: the same handle equal at once; both tokens' users, restricting SIDs, groups -- enabled and deny-only attributes -- and privileges -- the enabled attribute -- compared as XP's SepCompareSidAndAttributeArrays / SepComparePrivilegeAndAttributeArrays compare them; XP's statuses for a bad handle, a handle of another type and an Equal pointer that cannot be written; advapi32's Safer token computation uses it) ‹ntdll.dll (new)›
- ✓ `ZwCompareTokens` (the same code as NtCompareTokens, as in Windows XP's ntdll) ‹ntdll.dll (new)›
- ✓ `ExNtdllSxsNoteModuleLoaded` (ExKernel's LoadLibrary layer reports each module a LoadLibrary call returned; for one that call mapped and that carries no resource-2 manifest, the activation context active at that moment becomes the module's own, as Windows XP's loader stores it in the module's loader entry -- read by QueryActCtxW's IS_HMODULE / IS_ADDRESS forms, exntdll_sxsmodule.c) ‹ExWrapper interface›
- ✓ `LdrSetDllManifestProber` (Windows XP's: kernel32 -- here ExKernel, as it resolves the activation-context engine -- gives the loader the routine that builds a DLL's own context from its RT_MANIFEST resource 2, XP's BasepProbeForDllManifest; ExNtdll calls it the first time a module's own context is asked for: Office 2010's isolation-aware mso.dll asks QueryActCtxW(IS_ADDRESS) for its own and then loads Common Controls 6.0 under it) ‹implemented here, not yet exported by ntdll.dll›
- ✓ `NtTraceEvent` ‹ntdll.dll (new)›
- ✓ `ZwTraceEvent` ‹ntdll.dll (new)›
- ✓ `LdrEnumerateLoadedModules` ‹ntdll.dll (new)›
- ✓ `RtlNtPathNameToDosPathName` ‹ntdll.dll (new)›
- ✓ `LdrAddRefDll` ‹ntdll.dll (new)›
- ✓ `NtUnloadKeyEx` ‹ntdll.dll (new)›
- ✓ `RtlCreateBootStatusDataFile` ‹ntdll.dll (new)›
- ✓ `RtlGetSetBootStatusData` ‹ntdll.dll (new)›
- ✓ `RtlIsThreadWithinLoaderCallout` ‹ntdll.dll (new)›
- ✓ `RtlLockBootStatusData` ‹ntdll.dll (new)›
- ✓ `RtlUnlockBootStatusData` ‹ntdll.dll (new)›
- ✓ `ZwUnloadKeyEx` ‹ntdll.dll (new)›

## `exkernel` — KERNEL32.DLL, PSAPI.DLL  (128 exports: 120 reached by programs; 2 ExWrapper interfaces; 4 superseded; 2 not yet exported by the system DLL)

Core Win32: version spoof, geo (Windows XP's GetGeoInfo, GetUserGeoID, SetUserGeoID and
EnumSystemGeoID over Windows XP's geo.nls table, exkernel_geo.c), Wow64, etc. -- kernel32's
EncodePointer / DecodePointer forward on to ntdll as on Windows XP (one cookie with
RtlEncodePointer), and Windows XP's kernel32 LZ names forward to the machine's lz32.dll;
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
include/exjobclose.h; `test/jobclosetest.c`); `SleepConditionVariableCS` /
`SleepConditionVariableSRW` and `InitOnceBeginInitialize` / `InitOnceComplete`
/ `InitOnceExecuteOnce` are Windows Vista SP2's kernel32 code -- a timeout in
milliseconds, a BOOL and the last error (ERROR_TIMEOUT after a timeout, 0 after
a wake) around ExNtdll's Rtl* routines, which ExKernel imports from
ExNtdll.dll as Vista's kernel32 imports them from ntdll (exkernel_vistasync.c);
kernel32's other Vista names (`InitializeSRWLock`, `Acquire/ReleaseSRWLock*`,
`TryAcquireSRWLock*`, `InitializeConditionVariable`,
`Wake(All)ConditionVariable`, `InitOnceInitialize`) forward to ntdll's, as
Vista's kernel32 does; `CreateEventExW/A`, `CreateMutexExW/A`,
`CreateSemaphoreExW/A` and `CreateWaitableTimerExW/A` are Windows Vista SP2's
kernel32 code: Vista's flag checks first (CREATE_EVENT_MANUAL_RESET,
CREATE_EVENT_INITIAL_SET, CREATE_MUTEX_INITIAL_OWNER,
CREATE_WAITABLE_TIMER_MANUAL_RESET; anything else is ERROR_INVALID_PARAMETER),
the caller's access mask passed to NtCreateEvent / NtCreateMutant /
NtCreateSemaphore / NtCreateTimer unchanged, a name placed in the session's
named-object directory exactly as Windows 2000's own CreateEventW places it
(the BaseNamedObjects directory opened under the PEB lock, "Restricted"
for restricted tokens, Terminal Services' per-session name through
tsappcmp's TermsrvFormatObjectName when kernel32 loaded it) and
ERROR_ALREADY_EXISTS for an existing object; the ANSI forms convert through
the thread's static Unicode buffer as Vista's do (exkernel_createex.c)

- ✓ `ActivateActCtx` ‹kernel32.dll (new)›
- ✓ `AddRefActCtx` ‹kernel32.dll (new)›
- ✓ `AddVectoredExceptionHandler` ‹kernel32.dll (new)›
- ✓ `AttachConsole` ‹kernel32.dll (new)›
- ✓ `CheckNameLegalDOS8Dot3A` ‹kernel32.dll (new)›
- ✓ `CheckNameLegalDOS8Dot3W` ‹kernel32.dll (new)›
- ✓ `CheckRemoteDebuggerPresent` ‹kernel32.dll (new)›
- ✓ `ConvertFiberToThread` ‹kernel32.dll (new)›
- ✓ `CreateActCtxA` ‹kernel32.dll (new)›
- ✓ `CreateActCtxW` ‹kernel32.dll (new)›
- ✓ `DeactivateActCtx` ‹kernel32.dll (new)›
- ✓ `DebugBreakProcess` ‹kernel32.dll (new)›
- ✓ `DecodePointer` ‹kernel32.dll (new)›
- ✓ `EncodePointer` ‹kernel32.dll (new)›
- ✓ `FindActCtxSectionGuid` ‹kernel32.dll (new)›
- ✓ `FindActCtxSectionStringA` ‹deliberately not exported by kernel32: the Visual C++ 2005/2008 runtimes would refuse to load from system32 (tools/augment_sysrepl_office.py)›
- ✓ `FindActCtxSectionStringW` ‹deliberately not exported by kernel32: the Visual C++ 2005/2008 runtimes would refuse to load from system32 (tools/augment_sysrepl_office.py)›
- ✓ `GetCPFileNameFromRegistry` ‹kernel32.dll (new)›
- ✓ `GetCurrentActCtx` ‹kernel32.dll (new)›
- ✓ `GetDllDirectoryA` ‹kernel32.dll (new)›
- ✓ `GetDllDirectoryW` ‹kernel32.dll (new)›
- ✓ `GetFirmwareEnvironmentVariableA` ‹kernel32.dll (new)›
- ✓ `GetFirmwareEnvironmentVariableW` ‹kernel32.dll (new)›
- ✓ `GetGeoInfoA` ‹kernel32.dll (new)›
- ✓ `GetGeoInfoW` ‹kernel32.dll (new)›
- ✓ `GetLogicalProcessorInformation` ‹kernel32.dll (new)›
- ✓ `GetModuleHandleExA` ‹kernel32.dll (new)›
- ✓ `GetModuleHandleExW` ‹kernel32.dll (new)›
- ✓ `GetNativeSystemInfo` ‹kernel32.dll (new)›
- ✓ `GetNumaAvailableMemory` ‹kernel32.dll (new)›
- ✓ `GetNumaAvailableMemoryNode` ‹kernel32.dll (new)›
- ✓ `GetNumaHighestNodeNumber` ‹kernel32.dll (new)›
- ✓ `GetNumaNodeProcessorMask` ‹kernel32.dll (new)›
- ✓ `GetNumaProcessorMap` ‹kernel32.dll (new)›
- ✓ `GetNumaProcessorNode` ‹kernel32.dll (new)›
- ✓ `GetPerformanceInfo` (psapi.dll's: STATUS_INFO_LENGTH_MISMATCH -> ERROR_BAD_LENGTH below 56 bytes; the page size and physical pages, the available, committed, commit-limit and peak-commit pages, the paged and nonpaged pool, the system cache with its transition pages, and the processes, threads and handles counted with Windows XP's walk of the process list) ‹psapi.dll (new)›
- ✓ `GetProcessDEPPolicy` ‹kernel32.dll (new)›
- ✓ `GetProcessHandleCount` ‹kernel32.dll (new)›
- ✓ `GetProcessId` ‹kernel32.dll (new)›
- ✓ `GetProcessImageFileNameA` ‹psapi.dll (new)›
- ✓ `GetProcessImageFileNameW` ‹psapi.dll (new)›
- ✓ `GetSystemDEPPolicy` ‹kernel32.dll (new)›
- ✓ `GetSystemRegistryQuota` ‹kernel32.dll (new)›
- ✓ `GetSystemTimes` ‹kernel32.dll (new)›
- ✓ `GetSystemWindowsDirectoryA` ‹superseded: Windows 2000's own kernel32.dll exports it›
- ✓ `GetSystemWindowsDirectoryW` ‹superseded: Windows 2000's own kernel32.dll exports it›
- ✓ `GetSystemWow64DirectoryA` ‹kernel32.dll (new)›
- ✓ `GetSystemWow64DirectoryW` ‹kernel32.dll (new)›
- ✓ `GetThreadIOPendingFlag` ‹kernel32.dll (new)›
- ✓ `GetUserGeoID` ‹kernel32.dll (new)›
- ✓ `GetVersion` ‹kernel32.dll (new)›
- ✓ `GetVersionExA` ‹kernel32.dll (new)›
- ✓ `GetVersionExW` ‹kernel32.dll (new)›
- ✓ `HeapQueryInformation` ‹superseded: Windows 2000's own kernel32.dll exports it›
- ✓ `HeapSetInformation` ‹superseded: Windows 2000's own kernel32.dll exports it›
- ✓ `InitializeSListHead` ‹kernel32.dll (new)›
- ✓ `InterlockedFlushSList` ‹kernel32.dll (new)›
- ✓ `InterlockedPopEntrySList` ‹kernel32.dll (new)›
- ✓ `InterlockedPushEntrySList` ‹kernel32.dll (new)›
- ✓ `IsWow64Process` ‹kernel32.dll (new)›
- ✓ `NumaVirtualQueryNode` ‹kernel32.dll (new)›
- ✓ `QueryActCtxW` ‹kernel32.dll (new)›
- ✓ `QueryDepthSList` ‹kernel32.dll (new)›
- ✓ `QueryInformationJobObject` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `ReleaseActCtx` ‹kernel32.dll (new)›
- ✓ `RemoveVectoredExceptionHandler` ‹kernel32.dll (new)›
- ✓ `SetDllDirectoryA` ‹kernel32.dll (new)›
- ✓ `SetDllDirectoryW` ‹kernel32.dll (new)›
- ✓ `SetFirmwareEnvironmentVariableA` ‹kernel32.dll (new)›
- ✓ `SetFirmwareEnvironmentVariableW` ‹kernel32.dll (new)›
- ✓ `SetInformationJobObject` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `SetProcessDEPPolicy` ‹kernel32.dll (new)›
- ✓ `SetUserGeoID` ‹kernel32.dll (new)›
- ✓ `TzSpecificLocalTimeToSystemTime` ‹kernel32.dll (new)›
- ✓ `VerifyVersionInfoW` ‹kernel32.dll (new)›
- ✓ `WTSGetActiveConsoleSessionId` ‹kernel32.dll (new)›
- ✓ `ZombifyActCtx` ‹kernel32.dll (new)›
- ✓ `CopyFileExA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `CopyFileExW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `CreateMemoryResourceNotification` ‹kernel32.dll (new)›
- ✓ `ExKernelSxsInitializeProcess` ‹ExWrapper interface›
- ✓ `GetVolumePathNamesForVolumeNameA` ‹kernel32.dll (new)›
- ✓ `GetVolumePathNamesForVolumeNameW` ‹kernel32.dll (new)›
- ✓ `IsProcessInJob` ‹kernel32.dll (new)›
- ✓ `QueryMemoryResourceNotification` ‹kernel32.dll (new)›
- ✓ `SetThreadUILanguage` ‹kernel32.dll (new)›
- ✓ `ConvertThreadToFiber` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `DeleteFiber` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `InitOnceBeginInitialize` ‹kernel32.dll (new)›
- ✓ `InitOnceComplete` ‹kernel32.dll (new)›
- ✓ `InitOnceExecuteOnce` ‹kernel32.dll (new)›
- ✓ `SleepConditionVariableCS` ‹kernel32.dll (new)›
- ✓ `SleepConditionVariableSRW` ‹kernel32.dll (new)›
- ✓ `CreateEventExA` ‹kernel32.dll (new)›
- ✓ `CreateEventExW` ‹kernel32.dll (new)›
- ✓ `CreateMutexExA` ‹kernel32.dll (new)›
- ✓ `CreateMutexExW` ‹kernel32.dll (new)›
- ✓ `CreateSemaphoreExA` ‹kernel32.dll (new)›
- ✓ `CreateSemaphoreExW` ‹kernel32.dll (new)›
- ✓ `CreateWaitableTimerExA` ‹kernel32.dll (new)›
- ✓ `CreateWaitableTimerExW` ‹kernel32.dll (new)›

Windows Vista's application recovery and restart registration
(`modules/exkernel/exkernel_apprecovery.c`; DEFERRED_LOWLEVEL.md B21): Vista SP2's
kernel32 code, read with Microsoft's symbols -- the 0x10C8-byte block behind PEB
offset 0x230 (free on Windows 2000, whose kernel commits the PEB as a whole page),
changed under Windows 2000's own PEB lock, the callback encoded with the machine's
cookie (ExNtos.sys, A17) so another process decodes it, Vista's results and limits.
A crash is handled by ExWerFault.exe, which the installer makes the AeDebug debugger:
the callback run in the program, the crash handed to the debugger that was set before
(Dr. Watson) or Windows 2000's own "Application Error" message, the program restarted.

- ✓ `RegisterApplicationRecoveryCallback` (ping 0 = 5 s, more than 5 minutes E_INVALIDARG; ERROR_INVALID_STATE during a recovery) ‹kernel32.dll (new)›
- ✓ `UnregisterApplicationRecoveryCallback` (an encoded NULL, as Vista stores it) ‹kernel32.dll (new)›
- ✓ `GetApplicationRecoveryCallback` (this or another process; S_FALSE and NULL without a callback) ‹kernel32.dll (new)›
- ✓ `ApplicationRecoveryInProgress` (sets "alive", reports the user's cancel; E_FAIL outside a recovery) ‹kernel32.dll (new)›
- ✓ `ApplicationRecoveryFinished` ‹kernel32.dll (new)›
- ✓ `RegisterApplicationRestart` (up to 2047 characters, Vista SP2's limit; NULL is an empty command line) ‹kernel32.dll (new)›
- ✓ `UnregisterApplicationRestart` ‹kernel32.dll (new)›
- ✓ `GetApplicationRestartSettings` (this or another process; Vista's size and buffer rules) ‹kernel32.dll (new)›
- ✓ `WerpInitiateRemoteRecovery` (the thread the crash handler starts in a crashed program to run its callback, as Vista's kernel32 exports it) ‹kernel32.dll (new)›
- ✓ `ExKernelWerpGetRecoveryRoutine` (Vista's WerpGetRecoveryRoutine: a crashed program's registration with its events, for ExWerFault) ‹ExWrapper interface (imported by ExWerFault.exe)›
- ✓ `EnumSystemGeoID` ‹kernel32.dll (new)›
- ✓ `EnumPageFilesA` ‹psapi.dll (new)›
- ✓ `EnumPageFilesW` ‹psapi.dll (new)›
- ✓ `BaseCheckAppcompatCache` ‹kernel32.dll (new)›
- ✓ `BaseCleanupAppcompatCache` ‹kernel32.dll (new)›
- ✓ `BaseCleanupAppcompatCacheSupport` ‹kernel32.dll (new)›
- ✓ `BaseDumpAppcompatCache` ‹kernel32.dll (new)›
- ✓ `BaseFlushAppcompatCache` ‹kernel32.dll (new)›
- ✓ `BaseInitAppcompatCache` ‹kernel32.dll (new)›
- ✓ `BaseInitAppcompatCacheSupport` ‹kernel32.dll (new)›
- ✓ `BaseUpdateAppcompatCache` ‹kernel32.dll (new)›
- ✓ `NeedCurrentDirectoryForExePathA` ‹kernel32.dll (new)›
- ✓ `NeedCurrentDirectoryForExePathW` ‹kernel32.dll (new)›
- ✓ `SetEnvironmentStringsA` ‹kernel32.dll (new)›
- ✓ `SetEnvironmentStringsW` ‹kernel32.dll (new)›
- ✓ `SetFileShortNameA` ‹kernel32.dll (new)›
- ✓ `SetFileShortNameW` ‹kernel32.dll (new)›

## `exadvapi` — ADVAPI32.DLL  (213 exports: 166 reached by programs; 43 ExWrapper interfaces; 4 superseded)

Security, services (SCM), registry, token, LSA, crypto

- ✓ `A_SHAFinal` ‹advapi32.dll (new)›
- ✓ `A_SHAInit` ‹advapi32.dll (new)›
- ✓ `A_SHAUpdate` ‹advapi32.dll (new)›
- ✓ `CloseCodeAuthzLevel` ‹advapi32.dll (new)›
- ✓ `CreateCodeAuthzLevel` ‹advapi32.dll (new)›
- ✓ `CreateWellKnownSid` ‹superseded: Windows 2000's own advapi32.dll exports it›
- ✓ `CredDeleteA` ‹advapi32.dll (new)›
- ✓ `CredDeleteW` ‹advapi32.dll (new)›
- ✓ `CredEnumerateA` ‹advapi32.dll (new)›
- ✓ `CredEnumerateW` ‹advapi32.dll (new)›
- ✓ `CredFree` ‹advapi32.dll (new)›
- ✓ `CredIsMarshaledCredentialA` ‹advapi32.dll (new)›
- ✓ `CredIsMarshaledCredentialW` ‹advapi32.dll (new)›
- ✓ `CredMarshalCredentialA` ‹advapi32.dll (new)›
- ✓ `CredMarshalCredentialW` ‹advapi32.dll (new)›
- ✓ `CredReadA` ‹advapi32.dll (new)›
- ✓ `CredReadW` ‹advapi32.dll (new)›
- ✓ `CredRenameA` ‹advapi32.dll (new)›
- ✓ `CredRenameW` ‹advapi32.dll (new)›
- ✓ `CredUnmarshalCredentialA` ‹advapi32.dll (new)›
- ✓ `CredUnmarshalCredentialW` ‹advapi32.dll (new)›
- ✓ `CredWriteA` ‹advapi32.dll (new)›
- ✓ `CredWriteW` ‹advapi32.dll (new)›
- ✓ `CredpConvertCredential` ‹advapi32.dll (new)›
- ✓ `CredpConvertTargetInfo` ‹advapi32.dll (new)›
- ✓ `CredpDecodeCredential` ‹advapi32.dll (new)›
- ✓ `CredpEncodeCredential` ‹advapi32.dll (new)›
- ✓ `ExCreateServiceAccountToken` ‹ExWrapper interface›
- ✓ `ExInstallServiceAccountHostW` ‹ExWrapper interface›
- ✓ `ExIsServiceAccountNameW` ‹ExWrapper interface›
- ✓ `ExMountServiceAccountHives` ‹ExWrapper interface›
- ✓ `ExQueryServiceAccountTokenLayout` ‹ExWrapper interface›
- ✓ `ExRegisterServiceAccounts` ‹ExWrapper interface›
- ✓ `ExRewriteAccountServicesToDotForm` ‹ExWrapper interface›
- ✓ `ExServiceAccountHostEnumEntryW` ‹ExWrapper interface›
- ✓ `ExServiceAccountHostLaunchAll` ‹ExWrapper interface›
- ✓ `ExServiceAccountHostServiceName` ‹ExWrapper interface›
- ✓ `ExUninstallServiceAccountHost` ‹ExWrapper interface›
- ✓ `ExWatchServiceAccountNames` ‹ExWrapper interface›
- ✓ `FlushTraceA` ‹advapi32.dll (new)›
- ✓ `FlushTraceW` ‹advapi32.dll (new)›
- ✓ `GetInformationCodeAuthzLevelW` ‹advapi32.dll (new)›
- ✓ `GetTokenInformation` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `IsTokenUntrusted` ‹advapi32.dll (new)›
- ✓ `IsWellKnownSid` ‹superseded: Windows 2000's own advapi32.dll exports it›
- ✓ `LogonUserA` ‹superseded: Windows 2000's own advapi32.dll exports it›
- ✓ `LogonUserExA` ‹advapi32.dll (new)›
- ✓ `LogonUserExW` ‹advapi32.dll (new)›
- ✓ `LogonUserW` ‹superseded: Windows 2000's own advapi32.dll exports it›
- ✓ `LookupAccountNameA` (as LookupAccountNameW, the name converted with the system's ANSI code page and the authority's name returned in it) ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `LookupAccountNameW` (Windows XP's LSA's names of the service accounts -- "LocalService" / "NetworkService" (its hard-coded list) and "LOCAL SERVICE" / "NETWORK SERVICE", alone or after the authority, case-insensitive -- to S-1-5-19 / S-1-5-20, the system's own spelling of "NT AUTHORITY", SidTypeWellKnownGroup and XP's buffer sizes; every other name to Windows 2000's own. The RPC runtime's mutual-authentication lookup reaches it: WPF 4's font cache) ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `LookupAccountSidA` (as LookupAccountSidW, the authority's name in the system's ANSI code page) ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `LookupAccountSidW` (S-1-5-19 / S-1-5-20 to "LOCAL SERVICE" / "NETWORK SERVICE" in the system's own "NT AUTHORITY", SidTypeWellKnownGroup, with XP's buffer sizes; every other SID to Windows 2000's own) ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `LsaLookupNames` (Windows 2000's own answer with the service accounts filled in: a batch mixing them with other accounts gets every account resolved, the status counting them all, "NT AUTHORITY" added to the referenced domains when the answer lacks it -- Windows 2000's Service Control Manager resolves a service's account here) ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `MD4Final` ‹advapi32.dll (new)›
- ✓ `MD4Init` ‹advapi32.dll (new)›
- ✓ `MD4Update` ‹advapi32.dll (new)›
- ✓ `MD5Final` ‹advapi32.dll (new)›
- ✓ `MD5Init` ‹advapi32.dll (new)›
- ✓ `MD5Update` ‹advapi32.dll (new)›
- ✓ `QueryTraceA` ‹advapi32.dll (new)›
- ✓ `QueryTraceW` ‹advapi32.dll (new)›
- ✓ `RegSaveKeyExA` ‹advapi32.dll (new)›
- ✓ `RegSaveKeyExW` ‹advapi32.dll (new)›
- ✓ `SaferCloseLevel` ‹advapi32.dll (new)›
- ✓ `SaferCreateLevel` ‹advapi32.dll (new)›
- ✓ `SaferGetLevelInformation` ‹advapi32.dll (new)›
- ✓ `StopTraceA` ‹advapi32.dll (new)›
- ✓ `StopTraceW` ‹advapi32.dll (new)›
- ✓ `SystemFunction036` ‹advapi32.dll (new)›
- ✓ `TraceMessage` ‹advapi32.dll (new)›
- ✓ `UpdateTraceA` ‹advapi32.dll (new)›
- ✓ `UpdateTraceW` ‹advapi32.dll (new)›
- ✓ `CryptAcquireContextA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptAcquireContextW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptContextAddRef` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptCreateHash` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptDecrypt` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptDeriveKey` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptDestroyHash` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptDestroyKey` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptDuplicateHash` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptDuplicateKey` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptEncrypt` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptExportKey` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptGenKey` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptGenRandom` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptGetHashParam` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptGetKeyParam` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptGetProvParam` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptGetUserKey` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptHashData` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptHashSessionKey` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptImportKey` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptReleaseContext` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptSetHashParam` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptSetKeyParam` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptSetProvParam` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptSignHashA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptSignHashW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptVerifySignatureA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptVerifySignatureW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ExAdvapiCryptAcquireContextA` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptAcquireContextW` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptContextAddRef` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptCreateHash` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptDecrypt` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptDeriveKey` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptDestroyHash` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptDestroyKey` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptDuplicateHash` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptDuplicateKey` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptEncrypt` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptExportKey` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptGenKey` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptGenRandom` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptGetHashParam` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptGetKeyParam` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptGetProvParam` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptGetUserKey` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptHashData` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptHashSessionKey` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptImportKey` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptReleaseContext` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptSetHashParam` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptSetKeyParam` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptSetProvParam` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptSignHashA` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptSignHashW` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptVerifySignatureA` ‹ExWrapper interface›
- ✓ `ExAdvapiCryptVerifySignatureW` ‹ExWrapper interface›
- ✓ `RegCreateKeyExA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `RegCreateKeyExW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `RegOpenCurrentUser` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `RegOpenKeyExA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `RegOpenKeyExW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `RegOpenUserClassesRoot` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `WTSQueryUserToken` ‹wtsapi32.dll (new)›
- ✓ `ConvertStringSidToSidA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ConvertStringSidToSidW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `RegisterServiceCtrlHandlerExA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `RegisterServiceCtrlHandlerExW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `SetServiceStatus` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `WTSEnumerateSessionsA` ‹wtsapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `WTSEnumerateSessionsW` ‹wtsapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `WTSQuerySessionInformationA` ‹wtsapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `WTSQuerySessionInformationW` ‹wtsapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumerateTraceGuids` ‹advapi32.dll (new)›
- ✓ `LsaLookupSids` (Windows 2000's own answer with S-1-5-19 / S-1-5-20 named "LOCAL SERVICE" / "NETWORK SERVICE", rebuilt as one block LsaFreeMemory releases whole) ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ComputeAccessTokenFromCodeAuthzLevel` (the Safer engine's name of SaferComputeTokenFromLevel, the same code, as in Windows XP's advapi32) ‹advapi32.dll (new)›
- ✓ `SaferComputeTokenFromLevel` (Windows XP's code, `exadvapi_safertoken.c`: the token each of XP's five levels gives -- deny-only groups, DISABLE_MAX_PRIVILEGE, restricting SIDs, owner, the default DACL's added ACEs, the Safer flags SAFER_TOKEN_WANT_FLAGS reports -- the system's and services' tokens unrestricted, SAFER_TOKEN_NULL_IF_EQUAL through NtCompareTokens, SAFER_TOKEN_MAKE_INERT, SAFER_TOKEN_COMPARE_ONLY, Safe Mode, XP's errors; Windows Installer 4.5 starts every EXE custom action with its token) ‹advapi32.dll (new)›
- ✓ `ChangeServiceConfigA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ChangeServiceConfigW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CreateServiceA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CreateServiceW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `StartServiceA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `StartServiceW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ExAdvapiServiceControllerStartup` ‹ExWrapper interface›
- ✓ `CloseTrace` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ControlTraceA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ControlTraceW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `OpenTraceA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `OpenTraceW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ProcessTrace` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `RemoveTraceCallback` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `SetTraceCallback` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `TraceEvent` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `TraceEventInstance` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `TraceMessageVa` ‹advapi32.dll (new)›
- ✓ `WdmWmiServiceMain` ‹advapi32.dll (new)›
- ✓ `WmiCloseBlock` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `WmiCloseTraceWithCursor` ‹advapi32.dll (new)›
- ✓ `WmiConvertTimestamp` ‹advapi32.dll (new)›
- ✓ `WmiGetFirstTraceOffset` ‹advapi32.dll (new)›
- ✓ `WmiGetNextEvent` ‹advapi32.dll (new)›
- ✓ `WmiGetTraceHeader` ‹advapi32.dll (new)›
- ✓ `WmiOpenBlock` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `WmiOpenTraceWithCursor` ‹advapi32.dll (new)›
- ✓ `WmiParseTraceEvent` ‹advapi32.dll (new)›
- ✓ `WmiQueryAllDataMultipleA` ‹advapi32.dll (new)›
- ✓ `WmiQueryAllDataMultipleW` ‹advapi32.dll (new)›
- ✓ `WmiQuerySingleInstanceMultipleA` ‹advapi32.dll (new)›
- ✓ `WmiQuerySingleInstanceMultipleW` ‹advapi32.dll (new)›
- ✓ `WmiReceiveNotificationsA` ‹advapi32.dll (new)›
- ✓ `WmiReceiveNotificationsW` ‹advapi32.dll (new)›
- ✓ `EnableTrace` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `QueryAllTracesA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `QueryAllTracesW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `StartTraceA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `StartTraceW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `QueryServiceConfigA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `QueryServiceConfigW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `LsaLookupNames2` (account names to whole SIDs; the server of the policy is asked with Windows XP's procedure, an older one, Windows 2000's among them, with the older procedure; the service accounts filled in; .NET programs that see Windows XP translate names with it -- `exadvapi_lookupnames.c`, `test/acctnametest.c`) ‹advapi32.dll (new)›
- ✓ `ConvertSecurityDescriptorToStringSecurityDescriptorA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ConvertSecurityDescriptorToStringSecurityDescriptorW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ConvertStringSecurityDescriptorToSecurityDescriptorA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ConvertStringSecurityDescriptorToSecurityDescriptorW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `StartServiceCtrlDispatcherW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `ExAdvapiSecurityClientStartup` ‹ExWrapper interface›
- ✓ `GetUserNameA` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetUserNameW` ‹advapi32.dll (Windows XP's behaviour, repointed)›
- ✓ `CredGetSessionTypes` ‹advapi32.dll (new)›
- ✓ `CredProfileLoaded` ‹advapi32.dll (new)›
- ✓ `CredpValidateTargetName` ‹netapi32.dll (new)›
- ✓ `IdentifyCodeAuthzLevelW` ‹advapi32.dll (new)›
- ✓ `ProcessIdleTasks` ‹advapi32.dll (new)›
- ✓ `RegisterIdleTask` ‹advapi32.dll (new)›
- ✓ `RemoteAssistancePrepareSystemRestore` ‹winsta.dll (new)›
- ✓ `SaferIdentifyLevel` ‹advapi32.dll (new)›
- ✓ `SaferiRecordEventLogEntry` ‹advapi32.dll (new)›
- ✓ `SaferRecordEventLogEntry` ‹advapi32.dll (new)›
- ✓ `UnregisterIdleTask` ‹advapi32.dll (new)›
- ✓ `WinStationIsHelpAssistantSession` ‹winsta.dll (new)›

## `exuxtheme` — UXTHEME.DLL  (53 exports: 48 named, 5 by ordinal only; 53 reached by programs)

Windows XP SP3's uxtheme as it runs with the Windows Classic style (no visual style loaded) --
Windows 2000's look stays the default. Every export at XP's ordinal; XP's own code on that path
(`modules/exuxtheme/exuxtheme.c`), held to XP's uxtheme.dll by `test/host/exuxtheme_hosttest.py`
and on the target by `test/uxthemetest.c`.

- ✓ `CloseThemeData` ‹uxtheme.dll itself›
- ✓ `DrawThemeBackground` ‹uxtheme.dll itself›
- ✓ `DrawThemeBackgroundEx` ‹uxtheme.dll itself›
- ✓ `DrawThemeEdge` ‹uxtheme.dll itself›
- ✓ `DrawThemeIcon` ‹uxtheme.dll itself›
- ✓ `DrawThemeParentBackground` ‹uxtheme.dll itself›
- ✓ `DrawThemeText` ‹uxtheme.dll itself›
- ✓ `EnableThemeDialogTexture` ‹uxtheme.dll itself›
- ✓ `EnableTheming` ‹uxtheme.dll itself›
- ✓ `GetCurrentThemeName` ‹uxtheme.dll itself›
- ✓ `GetThemeAppProperties` ‹uxtheme.dll itself›
- ✓ `GetThemeBackgroundContentRect` ‹uxtheme.dll itself›
- ✓ `GetThemeBackgroundExtent` ‹uxtheme.dll itself›
- ✓ `GetThemeBackgroundRegion` ‹uxtheme.dll itself›
- ✓ `GetThemeBool` ‹uxtheme.dll itself›
- ✓ `GetThemeColor` ‹uxtheme.dll itself›
- ✓ `GetThemeDocumentationProperty` ‹uxtheme.dll itself›
- ✓ `GetThemeEnumValue` ‹uxtheme.dll itself›
- ✓ `GetThemeFilename` ‹uxtheme.dll itself›
- ✓ `GetThemeFont` ‹uxtheme.dll itself›
- ✓ `GetThemeInt` ‹uxtheme.dll itself›
- ✓ `GetThemeIntList` ‹uxtheme.dll itself›
- ✓ `GetThemeMargins` ‹uxtheme.dll itself›
- ✓ `GetThemeMetric` ‹uxtheme.dll itself›
- ✓ `GetThemePartSize` ‹uxtheme.dll itself›
- ✓ `GetThemePosition` ‹uxtheme.dll itself›
- ✓ `GetThemePropertyOrigin` ‹uxtheme.dll itself›
- ✓ `GetThemeRect` ‹uxtheme.dll itself›
- ✓ `GetThemeString` ‹uxtheme.dll itself›
- ✓ `GetThemeSysBool` ‹uxtheme.dll itself›
- ✓ `GetThemeSysColor` ‹uxtheme.dll itself›
- ✓ `GetThemeSysColorBrush` ‹uxtheme.dll itself›
- ✓ `GetThemeSysFont` ‹uxtheme.dll itself›
- ✓ `GetThemeSysInt` ‹uxtheme.dll itself›
- ✓ `GetThemeSysSize` ‹uxtheme.dll itself›
- ✓ `GetThemeSysString` ‹uxtheme.dll itself›
- ✓ `GetThemeTextExtent` ‹uxtheme.dll itself›
- ✓ `GetThemeTextMetrics` ‹uxtheme.dll itself›
- ✓ `GetWindowTheme` ‹uxtheme.dll itself›
- ✓ `HitTestThemeBackground` ‹uxtheme.dll itself›
- ✓ `IsAppThemed` ‹uxtheme.dll itself›
- ✓ `IsThemeActive` ‹uxtheme.dll itself›
- ✓ `IsThemeBackgroundPartiallyTransparent` ‹uxtheme.dll itself›
- ✓ `IsThemeDialogTextureEnabled` ‹uxtheme.dll itself›
- ✓ `IsThemePartDefined` ‹uxtheme.dll itself›
- ✓ `OpenThemeData` ‹uxtheme.dll itself›
- ✓ `SetThemeAppProperties` ‹uxtheme.dll itself›
- ✓ `SetWindowTheme` ‹uxtheme.dll itself›
- ✓ `#43` ClassicGetSystemMetrics (ordinal only) ‹uxtheme.dll itself, by ordinal›
- ✓ `#44` ClassicSystemParametersInfoA (ordinal only) ‹uxtheme.dll itself, by ordinal›
- ✓ `#45` ClassicSystemParametersInfoW (ordinal only) ‹uxtheme.dll itself, by ordinal›
- ✓ `#46` ClassicAdjustWindowRectEx (ordinal only) ‹uxtheme.dll itself, by ordinal›
- ✓ `#61` OpenThemeDataEx (ordinal only, as in XP) ‹uxtheme.dll itself, by ordinal›

## `exmsvcrt` — MSVCRT.DLL  (93 exports: 93 reached by programs)

C runtime additions

- ✓ `___lc_codepage_func` ‹msvcrt.dll (new)›
- ✓ `___lc_handle_func` ‹msvcrt.dll (new)›
- ✓ `___mb_cur_max_func` ‹msvcrt.dll (new)›
- ✓ `___setlc_active_func` ‹msvcrt.dll (new)›
- ✓ `___unguarded_readlc_active_add_func` ‹msvcrt.dll (new)›
- ✓ `__crtCompareStringW` ‹msvcrt.dll (new)›
- ✓ `__crtGetStringTypeW` ‹msvcrt.dll (new)›
- ✓ `__crtLCMapStringW` ‹msvcrt.dll (new)›
- ✓ `__iob_func` ‹msvcrt.dll (new)›
- ✓ `__pctype_func` ‹msvcrt.dll (new)›
- ✓ `__wcserror` ‹msvcrt.dll (new)›
- ✓ `_aligned_free` ‹msvcrt.dll (new)›
- ✓ `_aligned_malloc` ‹msvcrt.dll (new)›
- ✓ `_aligned_offset_malloc` ‹msvcrt.dll (new)›
- ✓ `_aligned_offset_realloc` ‹msvcrt.dll (new)›
- ✓ `_aligned_realloc` ‹msvcrt.dll (new)›
- ✓ `_cgetws` ‹msvcrt.dll (new)›
- ✓ `_cputws` ‹msvcrt.dll (new)›
- ✓ `_cwprintf` ‹msvcrt.dll (new)›
- ✓ `_cwscanf` ‹msvcrt.dll (new)›
- ✓ `_getwch` ‹msvcrt.dll (new)›
- ✓ `_getwche` ‹msvcrt.dll (new)›
- ✓ `_putwch` ‹msvcrt.dll (new)›
- ✓ `_scprintf` ‹msvcrt.dll (new)›
- ✓ `_scwprintf` ‹msvcrt.dll (new)›
- ✓ `_set_SSE2_enable` (Windows XP's: turns XP's SSE2 math routines on -- `flag ? SSE2 available : 0`, SSE2 available when CPUID reports it and an SSE2 instruction runs -- and returns the new setting) ‹msvcrt.dll (new)›
- ✓ `_snscanf` ‹msvcrt.dll (new)›
- ✓ `_snwscanf` ‹msvcrt.dll (new)›
- ✓ `_strtoi64` ‹msvcrt.dll (new)›
- ✓ `_strtoui64` ‹msvcrt.dll (new)›
- ✓ `_ungetwch` ‹msvcrt.dll (new)›
- ✓ `_vscprintf` ‹msvcrt.dll (new)›
- ✓ `_vscwprintf` ‹msvcrt.dll (new)›
- ✓ `_wcserror` ‹msvcrt.dll (new)›
- ✓ `_wcstoi64` ‹msvcrt.dll (new)›
- ✓ `_wcstoui64` ‹msvcrt.dll (new)›
- ✓ `_wtof` ‹msvcrt.dll (new)›
- ✓ `_resetstkoflw` ‹msvcrt.dll (new)›
- ✓ `__setusermatherr` (the program's _matherr recorded for the SSE2 routines' error reports -- Windows XP's __libm_error_support -- and handed on to Windows 2000's own, whose x87 routines report to it as before) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `_CIatan` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `_CIexp` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `_CIlog` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `_CIlog10` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `_CIpow` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `atan` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `ceil` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `exp` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `floor` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `log` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `log10` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `modf` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `pow` (Windows XP's dispatcher: XP's SSE2 routine -- instruction for instruction, held to XP's msvcrt answer for answer -- once _set_SSE2_enable turned the routines on and MXCSR and the x87 control word mask every exception; Windows 2000's own x87 routine otherwise) ‹msvcrt.dll (Windows XP's behaviour, repointed)›
- ✓ `??0bad_cast@@AAE@PBQBD@Z` ‹msvcrt.dll (new)›
- ✓ `??0bad_cast@@QAE@PBD@Z` ‹msvcrt.dll (new)›
- ✓ `??0exception@@QAE@ABQBDH@Z` ‹msvcrt.dll (new)›
- ✓ `??_Fbad_cast@@QAEXXZ` ‹msvcrt.dll (new)›
- ✓ `??_Fbad_typeid@@QAEXXZ` ‹msvcrt.dll (new)›
- ✓ `__CxxCallUnwindDelDtor` ‹msvcrt.dll (new)›
- ✓ `__CxxCallUnwindDtor` ‹msvcrt.dll (new)›
- ✓ `__CxxCallUnwindVecDtor` ‹msvcrt.dll (new)›
- ✓ `__CxxDetectRethrow` ‹msvcrt.dll (new)›
- ✓ `__CxxExceptionFilter` ‹msvcrt.dll (new)›
- ✓ `__CxxFrameHandler2` (the same handler, for Visual C++ 2003's code with run-time exception specifications (/d1ESrt): unexpected() and std::bad_exception as Vista's) ‹msvcrt.dll (new)›
- ✓ `__CxxFrameHandler3` (Windows Vista's C++ exception handler -- the frame handler of every function Visual C++ 2005 and later build with try/catch or destructors: Vista SP2's frame.cpp code over Windows 2000's own per-thread exception state) ‹msvcrt.dll (new)›
- ✓ `__CxxQueryExceptionSize` ‹msvcrt.dll (new)›
- ✓ `__CxxRegisterExceptionObject` ‹msvcrt.dll (new)›
- ✓ `__CxxUnregisterExceptionObject` ‹msvcrt.dll (new)›
- ✓ `__DestructExceptionObject` (the thrown object's destructor; an exception from it while another is in flight ends the process (terminate)) ‹msvcrt.dll (new)›
- ✓ `__uncaught_exception` (true while objects are destroyed because of an exception (std::uncaught_exception)) ‹msvcrt.dll (new)›
- ✓ `_except_handler4_common` (Windows Vista's structured exception handler of Visual C++ 2005's EH4 frames: the scope table decoded with the program's cookie, its frame cookies checked, filters, __except and __finally as Vista's) ‹msvcrt.dll (new)›
- ✓ `_ftol2` (Vista's float-to-integer conversion, instruction for instruction: truncated, the x87 control word left alone) ‹msvcrt.dll (new)›
- ✓ `_ftol2_sse` (Vista's: CVTTSD2SI with SSE2, _ftol2 without) ‹msvcrt.dll (new)›
- ✓ `_ftol2_sse_excpt` (Vista's: the SSE2 conversion only while every x87 exception is masked) ‹msvcrt.dll (new)›
- ✓ `_invalid_parameter` (Vista's: reported to the debugger, then returns) ‹msvcrt.dll (new)›
- ✓ `_local_unwind4` (Vista's: the __finally blocks of an EH4 frame down to a try level, under a guard registration) ‹msvcrt.dll (new)›
- ✓ `_seh_longjmp_unwind4` (Vista's: longjmp's local unwind of an EH4 frame) ‹msvcrt.dll (new)›
- ✓ `_snwprintf_s` ‹msvcrt.dll (new)›
- ✓ `_vsnwprintf_s` ‹msvcrt.dll (new)›
- ✓ `_wmakepath_s` ‹msvcrt.dll (new)›
- ✓ `_wsplitpath_s` ‹msvcrt.dll (new)›
- ✓ `memcpy_s` ‹msvcrt.dll (new)›
- ✓ `sprintf_s` (Vista's secure printf engine (__output_s), held to Vista's msvcrt answer for answer) ‹msvcrt.dll (new)›
- ✓ `strcat_s` ‹msvcrt.dll (new)›
- ✓ `strcpy_s` ‹msvcrt.dll (new)›
- ✓ `strncpy_s` ‹msvcrt.dll (new)›
- ✓ `strnlen` ‹msvcrt.dll (new)›
- ✓ `swprintf_s` ‹msvcrt.dll (new)›
- ✓ `vsprintf_s` ‹msvcrt.dll (new)›
- ✓ `vswprintf_s` ‹msvcrt.dll (new)›
- ✓ `wcscat_s` ‹msvcrt.dll (new)›
- ✓ `wcscpy_s` ‹msvcrt.dll (new)›
- ✓ `wcsncat_s` ‹msvcrt.dll (new)›
- ✓ `wcsncpy_s` ‹msvcrt.dll (new)›

## `exshell` — SHELL32.DLL  (48 exports: 14 reached by programs; 34 superseded)

Shell: SHGetFolderPath and friends

- ✓ `DriveType` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILAppendID` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILClone` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILCloneFirst` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILCombine` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILCreateFromPath` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILCreateFromPathA` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILCreateFromPathW` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILFindChild` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILFindLastID` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILFree` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILGetNext` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILGetSize` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILIsEqual` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILIsParent` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILLoadFromStream` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILRemoveLastID` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `ILSaveToStream` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `IsLFNDriveA` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `IsLFNDriveW` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `IsNetDrive` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `IsUserAnAdmin` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `OpenRegStream` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `PathIsExe` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `RealDriveType` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `SHAlloc` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `SHAllocShared` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `SHCLSIDFromString` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `SHCreateDirectory` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `SHFree` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `SHFreeShared` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `SHLockShared` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `SHOpenFolderAndSelectItems` ‹shell32.dll (new)›
- ✓ `SHParseDisplayName` ‹shell32.dll (new)›
- ✓ `SHTestTokenMembership` ‹shell32.dll (new)›
- ✓ `SHUnlockShared` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `Win32DeleteFile` ‹superseded: shell32.dll exports Windows XP's name for its own function›
- ✓ `SHCreateFileExtractIconW` ‹shell32.dll (new)›
- ✓ `SHCreateShellItem` ‹shell32.dll (new)›
- ✓ `SHGetFolderPathAndSubDirA` ‹shell32.dll (new)›
- ✓ `SHGetFolderPathAndSubDirW` ‹shell32.dll (new)›
- ✓ `SHSetLocalizedName` (Windows XP's: the localized name in desktop.ini or, when the name does not load, the per-user name; XP's rename when the index is 0 (Adobe Creative Suite 4's setup)) ‹shell32.dll (new)›
- ✓ `SHBindToParent` ‹shell32.dll (Windows XP's behaviour, repointed)›
- ✓ `SHGetDesktopFolder` ‹shell32.dll (Windows XP's behaviour, repointed)›
- ✓ `SHGetAttributesFromDataObject` ‹shell32.dll (new)›
- ✓ `SHLimitInputCombo` ‹shell32.dll (new)›
- ✓ `SHLimitInputEdit` ‹shell32.dll (new)›
- ✓ `SHCreateQueryCancelAutoPlayMoniker` ‹shell32.dll (new)›

## `exsetup` — SETUPAPI.DLL  (25 exports: 24 reached by programs; 1 entry point Windows calls)

Setup/install device & INF APIs: the setupapi functions whose code Windows XP SP3 changed or added
(`modules/exsetup/`, each read from setupapi 5.1.2600.5512 with its symbols). The functions Windows XP
only renamed -- the `pSetupStringTable*` family, `pSetupMalloc` / `pSetupFree` / `pSetupRealloc`,
`pSetupDuplicateString`, `pSetupGetFileTitle`, `pSetupConcatenatePaths`, the privilege helpers and 20
more (34 in all) -- are second names of Windows 2000's own setupapi functions, exported by setupapi
itself (the recipe's `synonym`; `tools/augment_sysrepl_office.py`, SYNONYMS).

- ✓ `SetupGetNonInteractiveMode` (Windows XP's code: PSPGF_NONINTERACTIVE of setupapi's own global flags, which Windows 2000's setupapi already obeys) ‹setupapi.dll (new)›
- ✓ `SetupSetNonInteractiveMode` (Windows XP's code: the previous state, then pSetupModifyGlobalFlags) ‹setupapi.dll (new)›
- ✓ `pSetupGetRealSystemTime` (Windows XP's driver-signing policy channel in a SYSTEMTIME; the machine policy as Windows 2000's setupapi reads and keeps it, `exsetup_policy.c`) ‹setupapi.dll (new)›
- ✓ `pSetupIsUserAdmin` (Windows XP's administrator test by AccessCheck, deny-only groups not counted) ‹setupapi.dll (new)›
- ✓ `pSetupInstallCatalog` (Windows XP's code: global flags, CryptCATAdminAddCatalog under the new base name, ERROR_ALREADY_EXISTS is success, the installed path bounded, `exsetup_catalog.c`) ‹setupapi.dll (new)›
- ✓ `pSetupModifyGlobalFlags` (Windows XP's code: the embedded bits pinned) ‹setupapi.dll (new)›
- ✓ `pSetupSetGlobalFlags` (Windows XP's: pSetupModifyGlobalFlags over every bit, so the embedded bits stay as setupapi loaded them; the original kept at alias 1100) ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `pSetupVerifyCatalogFile` (Windows XP's code: global flags, then WinVerifyTrust under the driver-signing policy with Windows XP's WINTRUST_DATA) ‹setupapi.dll (new)›
- ✓ `SetupUninstallOEMInfA` ‹setupapi.dll (new)›
- ✓ `SetupUninstallOEMInfW` ‹setupapi.dll (new)›
- ✓ `SetupVerifyInfFileA` ‹setupapi.dll (new)›
- ✓ `SetupVerifyInfFileW` ‹setupapi.dll (new)›
- ✓ `SetupDiGetActualSectionToInstallExA` ‹setupapi.dll (new)›
- ✓ `SetupDiGetActualSectionToInstallExW` (Windows XP's code, `exsetup_actualsection.c`: the install section an INF has for the Windows that is asked for) ‹setupapi.dll (new)›
- ✓ `SetupInstallFromInfSectionA` ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `SetupInstallFromInfSectionW` ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `ExSetupComputerTypeCoInstaller` (no function of setupapi's: after a change of the computer type in Device Manager it has ExWrapper's setup extend the system DLLs Windows has put there -- `exsetup_computertype.c`, DEFERRED_LOWLEVEL.md B18) ‹co-installer of the device class Computer (Windows' device installer calls it)›
- ✓ `SetupDiBuildDriverInfoList` ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `SetupDiCallClassInstaller` ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `SetupDiGetWizardPage` ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `SetupDiSelectDevice` ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `SetupDiSelectOEMDrv` ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `SetupDefaultQueueCallback` ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `SetupDefaultQueueCallbackA` ‹setupapi.dll (Windows XP's behaviour, repointed)›
- ✓ `SetupDefaultQueueCallbackW` ‹setupapi.dll (Windows XP's behaviour, repointed)›

## `exshlwap` — SHLWAPI.DLL  (27 exports: 16 reached by programs; 11 superseded)

Shell lightweight utility / path APIs

- ✓ `GetAcceptLanguagesA` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `GetAcceptLanguagesW` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `IsCharSpaceA` ‹shlwapi.dll (new)›
- ✓ `IsCharSpaceW` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `SHAllocShared` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `SHCreateStreamOnFileEx` ‹shlwapi.dll (new)›
- ✓ `SHCreateThreadRef` ‹shlwapi.dll (new)›
- ✓ `SHFreeShared` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `SHLoadIndirectString` ‹shlwapi.dll (new)›
- ✓ `SHLockShared` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `SHRegGetValueA` (Windows XP SP3's algorithm, `exshlwap_regget.c`; held to XP's shlwapi.dll by `test/host/exshlwap_hosttest.py`) ‹shlwapi.dll (new)›
- ✓ `SHRegGetValueW` (likewise) ‹shlwapi.dll (new)›
- ✓ `SHReleaseThreadRef` ‹shlwapi.dll (new)›
- ✓ `SHUnlockShared` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `StrCatChainW` ‹shlwapi.dll (new)›
- ✓ `StrChrNIW` ‹shlwapi.dll (new)›
- ✓ `StrChrNW` ‹shlwapi.dll (new)›
- ✓ `StrCmpCA` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `StrCmpCW` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `StrCmpICA` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `StrCmpICW` ‹superseded: shlwapi.dll exports Windows XP's name for its own function›
- ✓ `StrCmpLogicalW` ‹shlwapi.dll (new)›
- ✓ `StrRetToBSTR` ‹shlwapi.dll (new)›
- ✓ `StrStrNIW` ‹shlwapi.dll (new)›
- ✓ `StrStrNW` ‹shlwapi.dll (new)›
- ✓ `StrToInt64ExA` ‹shlwapi.dll (new)›
- ✓ `StrToInt64ExW` ‹shlwapi.dll (new)›

## `excomctl` — COMCTL32.DLL  (27 exports: 1 ExWrapper interface; 25 superseded; 1 not yet exported by the system DLL)

Common controls: **forwarders to Windows 2000's own comctl32.dll**, by the ordinals comctl32 has
always exported these functions under. Windows 2000's comctl32 5.81 contains every one of them;
Windows XP's comctl32 5.82 exports the same ordinals and gives 25 of them names
(SetWindowSubclass is ordinal 410 on both), which the augmented comctl32 now exports itself,
pointing at its own code (`tools/augment_sysrepl_office.py` ORDINAL_NAMES; `test/xpnamestest.c`).
ExComctl's earlier implementations of the same functions are gone, so a process has one of
each (see `modules/excomctl/excomctl.c`).

- ✓ `AddMRUStringW` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `CreateMRUListW` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_Create` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_DeleteAllPtrs` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_DeletePtr` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_Destroy` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_DestroyCallback` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_EnumCallback` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_GetPtr` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_InsertPtr` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_Search` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_SetPtr` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DPA_Sort` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DSA_Create` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DSA_DeleteAllItems` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DSA_Destroy` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DSA_DestroyCallback` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DSA_GetItemPtr` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DSA_InsertItem` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `DefSubclassProc` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `EnumMRUListW` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `FreeMRUList` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `GetWindowSubclass` ‹implemented here, not yet exported by comctl32.dll›
- ✓ `RemoveWindowSubclass` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `SetWindowSubclass` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `Str_SetPtrW` ‹superseded: comctl32.dll exports Windows XP's name for its own function›
- ✓ `ExComctlStartup` ‹ExWrapper interface›

## `exbcrypt` — BCRYPT.DLL  (14 exports: 14 reached by programs)

CNG cryptography primitives

- ✓ `BCryptCloseAlgorithmProvider` ‹bcrypt.dll itself›
- ✓ `BCryptCreateHash` ‹bcrypt.dll itself›
- ✓ `BCryptDestroyHash` ‹bcrypt.dll itself›
- ✓ `BCryptDestroyKey` ‹bcrypt.dll itself›
- ✓ `BCryptDuplicateHash` ‹bcrypt.dll itself›
- ✓ `BCryptFinishHash` ‹bcrypt.dll itself›
- ✓ `BCryptFreeBuffer` ‹bcrypt.dll itself›
- ✓ `BCryptGenRandom` ‹bcrypt.dll itself›
- ✓ `BCryptGetProperty` ‹bcrypt.dll itself›
- ✓ `BCryptHash` ‹bcrypt.dll itself›
- ✓ `BCryptHashData` ‹bcrypt.dll itself›
- ✓ `BCryptOpenAlgorithmProvider` ‹bcrypt.dll itself›
- ✓ `BCryptVerifySignature` ‹bcrypt.dll itself›
- ✓ `ExRsaImportPublicKeyInfoEx2` ‹bcrypt.dll itself›

## `exsvcauth` — MSV1_0 / LSA  (10 exports: 2 reached by programs; 4 ExWrapper interfaces; 4 entry points Windows calls)

Service-account token minting (NetworkService/LocalService)

- ✓ `ExLogonServiceAccount` ‹ExWrapper interface›
- ✓ `ExMsvInitializePackage` ‹msv1_0.dll (Windows XP's behaviour, repointed)›
- ✓ `ExMsvLogonUserEx2` ‹msv1_0.dll (Windows XP's behaviour, repointed)›
- ✓ `ExRegisterServiceAuthPackage` ‹ExWrapper interface›
- ✓ `ExRunAsServiceAccount` ‹ExWrapper interface›
- ✓ `ExUnregisterServiceAuthPackage` ‹ExWrapper interface›
- ✓ `LsaApCallPackage` ‹LSA authentication package entry point (lsass calls it)›
- ✓ `LsaApInitializePackage` ‹LSA authentication package entry point (lsass calls it)›
- ✓ `LsaApLogonTerminated` ‹LSA authentication package entry point (lsass calls it)›
- ✓ `LsaApLogonUser` ‹LSA authentication package entry point (lsass calls it)›

## `exuser` — USER32.DLL  (81 exports: 79 reached by programs; 2 not yet exported by the system DLL)

Windowing additions, Windows XP's raw input and layered-window getter,
Windows XP's window styles WS_EX_COMPOSITED and CS_DROPSHADOW (with the drop
shadow XP's win32k draws), and Windows XP's versioned window classes (the
class names of side-by-side assemblies mapped through the caller's activation
context in the class, window and dialog functions; the plain names read back
and searched for -- `exuser_versionedclass.c`, `exuser_dialogtemplate.c`,
DEFERRED_LOWLEVEL.md B43). The functions marked "repointed" are Windows
2000's own user32 exports: the augmented user32.dll points their names to
ExUser and keeps Windows 2000's routines at ordinal-only aliases
(`exuser_native.h`), so every program gets Windows XP's rules for them.

- ✓ `BroadcastSystemMessageExA` ‹implemented here, not yet exported by user32.dll/imm32.dll›
- ✓ `BroadcastSystemMessageExW` ‹implemented here, not yet exported by user32.dll/imm32.dll›
- ✓ `CreateWindowExA`, `CreateWindowExW` (repointed: WS_EX_COMPOSITED accepted and kept as XP keeps it, `exuser_composited.c`) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `DefRawInputProc` ‹user32.dll (new)›
- ✓ `DisableProcessWindowsGhosting` ‹user32.dll (new)›
- ✓ `GetClassInfoA`, `GetClassInfoW`, `GetClassInfoExA`, `GetClassInfoExW` (repointed: CS_DROPSHADOW reported where XP reports it, `exuser_dropshadow.c`) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetClassLongA`, `GetClassLongW`, `SetClassLongA`, `SetClassLongW` (repointed: GCL_STYLE with CS_DROPSHADOW) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetLayeredWindowAttributes` ‹user32.dll (new)›
- ✓ `GetRawInputBuffer` ‹user32.dll (new)›
- ✓ `GetRawInputData` ‹user32.dll (new)›
- ✓ `GetRawInputDeviceInfoA` ‹user32.dll (new)›
- ✓ `GetRawInputDeviceInfoW` ‹user32.dll (new)›
- ✓ `GetRawInputDeviceList` ‹user32.dll (new)›
- ✓ `GetRegisteredRawInputDevices` ‹user32.dll (new)›
- ✓ `GetWindowInfo` (repointed: dwExStyle with WS_EX_COMPOSITED) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetWindowLongA`, `GetWindowLongW`, `SetWindowLongA`, `SetWindowLongW` (repointed: GWL_EXSTYLE with WS_EX_COMPOSITED, XP's rules for setting it) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetWindowRgnBox` ‹user32.dll (new)›
- ✓ `ImmDisableTextFrameService` (imm32's Windows XP switch for the Text Services Framework, `exuser_textservices.c`) ‹imm32.dll (new)›
- ✓ `IsWinEventHookInstalled` ‹user32.dll (new)›
- ✓ `PrintWindow` ‹user32.dll (new)›
- ✓ `RegisterClassA`, `RegisterClassW`, `RegisterClassExA`, `RegisterClassExW` (repointed: CS_DROPSHADOW accepted, the class's top-level windows get XP's drop shadow) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `RegisterRawInputDevices` ‹user32.dll (new)›
- ✓ `SetLayeredWindowAttributes` (user32's own export, redirected: Windows 2000's routine, plus the record `GetLayeredWindowAttributes` reads) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `SetParent` (repointed: XP's rule for WS_EX_COMPOSITED when a window becomes a child) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `UnregisterClassA`, `UnregisterClassW` (repointed: the class's CS_DROPSHADOW record is dropped) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `WTSRegisterSessionNotification` ‹wtsapi32.dll (new)›
- ✓ `WTSUnRegisterSessionNotification` ‹wtsapi32.dll (new)›
- ✓ `IsGUIThread` ‹user32.dll (new)›
- ✓ `IsWindowInDestroy` (Windows XP's: the window's WFINDESTROY bit -- state2 & 0x80, which Windows 2000's win32k sets at the start of DestroyWindow exactly as XP's -- read through Windows 2000's own GetWindowLong(GWL_WOWWORDS); 0 with ERROR_INVALID_WINDOW_HANDLE for no window. Windows XP's msctf.dll imports it) ‹user32.dll (new)›
- ✓ `SystemParametersInfoA` (as SystemParametersInfoW: the six parameters carry no text) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `SystemParametersInfoW` (Windows XP's six per-user DWORD parameters, actions 0x2008..0x2013 -- ClickLockTime, the ClearType font-smoothing type, contrast (GDI's 1400 behind a 0) and orientation, the focus border width and height -- with XP's GET and SET rules, its values under Control Panel\Desktop and WM_SETTINGCHANGE; a change without SPIF_UPDATEINIFILE lasts until logoff; every other action to Windows 2000's own. WPF 4 reads the ClearType settings) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `CreateIconIndirect` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `CreateDialogIndirectParamA` (as CreateDialogIndirectParamW, the dialog procedure ANSI) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `CreateDialogIndirectParamAorW` (the worker the other dialog functions share on Windows 2000, its flags passed on: the template with its classes mapped) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `CreateDialogIndirectParamW` (Windows XP's dialog manager maps each control's class -- string or ordinal -- and the dialog's own class through the caller's activation context; Windows 2000's routine gets a copy of the template with the mapped classes (XP's 3-D edge for a ComboBox named by ordinal kept), or the template itself when nothing maps) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `CreateDialogParamA` (the template found as XP finds it (FindResourceExA, neutral language), mapped as CreateDialogIndirectParamW) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `CreateDialogParamW` (the template found as XP finds it (FindResourceExW, neutral language), mapped as CreateDialogIndirectParamW; nothing mapped: Windows 2000's routine by name) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `DialogBoxIndirectParamA` (as DialogBoxIndirectParamW, the dialog procedure ANSI) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `DialogBoxIndirectParamAorW` (the modal worker, its flags passed on: the template with its classes mapped) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `DialogBoxIndirectParamW` (the modal dialog from a template, its classes mapped as for CreateDialogIndirectParamW) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `DialogBoxParamA` (the modal dialog from a resource, found and mapped as CreateDialogParamA) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `DialogBoxParamW` (the modal dialog from a resource, found and mapped as CreateDialogParamW) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `FindWindowA` (as FindWindowW, the names converted with the ANSI code page) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `FindWindowExA` (as FindWindowExW, the names converted with the ANSI code page) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `FindWindowExW` (Windows XP's win32k compares each window's plain class name (atomNVClassName): a search for "Button" finds user32's and Common Controls 6.0's buttons, in XP's order, and with no parent the message-only windows after the desktop's children; a version-specific name finds none) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `FindWindowW` (FindWindowExW without a parent or a child-after window) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetClassNameA` (as GetClassNameW, in ANSI) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetClassNameW` (the class name without its assembly version, as Windows XP's win32k answers it ("Button" for Common Controls 6.0's "6.0.2600.5512!Button"), with Windows 2000's truncation rule) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetClassWord` (GCW_ATOM is the plain name's atom, as XP's _GetClassData reads it (atomNVClassName); every other index Windows 2000's) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `RealGetWindowClass` (the undecorated name of RealGetWindowClassA) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `RealGetWindowClassA` (as RealGetWindowClassW, in ANSI) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `RealGetWindowClassW` (the class name without its assembly version, as Windows XP's NtUserGetClassName answers it) ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetQueueStatus` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `MsgWaitForMultipleObjects` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `MsgWaitForMultipleObjectsEx` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `PeekMessageA` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `PeekMessageW` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `SetWindowsHookExA` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `SetWindowsHookExW` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `UnhookWindowsHook` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `UnhookWindowsHookEx` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `PrivateExtractIconExA` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `PrivateExtractIconExW` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `PrivateExtractIconsA` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `PrivateExtractIconsW` ‹user32.dll (Windows XP's behaviour, repointed)›
- ✓ `WinStationRegisterConsoleNotification` ‹winsta.dll (new)›
- ✓ `WinStationUnRegisterConsoleNotification` ‹winsta.dll (new)›

## `exgdi` — GDI32.DLL  (63 exports: 57 reached by programs; 6 not yet exported by the system DLL)

GDI additions

- ✓ `ClearBitmapAttributes` ‹implemented here, not yet exported by gdi32.dll›
- ✓ `ClearBrushAttributes` ‹implemented here, not yet exported by gdi32.dll›
- ✓ `GdiGetBitmapBitsSize` ‹gdi32.dll (new)›
- ✓ `GetBitmapAttributes` ‹implemented here, not yet exported by gdi32.dll›
- ✓ `GetBrushAttributes` ‹implemented here, not yet exported by gdi32.dll›
- ✓ `SetBitmapAttributes` ‹implemented here, not yet exported by gdi32.dll›
- ✓ `SetBrushAttributes` ‹implemented here, not yet exported by gdi32.dll›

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

- ✓ `DdEntry1` (NtGdiD3dContextCreate, Windows 2000 service 0x102B, 16 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry2` (NtGdiD3dContextDestroy, Windows 2000 service 0x102C, 4 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry3` (NtGdiD3dContextDestroyAll, Windows 2000 service 0x102D, 4 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry4` (NtGdiD3dValidateTextureStageState, Windows 2000 service 0x102E, 4 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry5` (NtGdiD3dDrawPrimitives2, Windows 2000 service 0x102F, 28 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry6` (NtGdiDdGetDriverState, Windows 2000 service 0x1030, 4 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry7` (NtGdiDdAddAttachedSurface, Windows 2000 service 0x1031, 12 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry8` (NtGdiDdAlphaBlt, Windows 2000 service 0x1032, 12 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry9` (NtGdiDdAttachSurface, Windows 2000 service 0x1033, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry10` (NtGdiDdBeginMoCompFrame, Windows 2000 service 0x1034, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry11` (NtGdiDdBlt, Windows 2000 service 0x1035, 12 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry12` (NtGdiDdCanCreateSurface, Windows 2000 service 0x1036, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry13` (NtGdiDdCanCreateD3DBuffer, Windows 2000 service 0x1037, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry14` (NtGdiDdColorControl, Windows 2000 service 0x1038, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry15` (NtGdiDdCreateDirectDrawObject, Windows 2000 service 0x1039, 4 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry16` (NtGdiDdCreateSurface, Windows 2000 service 0x103A, 32 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry17` (NtGdiDdCreateD3DBuffer, Windows 2000 service 0x103B, 32 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry18` (NtGdiDdCreateMoComp, Windows 2000 service 0x103C, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry19` (NtGdiDdCreateSurfaceObject, Windows 2000 service 0x103D, 24 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry20` (NtGdiDdDeleteDirectDrawObject, Windows 2000 service 0x103E, 4 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry21` (NtGdiDdDeleteSurfaceObject, Windows 2000 service 0x103F, 4 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry22` (NtGdiDdDestroyMoComp, Windows 2000 service 0x1040, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry23` (NtGdiDdDestroySurface, Windows 2000 service 0x1041, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry24` (NtGdiDdDestroyD3DBuffer, Windows 2000 service 0x1042, 4 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry25` (NtGdiDdEndMoCompFrame, Windows 2000 service 0x1043, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry26` (NtGdiDdFlip, Windows 2000 service 0x1044, 20 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry27` (NtGdiDdFlipToGDISurface, Windows 2000 service 0x1045, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry28` (NtGdiDdGetAvailDriverMemory, Windows 2000 service 0x1046, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry29` (NtGdiDdGetBltStatus, Windows 2000 service 0x1047, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry30` (NtGdiDdGetDC, Windows 2000 service 0x1048, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry31` (NtGdiDdGetDriverInfo, Windows 2000 service 0x1049, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry32` (NtGdiDdGetDxHandle, Windows 2000 service 0x104A, 12 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry33` (NtGdiDdGetFlipStatus, Windows 2000 service 0x104B, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry34` (NtGdiDdGetInternalMoCompInfo, Windows 2000 service 0x104C, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry35` (NtGdiDdGetMoCompBuffInfo, Windows 2000 service 0x104D, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry36` (NtGdiDdGetMoCompGuids, Windows 2000 service 0x104E, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry37` (NtGdiDdGetMoCompFormats, Windows 2000 service 0x104F, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry38` (NtGdiDdGetScanLine, Windows 2000 service 0x1050, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry39` (NtGdiDdLock, Windows 2000 service 0x1051, 12 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry40` (NtGdiDdLockD3D, Windows 2000 service 0x1052, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry41` (NtGdiDdQueryDirectDrawObject, Windows 2000 service 0x1053, 44 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry42` (NtGdiDdQueryMoCompStatus, Windows 2000 service 0x1054, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry43` (NtGdiDdReenableDirectDrawObject, Windows 2000 service 0x1055, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry44` (NtGdiDdReleaseDC, Windows 2000 service 0x1056, 4 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry45` (NtGdiDdRenderMoComp, Windows 2000 service 0x1057, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry46` (NtGdiDdResetVisrgn, Windows 2000 service 0x1058, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry47` (NtGdiDdSetColorKey, Windows 2000 service 0x1059, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry48` (NtGdiDdSetExclusiveMode, Windows 2000 service 0x105A, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry49` (NtGdiDdSetGammaRamp, Windows 2000 service 0x105B, 12 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry50` (NtGdiDdCreateSurfaceEx, Windows 2000 service 0x105C, 12 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry51` (NtGdiDdSetOverlayPosition, Windows 2000 service 0x105D, 12 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry52` (NtGdiDdUnattachSurface, Windows 2000 service 0x105E, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry53` (NtGdiDdUnlock, Windows 2000 service 0x105F, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry54` (NtGdiDdUnlockD3D, Windows 2000 service 0x1060, 8 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry55` (NtGdiDdUpdateOverlay, Windows 2000 service 0x1061, 12 argument bytes) ‹gdi32.dll (new)›
- ✓ `DdEntry56` (NtGdiDdWaitForVerticalBlank, Windows 2000 service 0x1062, 8 argument bytes) ‹gdi32.dll (new)›

## `exwsock` — WS2_32.DLL, IPHLPAPI.DLL, MSAFD.DLL  (44 exports: 43 reached by programs; 1 entry point Windows calls)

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
XP's request to the IP driver on iphlpapi's own change-notification handle
(exwsock_notify.c), which ExNtos.sys answers in front of Windows 2000's
driver (exntos_ipcodes.c): the notification ends with
ERROR_OPERATION_ABORTED; `NSPStartup` is Windows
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

- ✓ `AllocateAndGetTcpExTable2FromStack` ‹iphlpapi.dll (new)›
- ✓ `AllocateAndGetTcpExTableFromStack` ‹iphlpapi.dll (new)›
- ✓ `AllocateAndGetUdpExTable2FromStack` ‹iphlpapi.dll (new)›
- ✓ `AllocateAndGetUdpExTableFromStack` ‹iphlpapi.dll (new)›
- ✓ `CancelIPChangeNotify` ‹iphlpapi.dll (new)›
- ✓ `FreeAddrInfoW` ‹ws2_32.dll (new)›
- ✓ `GetAdaptersAddresses` ‹iphlpapi.dll (new)›
- ✓ `GetAddrInfoW` ‹ws2_32.dll (new)›
- ✓ `GetBestInterfaceEx` ‹iphlpapi.dll (new)›
- ✓ `GetExtendedTcpTable` ‹iphlpapi.dll (new)›
- ✓ `GetExtendedUdpTable` ‹iphlpapi.dll (new)›
- ✓ `GetIcmpStatisticsEx` ‹iphlpapi.dll (new)›
- ✓ `GetIcmpStatsFromStackEx` ‹iphlpapi.dll (new)›
- ✓ `GetIpStatisticsEx` ‹iphlpapi.dll (new)›
- ✓ `GetIpStatsFromStackEx` ‹iphlpapi.dll (new)›
- ✓ `GetNameInfoW` ‹ws2_32.dll (new)›
- ✓ `GetOwnerModuleFromTcp6Entry` ‹iphlpapi.dll (new)›
- ✓ `GetOwnerModuleFromTcpEntry` ‹iphlpapi.dll (new)›
- ✓ `GetOwnerModuleFromUdp6Entry` ‹iphlpapi.dll (new)›
- ✓ `GetOwnerModuleFromUdpEntry` ‹iphlpapi.dll (new)›
- ✓ `GetTcpExTable2FromStack` ‹iphlpapi.dll (new)›
- ✓ `GetTcpStatisticsEx` ‹iphlpapi.dll (new)›
- ✓ `GetTcpStatsFromStackEx` ‹iphlpapi.dll (new)›
- ✓ `GetUdpExTable2FromStack` ‹iphlpapi.dll (new)›
- ✓ `GetUdpStatisticsEx` ‹iphlpapi.dll (new)›
- ✓ `GetUdpStatsFromStackEx` ‹iphlpapi.dll (new)›
- ✓ `Icmp6CreateFile` ‹iphlpapi.dll (new)›
- ✓ `Icmp6ParseReplies` ‹iphlpapi.dll (new)›
- ✓ `Icmp6SendEcho2` ‹iphlpapi.dll (new)›
- ✓ `IcmpCloseHandle` ‹iphlpapi.dll (new)›
- ✓ `IcmpCreateFile` ‹iphlpapi.dll (new)›
- ✓ `IcmpParseReplies` ‹iphlpapi.dll (new)›
- ✓ `IcmpSendEcho` ‹iphlpapi.dll (new)›
- ✓ `IcmpSendEcho2` ‹iphlpapi.dll (new)›
- ✓ `NSPStartup` (the NLA name space provider's entry point) ‹Winsock name space provider entry point (the NS_NLA provider the installer registers)›
- ✓ `NhGetInterfaceNameFromDeviceGuid` ‹iphlpapi.dll (new)›
- ✓ `WSANSPIoctl` ‹ws2_32.dll (new)›
- ✓ `WSPStartup` (msafd.dll's, wrapped: ConnectEx, DisconnectEx, SO_UPDATE_CONNECT_CONTEXT) ‹msafd.dll (Windows XP's behaviour, repointed)›
- ✓ `do_echo_rep` ‹iphlpapi.dll (new)›
- ✓ `do_echo_req` ‹iphlpapi.dll (new)›
- ✓ `freeaddrinfo` ‹ws2_32.dll (new)›
- ✓ `getaddrinfo` ‹ws2_32.dll (new)›
- ✓ `getnameinfo` ‹ws2_32.dll (new)›
- ✓ `register_icmp` ‹iphlpapi.dll (new)›

## `exrpcrt4` — RPCRT4.DLL  (13 exports: 12 reached by programs; 1 ExWrapper interface)

RPC runtime additions

- ✓ `I_RpcBindingInqLocalClientPID` ‹rpcrt4.dll (new)›
- ✓ `I_RpcExceptionFilter` ‹rpcrt4.dll (new)›
- ✓ `RpcBindingSetAuthInfoExW` ‹rpcrt4.dll (Windows XP's behaviour, repointed)›
- ✓ `RpcServerInqCallAttributesW` ‹rpcrt4.dll (new)›
- ✓ `RpcServerRegisterIfEx` ‹rpcrt4.dll (Windows XP's behaviour, repointed)›
- ✓ `RpcErrorEndEnumeration` ‹rpcrt4.dll (new)›
- ✓ `RpcErrorGetNextRecord` ‹rpcrt4.dll (new)›
- ✓ `RpcErrorLoadErrorInfo` ‹rpcrt4.dll (new)›
- ✓ `RpcErrorSaveErrorInfo` ‹rpcrt4.dll (new)›
- ✓ `RpcErrorStartEnumeration` ‹rpcrt4.dll (new)›
- ✓ `RpcServerUnregisterIfEx` ‹rpcrt4.dll (new)›
- ✓ `RpcServerInqCallAttributesA` ‹rpcrt4.dll (new)›
- ✓ `ExRpcrt4CallingProcess` (whose local call the calling thread is answering) ‹ExWrapper interface (imported by ExMsi.dll)›

## `exmsi` — MSI.DLL  (3 exports: 1 ExWrapper interface; 2 superseded)

Two functions of Windows Installer 3.0 for machines that still have an older one, and ExWrapper's part of
Windows Installer 4.5: a package is told the Windows that its program sees (`modules/exmsi/exmsi_private.h`,
DEFERRED_LOWLEVEL.md B53).

- ✓ `MsiMessageBoxExW` ‹superseded: Windows Installer 4.5, which the package installs, exports it›
- ✓ `MsiSourceListEnumSourcesW` ‹superseded: Windows Installer 4.5, which the package installs, exports it›
- ✓ `ExMsiEngineStartup` (ExKernel calls it in every program that has loaded msi.dll) ‹ExWrapper interface›

## `exole` — OLE32.DLL  (6 exports: 5 reached by programs; 1 superseded)

COM/OLE additions. The augmented ole32 forwards the new names here; the redirected exports are
existing ole32 exports that lead here and call the genuine Windows 2000 routine (kept at the
ordinal-only aliases 1100 / 1101).

- ✓ `CoFreeUnusedLibrariesEx` ‹superseded: Windows 2000's own ole32.dll exports it›
- ✓ `CoGetProcessIdentifier` ‹ole32.dll (new)›
- ✓ `CoRegisterInitializeSpy` (XP's per-thread IInitializeSpy chain) ‹ole32.dll (new)›
- ✓ `CoRevokeInitializeSpy` ‹ole32.dll (new)›

Redirected (the genuine routines at the ordinal-only aliases 1100 / 1101):

- ✓ `StgCreateStorageEx` (Windows XP's STGOPTIONS version 2: checked in XP's order, then the ‹ole32.dll (Windows XP's behaviour, repointed)›
  genuine routine with the version-1 equivalent; a template file's EFS encryption carried over)
- ✓ `StgOpenStorageEx` (STGOPTIONS version 2; the sector size reported back into the block) ‹ole32.dll (Windows XP's behaviour, repointed)›

## `exdnsapi` — DNSAPI.DLL  (6 exports: 6 reached by programs)

DNS resolver additions

- ✓ `DnsFree` ‹dnsapi.dll (new)›
- ✓ `DnsQueryConfigDword` ‹dnsapi.dll (new)›
- ✓ `DnsSetConfigDword` ‹dnsapi.dll (new)›
- ✓ `DnsFreeConfigStructure` ‹dnsapi.dll (new)›
- ✓ `DnsQueryConfig` ‹dnsapi.dll (Windows XP's behaviour, repointed)›
- ✓ `DnsQueryConfigAllocEx` ‹dnsapi.dll (new)›

## `exoleaut` — OLEAUT32.DLL  (79 exports: 79 reached by programs)

OLE Automation additions of Windows XP: the 64-bit integer VARIANT types VT_I8 / VT_UI8
and SetOaNoCache. The augmented oleaut32 forwards the XP-only entry points here by name
and at XP's own ordinals; the redirected ones are existing oleaut32 exports that lead
here and hand every request without a 64-bit integer to the genuine Windows 2000 routine
(SafeArrayCreateVector then records the vector's element type, as XP's does for every
vector).

- ✓ `SetOaNoCache` (ordinal 327) ‹oleaut32.dll (new)›
- ✓ `VarCyMulI8` ‹oleaut32.dll (new)›
- ✓ `VarI8FromUI1` ‹oleaut32.dll (new)›
- ✓ `VarI8FromI2` ‹oleaut32.dll (new)›
- ✓ `VarI8FromR4` ‹oleaut32.dll (new)›
- ✓ `VarI8FromR8` ‹oleaut32.dll (new)›
- ✓ `VarI8FromCy` ‹oleaut32.dll (new)›
- ✓ `VarI8FromDate` ‹oleaut32.dll (new)›
- ✓ `VarI8FromStr` ‹oleaut32.dll (new)›
- ✓ `VarI8FromDisp` ‹oleaut32.dll (new)›
- ✓ `VarI8FromBool` ‹oleaut32.dll (new)›
- ✓ `VarI8FromI1` ‹oleaut32.dll (new)›
- ✓ `VarI8FromUI2` ‹oleaut32.dll (new)›
- ✓ `VarI8FromUI4` ‹oleaut32.dll (new)›
- ✓ `VarI8FromDec` ‹oleaut32.dll (new)›
- ✓ `VarI8FromUI8` ‹oleaut32.dll (new)›
- ✓ `VarI2FromI8` ‹oleaut32.dll (new)›
- ✓ `VarI2FromUI8` ‹oleaut32.dll (new)›
- ✓ `VarI4FromI8` ‹oleaut32.dll (new)›
- ✓ `VarI4FromUI8` ‹oleaut32.dll (new)›
- ✓ `VarR4FromI8` ‹oleaut32.dll (new)›
- ✓ `VarR4FromUI8` ‹oleaut32.dll (new)›
- ✓ `VarR8FromI8` ‹oleaut32.dll (new)›
- ✓ `VarR8FromUI8` ‹oleaut32.dll (new)›
- ✓ `VarDateFromI8` ‹oleaut32.dll (new)›
- ✓ `VarDateFromUI8` ‹oleaut32.dll (new)›
- ✓ `VarCyFromI8` ‹oleaut32.dll (new)›
- ✓ `VarCyFromUI8` ‹oleaut32.dll (new)›
- ✓ `VarBstrFromI8` ‹oleaut32.dll (new)›
- ✓ `VarBstrFromUI8` ‹oleaut32.dll (new)›
- ✓ `VarBoolFromI8` ‹oleaut32.dll (new)›
- ✓ `VarBoolFromUI8` ‹oleaut32.dll (new)›
- ✓ `VarUI1FromI8` ‹oleaut32.dll (new)›
- ✓ `VarUI1FromUI8` ‹oleaut32.dll (new)›
- ✓ `VarDecFromI8` ‹oleaut32.dll (new)›
- ✓ `VarDecFromUI8` ‹oleaut32.dll (new)›
- ✓ `VarI1FromI8` ‹oleaut32.dll (new)›
- ✓ `VarI1FromUI8` ‹oleaut32.dll (new)›
- ✓ `VarUI2FromI8` ‹oleaut32.dll (new)›
- ✓ `VarUI2FromUI8` ‹oleaut32.dll (new)›
- ✓ `VarUI4FromI8` ‹oleaut32.dll (new)›
- ✓ `VarUI4FromUI8` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromI8` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromUI1` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromI2` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromR4` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromR8` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromCy` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromDate` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromStr` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromDisp` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromBool` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromI1` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromUI2` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromUI4` ‹oleaut32.dll (new)›
- ✓ `VarUI8FromDec` ‹oleaut32.dll (new)›

Redirected (Windows XP's handling of VT_I8 / VT_UI8; the genuine routines at the
ordinal-only aliases 1100..1122):

- ✓ `VariantClear` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `VariantCopy` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `VariantCopyInd` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `VariantChangeType` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `VariantChangeTypeEx` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayCreate` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayCreateEx` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayCreateVector` (every vector records its element type, as on XP) ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayCreateVectorEx` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayDestroy` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayDestroyData` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayCopy` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayCopyData` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayPutElement` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayGetElement` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SafeArrayRedim` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SysAllocString` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SysAllocStringLen` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SysAllocStringByteLen` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SysReAllocString` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SysReAllocStringLen` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `SysFreeString` ‹oleaut32.dll (Windows XP's behaviour, repointed)›
- ✓ `DispCallFunc` (64-bit integer arguments and results, as on XP) ‹oleaut32.dll (Windows XP's behaviour, repointed)›

## `excrypt` — CRYPT32.DLL  (6 exports: 6 reached by programs)

Windows XP's crypt32 behaviour (reverse-engineered from XP SP3's crypt32 5.131.2600.5512). The
augmented crypt32 forwards the conversions XP added here by name and at XP's own ordinals; the
redirected export is an existing crypt32 export that leads here and calls the genuine Windows
2000 routine (kept at the ordinal-only alias 1100) the way XP's does.

- ✓ `CryptBinaryToStringA` (ordinal 1131; Base64 with or without PEM headers, hex dumps) ‹crypt32.dll (new)›
- ✓ `CryptBinaryToStringW` (ordinal 1132) ‹crypt32.dll (new)›
- ✓ `CryptStringToBinaryA` (ordinal 1218; Base64 / PEM / hex dump / binary, the "any" formats) ‹crypt32.dll (new)›
- ✓ `CryptStringToBinaryW` (ordinal 1219) ‹crypt32.dll (new)›

Redirected (the genuine routine at the ordinal-only alias 1100):

- ✓ `CryptProtectData` (the description is optional, as on XP: a NULL one is stored empty) ‹crypt32.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptSIPRetrieveSubjectGuidForCatalogFile` ‹crypt32.dll (new)›

Windows XP SP3's SHA-2 certificate signatures need no crypt32 function: Windows 2000's crypt32
verifies a signature with the same code as XP SP3's, and what XP SP3 added is ten entries of its
algorithm table (sha256 / sha384 / sha512, their NoSign and RSA signatures with the provider type
PROV_RSA_AES, and the SERIALNUMBER attribute). The installer registers exactly those through
crypt32's own `CryptRegisterOIDInfo` (`modules/exsetupgui/exoidinfo.c`), and crypt32 then verifies
through ExAdvapi's PROV_RSA_AES provider -- `test/certsha2test.c`, the same answers as XP SP3.

## `exnls` — KERNEL32.DLL locale functions  (59 exports: 59 reached by programs)

Windows XP's invariant locale (`LOCALE_INVARIANT`, LCID 0x007F). The augmented kernel32
redirects these existing exports here (originals at its ordinal-only aliases 1102..1131);
every locale but the invariant one passes through to the genuine Windows 2000 routine --
except for the locale types Windows 2000's locale.nls has no field for, which every locale
now answers: through `GetLocaleInfoW` / `GetLocaleInfoA` Windows XP's `LOCALE_IGEOID` and
Windows Vista's `LOCALE_SNAME` .. `LOCALE_SLANGDISPLAYNAME`, through `GetCalendarInfoW` /
`GetCalendarInfoA` Vista's `CAL_SSHORTESTDAYNAME1..7` (Vista SP2's own values, see below).

- ✓ `CompareStringA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `CompareStringW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumCalendarInfoA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumCalendarInfoExA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumCalendarInfoExW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumCalendarInfoW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumDateFormatsA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumDateFormatsExA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumDateFormatsExW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumDateFormatsW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumTimeFormatsA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `EnumTimeFormatsW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetCalendarInfoA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetCalendarInfoW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetCurrencyFormatA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetCurrencyFormatW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetDateFormatA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetDateFormatW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetLocaleInfoA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetLocaleInfoW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetNumberFormatA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetNumberFormatW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetStringTypeA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetStringTypeExA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetStringTypeExW` (Windows 2000's validates its locale, unlike GetStringTypeW, and refused 0x007F) ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetTimeFormatA` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetTimeFormatW` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `IsValidLocale` ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `LCMapStringA` (flags untouched, `LCMAP_LINGUISTIC_CASING` included: Windows 2000 implements it as XP does) ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `LCMapStringW` (likewise) ‹kernel32.dll (Windows XP's behaviour, repointed)›

Windows Vista's locale names, named-locale functions and preferred UI languages
(`modules/exnls/exnls_names.c`, `exnls_namedex.c`, `exnls_uilang.c`; DEFERRED_LOWLEVEL.md B20).
Reverse engineered from Vista SP2's kernel32 6.0.6002.18005 and ntdll with Microsoft's symbols.
A name becomes the LCID Vista gives it, and Windows 2000's own locale engine answers: every
value Windows 2000 has, the user's settings included, is Windows 2000's -- `GetLocaleInfoEx(L"de-DE", ...)`
and `GetLocaleInfoW(0x0407, ...)` always agree. What Windows 2000 has no field for (the names,
Vista's neutral languages, the types Vista added) is Vista SP2's own data
(`exnls_vista_locales.c`, written by `tools/gen_exnls_vista_locales.py` from Vista's locale.nls:
221 locales with their sorts, 117 neutral languages); all 126 locales of Windows 2000 have a
Vista name, and a name is offered only for a locale the machine serves.

- ✓ `LocaleNameToLCID` (Vista's name rules: letters, digits, '-' and '_', at most 84, case ignored; NULL the user's locale, "" the invariant one, "!x-sys-default-locale" the system's) ‹kernel32.dll (new)›
- ✓ `LCIDToLocaleName` (Vista's: `LOCALE_SNAME` of any locale Windows 2000 serves; flags must be 0) ‹kernel32.dll (new)›
- ✓ `IsValidLocaleName` (a locale this machine serves; the special names are not names) ‹kernel32.dll (new)›
- ✓ `GetUserDefaultLocaleName` (Vista's buffer errors: ERROR_CANNOT_COPY from the session cache, ERROR_INSUFFICIENT_BUFFER when impersonating) ‹kernel32.dll (new)›
- ✓ `GetSystemDefaultLocaleName` (no size query, as on Vista) ‹kernel32.dll (new)›
- ✓ `ResolveLocaleName` (Windows 7's: the longest prefix that is a locale, a neutral language taken to its default locale) ‹kernel32.dll (new)›
- ✓ `EnumSystemLocalesEx` (Vista's reading of Nls\Locale, its Alternate Sorts and Language Groups: Windows locales whose language group is installed, then the alternate sorts) ‹kernel32.dll (new)›
- ✓ `GetLocaleInfoEx` (Vista's checks, then Windows 2000's GetLocaleInfoW for the locale) ‹kernel32.dll (new)›
- ✓ `GetCalendarInfoEx` ‹kernel32.dll (new)›
- ✓ `CompareStringEx` (Vista's flag checks; LINGUISTIC_IGNORECASE / LINGUISTIC_IGNOREDIACRITIC through Vista's LongCompareStringW, ported; NORM_LINGUISTIC_CASING sorts with the locale's own sort: B20) ‹kernel32.dll (new)›
- ✓ `LCMapStringEx` (case and width mappings without a name from the invariant locale, as on Vista; LCMapStringWorker's argument and flag checks; sort keys with LINGUISTIC_IGNORECASE / LINGUISTIC_IGNOREDIACRITIC through Vista's MapSortKey, ported) ‹kernel32.dll (new)›
- ✓ `GetDateFormatEx` (Vista's 255-character picture limit and its Hijri calendar override) ‹kernel32.dll (new)›
- ✓ `GetTimeFormatEx` ‹kernel32.dll (new)›
- ✓ `GetNumberFormatEx` (a value that is its own output buffer refused, as on Vista) ‹kernel32.dll (new)›
- ✓ `GetCurrencyFormatEx` (likewise) ‹kernel32.dll (new)›
- ✓ `GetNLSVersion` (Vista's structure and flag checks; NT 5.0's sort-table version) ‹kernel32.dll (new)›
- ✓ `GetNLSVersionEx` (and `dwEffectiveId`, the locale whose sort is used) ‹kernel32.dll (new)›
- ✓ `GetSystemPreferredUILanguages` (the installation's language, by name or as four hexadecimal digits; Vista's flag checks) ‹kernel32.dll (new)›
- ✓ `GetUserPreferredUILanguages` (the user's MUI language) ‹kernel32.dll (new)›
- ✓ `GetThreadPreferredUILanguages` (thread, user and system lists merged without repeats, neutral parents and console fallbacks as Vista's ntdll adds them) ‹kernel32.dll (new)›
- ✓ `SetThreadPreferredUILanguages` (up to five per thread, kept in a TLS slot ExNls frees when the thread ends) ‹kernel32.dll (new)›

Windows Vista's linguistic string search (`modules/exnls/exnls_findnls.c`, `exnls_sorttables.c`;
DEFERRED_LOWLEVEL.md B20): Vista SP2's own search code (FindNLSStringWorker and its four searches,
77E3FC15..), ported, over the sorting weights Windows 2000's own CompareStringW uses for the locale
in this process -- the named sort sections it maps, the per-locale exception and ideograph tables
csrss builds included -- so it finds exactly what CompareStringW calls equal. Compared with Vista's
code in the CPU emulator on Windows 2000's tables: 77,953 searches in 27 locales identical.

- ✓ `FindNLSString` (FIND_FROMSTART / FROMEND / STARTSWITH / ENDSWITH with every comparison flag; Vista's argument, flag and locale errors and its quirks; an expansion is its own entry under NORM_IGNORENONSPACE, as Windows 2000 sorts it) ‹kernel32.dll (new)›
- ✓ `FindNLSStringEx` (by locale name; the version information, reserved and sort handle unused, as on Vista) ‹kernel32.dll (new)›

Windows Vista's linguistic comparison flags (`modules/exnls/exnls_linguistic.c`, `exnls_compare.c`,
`exnls_sortkey.c`; DEFERRED_LOWLEVEL.md B20): CompareStringEx and LCMapStringEx check every request's
flags as Vista SP2's CompareStringWorker / LCMapStringWorker do; LINGUISTIC_IGNORECASE and
LINGUISTIC_IGNOREDIACRITIC run Vista SP2's own comparison (LongCompareStringW) and sort-key
(MapSortKey) engines, ported, over the weights Windows 2000's CompareStringW uses for the locale;
NORM_LINGUISTIC_CASING, which .NET Framework 4 passes with every comparison, sorts with the locale's
own sort (Windows 2000 has no Turkish / Azeri variant). Compared with Vista's code in the CPU
emulator on Windows 2000's tables: every comparison, sort key and flag check in 28 locales identical,
but for the Vietnamese expansions where Vista reads past its buffer (held to consistency instead).

Windows Vista's ordinal comparison and its enumerations with the caller's lParam
(`modules/exnls/exnls_ordinal.c`, `exnls_enumex.c`; DEFERRED_LOWLEVEL.md B20). Compared with Vista's
code in the CPU emulator (CompareStringOrdinal: 20,000 cases identical) and, on Windows 2000, with
Windows 2000's own RtlCompareUnicodeString and LCID enumerations.

- ✓ `CompareStringOrdinal` (Vista SP2's kernel32 and ntdll code -- RtlCompareUnicodeStrings -- with Windows 2000's own upper case, ntdll's RtlUpcaseUnicodeChar: the file system's comparison of names; Vista's errors) ‹kernel32.dll (new)›
- ✓ `EnumDateFormatsExEx` (by locale name; Windows 2000's EnumDateFormatsExW values, the caller's lParam with each; Vista's flag checks) ‹kernel32.dll (new)›
- ✓ `EnumTimeFormatsEx` (likewise, Windows 2000's EnumTimeFormatsW values) ‹kernel32.dll (new)›
- ✓ `EnumCalendarInfoExEx` (likewise, Windows 2000's EnumCalendarInfoExW values; Vista's CAL_SSHORTESTDAYNAME1..7 for every calendar of the locale; a non-NULL lpReserved refused) ‹kernel32.dll (new)›
- ✓ `GetDurationFormat` (Vista SP2's ParseDuration and NlsPadInt64ToUnicodeStr, ported: a tick count or a SYSTEMTIME with a picture or the locale's LOCALE_SDURATION; the NUL always inside the buffer, where Vista writes one past it) ‹kernel32.dll (new)›
- ✓ `GetDurationFormatEx` (likewise, by locale name; compared with Vista's code in the CPU emulator: 86,347 calls identical) ‹kernel32.dll (new)›

## `exurlmon` — URLMON.DLL  (5 exports: 5 reached by programs)

Internet Explorer's feature control, which came with Windows XP SP2 (Internet Explorer 6 SP2)
and which no Internet Explorer for Windows 2000 has -- not even 6 SP1, the last one, which
ExWrapper's setup requires. Reverse engineered from XP SP3's urlmon.dll 6.0.2900.5512 and held
to it in an emulator (`test/host/exurlmon_hosttest.py`); the augmented urlmon forwards the names
here by name. Outlook's Social Connector imports `CoInternetSetFeatureEnabled` statically.

- ✓ `CoInternetSetFeatureEnabled` (per process, per thread, per zone; E_FAIL for features 19 and later, as XP SP3) ‹urlmon.dll (new)›
- ✓ `CoInternetIsFeatureEnabled` (the four FeatureControl registry keys in XP's order, Security_HKLM_only) ‹urlmon.dll (new)›
- ✓ `CoInternetIsFeatureEnabledForUrl` (the feature's URL action asked of the machine's own security manager) ‹urlmon.dll (new)›
- ✓ `CoInternetFeatureSettingsChanged` (the next call reloads the registry settings) ‹urlmon.dll (new)›
- ✓ `CoInternetIsFeatureZoneElevationEnabled` (whether a page may follow a link into a zone with more rights; asks the user where Internet Explorer does, in Windows' language -- `exurlmon_zonequestion.c`) ‹urlmon.dll (new)›

(`CreateURLMonikerEx`, which InfoPath imports, is Internet Explorer 6 SP1's own.)

## `exdbghelp` — DBGHELP.DLL minidumps  (2 exports: 2 reached by programs)

Windows XP's minidump writer and reader, which Windows 2000's dbghelp.dll (5.0.2195) lacks:
Windows XP's error reporting (`faultrep.dll`) and Office 2010's crash reporter (`DW20.EXE`) look
both up in the system's dbghelp.dll and send their reports without a minidump when they are
missing. Reverse engineered from XP SP3's dbghelp.dll 5.1.2600.5512 together with the
live-system provider it uses on Windows 2000 (threads from a Toolhelp snapshot, modules from
psapi); the augmented dbghelp forwards both names here. Given the same process and arguments it
writes the same file, byte for byte, as Windows XP's dbghelp.dll on Windows 2000
(`test/minidumptest.c` compares the two on the target; `test/host/exdbghelp_hosttest.py` holds
every dump type, the callbacks and the failure paths to a model of XP's rules).

- ✓ `MiniDumpWriteDump` (every MINIDUMP_TYPE XP's writer knows, 0x7FF; exceptions from the caller or the target; user streams; the include, module, thread and memory callbacks) ‹dbghelp.dll (new)›
- ✓ `MiniDumpReadDumpStream` ‹dbghelp.dll (new)›

## `exspool` — WINSPOOL.DRV  (4 exports: 4 reached by programs)

Windows XP's printer DEVMODE check, which Windows 2000's winspool.drv lacks: Office 2010's
MSO.DLL looks `IsValidDevmodeW` up in winspool.drv (Word, Excel, PowerPoint, Publisher) and checks
the printer DEVMODE stored in a document with it before printing. Reverse engineered from XP
SP3's winspool.drv 5.1.2600.5512 (its field table byte for byte); the augmented winspool.drv
forwards both names here. Held to XP's own functions by `test/host/exspool_hosttest.py` (result,
last error and the whole buffer, in one emulator) and on Windows XP and Windows 2000 by
`test/devmodetest.c`.

Windows XP SP2's `APD_COPY_FROM_DIRECTORY` for AddPrinterDriverEx: a printer driver's files taken
from the folders its DRIVER_INFO names, where Windows 2000's spooler reads them only from the
printer driver directory. Read from XP SP3's localspl.dll with its symbols (LocalAddPrinterDriverEx,
ValidateDriverInfo, IsLocalFile, CreateInternalDriverFileArray); ExSpool stages the files where
Windows 2000's spooler reads them, as the caller, calls Windows 2000's own function (kept at
winspool.drv's ordinal-only aliases 1100 / 1101) and leaves the printer driver directory as it was.
The XPS Document Writer of .NET Framework 3.0's XML Paper Specification pack installs this way.
Tested on Windows XP and Windows 2000 by `test/printdrivertest.c`.

- ✓ `IsValidDevmodeW` (the fixed header, dmSize + dmDriverExtra inside the buffer, a DWORD-aligned public part before driver data, every field in dmFields inside dmSize -- else FALSE, ERROR_INVALID_DATA; a device or form name without a NUL gets one in its last character; unreadable or read-only names: FALSE, STATUS_ACCESS_VIOLATION, as XP's exception handler answers) ‹winspool.drv (new)›
- ✓ `IsValidDevmodeA` (the same over DEVMODEA) ‹winspool.drv (new)›
- ✓ `AddPrinterDriverExA` (with APD_COPY_FROM_DIRECTORY: the server name and the DRIVER_INFO's strings made wide in the ANSI code page, then the wide function; without it, Windows 2000's own) ‹winspool.drv (Windows XP's behaviour, repointed)›
- ✓ `AddPrinterDriverExW` (with APD_COPY_FROM_DIRECTORY for the local spooler: levels 2, 3, 4 and 6 (else ERROR_INVALID_LEVEL), driver and configuration files local -- a UNC path naming another machine than this one by NetBIOS name, DNS name or address: ERROR_INVALID_PARAMETER --, every named file copied as the caller into the printer driver directory (a name met twice once; a file already there set aside and put back), Windows 2000's own function without the flag, the copies removed, its result and last error returned; without the flag or for a remote spooler, Windows 2000's own) ‹winspool.drv (Windows XP's behaviour, repointed)›

## `exversion` — KERNEL32.DLL version functions  (5 exports: 5 reached by programs)

kernel32's version functions, answered by the module that asks. The augmented kernel32 forwards
the five names here and keeps Windows 2000's own at the ordinal-only aliases 1132..1136. A module
whose version resource gives a product the module entry `*` of
`HKLM\SOFTWARE\ExWrapper\AppCompat` names (`5.1.2600.3 product=14,49,6.0.5824`, `ExCompatCfg
/preset office2010`, `/preset chrome49`, `/preset xpsep`: Office 2010's MSO.DLL, GROOVEEX.DLL and
the rest, Google Chrome 49's modules, and the XPS Essentials Pack's -- its XPS Document Writer
driver mxdwdrv.dll refuses to load below Windows XP SP2; a product is the leading numbers of a
product version, `6.0.5824` that build alone) sees that version -- Windows XP SP3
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

- ✓ `GetVersion` (XP's packing of major, minor, build and platform: 0x0A280105 for Windows XP SP3) ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetVersionExW` (OSVERSIONINFOW / OSVERSIONINFOEXW, else ERROR_INSUFFICIENT_BUFFER; the policy's -- or, for the Direct3D runtime in a program given another version, the running system's -- version and "Service Pack N", written over the caller's own bytes as XP's RtlGetVersion writes; an empty service-pack text where the system has none; no Terminal Server suite on a workstation; the machine's platform, suite and product type) ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `GetVersionExA` (OSVERSIONINFOA / OSVERSIONINFOEXA over GetVersionExW, the text through RtlUnicodeStringToAnsiString; TRUE when that conversion succeeds) ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `VerifyVersionInfoW` (RtlVerifyVersionInfo: the suite only when the type mask asks, VER_AND / VER_OR; major, minor, service-pack major and minor in order with the condition handed down; the minor version and service-pack minor compared as decimal text; build, platform and product type each on its own; marked and unmarked condition masks; STATUS_INVALID_PARAMETER -> ERROR_BAD_ARGUMENTS, STATUS_REVISION_MISMATCH -> ERROR_OLD_WIN_VERSION) ‹kernel32.dll (Windows XP's behaviour, repointed)›
- ✓ `VerifyVersionInfoA` (the members -- not the text -- copied into an OSVERSIONINFOEXW for VerifyVersionInfoW) ‹kernel32.dll (Windows XP's behaviour, repointed)›

## `exads` — ACTIVEDS.DLL  (2 exports: 2 reached by programs)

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

- ✓ `BinarySDToSecurityDescriptor` (#29: a binary SD -- self-relative or absolute -- as a new SecurityDescriptor in a VT_DISPATCH VARIANT: owner and group named with LookupAccountSidW, "DOMAIN\name" or the name alone, else the SID's text; Revision, Control; the DACL and SACL as AccessControlLists of AccessControlEntries in the ACL's order, named together, an unnamed SID as its text; E_FAIL for no SD or an ACL with a compound ACE) ‹activeds.dll (new)›
- ✓ `SecurityDescriptorToBinarySD` (#30: an IADsSecurityDescriptor in a VT_DISPATCH VARIANT as a self-relative SD from AllocADsMem: the object's revision and settable control bits, owner and group (none when empty, the defaulted flag when "defaulted"), the DACL -- an empty one for DaclDefaulted without a list -- and the SACL in canonical order; E_INVALIDARG for alarm and compound ACEs, ERROR_INVALID_ACL for unknown types, ERROR_INVALID_SID for a trustee that is neither a known name nor a SID, E_FAIL for anything but an object) ‹activeds.dll (new)›

## `exhid` — HID.DLL  (3 exports: 3 reached by programs)

Windows XP's three HID report functions, which Windows 2000's hid.dll does not
have; the augmented hid.dll forwards them by name. SDL (Steam's controller
support) looks up every HidD_ function it uses and gives HID up -- unloading
hid.dll -- when one is missing. Windows XP's code (hid.dll 5.1.2600.5512):
one synchronous request to the HID class driver on the caller's handle, 1 or
0 in EAX, the driver's error as the last error. Windows 2000's HID class
driver does not know the three requests and answers ERROR_INVALID_FUNCTION, as
Windows XP's answers for a device without such reports (exhid.c).

- ✓ `HidD_GetInputReport` (IOCTL_HID_GET_INPUT_REPORT, 0xB01A2: the report into the caller's buffer) ‹hid.dll (new)›
- ✓ `HidD_SetOutputReport` (IOCTL_HID_SET_OUTPUT_REPORT, 0xB0195: the caller's report to the device) ‹hid.dll (new)›
- ✓ `HidD_GetMsGenreDescriptor` (IOCTL_HID_GET_MS_GENRE_DESCRIPTOR, 0xB01E6: the descriptor into the caller's buffer) ‹hid.dll (new)›

## `exwbem` — WMI's locator class (CLSID_WbemLocator), a COM server in system32\wbem  (4 exports: 4 entry points Windows calls)

No exported API functions: programs reach it through COM (`CoCreateInstance`
of CLSID_WbemLocator, or WbemScripting's SWbemLocator, which creates it).
ExWbem.dll is the class's registered server while ExWrapper is installed and
wraps Windows 2000's own locator (the wbemprox.dll registered before).

- ✓ `IWbemLocator::ConnectServer` with Windows XP SP3's CLocator::ConnectServer around Windows 2000's: WBEM_E_INVALID_PARAMETER for a missing namespace or result pointer; one retry 5 s after RPC_S_CALL_FAILED; **WBEM_FLAG_CONNECT_USE_MAX_WAIT** (0x80) -- refused by Windows 2000's locator -- accepted as on XP: the connection's outstanding call cancelled after 60 s (CoEnableCallCancellation, a timeout thread, CoGetCancelObject / ICancelMethodCalls::Cancel), the flag not passed on; WBEM_FLAG_CONNECT_REPOSITORY_ONLY / WBEM_FLAG_CONNECT_PROVIDERS answered by Windows 2000's locator (its WMI service has no such modes)
- ✓ `QueryInterface` (IUnknown, IWbemLocator), the class factory (CLASS_E_NOAGGREGATION, LockServer), `DllCanUnloadNow`, `DllRegisterServer` / `DllUnregisterServer` (the class's previous server kept in `ExWrapperPreviousServer` and put back)
- ✓ Windows XP's proxy of a namespace (`IWbemServices`, {D68AF00A-29CB-43FA-8504-CE99A996D9EA}): ordinary strings in place of BSTRs; queries with LIKE in `ExecQuery`, `ExecQueryAsync`, `ExecNotificationQuery` and `ExecNotificationQueryAsync`, with their enumerators and sinks (DEFERRED_LOWLEVEL.md A34)
- ✓ The class of the WMI service's event system (CLSID_WbemEventSubsystem): Windows 2000's own wbemess.dll, in whose queries LIKE is known then -- those of permanent subscriptions and of events that are counted (A34)
- ✓ `WbemObjectTextSrc` and the maker of WMI objects ({78103FB7-AED7-4066-8BCD-30BB27B02331}); `IWbemDecoupledRegistrar` and `IWbemDecoupledBasicEventProvider`, a program's own provider (A34)
- ✓ `DllCanUnloadNow` ‹COM server entry point›
- ✓ `DllGetClassObject` ‹COM server entry point›
- ✓ `DllRegisterServer` ‹COM server entry point›
- ✓ `DllUnregisterServer` ‹COM server entry point›
## `exwmiutils` — wbem\wmiutils.dll, Windows XP's WMI path and WQL parsers (a COM server)  (4 exports: 4 reached by programs)

Windows XP's WMI utility classes -- the object path parser (WbemDefPath) and the WQL query parser -- that Windows 2000's WMI lacks; Office's OSPP.VBS uses them. Programs reach them through COM (the installer registers the classes); the DLL's own exports are the COM server's entry points.

- ✓ `DllCanUnloadNow` ‹wbem\wmiutils.dll itself›
- ✓ `DllGetClassObject` ‹wbem\wmiutils.dll itself›
- ✓ `DllRegisterServer` ‹wbem\wmiutils.dll itself›
- ✓ `DllUnregisterServer` ‹wbem\wmiutils.dll itself›
## `excore` — ExCore.dll, the modules' shared core (ExWrapper's own interface)  (19 exports: 19 ExWrapper interfaces)

The helpers every module shares -- the ANSI/UTF-16 conversions in the system's own code page, NTSTATUS to Win32 errors, ntdll routine lookup, the process heap -- imported by the other modules, never by programs.

- ✓ `ExCoreAnsiToWide` ‹ExWrapper interface (imported by ExAdvapi.dll, ExKernel.dll, ExNtdll.dll, ExShell.dll, ExShlwap.dll, ExUser.dll, ExWsock.dll)›
- ✓ `ExCoreFindImportSlot` ‹ExWrapper interface (imported by ExAdvapi.dll, ExComctl.dll, ExKernel.dll, ExMsi.dll, ExWbem.dll)›
- ✓ `ExCoreFormatA` ‹ExWrapper interface›
- ✓ `ExCoreFormatW` ‹ExWrapper interface (imported by ExAdvapi.dll, ExNtdll.dll, ExWmiPrv.exe)›
- ✓ `ExCoreGetNtRoutine` ‹ExWrapper interface (imported by ExAdvapi.dll, ExKernel.dll, ExNtdll.dll, ExRpcrt4.dll, ExUser.dll, ExWbem.dll, ExWsock.dll)›
- ✓ `ExCoreGetProcessImagePath` ‹ExWrapper interface (imported by ExAdvapi.dll, ExKernel.dll, ExNtdll.dll)›
- ✓ `ExCoreInitialize` ‹ExWrapper interface›
- ✓ `ExCoreRedirectImport` ‹ExWrapper interface (imported by Bcrypt.dll, ExAdvapi.dll, ExComctl.dll, ExKernel.dll, ExMsi.dll, ExSetup.dll, ExShell.dll, ExWbem.dll, ExWinlogon.dll)›
- ✓ `ExCoreSetLastErrorFromNtStatus` ‹ExWrapper interface (imported by ExAdvapi.dll, ExKernel.dll, ExNtdll.dll, ExUser.dll)›
- ✓ `ExCoreWideToAnsi` ‹ExWrapper interface (imported by ExAdvapi.dll, ExKernel.dll, ExRpcrt4.dll, ExSetup.dll, ExShell.dll, ExShlwap.dll, ExWsock.dll)›
- ✓ `ExCoreReportSessionChange` ‹ExWrapper interface (imported by ExWinlogon.dll)›
- ✓ `ExCoreWatchSessionChanges` ‹ExWrapper interface (imported by ExAdvapi.dll, ExUser.dll)›
- ✓ `ExCoreReadSessionUser` ‹ExWrapper interface (imported by ExAdvapi.dll)›
- ✓ `ExCoreRecordSessionUser` ‹ExWrapper interface (imported by ExWinlogon.dll)›
- ✓ `ExCorePinModuleForProcessLifetime` ‹ExWrapper interface (imported by ExComctl.dll, ExKernel.dll, ExNtdll.dll, ExSetup.dll, ExShell.dll, ExWbem.dll)›
- ✓ `ExCoreGuardedCall` ‹ExWrapper interface (imported by ExAdvapi.dll, ExCrypt.dll, ExNtdll.dll, ExSetup.dll, ExUser.dll, ExWbem.dll, ExWinlogon.dll, ncobjapi.dll)›
- ✓ `ExCoreGuardedCallFiltered` ‹ExWrapper interface (imported by ExRpcrt4.dll)›
- ✓ `ExCoreIsOnlyThread` ‹ExWrapper interface (imported by ExAds.dll, ExAdvapi.dll, ExGdi.dll, ExKernel.dll, ExNtdll.dll, ExOle.dll, ExShell.dll, ExUser.dll, ExWsock.dll)›
- ✓ `ExCoreAskService` ‹ExWrapper interface (imported by ExAdvapi.dll, ExKernel.dll)›
## `extrust` — wintrust.dll, Windows XP's catalog administrator functions  (5 exports: 5 reached by programs)

Windows XP's removal of an installed catalog and its path resolution (CryptCATAdminRemoveCatalog, CryptCATAdminResolveCatalogPath) over Windows 2000's own catalog store: Windows XP's package installer, update.exe -- in the Windows Imaging Component the .NET Framework 3.0 installs -- removes the catalog it installed to trust its own INF with them. The augmented wintrust forwards both names.

- ✓ `CryptCATAdminEnumCatalogFromHash` ‹wintrust.dll (Windows XP's behaviour, repointed)›
- ✓ `CryptCATAdminRemoveCatalog` ‹wintrust.dll (new)›
- ✓ `CryptCATAdminResolveCatalogPath` ‹wintrust.dll (new)›
- ✓ `CryptCATAdminAddCatalog` ‹wintrust.dll (Windows XP's behaviour, repointed)›
- ✓ `DriverFinalPolicy` ‹wintrust.dll (Windows XP's behaviour, repointed)›
## `exwmicookr` — wbem\wmicookr.dll, Windows XP's formatted performance data for WMI (a COM server)  (5 exports: 5 reached by programs)

Windows XP's provider HiPerfCooker_v1: the classes Win32_PerfFormattedData_... with the performance counters worked out (the processor's use in percent), which Windows 2000's WMI has as raw numbers only, and the maker of these classes. Programs reach them through WMI; the DLL's own exports are the COM server's entry points and the maker's, for ExWbem.dll.

- ✓ `DllCanUnloadNow` ‹wbem\wmicookr.dll itself›
- ✓ `DllGetClassObject` ‹wbem\wmicookr.dll itself›
- ✓ `DllRegisterServer` ‹wbem\wmicookr.dll itself›
- ✓ `DllUnregisterServer` ‹wbem\wmicookr.dll itself›
- ✓ `ExMakeFormattedClasses` ‹wbem\wmicookr.dll itself›
## `exncobjapi` — ncobjapi.dll, Windows XP's WMI events from programs that do not use COM  (10 exports: 10 reached by programs)

Windows 2000 does not have this library. A program connects to its provider's registration (HostingModel "Decoupled:NonCOM"), describes its events by a class's name and a list of properties, and sends them with their values as if with printf; whoever listens for these classes gets them. All ten functions, by name and at Windows XP's ordinals.

- ✓ `WmiAddObjectProp` ‹ncobjapi.dll itself›
- ✓ `WmiCommitObject` ‹ncobjapi.dll itself›
- ✓ `WmiCreateObject` ‹ncobjapi.dll itself›
- ✓ `WmiCreateObjectWithFormat` ‹ncobjapi.dll itself›
- ✓ `WmiCreateObjectWithProps` ‹ncobjapi.dll itself›
- ✓ `WmiDestroyObject` ‹ncobjapi.dll itself›
- ✓ `WmiEventSourceConnect` ‹ncobjapi.dll itself›
- ✓ `WmiEventSourceDisconnect` ‹ncobjapi.dll itself›
- ✓ `WmiIsObjectActive` ‹ncobjapi.dll itself›
- ✓ `WmiSetAndCommitObject` ‹ncobjapi.dll itself›
