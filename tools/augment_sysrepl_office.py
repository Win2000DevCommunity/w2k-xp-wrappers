#!/usr/bin/env python3
"""
augment_sysrepl_office.py -- extend the Rollup-1-based augmented system DLL set
(build/sysrepl_rollup1/) with the forwarders Office 2010's *applications* need,
and bring ole32.dll and shlwapi.dll into the set.

Office 2010's setup and licensing service already run on the set built by
augment_system_dlls.sh / augment_advapi32_union.py / augment_rpcrt4.py. Its
applications import more XP-era entry points by name from the system DLLs; the
Windows 2000 loader refuses to start an image whose import it cannot resolve
("The procedure entry point ... could not be located"), so every one of them
must be exported by the system DLL it is imported from. Each forwarder below
points at the ExWrapper module that implements the API (implementations and
their XP reverse-engineering notes are in modules/). Who needs what, from the
import tables of the Office 2010 Professional Plus binaries:

  kernel32  MSO.DLL (every Office application): GetThreadIOPendingFlag,
              IsProcessInJob
            GFX.DLL (Excel, Word, PowerPoint -- OfficeArt): GetSystemWow64DirectoryW
            PPCORE.DLL (PowerPoint): WTSGetActiveConsoleSessionId
            OLMAPI32.DLL (Outlook): GetDllDirectoryW
            ONMAIN.DLL / ONFILTER.DLL (OneNote), CSI.DLL (the document cache
              MSO.DLL loads): GetVolumePathNamesForVolumeNameW
            OIMG.DLL (Picture Manager): CreateActCtxW, ActivateActCtx,
              DeactivateActCtx, ReleaseActCtx
            IACOM2.DLL (ink): RemoveVectoredExceptionHandler
            FPSRVUTL.DLL: RtlCaptureContext, CreateMemoryResourceNotification,
              QueryMemoryResourceNotification
            MSO.DLL resolves more at run time into a table it calls without
              a NULL test: SetThreadUILanguage (InfoPath jumps to address 0
              without it) and the two memory-resource notifications
  ole32     MSO.DLL, CSI.DLL, FLTLDR.EXE, VPREVIEW.EXE: CoRegisterInitializeSpy,
              CoRevokeInitializeSpy
  advapi32  OUTLOOK.EXE, OLMAPI32.DLL, SOCIALCONNECTOR.DLL: CredReadW, CredWriteW,
              CredDeleteW, CredMarshalCredentialW, CredUnmarshalCredentialW
            credui.dll (Windows XP's credential prompt -- the "Connect to"
              password dialog Outlook and SharePoint Workspace open): the
              Credential Manager's internal helpers CredpConvertCredential,
              CredpConvertTargetInfo and CredpDecodeCredential, with
              CredpEncodeCredential completing XP's set (ExAdvapi,
              modules/exadvapi/exadvapi_credp.c)
  shlwapi   OLMAPI32.DLL: SHCreateStreamOnFileEx;  GROOVE.EXE: StrCmpLogicalW
  gdi32     d3d8thk.dll (Windows XP's Direct3D kernel thunks, which d3d9.dll
              imports -- PowerPoint loads d3d9.dll at start-up): DdEntry1..56
  ws2_32    CSI.DLL: WSANSPIoctl (Windows XP's, exwsock_nsquery.c: it reaches the
              NS_NLA provider's NSPIoctl -- Network Location Awareness)
  iphlpapi  OLMAPI32.DLL (Outlook's MAPI layer, delay-loaded with Windows
              2000's own connection functions): GetBestInterfaceEx
            steamclient.dll (Steam): GetExtendedTcpTable, with the rest of
              Windows XP's TCP/UDP owner tables and statistics functions
              (modules/exwsock/exwsock_tcptables.c)
  rpcrt4    EMSMDB32.DLL (Exchange transport): RpcErrorStartEnumeration and
              the rest of the extended-error enumeration API
  shell32   ONSYNCPC.DLL, LOBICLI.DLL: SHGetFolderPathAndSubDirW
            GROOVEEX.DLL (the SharePoint Workspace shell extension, loaded by
              any process that shows shell icons -- Word included) and
              OUTLOOK.EXE: SHCreateShellItem
            Adobe's Creative Suite 4 setup (Setup.exe, looked up by name):
              SHSetLocalizedName
            MSOXEV.DLL, ONMAIN.DLL (OneNote): ordinal 743, which is
              SHCreateFileExtractIconW on Windows XP -- imported BY NUMBER,
              so the forwarder is pinned to that ordinal (free in the
              Windows 2000 shell32)
  urlmon    SOCIALCONNECTOR.DLL (Outlook), INFOPATH.EXE (delay-loaded):
              CoInternetSetFeatureEnabled and the rest of Internet
              Explorer's feature control (ExUrlmon)
  ntdll     the Windows Installer 4.5 msi.dll: RtlRandomEx; the keyed-event
              pair (NtReleaseKeyedEvent / NtWaitForKeyedEvent) and
              RtlCaptureContext, which kernel32's own RtlCaptureContext
              forwarder above names; FAULTREP.DLL (Windows XP's error
              reporting, which Office's ink analysis IACOM2.DLL imports):
              LdrLockLoaderLock, LdrUnlockLoaderLock, _vsnwprintf
  dbghelp   FAULTREP.DLL (Windows XP's error reporting) and Office's own
              crash reporter DW20.EXE look up MiniDumpWriteDump and
              MiniDumpReadDumpStream in the system's dbghelp.dll by name;
              without them every error report goes without its minidump
              (ExDbghelp: Windows XP's writer and reader)
  activeds  InfoPath (IPEDITOR.DLL, IPDESIGN.DLL) delay-loads ordinal 30,
              SecurityDescriptorToBinarySD, to read a directory object's
              security descriptor; Windows XP's activeds has it and
              BinarySDToSecurityDescriptor at 29 (ExAds: XP's own
              conversions; both ordinals are free in Windows 2000's table)
  winspool  MSO.DLL (Word, Excel, PowerPoint, Publisher) looks up
              IsValidDevmodeW in winspool.drv by name and checks every
              printer DEVMODE it takes from a document with it (ExSpool:
              Windows XP's IsValidDevmodeW / IsValidDevmodeA; Windows XP's
              ordinals 259/260 are other functions in Windows 2000's table,
              so the forwarders go after it)

Functions the last Windows XP Steam client and its web helper (Chromium
Embedded) look up at run time (GetProcAddress) -- found by
tools/xp_program_import_audit.py --xp-system32 over Steam's folder:
  hid       SDL2.dll, steamclient.dll, streaming_client.exe: HidD_SetOutputReport
              (SDL's HID support gives up without it), with Windows XP's other
              two report functions, HidD_GetInputReport and
              HidD_GetMsGenreDescriptor (ExHid; hid.dll joins the set)
  ntdll     libcef.dll, steamwebhelper.exe: NtOpenProcessTokenEx,
              NtOpenThreadTokenEx (and the Zw names) for Chromium's sandbox --
              ROUTINES, code inside ntdll (tools/sysdll_routines.py), since
              the sandbox intercepts them in place when it runs on Windows XP;
              the IPv4 / IPv6 text routines Windows XP added, now Windows XP's
              own code (ExNtdll)
  kernel32  libcef.dll, steamwebhelper.exe: SetProcessDEPPolicy, with
              GetProcessDEPPolicy and GetSystemDEPPolicy (ExKernel)
  psapi     libcef.dll: GetPerformanceInfo (ExKernel); GetProcessImageFileNameA
              (ExKernel, beside the W form: XP's psapi code over
              NtQueryInformationProcess class 27)
  iphlpapi  steamclient.dll, libcef.dll: CancelIPChangeNotify (ExWsock)

Functions Google Chrome 49 (the last Chrome for Windows XP) and its installer
import -- found by tools/xp_program_import_audit.py over Chrome's files:
  wtsapi32  chrome.dll, setup.exe (static imports: neither loads without it):
              WTSQueryUserToken (ExAdvapi: Windows XP's code over Windows 2000
              SP4's own winlogon RPC server, the pipe winlogonrpc)
  imm32     chrome.dll (delay-loaded, called when the browser starts on every
              Windows before Vista): ImmDisableTextFrameService (ExUser;
              imm32.dll joins the set)
  ntdll     chrome.exe, the sandbox broker: when Chrome runs on Windows XP its
              sandbox intercepts NtOpenProcessTokenEx / NtOpenThreadTokenEx in
              place in every sandboxed process, and a forwarder cannot be
              intercepted -- no renderer, GPU or utility process started. They
              are routines, code inside ntdll as on Windows XP
              (tools/sysdll_routines.py).

Functions Kaspersky Anti-Virus 2019 (19.0.0.1088) and its installer import
statically -- none of these modules loads without them (its Windows XP
drivers' kernel routines are ExNtos.sys's, DEFERRED_LOWLEVEL.md A21, A22):
  ntdll     system_interceptors.dll: NtCreateKeyedEvent, with the rest of
              Windows XP's keyed-event set (ExNtdll, A1)
  psapi     bl.ppl: EnumPageFilesA (ExKernel, with the W form)
  rpcrt4    prremote.dll, the setup's custom actions, ztuu_utility.exe:
              RpcServerInqCallAttributesA (ExRpcrt4: Windows XP's wrapper of
              the W form)
  setupapi  drvins32.dll, drvinst.dll, netcfg.exe: SetupUninstallOEMInfW
              (with A), SetupVerifyInfFileW (with A) (ExSetup)
  crypt32   crpthlpr.ppl: CryptSIPRetrieveSubjectGuidForCatalogFile (ExCrypt,
              at Windows XP's ordinal 1206)

Functions the .NET Framework 3.0's installers look up at run time (found by
tracing them on Windows 2000):
  wintrust  update.exe (Windows XP's package installer, in the Windows Imaging
              Component): CryptCATAdminRemoveCatalog, which removes the catalog
              it installed to trust its own INF -- without it the installer
              takes Windows 2000's way, an "empty.cat" XP packages lack, and
              fails -- with its sibling CryptCATAdminResolveCatalogPath
              (ExTrust, over Windows 2000's own catalog store; wintrust.dll
              joins the set)

Functions Microsoft's User-Mode Driver Framework 1.9 imports that nothing above
needed (B56; its drivers' kernel names are ExNtos.sys's, DEFERRED_LOWLEVEL.md A35):
  setupapi  WUDFCoinstaller.dll: SetupDiGetActualSectionToInstallExW, the
              section an INF has for a given Windows (ExSetup, with A)

Functions AnyDesk (9.8.5) imports -- read from the import table its packer
stub unpacks in memory, dumped on Windows XP:
  kernel32  ConvertFiberToThread (ExKernel: Windows XP's, with the TEB byte
              HasFiberData kept by ExKernel's ConvertThreadToFiber and
              DeleteFiber, KERNEL32_REDIRECTS)
  user32    IsGUIThread (ExUser: Windows XP's answer)
  wtsapi32  WTSEnumerateSessionsW / A and WTSQuerySessionInformationW / A,
              looked up at run time: REDIRECTS (originals at ordinals
              1100..1103) to ExAdvapi, which answers for the console session
              on a machine without a terminal server as Windows XP's terminal
              server does (Windows 2000 Professional's winsta.dll refuses with
              ERROR_APP_WRONG_OS: "Could not enumerate sessions (1151)")

Functions programs built for Windows Vista with the system C runtime import
from msvcrt.dll -- the Direct3D shader compiler (d3dcompiler_47.dll, which
browsers and Steam's web helper load) and InkBall (DEFERRED_LOWLEVEL.md B11):
  msvcrt    Vista's bounds-checked functions (strcpy_s and the rest of the
              string family, memcpy_s, _wsplitpath_s, _wmakepath_s, the
              sprintf_s family) with _invalid_parameter; _ftol2,
              _ftol2_sse(_excpt); __CxxFrameHandler3 / __CxxFrameHandler2 (the
              C++ exception handler of Visual C++ 2003/2005 code) and
              _except_handler4_common with _local_unwind4 and
              _seh_longjmp_unwind4 (the structured exception handler of its
              EH4 frames) -- Vista's code, ExMsvcrt; with them what Windows XP
              adds to Windows 2000's C++ support: __DestructExceptionObject,
              __uncaught_exception, the managed catch helpers (__Cxx*) and the
              bad_cast / bad_typeid / exception constructors

Windows XP's fast system calls (DEFERRED_LOWLEVEL.md, A10) -- the kernel's
part is ExWrapper's driver ExNtos.sys (modules/exntos/exntos_fastcall.c):
  ntdll     KiFastSystemCall, KiFastSystemCallRet and KiIntSystemCall, Windows
              XP's 24-byte block byte for byte (a header-less routine,
              tools/sysdll_routines.py, FAST_SYSTEM_CALL): what the driver
              points SharedUserData->SystemCall and SystemCallReturn at, so
              programs written for XP that enter the kernel through
              [7FFE0300h] -- or call, read or intercept these entries -- find
              exactly XP's

Windows XP's AttachConsole (include/exconsole.h) needs the console server in
csrss to attach a running process to a console, which Windows 2000's cannot:
  winsrv    ConServerDllInitialization (a REDIRECT, original at ordinal
              1100) forwards to the augmented ntdll, where
  ntdll     ExConServerDllInitialization, a routine, loads ExConsrv.dll --
              the console server's extension -- and calls its initialisation,
              or winsrv's own when ExConsrv cannot be loaded, so csrss always
              starts (tools/sysdll_routines.py, CONSOLE_SERVER_INITIALIZATION)

ntdll gets REROUTES (REROUTES below): exports it already has, repointed at a
ROUTINE of tools/sysdll_routines.py that calls the export's original code --
code inside ntdll, so nothing is loaded into any process, native ones
included:
  ntdll     NtWaitForMultipleObjects and ZwWaitForMultipleObjects answer a
              satisfied WaitAll wait as Windows XP's kernel does --
              STATUS_WAIT_0 / STATUS_ABANDONED_WAIT_0, never the index of the
              object signalled last, which Windows 2000's kernel ORs in once
              the waiter had to block; kernel32's WaitForMultipleObjects(Ex),
              user32's MsgWaitForMultipleObjects(Ex) and ole32's
              CoWaitForMultipleHandles all reach it. Programs written for XP
              test WaitForMultipleObjects(..., TRUE, ...) == WAIT_OBJECT_0.
            NtQuerySystemInformation and ZwQuerySystemInformation give
              Windows XP's answers only the kernel has, through ExWrapper's
              driver ExNtos.sys (\\Device\\ExNtos): SystemProcessInformation
              (class 5) as XP gives it -- the size its answer needs when the
              caller's buffer is too small (Windows 2000 reports 0 -- Chrome
              49's crash handler sizes its buffer from it and wrote no dump)
              and every image name whole (Windows 2000 cuts them to 15
              characters, each to its low byte) --,
              SystemExtendedProcessInformation (class 57) and
              SystemExtendedHandleInformation (class 64, the dump's handle
              list); every other class through Windows 2000's own service.
            NtQueryInformationProcess and ZwQueryInformationProcess give
              Windows XP's ProcessImageFileName (class 27: the process's whole
              image file name, "\\Device\\HarddiskVolume1\\...") from the same
              driver -- psapi's GetProcessImageFileNameW/A are built on it;
              every other class through Windows 2000's own service.
            LdrInitializeThunk -- the loader entry the kernel calls for every
              new thread -- runs Windows 2000's own and then, on the first
              thread of a Windows GUI or console image, loads kernel32.dll, as
              Windows XP's loader does for every such image: an image without
              imports (AnyDesk's packer stub) otherwise starts at
              kernel32!BaseProcessStartThunk with no kernel32 mapped.

An addition is a FORWARDER into an ExWrapper module -- (name, "Module.Function")
-- or, for the few functions an in-place interceptor patches, a ROUTINE of
tools/sysdll_routines.py -- (name, Routine) --; either may carry a third item,
the ordinal, when programs import it by number. A DLL an earlier build
augmented with an addition in its other form is rebuilt from its pristine file
(the export-table edits only ever add).

Families are completed where ExWrapper implements the rest (the whole Credential
Manager cluster, the A forms, the rest of ExOle's and ExShlwap's surface), so a
program never finds half of an API set.

advapi32 also gets REDIRECTS: its own CryptoAPI exports that take or return a
provider, key or hash handle are repointed at ExAdvapi's dispatcher of the same
name (modules/exadvapi/exadvapi_cryptoapi.c), which adds the PROV_RSA_AES
provider ("Microsoft Enhanced RSA and AES Cryptographic Provider", type 24) that
Windows XP SP3 has and Windows 2000 lacks. Every Office 2010 application needs
it: MSO.DLL's licensing client acquires a PROV_RSA_AES verification context
right after opening its licensing session and, without one, reports that the
license cannot be verified and closes. Repointing advapi32 itself -- rather
than one program's import table -- makes the provider reachable from every
program and from the DLLs that act for them (crypt32 passes a caller's handle
on to advapi32), exactly as rsaenh.dll is on XP. Each original routine stays
reachable through an ORDINAL-ONLY alias at a fixed ordinal (1100..1128, in the
order of CRYPTOAPI_REDIRECTS below, which modules/exadvapi/exadvapi_crypto.h
mirrors as EX_NATIVE_CRYPTO_ROUTINE): the dispatcher calls the genuine Windows
2000 routines through those aliases. An ordinal-only alias adds no name, so
advapi32's export name table -- and every import hint compiled into the
system's binaries -- stays as it was (see extend_pe_exports.py). The registry
functions that take an access mask (ADVAPI32_REGISTRY_REDIRECTS, aliases
1140..) and ConvertStringSidToSidW/A (ADVAPI32_SIDSTRING_REDIRECTS, aliases
1150..: Windows XP's SDDL two-letter SID strings, "WD", "BA", "SY", ...,
which Windows 2000's conversion refuses -- Supermium 150 stopped on its check
that "WD" converted -- and the conversions of whole security descriptors, whose
text in Windows XP knows the service accounts, "LS" and "NS", and the flags "AI"
and "AR"; the User-Mode Driver Framework's service describes its communication
ports that way) are repointed the same way, and so are StartServiceCtrlDispatcherW
(ADVAPI32_SERVICE_HOST_REDIRECTS, alias 1210: what Windows XP's svchost.exe does
for the service DLLs made for it; modules/exadvapi/exadvapi_servicehost.c),
SetServiceStatus and
RegisterServiceCtrlHandlerExW/A (ADVAPI32_SERVICE_REDIRECTS, aliases 1160..:
Windows XP's SERVICE_ACCEPT_SESSIONCHANGE, which Windows 2000's service
controller refuses -- AnyDesk's service never left SERVICE_START_PENDING --
and the SERVICE_CONTROL_SESSIONCHANGE the services that accept it get, from
the session events ExWinlogon records; modules/exadvapi/exadvapi_svcsession.c;
and CreateServiceW/A, ChangeServiceConfigW/A and StartServiceW/A, which write
the ".\\" form of the service accounts' names before Windows 2000's service
controller can start the service -- at its first start it links a Net Logon
dependency into the record of a service registered as
"NT AUTHORITY\\LocalService" or "NT AUTHORITY\\NetworkService" and keeps it
until it restarts --, with QueryServiceConfigW/A (ADVAPI32_SERVICE_QUERY_REDIRECTS,
aliases 1200..), which answer with the name Windows XP has;
modules/exadvapi/exadvapi_serviceaccounts.c),
and so are LookupAccountNameW/A, LookupAccountSidW/A and LsaLookupSids
(ADVAPI32_ACCOUNT_REDIRECTS, aliases 1170..: Windows XP's service accounts
LocalService and NetworkService by name and by SID, which Windows 2000's LSA
does not know -- the RPC runtime could not resolve the "LocalService" WPF 4's
font cache client names for mutual authentication, and every WPF 4 program
stopped with COMException 0x80070534; modules/exadvapi/exadvapi_sid.c),
and so are ControlTraceW/A, the reader of event traces (OpenTraceW/A,
ProcessTrace, CloseTrace, SetTraceCallback, RemoveTraceCallback),
WmiOpenBlock / WmiCloseBlock, TraceEvent / TraceEventInstance,
QueryAllTracesW/A, StartTraceW/A and EnableTrace (ADVAPI32_TRACE_REDIRECTS,
aliases 1180..: Windows XP's flush of a session, its list of up to 64 sessions,
its beginning of a session with a name of its own,
the events Windows 2000's reader stops at -- WPP software tracing's messages
first of all --, the blocks' handles Windows XP's WmiReceiveNotifications
takes, and the process in an event's header; modules/exadvapi/exadvapi_etw.c,
exadvapi_tracestart.c, exadvapi_tracereader.h, exadvapi_wmiclient.c,
exadvapi_tracewriter.c), and GetUserNameW/A (ADVAPI32_USER_NAME_REDIRECTS,
aliases 1220 and 1221: also for a thread whose client only lets himself be
identified; modules/exadvapi/exadvapi_username.c).

kernel32 gets REDIRECTS the same way: CopyFileExW and CopyFileExA are
repointed at ExKernel (modules/exkernel/exkernel_filecopy.c), which accepts
Windows XP's COPY_FILE_ALLOW_DECRYPTED_DESTINATION. The Windows 2000 copy
engine refuses that flag with ERROR_INVALID_PARAMETER (the bit is one of its
private PrivCopyFileExW flags there), and Office 2010's document cache CSI.DLL
passes it whenever it fills its cache; SharePoint Workspace (GROOVE.EXE) then
ends itself with exit code -5 at start-up. The originals stay at the
ordinal-only aliases 1100 (CopyFileExW) and 1101 (CopyFileExA), in the order
of KERNEL32_REDIRECTS below, which the C file mirrors as
EX_NATIVE_KERNEL32_ROUTINE. kernel32's own callers (CopyFileW, CopyFileA,
CopyFileExA, MoveFile*) reach the genuine code directly and are unaffected.
The locale functions (CompareString, LCMapString, GetLocaleInfo, IsValidLocale,
GetStringTypeEx/GetStringTypeA, the formatting functions, GetCalendarInfo and
the enumerations, W and A) are repointed at ExNls (modules/exnls/), which adds
Windows XP's invariant locale (LOCALE_INVARIANT) and passes every other locale
to the originals, kept at the aliases 1102..1131 (GetStringTypeExW, appended, at
1131: Windows 2000 validates its locale although the wide form never uses it).
The version functions (GetVersion, GetVersionExA/W, VerifyVersionInfoA/W) are
repointed at ExVersion (modules/exversion/), which answers the modules the
AppCompat entry "*" names -- the Office 2010 family's -- Windows XP SP3 in any
program, and a program given another version with Windows XP's rules, and
passes every other call to the originals, kept at the aliases 1132..1136:
Office's MSO.DLL and SharePoint Workspace's GROOVEEX.DLL refuse Windows 2000 in
their DllMain, also in programs that are not Office (Explorer, a program that
sends mail through Simple MAPI).
SetInformationJobObject and QueryInformationJobObject are repointed at ExKernel
(modules/exkernel/exkernel_jobclose.c), which adds Windows XP's
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE -- Windows 2000's kernel refuses it, and
Chromium's sandbox sets it on the job of every sandboxed process, so Steam's
web helper could start no page renderer; the ExSvcHost service ends a guarded
job's processes when its last handle is closed. The originals stay at the
aliases 1137 and 1138. ConvertThreadToFiber and DeleteFiber are repointed at
ExKernel (modules/exkernel/exkernel_fiber.c), the originals kept at the aliases
1139 and 1140: Windows XP marks a converted thread with the TEB byte
HasFiberData, which its ConvertFiberToThread -- forwarded to ExKernel, AnyDesk
imports it -- and DeleteFiber read; ExKernel's ConvertThreadToFiber calls
Windows 2000's (XP's code without that byte) and sets it.

oleaut32 gets Windows XP's OLE Automation additions (ExOleaut.dll,
modules/exoleaut/):
  * forwarders for the 55 entry points XP added for the 64-bit integer types
    VT_I8 / VT_UI8 (VarI8FromStr, VarBstrFromUI8, VarCyMulI8, ...) and for
    SetOaNoCache, by name AND at XP's own ordinals (327, 329, 333-349,
    360-379, 425-441 -- all free in the Windows 2000 table), because programs
    import oleaut32 by ordinal as often as by name. Firefox-family browsers
    such as Mypal 78 import SetOaNoCache as ordinal 327;
  * REDIRECTS of the Variant, SafeArray and BSTR routines and DispCallFunc,
    whose Windows 2000 code refuses VT_I8/VT_UI8 (VariantClear & co.,
    DispCallFunc) or that SetOaNoCache governs (SysAllocString & co.). SharePoint Workspace clears a VT_UI8
    VARIANT at start-up and ends itself when Windows 2000 refuses. The
    originals stay at the ordinal-only aliases 1100..1122, in the order of
    OLEAUT32_REDIRECTS below, which modules/exoleaut/exoleaut_private.h
    mirrors as EX_OLEAUT_NATIVE_ROUTINE.
  Earlier ExWrapper sets carried an ordinal-only forwarder at 327 to
  ExOleaut.VarDateFromUdateEx; that mapping was wrong (VarDateFromUdateEx is
  ordinal 319, which Windows 2000 already exports; 327 is SetOaNoCache on XP).
  An OLEAUT32.DLL that still carries it is rebuilt from the pristine
  oleaut32.dll given as the optional fourth argument.

crypt32 joins the set with Windows XP's additions in ExCrypt (ExCrypt.dll,
modules/excrypt/):
  * forwarders for the binary <-> text conversions XP added,
    CryptBinaryToStringA/W and CryptStringToBinaryA/W, by name and at XP's
    own ordinals (1131, 1132, 1218, 1219 -- free in the Windows 2000 table).
    MSO.DLL, which every Office 2010 application loads, imports the Unicode
    pair through its delay-load table;
  * a REDIRECT of CryptProtectData, whose Windows 2000 code refuses a NULL
    description (ERROR_INVALID_PARAMETER) where Windows XP's stores an empty
    one. SharePoint Workspace protects its new account's secrets with a NULL
    description; its account wizard ends in "An account could not be
    created." without it. The original stays at the ordinal-only alias 1100,
    in the order of CRYPT32_REDIRECTS below, which
    modules/excrypt/excrypt_private.h mirrors as EX_NATIVE_CRYPT32_ROUTINE.

ole32 gets REDIRECTS too: StgCreateStorageEx and StgOpenStorageEx are
repointed at ExOle (modules/exole/exole_storage.c), which accepts Windows XP's
STGOPTIONS version 2 (the block with pwcsTemplateFile). Windows 2000's code
refuses it with STG_E_INVALIDPARAMETER; Publisher 2010 creates the scratch
compound file of every publication with it, so it could not create a
publication and, started by COM as an automation server, closed itself at
once (CreateObject("Publisher.Application") failed with RPC_E_DISCONNECTED).
The originals stay at the ordinal-only aliases 1100 (StgCreateStorageEx) and
1101 (StgOpenStorageEx), in the order of OLE32_REDIRECTS below, which the C
file mirrors as EX_NATIVE_OLE32_ROUTINE.

ntdll gets REDIRECTS too: RtlCaptureStackBackTrace and RtlWalkFrameChain are
repointed at ExNtdll (modules/exntdll/exntdll_stacktrace.c), Windows XP's
two: Windows 2000's RtlCaptureStackBackTrace writes the hash through
BackTraceHash without testing it for NULL -- every caller that passes NULL
faults -- and its walk takes any address above 64 KB for a return address
where XP's stops at the first that is not in a loaded module. The originals
stay at the ordinal-only aliases 1300 and 1301, in the order of
NTDLL_REDIRECTS below; ExNtdll does not call them. No program Windows 2000
starts before the Win32 subsystem (smss, csrss, autochk) imports either
name, so no native process loads ExNtdll through them.

setupapi gets REDIRECTS: pSetupSetGlobalFlags, SetupInstallFromInfSectionW/A and
the five functions behind which setupapi searches for drivers
(SetupDiBuildDriverInfoList, SetupDiCallClassInstaller, SetupDiSelectDevice,
SetupDiSelectOEMDrv, SetupDiGetWizardPage) are repointed at ExSetup
(modules/exsetup/). With the last five ExSetup is there when setupapi reads an
INF and gives it the models section Windows XP would read: an INF whose models
are for "NTx86" alone -- most of those written for Windows XP and later, all of
the User-Mode Driver Framework's samples -- has no device for Windows 2000 to
find. The originals stay at the ordinal-only aliases 1100..1107, in the order of
SETUPAPI_REDIRECTS below.

ws2_32 gets NO redirects, and never may: WSAStartup -- Windows 2000's and
XP's alike (CheckForHookersOrChainers) -- asks GetProcAddress for 106 of
ws2_32's own exports (SELF_CHECKED_EXPORTS below: accept ... WSALookupService*
... WSCWriteNameSpaceOrder) and fails with WSASYSNOTREADY, in every program,
when one of them is not ws2_32's own function. Acceptance run #59 had
WSALookupServiceNextW/A repointed at ExWsock: no program could start Winsock.
Windows XP's step of its lookup object -- a lookup whose name space provider
was asked for a change notification goes back to that provider after
WSA_E_NO_MORE -- is done inside ExWsock instead (modules/exwsock/
exwsock_nsquery.c, on Windows 2000's own lookup object). An earlier build's
ws2_32.dll that carries a forwarder for one of those exports is rebuilt from
the pristine copy.

msafd.dll (MSAFD.DLL 5.0.2195.6602, Windows 2000's TCP/IP service provider)
joins the set with one REDIRECT: WSPStartup, repointed at ExWsock
(modules/exwsock/exwsock_extensions.c). ExWsock calls the original -- kept at
the ordinal-only alias 1100 -- and gives the procedure table the provider
returns to ws2_32 Windows XP's extension functions ConnectEx and DisconnectEx
and the option SO_UPDATE_CONNECT_CONTEXT, which Windows 2000's provider lacks
(WSAIoctl answered WSAEINVAL). Steam's client stops at start-up without them.

comctl32 and shell32 get NAMES (ORDINAL_NAMES below): Windows XP exports by
name functions that Windows 2000 has too but exports by ordinal only, and
programs written for XP look them up by name. Office 2010's MSO.DLL calls
comctl32's window subclassing through GetProcAddress(comctl32,
"SetWindowSubclass") -- found on XP, NULL on Windows 2000, where every Office
window MSO subclasses (Word, Excel, Access, Publisher, OneNote, InfoPath, ...)
then went without it -- and looks up shell32's SHRestricted (ordinal 100) the
same way. The name points at the function's existing export (same code, same
ordinal): exactly the layout of Windows XP's own DLL, nothing reimplemented.
comctl32 gets every name Windows XP's system comctl32.dll (5.82.2900.5512) has
for an ordinal Windows 2000's (5.81) exports unnamed -- the window subclassing
trio, the DPA/DSA dynamic arrays, the MRU lists and Str_SetPtrW, 25 in all,
the same ordinals in both; shell32 the 111 functions Windows XP names at an
ordinal both systems give the same function (IsUserAnAdmin, the ILxxx ID-list
functions, SHAlloc/SHFree, SHChangeNotifyRegister, ...; Windows XP's shell32
renumbered many others, so each was checked against both systems' binaries and
Windows 2000's symbols, see the notes there); shlwapi 11 more, among them the
cross-process shared memory, which ExShlwap used to serve in another format.

Deliberately NOT exported from kernel32: FindActCtxSectionStringW/A. The Visual
C++ 2005/2008 runtimes (msvcr80/msvcr90) decide in their DllMain whether the OS
has Side-by-Side by looking that one name up in kernel32; if it is there, a
runtime loaded from system32 is "loaded incorrectly" and refuses to start
(R6034) -- and system32 is exactly where the Visual C++ redistributables install
the runtimes on Windows 2000. Publishing the name would break every Windows 2000
installation of those runtimes. ExKernel.dll implements and exports both (and
ExWrapper's loader integration honours activation contexts regardless).

Run on the in-tree set; idempotent (a name the DLL already exports is skipped):
    augment_sysrepl_office.py --pristine <folder> build/sysrepl_rollup1
the folder holding the Rollup 1 system's own DLLs (ExWrapper's lab keeps them
in /tmp/claude-0/w2kpristine, which assemble_package.sh's recipe check reads
too): a DLL this script adds to the set, or must rebuild, is copied from there
under its own name -- OLE32.DLL 5.0.2195.7034, SHLWAPI.DLL 5.0.3900.7032,
OLEAUT32.DLL 2.40.4522.0, CRYPT32.DLL 5.131.2195.6926, COMCTL32.DLL
5.81.3502.6601, WINSPOOL.DRV 5.0.2195.6659, GDI32.DLL 5.0.2195.7011. The earlier form names the files
one by one and still works:
    augment_sysrepl_office.py build/sysrepl_rollup1 <pristine ole32.dll> <pristine shlwapi.dll>
                              [<pristine oleaut32.dll> [<pristine crypt32.dll>
                              [<pristine comctl32.dll>]]]
Then regenerate build/sysdlls.recipe (tools/sysdll_recipe.py) and rebuild the
installer and the package.

    augment_sysrepl_office.py --oleaut32 <pristine oleaut32.dll> <output>
    augment_sysrepl_office.py --crypt32  <pristine crypt32.dll>  <output>
augment one oleaut32.dll / crypt32.dll alone (what build/augment_oleaut32.sh
and build/augment_crypt32.sh run).
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
REPOSITORY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
from extend_pe_exports import PE, extend  # noqa: E402
from sysdll_routines import (OPEN_PROCESS_TOKEN_EX, OPEN_THREAD_TOKEN_EX, WAIT_FOR_MULTIPLE_OBJECTS,  # noqa: E402
                             QUERY_SYSTEM_INFORMATION, QUERY_INFORMATION_PROCESS, LOADER_INITIALIZE_THUNK,
                             CONSOLE_SERVER_INITIALIZATION, WINSRV_ORIGINAL_INIT_ORDINAL, FAST_SYSTEM_CALL,
                             REMOTE_BREAKIN, Routine, RoutineEntry, routine_at, routine_entry_at)

ACTIVATION_CONTEXTS = ("ActivateActCtx", "AddRefActCtx", "CreateActCtxA", "CreateActCtxW",
                       "DeactivateActCtx", "FindActCtxSectionGuid", "GetCurrentActCtx",
                       "QueryActCtxW", "ReleaseActCtx", "ZombifyActCtx")

# Windows Vista's slim reader/writer locks, condition variables and one-time
# initialization (Windows 7's for the two Try functions). As in Vista's
# kernel32, most kernel32 names are forwarders to ntdll's, and the augmented
# ntdll forwards those to ExNtdll's port of Vista SP2's code
# (modules/exntdll/exntdll_vistasync.c); the five with kernel32 code of their
# own -- a timeout in milliseconds, a BOOL, the last error -- are ExKernel's
# (modules/exkernel/exkernel_vistasync.c), which imports ExNtdll's routines.
VISTA_SYNC_KERNEL32_TO_NTDLL = (
    ("InitializeSRWLock", "RtlInitializeSRWLock"),
    ("AcquireSRWLockExclusive", "RtlAcquireSRWLockExclusive"),
    ("AcquireSRWLockShared", "RtlAcquireSRWLockShared"),
    ("ReleaseSRWLockExclusive", "RtlReleaseSRWLockExclusive"),
    ("ReleaseSRWLockShared", "RtlReleaseSRWLockShared"),
    ("TryAcquireSRWLockExclusive", "RtlTryAcquireSRWLockExclusive"),
    ("TryAcquireSRWLockShared", "RtlTryAcquireSRWLockShared"),
    ("InitializeConditionVariable", "RtlInitializeConditionVariable"),
    ("WakeConditionVariable", "RtlWakeConditionVariable"),
    ("WakeAllConditionVariable", "RtlWakeAllConditionVariable"),
    ("InitOnceInitialize", "RtlRunOnceInitialize"))
VISTA_SYNC_KERNEL32_OWN = ("SleepConditionVariableCS", "SleepConditionVariableSRW",
                           "InitOnceBeginInitialize", "InitOnceComplete", "InitOnceExecuteOnce")
VISTA_SYNC_NTDLL = (
    "RtlInitializeSRWLock", "RtlAcquireSRWLockExclusive", "RtlAcquireSRWLockShared",
    "RtlReleaseSRWLockExclusive", "RtlReleaseSRWLockShared", "RtlTryAcquireSRWLockExclusive",
    "RtlTryAcquireSRWLockShared", "RtlUpdateClonedSRWLock", "RtlInitializeConditionVariable",
    "RtlWakeConditionVariable", "RtlWakeAllConditionVariable", "RtlSleepConditionVariableCS",
    "RtlSleepConditionVariableSRW", "RtlRunOnceInitialize", "RtlRunOnceBeginInitialize",
    "RtlRunOnceComplete", "RtlRunOnceExecuteOnce")

# Windows Vista's locale names and named-locale functions (Windows 7's
# ResolveLocaleName): ExNls turns a name into the LCID Vista gives it and runs
# Windows 2000's own LCID function (modules/exnls/exnls_names.c,
# exnls_namedex.c); the data Windows 2000 lacks is Windows Vista SP2's
# (exnls_vista_locales.c).
VISTA_NLS_KERNEL32 = (
    "LocaleNameToLCID", "LCIDToLocaleName", "IsValidLocaleName", "GetUserDefaultLocaleName",
    "GetSystemDefaultLocaleName", "ResolveLocaleName", "EnumSystemLocalesEx", "GetLocaleInfoEx",
    "GetCalendarInfoEx", "CompareStringEx", "LCMapStringEx", "GetDateFormatEx", "GetTimeFormatEx",
    "GetNumberFormatEx", "GetCurrencyFormatEx", "GetNLSVersion", "GetNLSVersionEx",
    # Windows Vista's preferred user interface languages over Windows 2000's
    # MUI (modules/exnls/exnls_uilang.c).
    "GetUserPreferredUILanguages", "GetSystemPreferredUILanguages", "GetThreadPreferredUILanguages",
    "SetThreadPreferredUILanguages",
    # Windows Vista's linguistic search over Windows 2000's own sort tables
    # (modules/exnls/exnls_findnls.c, exnls_sorttables.c).
    "FindNLSString", "FindNLSStringEx",
    # Windows Vista's ordinal comparison with the operating system's upper
    # case (modules/exnls/exnls_ordinal.c), and its enumerations by locale
    # name that hand the caller's lParam to its procedure (exnls_enumex.c).
    "CompareStringOrdinal", "EnumDateFormatsExEx", "EnumTimeFormatsEx", "EnumCalendarInfoExEx",
    # Windows Vista's duration formatting (modules/exnls/exnls_duration.c).
    "GetDurationFormat", "GetDurationFormatEx")

# Windows Vista's application recovery and restart registration: Vista's
# block behind the PEB (offset 0x230), kept by ExKernel as Vista's kernel32
# keeps it (modules/exkernel/exkernel_apprecovery.c), and the thread entry the
# crash handler (ExWerFault.exe) starts in a crashed program to run its
# recovery callback, which Vista's kernel32 exports for its WerFault.
VISTA_RECOVERY_KERNEL32 = (
    "RegisterApplicationRecoveryCallback", "UnregisterApplicationRecoveryCallback",
    "GetApplicationRecoveryCallback", "ApplicationRecoveryInProgress", "ApplicationRecoveryFinished",
    "RegisterApplicationRestart", "UnregisterApplicationRestart", "GetApplicationRestartSettings",
    "WerpInitiateRemoteRecovery")

# Windows XP's kernel32 functions ExKernel had implemented without kernel32
# exporting them (DEFERRED_LOWLEVEL.md, E), each brought to Windows XP SP3's
# own code before it was published (kernel32 5.1.2600.5512, read with its
# symbols): the 8.3 name check over ntdll's RtlIsNameLegalDOS8Dot3, the remote
# break-in over ntdll's DbgUiIssueRemoteBreakin, the code page's file name,
# the registry quota, the firmware variables over ntdll's
# Nt{Query,Set}SystemEnvironmentValueEx, the NUMA functions over ntdll's
# NtQuerySystemInformation classes 55 and 60 (answered by ExNtos.sys), and
# the user's geographical location over Windows XP's geo.nls table.
XP_KERNEL32_EXKERNEL = (
    "CheckNameLegalDOS8Dot3W", "CheckNameLegalDOS8Dot3A", "DebugBreakProcess", "GetCPFileNameFromRegistry",
    "GetSystemRegistryQuota", "GetFirmwareEnvironmentVariableW", "GetFirmwareEnvironmentVariableA",
    "SetFirmwareEnvironmentVariableW", "SetFirmwareEnvironmentVariableA", "GetNumaProcessorNode",
    "GetNumaNodeProcessorMask", "GetNumaAvailableMemoryNode", "GetNumaProcessorMap", "GetNumaAvailableMemory",
    "NumaVirtualQueryNode", "SetUserGeoID", "EnumSystemGeoID",
    # The 8.3 name of a file (exkernel_shortname.c and ExNtos.sys): ntbackup,
    # fsutil and System Restore import it.
    "SetFileShortNameW", "SetFileShortNameA",
    # The cache of the programs that need no compatibility layer
    # (exkernel_appcompatcache.c): imm32 and apphelp import the first.
    "BaseCheckAppcompatCache", "BaseUpdateAppcompatCache", "BaseFlushAppcompatCache", "BaseDumpAppcompatCache",
    "BaseInitAppcompatCache", "BaseCleanupAppcompatCache", "BaseInitAppcompatCacheSupport",
    "BaseCleanupAppcompatCacheSupport",
    # Windows Server 2003's and Windows Vista's (exkernel_environment.c).
    "SetEnvironmentStringsW", "SetEnvironmentStringsA",
    "NeedCurrentDirectoryForExePathW", "NeedCurrentDirectoryForExePathA")

# What Windows XP's kernel32 forwards to ntdll itself, forwarded the same way:
# the pointer encoding with the machine's cookie and RestoreLastError (ExNtdll,
# through the augmented ntdll).
XP_KERNEL32_TO_NTDLL = (("EncodeSystemPointer", "RtlEncodeSystemPointer"),
                        ("DecodeSystemPointer", "RtlDecodeSystemPointer"),
                        ("RestoreLastError", "RtlRestoreLastWin32Error"))

# Windows XP's LZ functions, which Windows XP moved from lz32.dll into
# kernel32 (its lz32 forwards them there). Windows 2000's own lz32.dll has
# them, the code every program that imports lz32 runs; kernel32's names
# forward to it, so an LZ handle opened through one DLL's name is read
# through the other's, as on Windows XP where both names are one function.
# (Windows 2000's lz32 imports three user32 functions for its file-name
# case tests, which Windows XP's kernel32 does with its own: a program that
# reaches the LZ functions through kernel32 has user32 loaded with them.)
XP_KERNEL32_LZ = ("CopyLZFile", "GetExpandedNameA", "GetExpandedNameW", "LZClose", "LZCloseFile", "LZCopy",
                  "LZCreateFileW", "LZDone", "LZInit", "LZOpenFileA", "LZOpenFileW", "LZRead", "LZSeek", "LZStart")

FORWARDERS = {
    "KERNEL32.DLL": [(name, "ExKernel." + name) for name in ACTIVATION_CONTEXTS + (
        "GetDllDirectoryA", "GetDllDirectoryW", "GetThreadIOPendingFlag", "IsProcessInJob",
        "GetSystemWow64DirectoryA", "GetSystemWow64DirectoryW", "WTSGetActiveConsoleSessionId",
        "RemoveVectoredExceptionHandler", "GetVolumePathNamesForVolumeNameA",
        "GetVolumePathNamesForVolumeNameW", "SetThreadUILanguage",
        "CreateMemoryResourceNotification", "QueryMemoryResourceNotification",
        # For every XP-era program (process monitors, crash reporters, anti-
        # debugging checks): Windows XP SP3's own code, ported (exkernel.c).
        "GetSystemTimes", "GetProcessHandleCount", "CheckRemoteDebuggerPresent",
        # ICU's icuuc.dll (Steam; Chromium Embedded): the region code
        # (exkernel_geo.c, XP's GetGeoInfoA over GetGeoInfoW).
        "GetGeoInfoA",
        # Chromium's sandbox (Steam's web helper): Windows XP SP3's DEP policy
        # functions over a kernel without DEP -- the AlwaysOff answers
        # (exkernel_dep.c).
        "GetSystemDEPPolicy", "GetProcessDEPPolicy", "SetProcessDEPPolicy",
        # AnyDesk imports it: Windows XP's ConvertFiberToThread, over the TEB
        # byte HasFiberData that ExKernel's ConvertThreadToFiber keeps as
        # Windows XP does (KERNEL32_REDIRECTS; exkernel_fiber.c).
        "ConvertFiberToThread")] + [
        ("RtlCaptureContext", "NTDLL.RtlCaptureContext")] + [       # as XP's kernel32 does
        (name, "NTDLL." + target) for name, target in VISTA_SYNC_KERNEL32_TO_NTDLL] + [
        (name, "ExKernel." + name) for name in VISTA_SYNC_KERNEL32_OWN] + [
        # Windows Vista's Create*Ex: the caller's access and Vista's flags over
        # Windows 2000's named-object directory (exkernel_createex.c).
        (name, "ExKernel." + name) for name in (
            "CreateEventExW", "CreateEventExA", "CreateMutexExW", "CreateMutexExA",
            "CreateSemaphoreExW", "CreateSemaphoreExA", "CreateWaitableTimerExW", "CreateWaitableTimerExA")] + [
        (name, "ExNls." + name) for name in VISTA_NLS_KERNEL32] + [
        (name, "ExKernel." + name) for name in VISTA_RECOVERY_KERNEL32] + [
        (name, "ExKernel." + name) for name in XP_KERNEL32_EXKERNEL] + [
        (name, "NTDLL." + target) for name, target in XP_KERNEL32_TO_NTDLL] + [
        (name, "LZ32." + name) for name in XP_KERNEL32_LZ],
    "ADVAPI32.DLL": [(name, "ExAdvapi." + name) for name in (
        "CredWriteW", "CredReadW", "CredEnumerateW", "CredEnumerateA", "CredDeleteW",
        "CredRenameW", "CredRenameA", "CredMarshalCredentialW", "CredMarshalCredentialA",
        "CredUnmarshalCredentialW", "CredUnmarshalCredentialA", "CredIsMarshaledCredentialW",
        "CredIsMarshaledCredentialA", "CredpConvertCredential", "CredpConvertTargetInfo",
        "CredpDecodeCredential", "CredpEncodeCredential",
        # Windows XP's shorthands for ControlTrace (exadvapi_etw.c): Steam's
        # steamservice.dll imports StopTraceA; logman/tracelog-style tools the
        # rest. FlushTrace flushes the session's buffers through ExNtos.sys.
        "QueryTraceW", "QueryTraceA", "StopTraceW", "StopTraceA", "UpdateTraceW", "UpdateTraceA",
        "FlushTraceW", "FlushTraceA",
        # The rest of Windows XP's tracing in advapi32: TraceMessage's form
        # with an argument list (exadvapi_tracemessage.c; TraceMessage itself
        # is tools/augment_advapi32.py's) and the functions over a trace
        # buffer or a trace file that Windows XP's performance tools use
        # (exadvapi_traceevents.c, exadvapi_tracecursor.c).
        "TraceMessageVa", "WmiGetFirstTraceOffset", "WmiGetTraceHeader", "WmiParseTraceEvent",
        "WmiOpenTraceWithCursor", "WmiGetNextEvent", "WmiConvertTimestamp", "WmiCloseTraceWithCursor",
        # Windows XP's WMI client functions for several blocks, the events of
        # a list of blocks and the main routine of its service "Wmi"
        # (exadvapi_wmiclient.c): Windows XP's WMI providers import the first
        # four.
        "WmiQueryAllDataMultipleW", "WmiQueryAllDataMultipleA", "WmiQuerySingleInstanceMultipleW",
        "WmiQuerySingleInstanceMultipleA", "WmiReceiveNotificationsW", "WmiReceiveNotificationsA",
        "WdmWmiServiceMain",
        # Windows XP advapi32 functions ExAdvapi implemented before advapi32
        # exported them, each brought to Windows XP SP3's code first
        # (DEFERRED_LOWLEVEL.md E2): the MD4 / MD5 / SHA-1 primitives with XP's
        # context layouts and update loop (exadvapi.c; held to XP's advapi32 in
        # the CPU emulator, test/host/exadvapi_hash_hosttest.py), RegSaveKeyEx
        # (exadvapi_savekey.c), IsTokenUntrusted (exadvapi_tokentrust.c) and
        # Windows XP's second names of SaferCreateLevel / SaferCloseLevel /
        # SaferGetLevelInformation -- the same functions, as in XP's advapi32.
        "MD4Init", "MD4Update", "MD4Final", "MD5Init", "MD5Update", "MD5Final",
        "A_SHAInit", "A_SHAUpdate", "A_SHAFinal", "RegSaveKeyExW", "RegSaveKeyExA", "IsTokenUntrusted",
        "CreateCodeAuthzLevel", "CloseCodeAuthzLevel", "GetInformationCodeAuthzLevelW",
        # Windows XP's EnumerateTraceGuids (exadvapi_traceguids.c): XP's code
        # over Windows 2000's WMI service, whose GUID enumeration computes the
        # same per-GUID trace properties as XP's kernel; .NET Framework 4's
        # setup engine (SetupEngine.dll) imports it.
        "EnumerateTraceGuids",
        # Windows XP's LogonUserExW / LogonUserExA (exadvapi_logon.c): XP's
        # LogonUserCommonW and L32pLogonUser -- the token with the profile
        # buffer, the logon SID and the quota limits LsaLogonUser gives back.
        "LogonUserExW", "LogonUserExA",
        # Windows XP's Safer token computation, under both of XP's names
        # (exadvapi_safertoken.c): Windows Installer 4.5 computes the token of
        # every EXE custom action with it before it starts the program.
        "SaferComputeTokenFromLevel", "ComputeAccessTokenFromCodeAuthzLevel",
        # Windows XP's LSA name lookup that answers whole SIDs
        # (exadvapi_lookupnames.c): .NET programs turn account names into SIDs
        # with it when they see Windows XP, as in an installation for it.
        "LsaLookupNames2",
        # Windows XP's software restriction policies for a file, under both of
        # XP's names, and the event for one that was refused
        # (exadvapi_saferidentify.c, exadvapi_saferevent.c): cmd.exe, shell32
        # and Windows Installer ask them.
        "SaferIdentifyLevel", "IdentifyCodeAuthzLevelW", "SaferRecordEventLogEntry", "SaferiRecordEventLogEntry",
        # How long credentials can stay (exadvapi_cred.c): keymgr, credui and
        # the Remote Desktop client; userenv tells of a loaded profile.
        "CredGetSessionTypes", "CredProfileLoaded",
        # Windows XP's idle tasks (exadvapi_idletask.c): System Restore, the
        # prefetcher, and "rundll32 advapi32.dll,ProcessIdleTasks".
        "RegisterIdleTask", "UnregisterIdleTask", "ProcessIdleTasks")],
    # What a stored credential's target may be called (exadvapi_credname.c):
    # the control panel's "Stored User Names and Passwords" (keymgr.dll) asks
    # netapi32 for it, as its first ordinal by name.
    "NETAPI32.DLL": [("CredpValidateTargetName", "ExAdvapi.CredpValidateTargetName")],
    # winsta: Windows XP's windows that are told of a logon or a locked
    # workstation (exuser_session.c, the list behind wtsapi32's
    # WTSRegisterSessionNotification), and its two questions about the Help
    # Assistant of Remote Assistance (exadvapi_helpassistant.c). winsta.dll
    # joins the set.
    "WINSTA.DLL": [("WinStationRegisterConsoleNotification", "ExUser.WinStationRegisterConsoleNotification"),
                   ("WinStationUnRegisterConsoleNotification", "ExUser.WinStationUnRegisterConsoleNotification"),
                   ("WinStationIsHelpAssistantSession", "ExAdvapi.WinStationIsHelpAssistantSession"),
                   ("RemoteAssistancePrepareSystemRestore", "ExAdvapi.RemoteAssistancePrepareSystemRestore")],
    "OLE32.DLL": [(name, "ExOle." + name) for name in (
        "CoRegisterInitializeSpy", "CoRevokeInitializeSpy", "CoGetProcessIdentifier")],
    # shlwapi: only functions the machine's shlwapi lacks. Those it has at
    # Windows XP's ordinal without a name -- the shared-memory family, StrCmpC*,
    # IsCharSpaceW, GetAcceptLanguages* -- get the name instead (ORDINAL_NAMES).
    # With Internet Explorer 6 SP1 (ExWrapper's prerequisite) the machine's
    # shlwapi already exports StrChrN*, StrStrN*, StrCatChainW, StrToInt64Ex*,
    # StrCmpLogicalW, SHLoadIndirectString, SHCreateStreamOnFileEx, StrRetToBSTR
    # and SHReleaseThreadRef by name, and the installer keeps its own.
    # msvcrt: the C runtime functions Windows XP's msvcrt.dll (7.0) added that
    # programs built against msvcrt.dll -- MinGW and MinGW-w64 above all --
    # import by name: MinGW-w64's stdio reaches stdin/stdout/stderr through
    # __iob_func, so every such C program that prints stopped with "The
    # procedure entry point __iob_func could not be located" on Windows 2000.
    # The locale accessors read the Windows 2000 runtime's own data exports;
    # _strtoi64/_strtoui64, the _aligned_* family and the length queries are
    # Windows XP's code ported onto the Windows 2000 runtime (exmsvcrt.c).
    "MSVCRT.DLL": [(name, "ExMsvcrt." + name) for name in (
        "__iob_func", "__pctype_func", "___mb_cur_max_func", "___lc_codepage_func",
        "___lc_handle_func", "___setlc_active_func", "___unguarded_readlc_active_add_func",
        "_strtoi64", "_strtoui64", "_aligned_malloc", "_aligned_free", "_aligned_realloc",
        "_aligned_offset_malloc", "_aligned_offset_realloc", "_vscprintf", "_vscwprintf",
        "_scprintf", "_scwprintf", "_wcserror", "__wcserror", "_resetstkoflw",
        # Round 3 (DEFERRED_LOWLEVEL.md E3): Windows XP's scanf engine
        # (exmsvcrt_input.c), its console functions (exmsvcrt_conio.c) and
        # its NLS wrappers (exmsvcrt_locale.c), each ported from XP's code.
        "_snscanf", "_snwscanf", "_cwscanf", "_cgetws", "_getwch", "_getwche", "_ungetwch",
        "_putwch", "_cputws", "_cwprintf", "__crtCompareStringW", "__crtGetStringTypeW",
        "__crtLCMapStringW",
        # Windows XP's _set_SSE2_enable (exmsvcrt_sse2math.c): it turns on the
        # SSE2 math routines MSVCRT_REDIRECTS below choose between.
        "_set_SSE2_enable",
        # Windows Vista's (7.0.6002) functions that programs built for Vista
        # with the system C runtime import -- the Direct3D shader compiler
        # d3dcompiler_47.dll, InkBall: the bounds-checked string, path and
        # printf functions with their _invalid_parameter
        # (exmsvcrt_secure.c, exmsvcrt_secureprintf.c), the float-to-integer
        # conversions (exmsvcrt_ftol2.S), the C++ exception handler of Visual
        # C++ 2003/2005 code and the structured exception handler of its EH4
        # frames (exmsvcrt_cxxeh.c / .S, exmsvcrt_eh4.c / .S).
        "_invalid_parameter", "strnlen", "memcpy_s", "strcpy_s", "wcscpy_s", "strcat_s", "wcscat_s",
        "strncpy_s", "wcsncpy_s", "wcsncat_s", "_wsplitpath_s", "_wmakepath_s", "sprintf_s", "vsprintf_s",
        "swprintf_s", "vswprintf_s", "_snwprintf_s", "_vsnwprintf_s",
        "_ftol2", "_ftol2_sse", "_ftol2_sse_excpt",
        "__CxxFrameHandler3", "__CxxFrameHandler2", "_except_handler4_common", "_local_unwind4",
        "_seh_longjmp_unwind4",
        # ... and what Windows XP's msvcrt (7.0.2600) adds to Windows 2000's
        # C++ support: destroying a thrown object, uncaught_exception, the
        # helpers of managed (C++/CLI) catch blocks -- Vista's two more of
        # them too -- and the bad_cast / bad_typeid / exception constructors.
        "__DestructExceptionObject", "__uncaught_exception", "__CxxExceptionFilter",
        "__CxxRegisterExceptionObject", "__CxxUnregisterExceptionObject", "__CxxDetectRethrow",
        "__CxxQueryExceptionSize", "__CxxCallUnwindDtor", "__CxxCallUnwindDelDtor", "__CxxCallUnwindVecDtor",
        "??0bad_cast@@AAE@PBQBD@Z", "??0bad_cast@@QAE@PBD@Z", "??_Fbad_cast@@QAEXXZ", "??_Fbad_typeid@@QAEXXZ",
        "??0exception@@QAE@ABQBDH@Z")],
    "SHLWAPI.DLL": [(name, "ExShlwap." + name) for name in (
        "StrChrNW", "StrChrNIW", "StrStrNW", "StrStrNIW", "StrCatChainW", "IsCharSpaceA",
        "StrToInt64ExW", "StrToInt64ExA", "StrCmpLogicalW", "SHLoadIndirectString",
        "SHRegGetValueW", "SHRegGetValueA", "SHCreateStreamOnFileEx", "StrRetToBSTR",
        "SHCreateThreadRef", "SHReleaseThreadRef")],
    # ws2_32: Windows XP's protocol-independent name functions (getaddrinfo,
    # freeaddrinfo, getnameinfo and the Unicode forms, ExWsock's
    # exwsock_addrinfo.c) and WSANSPIoctl (exwsock_nsquery.c), in the order
    # that gives them ordinals 501..507 as every earlier build did.
    "WS2_32.DLL": [(name, "ExWsock." + name) for name in (
        "getaddrinfo", "freeaddrinfo", "getnameinfo", "WSANSPIoctl", "GetAddrInfoW", "FreeAddrInfoW",
        "GetNameInfoW")],
    # iphlpapi: Windows XP moved the ICMP echo functions here from icmp.dll
    # (XP's icmp.dll only forwards to iphlpapi) and added the IPv6 forms;
    # programs written for XP import them from iphlpapi -- network monitors,
    # ping and traceroute tools, Process Hacker's network tools. ExWsock holds
    # XP SP3's own code (exwsock_icmp.c).
    "IPHLPAPI.DLL": [("GetBestInterfaceEx", "ExWsock.GetBestInterfaceEx")] + [
        (name, "ExWsock." + name) for name in (
            "IcmpCreateFile", "IcmpCloseHandle", "IcmpSendEcho", "IcmpSendEcho2", "IcmpParseReplies",
            "Icmp6CreateFile", "Icmp6SendEcho2", "Icmp6ParseReplies", "register_icmp", "do_echo_req",
            "do_echo_rep")] + [
        # Windows XP's TCP/UDP owner tables and the statistics functions with
        # an address family (exwsock_tcptables.c): Steam's steamclient.dll
        # imports GetExtendedTcpTable; netstat-style tools (TCPView, XP's
        # own netstat -o / -b) the AllocateAndGet*FromStack forms.
        (name, "ExWsock." + name) for name in (
            "GetExtendedTcpTable", "GetExtendedUdpTable", "GetTcpExTable2FromStack",
            "GetUdpExTable2FromStack", "AllocateAndGetTcpExTableFromStack",
            "AllocateAndGetUdpExTableFromStack", "AllocateAndGetTcpExTable2FromStack",
            "AllocateAndGetUdpExTable2FromStack", "GetOwnerModuleFromTcpEntry",
            "GetOwnerModuleFromUdpEntry", "GetOwnerModuleFromTcp6Entry", "GetOwnerModuleFromUdp6Entry",
            "GetTcpStatisticsEx", "GetUdpStatisticsEx", "GetIpStatisticsEx", "GetIcmpStatisticsEx",
            "GetTcpStatsFromStackEx", "GetUdpStatsFromStackEx", "GetIpStatsFromStackEx",
            "GetIcmpStatsFromStackEx")] + [
        # Windows XP's interface-name lookup by device GUID, which its
        # GetAdaptersAddresses falls back on for a friendly name
        # (exwsock_adapters.c, beside GetAdaptersAddresses itself).
        ("NhGetInterfaceNameFromDeviceGuid", "ExWsock.NhGetInterfaceNameFromDeviceGuid")] + [
        # Windows XP's withdrawal of a pending NotifyAddrChange /
        # NotifyRouteChange request: steamclient.dll and Chromium Embedded
        # look it up (exwsock_notify.c).
        ("CancelIPChangeNotify", "ExWsock.CancelIPChangeNotify")],
    # dnsapi: the numbers of the DNS client's configuration (exdnsapi_config.c),
    # which Windows XP's WMI provider cimwin32.dll imports statically.
    # (DnsFree is an earlier build's, see augment_system_dlls.sh.)
    # DnsQueryConfigAllocEx and DnsFreeConfigStructure (exdnsapi_configinfo.c):
    # the computer's names, DNS servers and search list for Windows XP's
    # ipconfig, nslookup and Winsock providers.
    "DNSAPI.DLL": [(name, "ExDnsapi." + name) for name in (
        "DnsQueryConfigDword", "DnsSetConfigDword", "DnsQueryConfigAllocEx", "DnsFreeConfigStructure")],
    # psapi: Windows XP's GetPerformanceInfo, which Chromium Embedded looks up
    # for its memory statistics, and GetProcessImageFileNameA beside the W
    # form the augmented psapi already forwards (Mypal imports the W form;
    # both are XP's psapi code over NtQueryInformationProcess class 27,
    # exkernel_psapi.c).
    # EnumPageFilesA / W: Windows XP's (exkernel_psapi.c); Kaspersky
    # Anti-Virus 2019's plug-in bl.ppl imports the A form.
    "PSAPI.DLL": [("GetPerformanceInfo", "ExKernel.GetPerformanceInfo"),
                  ("GetProcessImageFileNameA", "ExKernel.GetProcessImageFileNameA"),
                  ("EnumPageFilesA", "ExKernel.EnumPageFilesA"),
                  ("EnumPageFilesW", "ExKernel.EnumPageFilesW")],
    # hid: Windows XP's three report functions (ExHid). SDL2's HID support
    # looks up every HidD_ function it uses, HidD_SetOutputReport among them,
    # and gives the support up -- unloading hid.dll -- when one is missing.
    "HID.DLL": [(name, "ExHid." + name) for name in (
        "HidD_GetInputReport", "HidD_SetOutputReport", "HidD_GetMsGenreDescriptor")],
    # wtsapi32: Windows XP's WTSQueryUserToken, which Google Chrome 49's
    # chrome.dll and setup.exe import statically (exadvapi_wtsusertoken.c).
    "WTSAPI32.DLL": [("WTSQueryUserToken", "ExAdvapi.WTSQueryUserToken")],
    # imm32: Windows XP's ImmDisableTextFrameService, which Google Chrome 49
    # calls at start-up before Vista (exuser_textservices.c). imm32.dll joins
    # the set.
    "IMM32.DLL": [("ImmDisableTextFrameService", "ExUser.ImmDisableTextFrameService")],
    # wintrust: Windows XP's catalog administrator functions (ExTrust), over
    # Windows 2000's own catalog store. Windows XP's package installer,
    # update.exe -- in the Windows Imaging Component the .NET Framework 3.0
    # installs --, removes the catalog it installed to trust its own INF with
    # CryptCATAdminRemoveCatalog (extrust_catadmin.c). wintrust.dll joins the
    # set.
    "WINTRUST.DLL": [(name, "ExTrust." + name) for name in (
        "CryptCATAdminRemoveCatalog", "CryptCATAdminResolveCatalogPath")],
    # rpcrt4: Windows XP's extended error enumeration (Office's Exchange
    # transport), then Windows XP's RpcServerUnregisterIfEx, which the .NET
    # Framework's WPF imports statically -- milcore.dll (3.0) and
    # WPFFontCache_v0400.exe (4.0): the interface unregistered and its strict
    # context handles destroyed on every association
    # (exrpcrt4_unregister.c).
    # RpcServerInqCallAttributesA: Windows XP's wrapper of the W form, which
    # Kaspersky Anti-Virus 2019's prremote.dll, setup custom actions and
    # ztuu_utility.exe import statically.
    "RPCRT4.DLL": [(name, "ExRpcrt4." + name) for name in (
        "RpcErrorStartEnumeration", "RpcErrorGetNextRecord", "RpcErrorEndEnumeration",
        "RpcErrorSaveErrorInfo", "RpcErrorLoadErrorInfo", "RpcServerUnregisterIfEx",
        "RpcServerInqCallAttributesA")],
    # SHTestTokenMembership: Windows XP's (exshell.c), by name -- XP exports it
    # at ordinal 245, which Windows 2000's shell32 uses for another function.
    # SHSetLocalizedName: Windows XP's (exshell_localizedname.c), by name --
    # Adobe's Creative Suite 4 setup looks it up by name; XP's ordinal (334)
    # is another function's in Windows 2000's shell32.
    "SHELL32.DLL": [(name, "ExShell." + name) for name in (
        "SHGetFolderPathAndSubDirW", "SHGetFolderPathAndSubDirA", "SHCreateShellItem",
        "SHTestTokenMembership", "SHSetLocalizedName",
        # Programs that do not want AutoPlay while they run -- CD writers, setup
        # programs -- register an object for this moniker (exshell_autoplay.c).
        "SHCreateQueryCancelAutoPlayMoniker")] + [
        ("SHCreateFileExtractIconW", "ExShell.SHCreateFileExtractIconW", 743),    # XP's ordinal
        # The portable devices of Windows Media Player 10 and 11 in Explorer
        # (audiodev.dll, wpdshext.dll) import these by Windows XP's ordinals; XP
        # exports 748 by its ordinal alone, and here it gets its name as well.
        ("SHLimitInputEdit", "ExShell.SHLimitInputEdit", 747),
        ("SHLimitInputCombo", "ExShell.SHLimitInputCombo", 748),
        ("SHGetAttributesFromDataObject", "ExShell.SHGetAttributesFromDataObject", 750)],
    "URLMON.DLL": [(name, "ExUrlmon." + name) for name in (
        "CoInternetSetFeatureEnabled", "CoInternetIsFeatureEnabled", "CoInternetIsFeatureEnabledForUrl",
        "CoInternetFeatureSettingsChanged",
        # Windows Presentation Foundation (.NET Framework 3.0) asks this before
        # a page in the browser follows a link to a page of another zone.
        "CoInternetIsFeatureZoneElevationEnabled")],
    # The first four were added before this table named ntdll; their order (and
    # so their ordinals in the reference set) is kept.
    # bsearch and RtlGetNtVersionNumbers: Git for Windows 2.10 (the last release
    # for Windows XP) -- its MinGW-w64 programs (git.exe, git-daemon.exe, ...)
    # import bsearch from ntdll, and its MSYS2 runtime msys-2.0.dll, which
    # bash, ssh and the other Unix tools load, RtlGetNtVersionNumbers: Windows
    # XP's own algorithm and answers (modules/exntdll/exntdll.c).
    "NTDLL.DLL": [(name, "ExNtdll." + name) for name in (
        "NtReleaseKeyedEvent", "NtWaitForKeyedEvent", "RtlCaptureContext", "RtlRandomEx",
        "LdrLockLoaderLock", "LdrUnlockLoaderLock", "_vsnwprintf", "bsearch", "RtlGetNtVersionNumbers")] + [
        # Windows XP's token-opening services, which Chromium's sandbox (Google
        # Chrome 49, Steam's web helper) looks up and, when it runs on Windows
        # XP, intercepts IN PLACE in every sandboxed process -- so they are
        # routines, code inside ntdll as on Windows XP, not forwarders (see
        # tools/sysdll_routines.py): Windows XP's attribute rules over Windows
        # 2000's own NtOpenProcessToken / NtOpenThreadToken. The Nt and Zw
        # names share one copy, as in Windows XP's ntdll.
        ("NtOpenProcessTokenEx", OPEN_PROCESS_TOKEN_EX), ("ZwOpenProcessTokenEx", OPEN_PROCESS_TOKEN_EX),
        ("NtOpenThreadTokenEx", OPEN_THREAD_TOKEN_EX), ("ZwOpenThreadTokenEx", OPEN_THREAD_TOKEN_EX)] + [
        (name, "ExNtdll." + name) for name in (
        # Windows XP's IPv4 / IPv6 text routines, Windows XP's own code
        # (exntdll_iptext.c, held to XP's ntdll byte for byte in the emulator).
        "RtlIpv4StringToAddressA", "RtlIpv4StringToAddressW", "RtlIpv4StringToAddressExA",
        "RtlIpv4StringToAddressExW", "RtlIpv6StringToAddressA", "RtlIpv6StringToAddressW",
        "RtlIpv6StringToAddressExA", "RtlIpv6StringToAddressExW", "RtlIpv4AddressToStringA",
        "RtlIpv4AddressToStringW", "RtlIpv4AddressToStringExA", "RtlIpv4AddressToStringExW",
        "RtlIpv6AddressToStringA", "RtlIpv6AddressToStringW", "RtlIpv6AddressToStringExA",
        "RtlIpv6AddressToStringExW",
        # Windows XP's process-wide suspend and resume, kernel services on
        # Windows XP (modules/exntdll/exntdll_suspendprocess.c: Windows XP's
        # handle checks and thread walk over Windows 2000's own services).
        # Google Chrome 49's crash handler (Crashpad) takes NtSuspendProcess
        # from ntdll with GetProcAddress and calls it unchecked to hold a
        # crashed process still while it writes the dump.
        "NtSuspendProcess", "NtResumeProcess", "ZwSuspendProcess", "ZwResumeProcess")] + [
        # The console server's initialisation in csrss, through ExConsrv.dll
        # when it can be loaded and winsrv's own otherwise -- a routine, code
        # inside ntdll, so csrss starts even without the module (see
        # tools/sysdll_routines.py, CONSOLE_SERVER_INITIALIZATION). winsrv's
        # ConServerDllInitialization forwards here (WINSRV_REDIRECTS).
        ("ExConServerDllInitialization", CONSOLE_SERVER_INITIALIZATION)] + [
        # Windows XP's fast system call entries, its 24-byte block byte for
        # byte (tools/sysdll_routines.py, FAST_SYSTEM_CALL): ExNtos.sys points
        # SharedUserData->SystemCall / SystemCallReturn at them.
        (name, RoutineEntry(FAST_SYSTEM_CALL, FAST_SYSTEM_CALL.entry_offset(name)))
        for name in ("KiFastSystemCall", "KiFastSystemCallRet", "KiIntSystemCall")] + [
        # Windows Vista's synchronization primitives (VISTA_SYNC_NTDLL, above).
        (name, "ExNtdll." + name) for name in VISTA_SYNC_NTDLL] + [
        # Windows XP SP2's pointer encoding, which XP's and Vista's ntdll
        # export by name (kernel32's EncodePointer is ExKernel's): the System
        # forms over the machine's cookie, SharedUserData->Cookie, which
        # ExNtos.sys sets as XP SP2's and Vista's kernels set it
        # (modules/exntdll/exntdll.c, modules/exntos/exntos_cookie.c).
        (name, "ExNtdll." + name) for name in (
            "RtlEncodePointer", "RtlDecodePointer", "RtlEncodeSystemPointer", "RtlDecodeSystemPointer")] + [
        # Windows XP's remote break-in (kernel32's DebugBreakProcess): the
        # thread it starts in the target process, DbgUiRemoteBreakin, is a
        # routine -- code inside ntdll, at the same address in every process,
        # needing no ExWrapper module in the target (tools/sysdll_routines.py,
        # REMOTE_BREAKIN); DbgUiIssueRemoteBreakin, which starts it, is
        # Windows XP's code in ExNtdll (exntdll_debugbreak.c).
        ("DbgUiRemoteBreakin", REMOTE_BREAKIN)] + [
        (name, "ExNtdll." + name) for name in (
            "DbgUiIssueRemoteBreakin",
            # the thread's last error, Windows XP's (kernel32's RestoreLastError
            # forwards to the Restore name; one body for Set and Restore)
            "RtlGetLastWin32Error", "RtlSetLastWin32Error", "RtlRestoreLastWin32Error",
            # firmware variables: Windows XP's x86 kernel's answer
            # (exntdll_sysenv.c), which kernel32's firmware functions call
            "NtQuerySystemEnvironmentValueEx", "NtSetSystemEnvironmentValueEx",
            "ZwQuerySystemEnvironmentValueEx", "ZwSetSystemEnvironmentValueEx",
            # Windows XP's lock-free SList, ntdll's names of it (kernel32's
            # forward to the same code): WPF's milcore and wpfgfx (.NET
            # Framework 3.0 and 4) import RtlInterlockedFlushSList.
            # RtlInterlockedPushListSList is the fastcall routine itself, as XP
            # exports it (modules/exntdll/exntdll.c).
            "RtlInitializeSListHead", "RtlInterlockedPushEntrySList", "RtlInterlockedPopEntrySList",
            "RtlInterlockedFlushSList", "RtlFirstEntrySList", "RtlQueryDepthSList",
            "RtlInterlockedPushListSList",
            # Windows XP's filtered debug output; the filter is ExNtos.sys's,
            # as Windows XP's kernel's (exntdll_dbgprint.c): windowscodecs,
            # milcore, PresentationNative and wpfgfx (.NET 3.0 and 4) import
            # DbgPrintEx.
            "DbgPrintEx", "vDbgPrintEx", "vDbgPrintExWithPrefix", "DbgQueryDebugFilterState",
            "DbgSetDebugFilterState", "NtQueryDebugFilterState", "NtSetDebugFilterState",
            "ZwQueryDebugFilterState", "ZwSetDebugFilterState",
            # Windows XP's RtlInitUnicodeStringEx (exntdll.c): Windows XP's
            # httpapi.dll -- the HTTP Server API the .NET Framework 3.0's WCF
            # registers its URLs with -- imports it.
            "RtlInitUnicodeStringEx",
            # Windows XP's exception filter for its system components' own
            # __except blocks (exntdll_unhandled.c): Windows XP's Text
            # Services Framework, msctf.dll -- which WPF loads on every WPF
            # thread once a text service is registered -- imports it.
            "RtlUnhandledExceptionFilter", "RtlUnhandledExceptionFilter2",
            # Windows XP's comparison of two tokens, a kernel service on
            # Windows XP (exntdll_comparetokens.c: Windows XP's comparison
            # rules over Windows 2000's NtQueryInformationToken): advapi32's
            # Safer token computation (ExAdvapi) asks it whether a restricted
            # token differs from the one it came from.
            "NtCompareTokens", "ZwCompareTokens",
            # Windows XP's keyed events, the rest of the set beside the
            # release / wait pair above (exntdll_keyedevent.c, A1): Kaspersky
            # Anti-Virus 2019's system_interceptors.dll imports
            # NtCreateKeyedEvent.
            "NtCreateKeyedEvent", "NtOpenKeyedEvent", "ZwCreateKeyedEvent", "ZwOpenKeyedEvent",
            "ZwReleaseKeyedEvent", "ZwWaitForKeyedEvent",
            # Windows XP's system service for one trace event
            # (exntdll_trace.c): advapi32's TraceMessage is its caller, and
            # Windows XP's system files that trace without advapi32.
            "NtTraceEvent", "ZwTraceEvent",
            # Windows XP's walk over the program's modules, under the loader
            # lock (exntdll_loadedmodules.c): ExComctl finds the common
            # controls of both kinds in a program with it.
            "LdrEnumerateLoadedModules",
            # Windows XP's file names of programs made of the kernel's, and the
            # growing buffers they are in (exntdll_ntpath.c, exntdll_strbuf.c):
            # msoobci.dll, which installs Windows' optional components and comes
            # with Windows Media Player 10's setup, imports the first two.
            "RtlNtPathNameToDosPathName", "RtlpEnsureBufferSize", "RtlMultiAppendUnicodeStringBuffer",
            # Windows XP's reference to a DLL that is there (exntdll_addrefdll.c):
            # what GetModuleHandleEx takes, for system components that ask
            # ntdll for it.
            "LdrAddRefDll",
            # Windows XP's boot status file, kept by ExWrapper's service
            # (exntdll_bootstatus.c, exsvchost_bootstatus.c): System Properties,
            # services.exe and smss.exe of Windows XP import them.
            "RtlCreateBootStatusDataFile", "RtlLockBootStatusData", "RtlUnlockBootStatusData",
            "RtlGetSetBootStatusData",
            # Windows XP's unloading of a registry hive that is still in use
            # (exntdll_unloadkey.c, ExNtos.sys): userenv.dll unloads the users'
            # profiles with it.
            "NtUnloadKeyEx", "ZwUnloadKeyEx",
            # Three ExNtdll had and ntdll did not export, each brought to Windows
            # XP's rules first (exntdll.c, exntdll_statuserror.c), and the question
            # whether the thread runs a DLL's entry point
            # (exntdll_loadercallout.c): imm32, apphelp and advapi32.
            "RtlDllShutdownInProgress", "RtlDuplicateUnicodeString", "RtlNtStatusToDosErrorNoTeb",
            "RtlIsThreadWithinLoaderCallout")],
    # Media Player Classic - Home Cinema 1.7.13's crash reporter (CrashRpt.dll)
    # imports DisableProcessWindowsGhosting: Windows XP's opt-out of window
    # ghosting, which Windows 2000's window manager does not do (ExUser).
    # Windows XP's raw input (modules/exuser/exuser_raw*.c): SDL2.dll, which
    # the last Windows XP Steam client's SteamUI.dll, friendsui.dll,
    # serverbrowser.dll, panorama.dll and overlay import statically, imports
    # four of them; Chromium Embedded delay-loads more, and Windows XP's
    # GetLayeredWindowAttributes (modules/exuser/exuser_layered.c). By name,
    # so the next free ordinals serve.
    # AnyDesk imports IsGUIThread (Windows XP's answer, exuser.c).
    # The first three are the Mypal campaign's (build/augment_system_dlls.sh
    # and its browser additions: WinEvent's "is anyone listening" hint,
    # GetWindowRgnBox, PrintWindow), listed here so that the set rebuilt from
    # Windows 2000's own user32.dll is the union, at the same ordinals
    # (696-698) -- a rebuild is how a user32.dll that ran out of room for
    # another export section gets its next redirects.
    "USER32.DLL": [(name, "ExUser." + name) for name in (
        "IsWinEventHookInstalled", "GetWindowRgnBox", "PrintWindow")] + [
        ("DisableProcessWindowsGhosting", "ExUser.DisableProcessWindowsGhosting")] + [
        (name, "ExUser." + name) for name in (
            "GetRawInputDeviceList", "GetRawInputDeviceInfoW", "GetRawInputDeviceInfoA",
            "RegisterRawInputDevices", "GetRegisteredRawInputDevices", "GetRawInputData",
            "GetRawInputBuffer", "DefRawInputProc", "GetLayeredWindowAttributes", "IsGUIThread",
            # Windows XP's IsWindowInDestroy (exuser_windowstate.c): Windows
            # XP's Text Services Framework, msctf.dll, imports it.
            "IsWindowInDestroy")],
    # Windows XP's DirectDraw / Direct3D kernel entry points DdEntry1..56, which
    # Windows XP's d3d8thk.dll imports by name -- the road from Direct3D 9
    # (d3d9.dll) and Direct3D 8 to the display driver; PowerPoint 2010 loads
    # d3d9.dll at start-up. Each enters Windows 2000 gdi32's own system-call
    # stub of the same kernel service (ExGdi, modules/exgdi/exgdi_ddentry.c).
    # By name, so the next free ordinals serve. DdEntry0 (NtGdiDxgGenericThunk)
    # is a Windows XP kernel service Windows 2000 does not have, and no one
    # imports it.
    # GdiGetBitmapBitsSize: Windows XP's (exgdi.c; held to XP's gdi32 in the CPU
    # emulator, test/host/exgdi_bitssize_hosttest.py).
    "GDI32.DLL": [("DdEntry%d" % number, "ExGdi.DdEntry%d" % number) for number in range(1, 57)] + [
        ("GdiGetBitmapBitsSize", "ExGdi.GdiGetBitmapBitsSize")],
    # Windows XP's minidump writer and reader (modules/exdbghelp/). Looked up
    # by name (GetProcAddress), so the next free ordinals serve.
    "DBGHELP.DLL": [(name, "ExDbghelp." + name) for name in (
        "MiniDumpWriteDump", "MiniDumpReadDumpStream")],
    # Windows XP's DEVMODE check (modules/exspool/). Looked up by name.
    "WINSPOOL.DRV": [(name, "ExSpool." + name) for name in (
        "IsValidDevmodeW", "IsValidDevmodeA")],
    # Windows XP SP3's setupapi functions whose code Windows XP changed or
    # added (modules/exsetup/exsetup.c, each read from setupapi 5.1.2600.5512
    # with its symbols): the catalog verification and installation that obey
    # setupapi's global flags, the driver-signing policy channel, the global
    # flag editor and the non-interactive switch built on it, and the
    # administrator test by access check. Looked up by name (Microsoft's
    # Package Installer, update.exe, resolves them with GetProcAddress once it
    # reads Windows XP's version). The functions Windows XP merely renamed are
    # SYNONYMS below.
    # SetupUninstallOEMInfW / A and SetupVerifyInfFileW / A
    # (exsetup_oeminf.c): Kaspersky Anti-Virus 2019's driver installers
    # (drvins32.dll, drvinst.dll) and netcfg.exe import them statically.
    # SetupDiGetActualSectionToInstallExW / A (exsetup_actualsection.c): the
    # co-installer of Microsoft's User-Mode Driver Framework, WUDFCoinstaller.dll,
    # imports the W form.
    "SETUPAPI.DLL": [(name, "ExSetup." + name) for name in (
        "pSetupVerifyCatalogFile", "pSetupInstallCatalog", "pSetupGetRealSystemTime", "pSetupModifyGlobalFlags",
        "SetupGetNonInteractiveMode", "SetupSetNonInteractiveMode", "pSetupIsUserAdmin",
        "SetupUninstallOEMInfW", "SetupUninstallOEMInfA", "SetupVerifyInfFileW", "SetupVerifyInfFileA",
        "SetupDiGetActualSectionToInstallExW", "SetupDiGetActualSectionToInstallExA")],
    # Windows XP SP3's own ordinals (activeds 5.1.2600.5512), both free in
    # the Windows 2000 table: InfoPath imports #30 by ordinal.
    "ACTIVEDS.DLL": [(name, "ExAds." + name, ordinal) for ordinal, name in (
        (29, "BinarySDToSecurityDescriptor"), (30, "SecurityDescriptorToBinarySD"))],
    # Windows XP SP3's own ordinals (crypt32 5.131.2600.5512), every one free
    # in the Windows 2000 table (which ends at 268).
    # CryptSIPRetrieveSubjectGuidForCatalogFile (excrypt_sip.c): Kaspersky
    # Anti-Virus 2019's crpthlpr.ppl imports it.
    "CRYPT32.DLL": [(name, "ExCrypt." + name, ordinal) for ordinal, name in (
        (1131, "CryptBinaryToStringA"), (1132, "CryptBinaryToStringW"),
        (1218, "CryptStringToBinaryA"), (1219, "CryptStringToBinaryW"),
        (1206, "CryptSIPRetrieveSubjectGuidForCatalogFile"))],
    # Windows XP SP3's own ordinals (oleaut32 5.1.2600.5512), every one free
    # in the Windows 2000 table.
    "OLEAUT32.DLL": [(name, "ExOleaut." + name, ordinal) for ordinal, name in (
        (327, "SetOaNoCache"), (329, "VarCyMulI8"),
        (333, "VarI8FromUI1"), (334, "VarI8FromI2"), (335, "VarI8FromR4"), (336, "VarI8FromR8"),
        (337, "VarI8FromCy"), (338, "VarI8FromDate"), (339, "VarI8FromStr"), (340, "VarI8FromDisp"),
        (341, "VarI8FromBool"), (342, "VarI8FromI1"), (343, "VarI8FromUI2"), (344, "VarI8FromUI4"),
        (345, "VarI8FromDec"), (346, "VarI2FromI8"), (347, "VarI2FromUI8"), (348, "VarI4FromI8"),
        (349, "VarI4FromUI8"),
        (360, "VarR4FromI8"), (361, "VarR4FromUI8"), (362, "VarR8FromI8"), (363, "VarR8FromUI8"),
        (364, "VarDateFromI8"), (365, "VarDateFromUI8"), (366, "VarCyFromI8"), (367, "VarCyFromUI8"),
        (368, "VarBstrFromI8"), (369, "VarBstrFromUI8"), (370, "VarBoolFromI8"), (371, "VarBoolFromUI8"),
        (372, "VarUI1FromI8"), (373, "VarUI1FromUI8"), (374, "VarDecFromI8"), (375, "VarDecFromUI8"),
        (376, "VarI1FromI8"), (377, "VarI1FromUI8"), (378, "VarUI2FromI8"), (379, "VarUI2FromUI8"),
        (425, "VarUI4FromI8"), (426, "VarUI4FromUI8"), (427, "VarI8FromUI8"), (428, "VarUI8FromI8"),
        (429, "VarUI8FromUI1"), (430, "VarUI8FromI2"), (431, "VarUI8FromR4"), (432, "VarUI8FromR8"),
        (433, "VarUI8FromCy"), (434, "VarUI8FromDate"), (435, "VarUI8FromStr"), (436, "VarUI8FromDisp"),
        (437, "VarUI8FromBool"), (438, "VarUI8FromI1"), (439, "VarUI8FromUI2"), (440, "VarUI8FromUI4"),
        (441, "VarUI8FromDec"))],
}

# The ordinal-327 forwarder earlier ExWrapper sets carried by mistake (see the
# notes): an OLEAUT32.DLL with it is rebuilt from the pristine file.
OBSOLETE_FORWARDERS = {"OLEAUT32.DLL": (327, b"ExOleaut.VarDateFromUdateEx")}

NEVER_EXPORTED = {"KERNEL32.DLL": ("FindActCtxSectionStringW", "FindActCtxSectionStringA")}

# Windows XP's names for functions Windows 2000 exports by ordinal only, as
# (ordinal, name). Each ordinal is the same function on both systems:
#  * comctl32 -- Windows XP's system comctl32.dll 5.82.2900.5512 and Windows
#    2000's 5.81 (3502.6601 with Rollup 1, 4916.400 with Internet Explorer 6
#    SP1) export the same 179 ordinals; XP names these 25 (GetWindowSubclass,
#    411, stays ordinal-only there too). test/xpnamestest.c checks on both
#    systems that each name and its ordinal give one address and that the
#    functions behave alike;
#  * shell32 -- ordinal 100 is SHRestricted in every shell32 since Windows 95.
#    Windows XP's shell32 6.0 renumbered many of its ordinal-only exports, so
#    a name is given only where the ordinal is provably the same function on
#    both systems: Windows XP SP3 exports it by that name at that ordinal;
#    Windows 2000 exports it at the same ordinal without a name; Windows 2000
#    SP4's own symbols (shell32.pdb through the .dbg's OMAP) name that very
#    function (ILClone, IsUserAnAdmin, SHChangeNotifyRegister, ...), or its
#    alias (ILCreateFromPath = ILCreateFromPathW and IsLFNDrive = IsLFNDriveW
#    on both systems; SHFlushClipboard = OleFlushClipboard; SHLoadOLE folded
#    with another "return S_OK"; ShellMessageBoxW and SHAllocShared..SHFreeShared
#    jump to shlwapi's functions, as XP's forward there); and both pop the same
#    number of argument bytes. The test is the reason 104 and 105 are left out:
#    Windows XP's Activate_RunDLL / AppCompat_RunDLLW sit where Windows 2000
#    has FileMenu_DeleteAllItems / FileMenu_DrawItem. 111 names, all Windows
#    2000's own code;
#  * shlwapi -- the cross-process shared memory (SHAllocShared 7, SHLockShared
#    8, SHUnlockShared 9, SHFreeShared 10), GetAcceptLanguagesA/W (14/15),
#    IsCharSpaceW (29) and StrCmpCA/CW/ICA/ICW (155..158) are the same ordinals
#    in Windows XP's shlwapi, Windows 2000's and Internet Explorer 6 SP1's
#    (same argument bytes in all three). The names used to be forwarded to
#    ExShlwap's own versions, whose shared memory lacked Windows' block header
#    -- a block from Explorer was read from the wrong place, and one passed to
#    Explorer was not in Windows' format: the genuine functions carry them now.
ORDINAL_NAMES = {
    "COMCTL32.DLL": [
        (152, "FreeMRUList"), (236, "Str_SetPtrW"),
        (320, "DSA_Create"), (321, "DSA_Destroy"), (323, "DSA_GetItemPtr"), (324, "DSA_InsertItem"),
        (327, "DSA_DeleteAllItems"), (328, "DPA_Create"), (329, "DPA_Destroy"), (332, "DPA_GetPtr"),
        (334, "DPA_InsertPtr"), (335, "DPA_SetPtr"), (336, "DPA_DeletePtr"), (337, "DPA_DeleteAllPtrs"),
        (338, "DPA_Sort"), (339, "DPA_Search"), (385, "DPA_EnumCallback"), (386, "DPA_DestroyCallback"),
        (388, "DSA_DestroyCallback"), (400, "CreateMRUListW"), (401, "AddMRUStringW"),
        (403, "EnumMRUListW"), (410, "SetWindowSubclass"), (412, "RemoveWindowSubclass"),
        (413, "DefSubclassProc")],
    "SHELL32.DLL": [
        (100, "SHRestricted"),
        (2, "SHChangeNotifyRegister"), (3, "SHDefExtractIconA"), (4, "SHChangeNotifyDeregister"),
        (6, "SHDefExtractIconW"), (9, "PifMgr_OpenProperties"), (10, "PifMgr_GetProperties"),
        (11, "PifMgr_SetProperties"), (13, "PifMgr_CloseProperties"),
        (14, "SHStartNetConnectionDialogW"), (16, "ILFindLastID"), (17, "ILRemoveLastID"),
        (18, "ILClone"), (19, "ILCloneFirst"), (21, "ILIsEqual"), (22, "DAD_DragEnterEx2"),
        (23, "ILIsParent"), (24, "ILFindChild"), (25, "ILCombine"), (26, "ILLoadFromStream"),
        (27, "ILSaveToStream"), (28, "SHILCreateFromPath"), (41, "IsLFNDriveA"), (42, "IsLFNDriveW"),
        (43, "PathIsExe"), (47, "PathMakeUniqueName"), (49, "PathQualify"), (51, "PathResolve"),
        (59, "RestartDialog"), (62, "PickIconDlg"), (63, "GetFileNameFromBrowse"), (64, "DriveType"),
        (66, "IsNetDrive"), (67, "Shell_MergeMenus"), (68, "SHGetSetSettings"),
        (71, "Shell_GetImageLists"), (72, "Shell_GetCachedImageIndex"),
        (73, "SHShellFolderView_Message"), (74, "SHCreateStdEnumFmtEtc"),
        (75, "PathYetAnotherMakeUniqueName"), (77, "SHMapPIDLToSystemImageListIndex"),
        (80, "SHOpenPropSheetW"), (85, "OpenRegStream"), (88, "SHDoDragDrop"),
        (89, "SHCloneSpecialIDList"), (90, "SHFindFiles"), (92, "PathGetShortPath"),
        (98, "SHGetRealIDL"), (102, "SHCoCreateInstance"), (103, "SignalFileOpen"),
        (119, "IsLFNDrive"), (121, "SHFlushClipboard"), (129, "DAD_AutoScroll"),
        (131, "DAD_DragEnterEx"), (132, "DAD_DragLeave"), (134, "DAD_DragMove"),
        (136, "DAD_SetDragImage"), (137, "DAD_ShowDragImage"), (147, "SHCLSIDFromString"),
        (149, "SHFind_InitMenuPopup"), (151, "SHLoadOLE"), (152, "ILGetSize"), (153, "ILGetNext"),
        (154, "ILAppendID"), (155, "ILFree"), (157, "ILCreateFromPath"), (161, "SHRunControlPanel"),
        (162, "SHSimpleIDListFromPath"), (164, "Win32DeleteFile"), (165, "SHCreateDirectory"),
        (166, "CallCPLEntry16"), (167, "SHAddFromPropSheetExtArray"),
        (168, "SHCreatePropSheetExtArray"), (169, "SHDestroyPropSheetExtArray"),
        (170, "SHReplaceFromPropSheetExtArray"), (171, "PathCleanupSpec"), (173, "SHValidateUNC"),
        (174, "SHCreateShellFolderViewEx"), (176, "SHSetInstanceExplorer"),
        (178, "SHObjectProperties"), (182, "ShellMessageBoxW"), (183, "ShellMessageBoxA"),
        (189, "ILCreateFromPathA"), (190, "ILCreateFromPathW"), (191, "SHUpdateImageA"),
        (192, "SHUpdateImageW"), (193, "SHHandleUpdateImage"), (195, "SHFree"), (196, "SHAlloc"),
        (239, "PathIsSlowW"), (240, "PathIsSlowA"), (256, "SHCreateShellFolderView"),
        (520, "SHAllocShared"), (521, "SHLockShared"), (522, "SHUnlockShared"), (523, "SHFreeShared"),
        (524, "RealDriveType"), (526, "SHFlushSFCache"), (644, "SHChangeNotification_Lock"),
        (645, "SHChangeNotification_Unlock"), (652, "WriteCabinetState"), (653, "PathProcessCommand"),
        (654, "ReadCabinetState"), (680, "IsUserAnAdmin"), (685, "SHPropStgCreate"),
        (688, "SHPropStgReadMultiple"), (689, "SHPropStgWriteMultiple"),
        (700, "CDefFolderMenu_Create"), (701, "CDefFolderMenu_Create2"),
        (709, "SHGetSetFolderCustomSettingsW"), (716, "SHMultiFileProperties")],
    "SHLWAPI.DLL": [
        (7, "SHAllocShared"), (8, "SHLockShared"), (9, "SHUnlockShared"), (10, "SHFreeShared"),
        (14, "GetAcceptLanguagesA"), (15, "GetAcceptLanguagesW"), (29, "IsCharSpaceW"),
        (155, "StrCmpCA"), (156, "StrCmpCW"), (157, "StrCmpICA"), (158, "StrCmpICW")],
}

# Windows XP's names for functions Windows 2000 exports under ANOTHER name, as
# (Windows XP's name, Windows 2000's name): a second name for the very code
# (tools/extend_pe_exports.py's named code alias; the recipe's "synonym").
#  * setupapi -- Windows XP renamed about fifty of Windows 2000's private
#    setupapi exports with a "pSetup" prefix (setupapi 5.1.2600.5512 against
#    5.0.2195.6622, both read with Microsoft's symbols): StringTableInitialize
#    became pSetupStringTableInitialize, MyMalloc pSetupMalloc, MyGetFileTitle
#    pSetupGetFileTitle, and so on. Each pair below was compared function by
#    function -- the same calls, constants, data layout and argument bytes;
#    what differs is the compiler (Windows XP's hot-patch prologues, SEH
#    helpers, the string-table code moved into helper functions, its lock
#    taken through a helper instead of an inline WaitForMultipleObjects, its
#    MessageBox through the fusion wrapper). The names therefore reach
#    Windows 2000's own functions, as on Windows XP where both are one
#    function; and the family stays one allocator and one string-table
#    implementation (a string table made through one name is used through
#    the others, memory from pSetupDuplicateString is freed by pSetupFree).
#    The functions whose code Windows XP changed are not here: they are
#    ExSetup's (FORWARDERS above), or still open (pSetupVerifyFile,
#    pSetupHandleFailedVerification, pSetupInstallStopEx,
#    pSetupGetCurrentDriverSigningPolicy: DEFERRED_LOWLEVEL.md); nor are the
#    renamed ones whose comparison is not finished (pSetupRegistryDelnode,
#    pSetupGetVersionInfoFromImage, pSetupQueryMultiSzValueToArray,
#    pSetupSetArrayToMultiSzValue, pSetupAddTagToGroupOrderListEntry,
#    pSetupAddMiniIconToList, pSetupShouldDeviceBeExcluded: Windows XP moved
#    their bodies into new internal functions, to be read before they are
#    named).
SYNONYMS = {
    "SETUPAPI.DLL": [
        ("pSetupStringTableAddString", "StringTableAddString"),
        ("pSetupStringTableAddStringEx", "StringTableAddStringEx"),
        ("pSetupStringTableDestroy", "StringTableDestroy"),
        ("pSetupStringTableDuplicate", "StringTableDuplicate"),
        ("pSetupStringTableEnum", "StringTableEnum"),
        ("pSetupStringTableGetExtraData", "StringTableGetExtraData"),
        ("pSetupStringTableInitialize", "StringTableInitialize"),
        ("pSetupStringTableInitializeEx", "StringTableInitializeEx"),
        ("pSetupStringTableLookUpString", "StringTableLookUpString"),
        ("pSetupStringTableLookUpStringEx", "StringTableLookUpStringEx"),
        ("pSetupStringTableSetExtraData", "StringTableSetExtraData"),
        ("pSetupStringTableStringFromId", "StringTableStringFromId"),
        ("pSetupStringTableStringFromIdEx", "StringTableStringFromIdEx"),
        ("pSetupGetFileTitle", "MyGetFileTitle"),
        ("pSetupMalloc", "MyMalloc"),
        ("pSetupFree", "MyFree"),
        ("pSetupRealloc", "MyRealloc"),
        ("pSetupDuplicateString", "DuplicateString"),
        ("pSetupMultiByteToUnicode", "MultiByteToUnicode"),
        ("pSetupUnicodeToMultiByte", "UnicodeToMultiByte"),
        ("pSetupCaptureAndConvertAnsiArg", "CaptureAndConvertAnsiArg"),
        ("pSetupFreeStringArray", "FreeStringArray"),
        ("pSetupConcatenatePaths", "ConcatenatePaths"),
        ("pSetupAppendStringToMultiSz", "AppendStringToMultiSz"),
        ("pSetupDoesUserHavePrivilege", "DoesUserHavePrivilege"),
        ("pSetupEnablePrivilege", "EnablePrivilege"),
        ("pSetupOpenAndMapFileForRead", "OpenAndMapFileForRead"),
        ("pSetupUnmapAndCloseFile", "UnmapAndCloseFile"),
        ("pSetupGetInfSections", "SetupGetInfSections"),
        ("pSetupInfIsFromOemLocation", "InfIsFromOemLocation"),
        ("pSetupCenterWindowRelativeToParent", "CenterWindowRelativeToParent"),
        ("pSetupOutOfMemory", "OutOfMemory"),
        ("pSetupAcquireSCMLock", "AcquireSCMLock"),
        ("pSetupRetrieveServiceConfig", "RetrieveServiceConfig")],
}

# advapi32 CryptoAPI exports repointed at ExAdvapi's dispatcher. The ORDER is a
# contract with modules/exadvapi/exadvapi_crypto.h (EX_NATIVE_CRYPTO_ROUTINE):
# the original of entry N stays reachable at ordinal CRYPTOAPI_FIRST_ALIAS + N.
# Never reorder; append only (in both places).
CRYPTOAPI_FIRST_ALIAS = 1100
CRYPTOAPI_REDIRECTS = (
    "CryptAcquireContextA", "CryptAcquireContextW", "CryptReleaseContext", "CryptContextAddRef",
    "CryptGenRandom", "CryptGetProvParam", "CryptSetProvParam", "CryptCreateHash", "CryptHashData",
    "CryptHashSessionKey", "CryptGetHashParam", "CryptSetHashParam", "CryptDuplicateHash",
    "CryptDestroyHash", "CryptGenKey", "CryptDeriveKey", "CryptImportKey", "CryptExportKey",
    "CryptDuplicateKey", "CryptGetKeyParam", "CryptSetKeyParam", "CryptGetUserKey", "CryptDestroyKey",
    "CryptEncrypt", "CryptDecrypt", "CryptSignHashA", "CryptSignHashW", "CryptVerifySignatureA",
    "CryptVerifySignatureW")

# kernel32 exports repointed at an ExWrapper module, as (name, module):
#  * ExKernel (modules/exkernel/exkernel_filecopy.c): CopyFileExW/A accept
#    Windows XP's COPY_FILE_ALLOW_DECRYPTED_DESTINATION, which the Windows 2000
#    copy engine refuses (bit 0x8 is one of its private flags) and which Office
#    2010's document cache CSI.DLL passes -- SharePoint Workspace ends with
#    exit code -5 without it;
#  * ExNls (modules/exnls/): the locale functions, which answer Windows XP's
#    invariant locale (LOCALE_INVARIANT, 0x007F) that Windows 2000 lacks and
#    pass every other locale to the original. Office 2010's licence client
#    compares its licence type with CompareStringW(LOCALE_INVARIANT, ...): on
#    Windows 2000 no comparison matched and File > Help showed no activation
#    status and no product ID. ExNls imports kernel32 alone, because csrss.exe
#    loads user32/gdi32, which import these functions, at boot;
#  * ExVersion (modules/exversion/): the version functions, which answer the
#    modules the AppCompat entry "*" names (the Office 2010 family's) Windows
#    XP SP3 in every program -- MSO.DLL and GROOVEEX.DLL refuse Windows 2000 in
#    their DllMain, also in Explorer and in programs sending mail through Simple
#    MAPI -- and a program given another version with Windows XP's rules, and
#    pass every other call to the original. advapi32 and msvcrt import these
#    functions, so ExVersion too imports kernel32 alone;
#  * ExKernel (modules/exkernel/exkernel_jobclose.c): SetInformationJobObject
#    and QueryInformationJobObject with Windows XP's
#    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, which Windows 2000's kernel refuses
#    and Chromium's sandbox sets on every sandboxed process's job (Steam's web
#    helper could start no page renderer); the ExSvcHost service ends a
#    guarded job's processes when its last handle is closed;
#  * ExKernel (modules/exkernel/exkernel_fiber.c): ConvertThreadToFiber and
#    DeleteFiber as Windows XP's -- XP marks a converted thread with the TEB
#    byte HasFiberData, which its ConvertFiberToThread (forwarded to ExKernel,
#    FORWARDERS above; AnyDesk imports it) and DeleteFiber read. Windows
#    2000's ConvertThreadToFiber is XP's code without that byte, so ExKernel
#    calls it and sets the byte; DeleteFiber is XP's code whole.
# The ORDER is a contract with the table of modules/exkernel/exkernel_native.c
# (entries 0-1 and 37-40, exkernel_native.h), EXNLS_NATIVE_ROUTINE in
# modules/exnls/exnls_private.h (entries 2..31, EXNLS_FIRST_ALIAS_ORDINAL 1102)
# and EXV_NATIVE_ROUTINE in modules/exversion/exversion_private.h (entries
# 32..36, EXV_FIRST_ALIAS_ORDINAL 1132): the original of entry N stays
# reachable at ordinal KERNEL32_FIRST_ALIAS + N. Never reorder; append only.
KERNEL32_FIRST_ALIAS = 1100
KERNEL32_REDIRECTS = (
    ("CopyFileExW", "ExKernel"), ("CopyFileExA", "ExKernel"),
    ("CompareStringW", "ExNls"), ("CompareStringA", "ExNls"), ("LCMapStringW", "ExNls"),
    ("LCMapStringA", "ExNls"), ("GetLocaleInfoW", "ExNls"), ("GetLocaleInfoA", "ExNls"),
    ("IsValidLocale", "ExNls"), ("GetStringTypeExA", "ExNls"), ("GetStringTypeA", "ExNls"),
    ("GetNumberFormatW", "ExNls"), ("GetNumberFormatA", "ExNls"), ("GetCurrencyFormatW", "ExNls"),
    ("GetCurrencyFormatA", "ExNls"), ("GetDateFormatW", "ExNls"), ("GetDateFormatA", "ExNls"),
    ("GetTimeFormatW", "ExNls"), ("GetTimeFormatA", "ExNls"), ("GetCalendarInfoW", "ExNls"),
    ("GetCalendarInfoA", "ExNls"), ("EnumDateFormatsW", "ExNls"), ("EnumDateFormatsA", "ExNls"),
    ("EnumDateFormatsExW", "ExNls"), ("EnumDateFormatsExA", "ExNls"), ("EnumTimeFormatsW", "ExNls"),
    ("EnumTimeFormatsA", "ExNls"), ("EnumCalendarInfoW", "ExNls"), ("EnumCalendarInfoA", "ExNls"),
    ("EnumCalendarInfoExW", "ExNls"), ("EnumCalendarInfoExA", "ExNls"),
    ("GetStringTypeExW", "ExNls"),
    ("GetVersion", "ExVersion"), ("GetVersionExA", "ExVersion"), ("GetVersionExW", "ExVersion"),
    ("VerifyVersionInfoA", "ExVersion"), ("VerifyVersionInfoW", "ExVersion"),
    ("SetInformationJobObject", "ExKernel"), ("QueryInformationJobObject", "ExKernel"),
    ("ConvertThreadToFiber", "ExKernel"), ("DeleteFiber", "ExKernel"))

# oleaut32 exports repointed at ExOleaut (modules/exoleaut/): the Variant and
# SafeArray routines whose Windows 2000 code refuses VT_I8/VT_UI8, the BSTR
# allocation routines SetOaNoCache governs, and DispCallFunc (64-bit integer
# arguments and results). The ORDER is a contract with
# EX_OLEAUT_NATIVE_ROUTINE in modules/exoleaut/exoleaut_private.h: the original
# of entry N stays reachable at ordinal OLEAUT32_FIRST_ALIAS + N. Never
# reorder; append only.
OLEAUT32_FIRST_ALIAS = 1100
OLEAUT32_REDIRECTS = (
    "VariantClear", "VariantCopy", "VariantCopyInd", "VariantChangeType", "VariantChangeTypeEx",
    "SafeArrayCreate", "SafeArrayCreateEx", "SafeArrayCreateVector", "SafeArrayCreateVectorEx",
    "SafeArrayDestroy", "SafeArrayDestroyData", "SafeArrayCopy", "SafeArrayCopyData",
    "SafeArrayPutElement", "SafeArrayGetElement", "SafeArrayRedim",
    "SysAllocString", "SysAllocStringLen", "SysAllocStringByteLen", "SysReAllocString",
    "SysReAllocStringLen", "SysFreeString", "DispCallFunc")

# crypt32 exports repointed at ExCrypt (modules/excrypt/): CryptProtectData
# with Windows XP's optional description. The ORDER is a contract with
# EX_NATIVE_CRYPT32_ROUTINE in modules/excrypt/excrypt_private.h: the original
# of entry N stays reachable at ordinal CRYPT32_FIRST_ALIAS + N (Windows 2000's
# crypt32 uses ordinals 1..268). Never reorder; append only.
CRYPT32_FIRST_ALIAS = 1100
CRYPT32_REDIRECTS = ("CryptProtectData",)

# wintrust: Windows 2000's own CryptCATAdminEnumCatalogFromHash answers from its
# member-hash index alone; Windows XP's opens each catalog its index names and
# passes over one whose file is gone -- so a catalog that ExTrust's
# CryptCATAdminRemoveCatalog removed while another process held the index open
# is never returned (modules/extrust/extrust_catadmin.c). And its policy for
# drivers refuses a package signed for Windows XP alone in a setup program that
# was given Windows XP; ExTrust has it ask for the version the program sees too
# (modules/extrust/extrust_driverpolicy.c), and keeps that version with each
# catalog such a program adds, for Windows File Protection and whoever asks
# later (modules/extrust/extrust_catalogversion.c). The original of entry N stays
# reachable at ordinal WINTRUST_FIRST_ALIAS + N (Windows 2000's wintrust uses
# ordinals 1..121), EXT_GENUINE_ROUTINE in modules/extrust/extrust_private.h.
# Never reorder; append only.
WINTRUST_FIRST_ALIAS = 1100
WINTRUST_REDIRECTS = ("CryptCATAdminEnumCatalogFromHash", "DriverFinalPolicy", "CryptCATAdminAddCatalog")

# winspool.drv's AddPrinterDriverExW and AddPrinterDriverExA, repointed at
# ExSpool (modules/exspool/exspool_driver.c): Windows XP SP2's
# APD_COPY_FROM_DIRECTORY -- the driver's files taken from the folders the
# DRIVER_INFO names, not from the printer driver directory -- which
# Windows 2000's spooler does not know (the XPS Document Writer of .NET 3.0's
# XML Paper Specification pack, and driver packages written for XP SP2 and
# later, install with it). Without the flag, and for a remote spooler, ExSpool
# calls the original. The ORDER is a contract with
# EXS_ALIAS_ADD_PRINTER_DRIVER_EX_W/A in that file: the original of entry N
# stays reachable at ordinal WINSPOOL_FIRST_ALIAS + N (Windows 2000's
# winspool.drv uses ordinals 100..284). Never reorder; append only.
WINSPOOL_FIRST_ALIAS = 1100
WINSPOOL_REDIRECTS = ("AddPrinterDriverExW", "AddPrinterDriverExA")

# ole32 exports repointed at ExOle (modules/exole/exole_storage.c):
# StgCreateStorageEx and StgOpenStorageEx with Windows XP's STGOPTIONS
# version 2. The ORDER is a contract with EX_NATIVE_OLE32_ROUTINE in that file:
# the original of entry N stays reachable at ordinal OLE32_FIRST_ALIAS + N
# (Windows 2000's ole32 uses ordinals 1..305, ExWrapper's forwarders 306..308).
# Never reorder; append only.
OLE32_FIRST_ALIAS = 1100
OLE32_REDIRECTS = ("StgCreateStorageEx", "StgOpenStorageEx")

# msafd.dll -- Windows 2000's TCP/IP service provider -- has its WSPStartup
# repointed at ExWsock (modules/exwsock/exwsock_extensions.c), which calls
# the original and adds Windows XP's ConnectEx and DisconnectEx (and
# SO_UPDATE_CONNECT_CONTEXT) to the procedure table the provider gives
# ws2_32, as Windows XP's provider has them: Steam's client refuses to start
# without them. The ORDER is a contract with EXWS_MSAFD_WSPSTARTUP_ALIAS in
# that file: the original of entry N stays reachable at ordinal
# MSAFD_FIRST_ALIAS + N (Windows 2000's msafd exports ordinals 1..5). Never
# reorder; append only.
MSAFD_FIRST_ALIAS = 1100
MSAFD_REDIRECTS = ("WSPStartup",)

# msvcrt exports repointed at ExMsvcrt (modules/exmsvcrt/exmsvcrt_sse2math.c
# and .S): Windows XP's dispatchers for its eight math routines that have an
# SSE2 implementation -- each runs Windows XP's SSE2 routine once a program
# has called _set_SSE2_enable(1) (and MXCSR and the x87 control word mask
# every exception), and Windows 2000's own x87 routine otherwise -- and
# __setusermatherr, which ExMsvcrt records for the SSE2 routines' error
# reports before handing it on. The ORDER is a contract with
# EX_MSVCRT_REDIRECT in that file: the original of entry N stays reachable at
# ordinal MSVCRT_FIRST_ALIAS + N (Windows 2000's msvcrt uses ordinals
# 1..780, ExWrapper's forwarders follow). Never reorder; append only.
MSVCRT_FIRST_ALIAS = 1100
MSVCRT_REDIRECTS = ("ceil", "floor", "modf", "atan", "_CIatan", "exp", "_CIexp", "log", "_CIlog", "log10",
                    "_CIlog10", "pow", "_CIpow", "__setusermatherr")

# ntdll exports repointed at ExNtdll (modules/exntdll/exntdll_stacktrace.c):
# Windows XP's RtlCaptureStackBackTrace and RtlWalkFrameChain. The original of
# entry N stays reachable at ordinal NTDLL_FIRST_ALIAS + N (Windows 2000's
# ntdll exports 1..1189, ExWrapper's additions follow it). Never reorder;
# append only.
NTDLL_FIRST_ALIAS = 1300
NTDLL_REDIRECTS = ("RtlCaptureStackBackTrace", "RtlWalkFrameChain")

# The exports a DLL checks are its own: WSAStartup (ws2_32 5.0.2195.6601,
# CheckForHookersOrChainers, the same list in XP SP3's ws2_32 plus XP's own
# additions) compares GetProcAddress of each of these names with the function
# it compiled in, and fails with WSASYSNOTREADY -- in every program -- when
# one differs. None of them may be forwarded or redirected; the run refuses
# to, and rebuilds a DLL an earlier build left with such a forwarder.
SELF_CHECKED_EXPORTS = {"WS2_32.DLL": (
    "accept", "bind", "closesocket", "connect", "getpeername", "getsockname", "getsockopt", "htonl", "htons",
    "ioctlsocket", "inet_addr", "inet_ntoa", "listen", "ntohl", "ntohs", "recv", "recvfrom", "select", "send",
    "sendto", "setsockopt", "shutdown", "socket", "gethostbyaddr", "gethostbyname", "getprotobyname",
    "getprotobynumber", "getservbyname", "getservbyport", "gethostname", "WSAAsyncSelect",
    "WSAAsyncGetHostByAddr", "WSAAsyncGetHostByName", "WSAAsyncGetProtoByNumber", "WSAAsyncGetProtoByName",
    "WSAAsyncGetServByPort", "WSAAsyncGetServByName", "WSACancelAsyncRequest", "WSASetBlockingHook",
    "WSAUnhookBlockingHook", "WSAGetLastError", "WSASetLastError", "WSACancelBlockingCall", "WSAIsBlocking",
    "WSAStartup", "WSACleanup", "WSAAccept", "WSACloseEvent", "WSAConnect", "WSACreateEvent",
    "WSADuplicateSocketA", "WSADuplicateSocketW", "WSAEnumNetworkEvents", "WSAEnumProtocolsA",
    "WSAEnumProtocolsW", "WSAEventSelect", "WSAGetOverlappedResult", "WSAGetQOSByName", "WSAHtonl", "WSAHtons",
    "WSAIoctl", "WSAJoinLeaf", "WSANtohl", "WSANtohs", "WSARecv", "WSARecvDisconnect", "WSARecvFrom",
    "WSAResetEvent", "WSASend", "WSASendDisconnect", "WSASendTo", "WSASetEvent", "WSASocketA", "WSASocketW",
    "WSAWaitForMultipleEvents", "WSAAddressToStringA", "WSAAddressToStringW", "WSAStringToAddressA",
    "WSAStringToAddressW", "WSALookupServiceBeginA", "WSALookupServiceBeginW", "WSALookupServiceNextA",
    "WSALookupServiceNextW", "WSALookupServiceEnd", "WSAInstallServiceClassA", "WSAInstallServiceClassW",
    "WSARemoveServiceClass", "WSAGetServiceClassInfoA", "WSAGetServiceClassInfoW",
    "WSAEnumNameSpaceProvidersA", "WSAEnumNameSpaceProvidersW", "WSAGetServiceClassNameByClassIdA",
    "WSAGetServiceClassNameByClassIdW", "WSASetServiceA", "WSASetServiceW", "WSCDeinstallProvider",
    "WSCInstallProvider", "WSCEnumProtocols", "WSCGetProviderPath", "WSCInstallNameSpace",
    "WSCUnInstallNameSpace", "WSCEnableNSProvider", "WPUCompleteOverlappedRequest", "WSAProviderConfigChange",
    "WSCWriteProviderOrder", "WSCWriteNameSpaceOrder")}

# user32.dll has these exports repointed at ExUser, each original kept at an
# ordinal-only alias:
#  * SetLayeredWindowAttributes (modules/exuser/exuser_layered.c), which calls
#    the original and records the attributes it accepts, so that Windows XP's
#    GetLayeredWindowAttributes (Chromium Embedded delay-loads it) can report
#    them: Windows 2000's win32k keeps them but offers no way to read them;
#  * CreateWindowExW/A, GetWindowLongW/A, SetWindowLongW/A, GetWindowInfo and
#    SetParent (modules/exuser/exuser_composited.c): Windows XP's extended
#    window style WS_EX_COMPOSITED, which Windows 2000's user32 refuses in
#    CreateWindowEx -- Google Chrome 49 creates its translucent pop-ups with
#    it and stopped on its check that the window was created -- and its
#    rules for reading, setting and nesting the style;
#  * RegisterClass(Ex)W/A, UnregisterClassW/A, GetClassInfo(Ex)W/A,
#    GetClassLongW/A and SetClassLongW/A (modules/exuser/exuser_dropshadow.c):
#    Windows XP's window class style CS_DROPSHADOW, which Windows 2000's
#    user32 refuses in RegisterClass -- Google Chrome 49 registers the class
#    of its menus with it and stopped on its check that the class was
#    registered -- and the drop shadow Windows XP draws for it;
#  * SystemParametersInfoW/A (modules/exuser/exuser_sysparams.c): the six
#    per-user DWORD parameters Windows XP added (actions 0x2008..0x2013:
#    ClickLockTime, the ClearType font-smoothing type, contrast and
#    orientation, the focus-rectangle border width and height), which
#    Windows 2000's refuses -- WPF 4's DirectWrite reads the contrast and
#    could build no rendering parameters, so no WPF 4 window could render;
#  * CreateIconIndirect (modules/exuser/exuser_alphaicon.c): Windows XP's
#    32-bpp alpha icons and cursors, whose shape is in the alpha channel and
#    whose AND mask is empty -- Windows 2000 drew every transparent pixel of
#    them black (Adobe Photoshop CS4's tool cursors were black squares); the
#    icon is made with the mask the alpha channel implies.
#  * GetQueueStatus, PeekMessageW/A and MsgWaitForMultipleObjects(Ex)
#    (modules/exuser/exuser_rawqueue.c): Windows XP's queue status
#    QS_RAWINPUT, part of the QS_ALLINPUT and PM_QS_INPUT of every program
#    built for Windows XP. Windows 2000 refuses the bit in the first two --
#    such a program's message loop never sees a message -- and never wakes for
#    it in the others.
# The ORDER is a contract with EX_NATIVE_USER32_ROUTINE in
# modules/exuser/exuser_native.h: the original of entry N stays reachable at
# ordinal USER32_FIRST_ALIAS + N. Never reorder; append only.
USER32_FIRST_ALIAS = 1100
USER32_REDIRECTS = ("SetLayeredWindowAttributes",
                    "CreateWindowExW", "CreateWindowExA", "GetWindowLongW", "GetWindowLongA",
                    "SetWindowLongW", "SetWindowLongA", "GetWindowInfo", "SetParent",
                    "RegisterClassW", "RegisterClassA", "RegisterClassExW", "RegisterClassExA",
                    "UnregisterClassW", "UnregisterClassA", "GetClassInfoW", "GetClassInfoA",
                    "GetClassInfoExW", "GetClassInfoExA", "GetClassLongW", "GetClassLongA",
                    "SetClassLongW", "SetClassLongA",
                    "SystemParametersInfoW", "SystemParametersInfoA",
                    "CreateIconIndirect",
                    # Windows XP's versioned window classes (exuser_versionedclass.c,
                    # exuser_dialogtemplate.c): the plain class names read back and
                    # searched for, and the dialog manager given each control's
                    # class as the caller's activation context maps it
                    "GetClassNameW", "GetClassNameA",
                    "RealGetWindowClassW", "RealGetWindowClassA", "RealGetWindowClass",
                    "GetClassWord",
                    "FindWindowW", "FindWindowA", "FindWindowExW", "FindWindowExA",
                    "CreateDialogParamW", "CreateDialogParamA",
                    "CreateDialogIndirectParamW", "CreateDialogIndirectParamA",
                    "CreateDialogIndirectParamAorW",
                    "DialogBoxParamW", "DialogBoxParamA",
                    "DialogBoxIndirectParamW", "DialogBoxIndirectParamA",
                    "DialogBoxIndirectParamAorW",
                    # Windows XP's queue status QS_RAWINPUT (exuser_rawqueue.c)
                    "GetQueueStatus", "PeekMessageW", "PeekMessageA",
                    "MsgWaitForMultipleObjects", "MsgWaitForMultipleObjectsEx",
                    # a program's own low-level keyboard hooks while it reads the
                    # keyboard as raw input (exuser_keyhook.c)
                    "SetWindowsHookExW", "SetWindowsHookExA",
                    "UnhookWindowsHookEx", "UnhookWindowsHook",
                    # icons by number that Windows XP's shell32.dll has and
                    # Windows 2000's has not (exuser_shellicons.c)
                    "PrivateExtractIconsW", "PrivateExtractIconExW",
                    "PrivateExtractIconsA", "PrivateExtractIconExA")

# shell32's two ways to the shell's folder objects, repointed at ExShell
# (modules/exshell/exshell_attributes.c), which on the first call -- before
# handing out a folder -- gives the folder classes of Windows 2000's shell the
# attribute Windows XP answers for SFGAO_STREAM (0x00400000): Windows 2000
# sets that bit, its SFGAO_CANMONIKER, on every file-system item, folders
# included; Windows XP sets it only on items that are streams. Programs built
# for Windows XP take a folder carrying the bit for a stream -- Adobe's ZFile
# (Bridge CS4) then built the paths below its own folder one level too high,
# its embedded MySQL cache never started, and Bridge stopped at startup.
# The ORDER is a contract with EX_NATIVE_SHELL32_ROUTINE in
# modules/exshell/exshell_native.h: the original of entry N stays reachable at
# ordinal SHELL32_FIRST_ALIAS + N (Windows 2000's shell32 ends at 716 and its
# forwarders use XP's ordinals below 1000). Never reorder; append only.
SHELL32_FIRST_ALIAS = 1100
SHELL32_REDIRECTS = ("SHGetDesktopFolder", "SHBindToParent")

# advapi32's registry functions that take an access mask, repointed at
# ExAdvapi (modules/exadvapi/exadvapi_registry.c), which takes Windows XP's
# registry-view bits KEY_WOW64_64KEY / KEY_WOW64_32KEY out of the mask as
# Windows XP's kernel does (NtOpenKey / NtCreateKey) and calls the original:
# Windows 2000's kernel refuses the bits as undefined rights, and Google
# Chrome 49's installer, which opens Google Update's keys with
# KEY_WOW64_32KEY, rolled back. The ORDER is a contract with
# EXA_REGISTRY_ROUTINE in that file: the original of entry N stays reachable
# at ordinal ADVAPI32_REGISTRY_FIRST_ALIAS + N. Never reorder; append only.
ADVAPI32_REGISTRY_FIRST_ALIAS = 1140
ADVAPI32_REGISTRY_REDIRECTS = ("RegOpenKeyExW", "RegOpenKeyExA", "RegCreateKeyExW", "RegCreateKeyExA",
                               "RegOpenCurrentUser", "RegOpenUserClassesRoot")

# advapi32's SID-string conversion, repointed at ExAdvapi
# (modules/exadvapi/exadvapi_sidstring.c): Windows XP's ConvertStringSidToSid
# reads the SDDL two-letter SID strings ("WD", "BA", "SY", ...) as well as the
# numeric form; Windows 2000's reads the numeric form only, and Supermium 150
# stopped on its check that "WD" (Everyone) converted. ExAdvapi parses the
# numeric form with the original, which is XP's parser. The ORDER is a
# contract with EXS_SIDSTRING_FIRST_ALIAS_ORDINAL in that file: the original
# of entry N stays reachable at ordinal ADVAPI32_SIDSTRING_FIRST_ALIAS + N.
# Never reorder; append only (1150..1159).
#
# The conversions of whole security descriptors (entries 2..5,
# modules/exadvapi/exadvapi_sddl.c): Windows 2000's know neither the accounts
# "LS" and "NS" nor the flags "AI" and "AR", and refuse a text that has one --
# the User-Mode Driver Framework's, Office 2010's. The originals of entries 4
# and 5 go on writing the text of Windows 2000's security configuration engine.
ADVAPI32_SIDSTRING_FIRST_ALIAS = 1150
ADVAPI32_SIDSTRING_REDIRECTS = ("ConvertStringSidToSidW", "ConvertStringSidToSidA",
                                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                                "ConvertStringSecurityDescriptorToSecurityDescriptorA",
                                "ConvertSecurityDescriptorToStringSecurityDescriptorW",
                                "ConvertSecurityDescriptorToStringSecurityDescriptorA")

# advapi32's service status and control-handler registration, repointed at
# ExAdvapi (modules/exadvapi/exadvapi_svcsession.c): Windows XP's
# SERVICE_ACCEPT_SESSIONCHANGE. Windows 2000's service controller refuses
# that bit in SetServiceStatus (services.exe RSetServiceStatus: accepted
# controls above 0x7F -> ERROR_INVALID_DATA), so AnyDesk's service never left
# SERVICE_START_PENDING; ExAdvapi passes the status on without it and gives
# the service SERVICE_CONTROL_SESSIONCHANGE for the logons, logoffs, locks and
# unlocks ExWinlogon records (include/exsession.h). The ORDER is a contract
# with EXSVC_FIRST_ALIAS_ORDINAL in that file: the original of entry N stays
# reachable at ordinal ADVAPI32_SERVICE_FIRST_ALIAS + N. Never reorder;
# append only.
#
# CreateServiceW/A, ChangeServiceConfigW/A and StartServiceW/A (entries 3..8,
# modules/exadvapi/exadvapi_serviceaccounts.c, kOriginals there):
# Windows XP's service controller starts a service registered as
# "NT AUTHORITY\LocalService" or "NT AUTHORITY\NetworkService"; Windows
# 2000's, at the first start, links a start dependency on Net Logon into the
# service's record for any such account not written in the ".\" form, and
# keeps it until it restarts (services.exe ScCheckNetLogonDepend), so every
# start fails with ERROR_SERVICE_DEPENDENCY_FAIL. ExAdvapi writes the ".\"
# form before the controller can start the service: CreateService before it
# returns the handle, ChangeServiceConfig and StartService with a pass over
# the service database.
ADVAPI32_SERVICE_FIRST_ALIAS = 1160
ADVAPI32_SERVICE_REDIRECTS = ("SetServiceStatus", "RegisterServiceCtrlHandlerExW",
                              "RegisterServiceCtrlHandlerExA",
                              "CreateServiceW", "CreateServiceA",
                              "ChangeServiceConfigW", "ChangeServiceConfigA",
                              "StartServiceW", "StartServiceA")

# QueryServiceConfigW/A (the same file): the ".\" form stays between ExAdvapi
# and the service controller; a program gets "NT AUTHORITY\NetworkService" and
# "NT AUTHORITY\LocalService", which it may pass on to LookupAccountName or
# CreateService. The same contract.
ADVAPI32_SERVICE_QUERY_FIRST_ALIAS = 1200
ADVAPI32_SERVICE_QUERY_REDIRECTS = ("QueryServiceConfigW", "QueryServiceConfigA")

# advapi32's service dispatcher, repointed at ExAdvapi
# (modules/exadvapi/exadvapi_servicehost.c): svchost.exe hands it the table of
# the services it hosts, and a service DLL made for Windows XP's svchost.exe --
# the User-Mode Driver Framework's WudfSvc -- is run by Windows XP's rules there:
# SvchostPushServiceGlobals, stop callbacks, ServiceDllUnloadOnStop. The original
# of entry N stays reachable at ordinal ADVAPI32_SERVICE_HOST_FIRST_ALIAS + N
# (ORIGINAL_START_DISPATCHER in that file). Never reorder; append only.
ADVAPI32_SERVICE_HOST_FIRST_ALIAS = 1210
ADVAPI32_SERVICE_HOST_REDIRECTS = ("StartServiceCtrlDispatcherW",)

# advapi32's account name <-> SID resolution, repointed at ExAdvapi
# (modules/exadvapi/exadvapi_sid.c): Windows XP's LSA knows the service
# accounts LocalService (S-1-5-19) and NetworkService (S-1-5-20) -- their
# display names in its well-known SID table, the short names "LocalService"
# and "NetworkService" in a hard-coded list it checks first -- and Windows
# 2000's LSA knows neither. Windows 2000's RPC runtime resolves the account a
# client names for mutual authentication of a local server with
# LookupAccountNameW, so WPF 4's font cache client, which names
# "LocalService", failed with ERROR_NONE_MAPPED and every WPF 4 program
# stopped with COMException 0x80070534. ExAdvapi answers the two accounts as
# Windows XP does and passes every other name and SID to the original
# (LsaLookupNames is repointed by tools/augment_advapi32.py, its original at
# ordinal 1000). The ORDER is a contract with EX_NATIVE_ACCOUNT_ROUTINE in that
# file: the original of entry N stays reachable at ordinal
# ADVAPI32_ACCOUNT_FIRST_ALIAS + N. Never reorder; append only.
ADVAPI32_ACCOUNT_FIRST_ALIAS = 1170
ADVAPI32_ACCOUNT_REDIRECTS = ("LookupAccountNameW", "LookupAccountNameA", "LookupAccountSidW",
                              "LookupAccountSidA", "LsaLookupSids")

# advapi32's control of trace sessions, its reader of event traces and its WMI
# block handles, repointed at ExAdvapi. ControlTraceW / A: Windows XP's flush
# (exadvapi_etw.c); the other codes go to the originals. OpenTrace ..
# RemoveTraceCallback: Windows XP's reader (exadvapi_traceconsumer.c), as
# Windows 2000's takes the rest of a buffer for empty at the first message
# event of WPP software tracing. WmiOpenBlock and WmiCloseBlock: the GUID
# behind a handle for Windows XP's WmiReceiveNotifications
# (exadvapi_wmiclient.c), over the originals. TraceEvent and
# TraceEventInstance: events with the process in their header
# (exadvapi_tracewriter.c); a private session's go to the originals.
# QueryAllTraces: with room for 64 sessions, as Windows XP's programs ask
# (exadvapi_etw.c); the originals refuse more than 32. StartTrace and
# EnableTrace: a name belongs to one session, a file has its whole path, and a
# provider is told only of sessions there are (exadvapi_tracestart.c). The ORDER
# is a contract with EXTR_FIRST_ALIAS_ORDINAL and the EXTR_ALIAS_xxx in
# exadvapi_tracereader.h: the original of entry N stays reachable at ordinal
# ADVAPI32_TRACE_FIRST_ALIAS + N. Never reorder; append only.
ADVAPI32_TRACE_FIRST_ALIAS = 1180
ADVAPI32_TRACE_REDIRECTS = ("ControlTraceW", "ControlTraceA", "OpenTraceW", "OpenTraceA", "ProcessTrace",
                            "CloseTrace", "SetTraceCallback", "RemoveTraceCallback",
                            "WmiOpenBlock", "WmiCloseBlock", "TraceEvent", "TraceEventInstance",
                            "QueryAllTracesW", "QueryAllTracesA", "StartTraceW", "StartTraceA", "EnableTrace")

# advapi32's name of the thread's user, repointed at ExAdvapi
# (modules/exadvapi/exadvapi_username.c): Windows 2000's asks the LSA through a
# pipe, which a thread whose client only lets himself be identified cannot open;
# Windows XP's asks through the LSA's port. The original of entry N stays
# reachable at ordinal ADVAPI32_USER_NAME_FIRST_ALIAS + N (EXU_FIRST_ALIAS_ORDINAL
# in that file). Never reorder; append only.
ADVAPI32_USER_NAME_FIRST_ALIAS = 1220
ADVAPI32_USER_NAME_REDIRECTS = ("GetUserNameW", "GetUserNameA")

# wtsapi32.dll's session list and session information, answered by ExAdvapi
# when the machine has no terminal server -- Windows 2000 Professional, whose
# winsta.dll refuses every WinStation call with ERROR_APP_WRONG_OS (1151), so
# AnyDesk's service "Could not enumerate sessions" -- as Windows XP's terminal
# server answers for the console session, the user from ExWinlogon's record
# (modules/exadvapi/exadvapi_wtssession.c). Calls about another server, or on
# a Windows 2000 server running Terminal Services, go to the originals. The
# ORDER is a contract with EXWTS_FIRST_ALIAS_ORDINAL in that file: the
# original of entry N stays reachable at ordinal WTSAPI32_FIRST_ALIAS + N.
# Never reorder; append only.
WTSAPI32_FIRST_ALIAS = 1100
WTSAPI32_REDIRECTS = ("WTSEnumerateSessionsW", "WTSEnumerateSessionsA",
                      "WTSQuerySessionInformationW", "WTSQuerySessionInformationA")

# dnsapi's DnsQueryConfig, answered by ExDnsapi (exdnsapi_configinfo.c):
# Windows XP's, which knows the computer's names as well, and gives a UTF-16
# name whole. ExDnsapi does not need the original, which nothing in Windows
# 2000 calls; it stays reachable at ordinal DNSAPI_FIRST_ALIAS.
DNSAPI_FIRST_ALIAS = 1100
DNSAPI_REDIRECTS = ("DnsQueryConfig",)

# setupapi's pSetupSetGlobalFlags, repointed at ExSetup: Windows XP's sets the
# flags through pSetupModifyGlobalFlags, which keeps the bits its process pins
# -- from the start PSPGF_MINIMAL_EMBEDDED | PSPGF_NO_SCE_EMBEDDED (setupapi
# 5.1.2600.5512's GlobalSetupFlagsOverride is initialized to 0xC0): only an
# embedded system turns them on, at load, and no caller can. Windows 2000's
# stores any value, so a program could switch on "embedded" and with it skip
# Windows XP's catalog checks (exsetup_catalog.c). ExSetup applies the pins
# and writes through the original, kept at the ordinal-only alias
# SETUPAPI_FIRST_ALIAS + N. The ORDER is a contract with
# EXSETUP_FIRST_ALIAS_ORDINAL in modules/exsetup/exsetup_private.h. Never
# reorder; append only.
# SetupInstallFromInfSectionW / A: Windows XP's flags -- SPINST_COPYINF and
# SPINST_ALL's Windows XP value 0x3FF, which Windows 2000 refuses with
# ERROR_INVALID_FLAGS (Kaspersky Anti-Virus 2019's driver installer passes it;
# modules/exsetup/exsetup_infsection.c): ExSetup installs the section in
# Windows XP's order through the originals, at aliases 1101 and 1102.
# The five functions behind which setupapi searches for drivers (aliases 1103..1107):
# ExSetup passes the calls on; it is there, loaded with them, when setupapi reads
# an INF, and gives it the models section Windows XP would read -- most INFs
# written since Windows XP have no other ("[Models.NTx86]",
# modules/exsetup/exsetup_infview.c).
# SetupDefaultQueueCallbackW, A and the name without a letter (aliases 1108..1110):
# setupapi's own callback, which has to know Windows XP's two notices about the
# modules an INF registers (modules/exsetup/exsetup_registration.c).
SETUPAPI_FIRST_ALIAS = 1100
SETUPAPI_REDIRECTS = ("pSetupSetGlobalFlags", "SetupInstallFromInfSectionW", "SetupInstallFromInfSectionA",
                      "SetupDiBuildDriverInfoList", "SetupDiCallClassInstaller", "SetupDiSelectDevice",
                      "SetupDiSelectOEMDrv", "SetupDiGetWizardPage",
                      "SetupDefaultQueueCallbackW", "SetupDefaultQueueCallbackA", "SetupDefaultQueueCallback")

# winsrv.dll's console server initialisation, which csrss calls when it
# starts: forwarded to the augmented ntdll's routine (above), which loads
# ExConsrv.dll -- Windows XP's AttachConsole in the console server
# (include/exconsole.h) -- and calls its initialisation, or winsrv's own when
# ExConsrv cannot be loaded. The original stays reachable at ordinal
# WINSRV_ORIGINAL_INIT_ORDINAL (1100): ExConsrv and the routine call it there.
# A contract with EXCONSOLE_WINSRV_ORIGINAL_INIT_ORDINAL in include/exconsole.h.
WINSRV_FIRST_ALIAS = WINSRV_ORIGINAL_INIT_ORDINAL
WINSRV_REDIRECTS = ("ConServerDllInitialization",)

REDIRECTS = {"ADVAPI32.DLL": [(name, "ExAdvapi." + name, CRYPTOAPI_FIRST_ALIAS + index)
                              for index, name in enumerate(CRYPTOAPI_REDIRECTS)] +
                             [(name, "ExAdvapi." + name, ADVAPI32_REGISTRY_FIRST_ALIAS + index)
                              for index, name in enumerate(ADVAPI32_REGISTRY_REDIRECTS)] +
                             [(name, "ExAdvapi." + name, ADVAPI32_SIDSTRING_FIRST_ALIAS + index)
                              for index, name in enumerate(ADVAPI32_SIDSTRING_REDIRECTS)] +
                             [(name, "ExAdvapi." + name, ADVAPI32_SERVICE_FIRST_ALIAS + index)
                              for index, name in enumerate(ADVAPI32_SERVICE_REDIRECTS)] +
                             [(name, "ExAdvapi." + name, ADVAPI32_SERVICE_QUERY_FIRST_ALIAS + index)
                              for index, name in enumerate(ADVAPI32_SERVICE_QUERY_REDIRECTS)] +
                             [(name, "ExAdvapi." + name, ADVAPI32_SERVICE_HOST_FIRST_ALIAS + index)
                              for index, name in enumerate(ADVAPI32_SERVICE_HOST_REDIRECTS)] +
                             [(name, "ExAdvapi." + name, ADVAPI32_ACCOUNT_FIRST_ALIAS + index)
                              for index, name in enumerate(ADVAPI32_ACCOUNT_REDIRECTS)] +
                             [(name, "ExAdvapi." + name, ADVAPI32_TRACE_FIRST_ALIAS + index)
                              for index, name in enumerate(ADVAPI32_TRACE_REDIRECTS)] +
                             [(name, "ExAdvapi." + name, ADVAPI32_USER_NAME_FIRST_ALIAS + index)
                              for index, name in enumerate(ADVAPI32_USER_NAME_REDIRECTS)],
             "KERNEL32.DLL": [(name, module + "." + name, KERNEL32_FIRST_ALIAS + index)
                              for index, (name, module) in enumerate(KERNEL32_REDIRECTS)],
             "OLEAUT32.DLL": [(name, "ExOleaut." + name, OLEAUT32_FIRST_ALIAS + index)
                              for index, name in enumerate(OLEAUT32_REDIRECTS)],
             "CRYPT32.DLL":  [(name, "ExCrypt." + name, CRYPT32_FIRST_ALIAS + index)
                              for index, name in enumerate(CRYPT32_REDIRECTS)],
             "OLE32.DLL":    [(name, "ExOle." + name, OLE32_FIRST_ALIAS + index)
                              for index, name in enumerate(OLE32_REDIRECTS)],
             "MSAFD.DLL":    [(name, "ExWsock." + name, MSAFD_FIRST_ALIAS + index)
                              for index, name in enumerate(MSAFD_REDIRECTS)],
             "NTDLL.DLL":    [(name, "ExNtdll." + name, NTDLL_FIRST_ALIAS + index)
                              for index, name in enumerate(NTDLL_REDIRECTS)],
             "USER32.DLL":   [(name, "ExUser." + name, USER32_FIRST_ALIAS + index)
                              for index, name in enumerate(USER32_REDIRECTS)],
             "SHELL32.DLL":  [(name, "ExShell." + name, SHELL32_FIRST_ALIAS + index)
                              for index, name in enumerate(SHELL32_REDIRECTS)],
             "WINSRV.DLL":   [(name, "NTDLL.Ex" + name, WINSRV_FIRST_ALIAS + index)
                              for index, name in enumerate(WINSRV_REDIRECTS)],
             "WTSAPI32.DLL": [(name, "ExAdvapi." + name, WTSAPI32_FIRST_ALIAS + index)
                              for index, name in enumerate(WTSAPI32_REDIRECTS)],
             "DNSAPI.DLL":   [(name, "ExDnsapi." + name, DNSAPI_FIRST_ALIAS + index)
                              for index, name in enumerate(DNSAPI_REDIRECTS)],
             "SETUPAPI.DLL": [(name, "ExSetup." + name, SETUPAPI_FIRST_ALIAS + index)
                              for index, name in enumerate(SETUPAPI_REDIRECTS)],
             "WINTRUST.DLL": [(name, "ExTrust." + name, WINTRUST_FIRST_ALIAS + index)
                              for index, name in enumerate(WINTRUST_REDIRECTS)],
             "WINSPOOL.DRV": [(name, "ExSpool." + name, WINSPOOL_FIRST_ALIAS + index)
                              for index, name in enumerate(WINSPOOL_REDIRECTS)],
             "MSVCRT.DLL":   [(name, "ExMsvcrt." + name, MSVCRT_FIRST_ALIAS + index)
                              for index, name in enumerate(MSVCRT_REDIRECTS)]}


# Exports a DLL already has, repointed at a routine of tools/sysdll_routines.py
# (the routine calls the export's original code; see the notes at the top).
# The Nt and Zw names share one copy of the routine, as they share the stub.
REROUTES = {"NTDLL.DLL": [("NtWaitForMultipleObjects", WAIT_FOR_MULTIPLE_OBJECTS),
                          ("ZwWaitForMultipleObjects", WAIT_FOR_MULTIPLE_OBJECTS),
                          ("NtQuerySystemInformation", QUERY_SYSTEM_INFORMATION),
                          ("ZwQuerySystemInformation", QUERY_SYSTEM_INFORMATION),
                          ("NtQueryInformationProcess", QUERY_INFORMATION_PROCESS),
                          ("ZwQueryInformationProcess", QUERY_INFORMATION_PROCESS),
                          ("LdrInitializeThunk", LOADER_INITIALIZE_THUNK)]}


def exported_names(path):
    """Every name in a PE's export name table."""
    pe = PE(open(path, "rb").read())
    data = pe.data
    export_rva, _ = pe.dir_entry(0)
    directory = pe.rva_to_off(export_rva)
    count = int.from_bytes(data[directory + 24:directory + 28], "little")
    names_offset = pe.rva_to_off(int.from_bytes(data[directory + 32:directory + 36], "little"))
    return {pe.cstr_at_rva(int.from_bytes(data[names_offset + 4 * i:names_offset + 4 * i + 4], "little"))
            .decode("latin1") for i in range(count)}


def export_table(path):
    """{name: (EAT index, RVA)} for every named export, and the export
    directory's RVA range (a forwarder's RVA lies inside it)."""
    pe = PE(open(path, "rb").read())
    data = pe.data
    export_rva, export_size = pe.dir_entry(0)
    directory = pe.rva_to_off(export_rva)
    count = int.from_bytes(data[directory + 24:directory + 28], "little")
    functions_offset = pe.rva_to_off(int.from_bytes(data[directory + 28:directory + 32], "little"))
    names_offset = pe.rva_to_off(int.from_bytes(data[directory + 32:directory + 36], "little"))
    ordinals_offset = pe.rva_to_off(int.from_bytes(data[directory + 36:directory + 40], "little"))
    table = {}
    for i in range(count):
        name = pe.cstr_at_rva(int.from_bytes(data[names_offset + 4 * i:names_offset + 4 * i + 4], "little"))
        index = int.from_bytes(data[ordinals_offset + 2 * i:ordinals_offset + 2 * i + 2], "little")
        rva = int.from_bytes(data[functions_offset + 4 * index:functions_offset + 4 * index + 4], "little")
        table[name.decode("latin1")] = (index, rva)
    return table, (export_rva, export_rva + export_size)


def forwarder_at_ordinal(path, ordinal):
    """The forwarder string ("Module.Function") exported at `ordinal`, or None
    when that ordinal is empty or holds code."""
    pe = PE(open(path, "rb").read())
    data = pe.data
    export_rva, export_size = pe.dir_entry(0)
    directory = pe.rva_to_off(export_rva)
    base = int.from_bytes(data[directory + 16:directory + 20], "little")
    count = int.from_bytes(data[directory + 20:directory + 24], "little")
    functions_offset = pe.rva_to_off(int.from_bytes(data[directory + 28:directory + 32], "little"))
    index = ordinal - base
    if not 0 <= index < count:
        return None
    rva = int.from_bytes(data[functions_offset + 4 * index:functions_offset + 4 * index + 4], "little")
    if rva == 0 or not export_rva <= rva < export_rva + export_size:
        return None
    return pe.cstr_at_rva(rva)


def exfwd_section_ranges(pe):
    """The RVA ranges of the sections ExWrapper's builds appended (".exfwd")."""
    return [(section["vaddr"], section["vaddr"] + max(section["vsize"], section["rawsize"]))
            for section in pe.sections() if section["name"].startswith(b".exfwd")]


def outdated_additions(target, additions):
    """The names of `additions` that `target` -- an earlier build's DLL --
    exports in another form than the table gives them now: a forwarder where a
    routine is wanted, another routine's code, or a routine where a forwarder
    is wanted. Export-table edits only ever add, so such a DLL is rebuilt from
    its pristine file."""
    table, (low, high) = export_table(target)
    pe = PE(open(target, "rb").read())
    appended = exfwd_section_ranges(pe)

    def bytes_at(rva, length):
        try:
            offset = pe.rva_to_off(rva)
        except ValueError:
            return None
        return bytes(pe.data[offset:offset + length])

    def own_code(name):
        if name not in table or low <= table[name][1] < high:
            return None
        return table[name][1]

    outdated = []
    for spec in additions:
        name, wanted = spec[0], spec[1]
        if name not in table:
            continue
        rva = table[name][1]
        if isinstance(wanted, RoutineEntry):
            found = (None, None) if low <= rva < high else routine_entry_at(bytes_at, rva, own_code, name)
            if found != (wanted.routine, wanted.offset):
                outdated.append(name)
        elif isinstance(wanted, Routine):
            if low <= rva < high or routine_at(bytes_at, rva, own_code) is not wanted:
                outdated.append(name)
        elif not low <= rva < high and any(start <= rva < end for start, end in appended):
            outdated.append(name)            # a routine where a forwarder is wanted now
    return outdated


def refuse_self_checked(dll, names):
    """Stop the run when an addition or a redirect would replace one of the
    exports `dll` checks are its own (SELF_CHECKED_EXPORTS)."""
    checked = set(SELF_CHECKED_EXPORTS.get(dll, ()))
    offending = sorted(name for name in names if name in checked)
    if offending:
        raise SystemExit("%s checks %s are its own functions (SELF_CHECKED_EXPORTS): they must not be "
                         "forwarded or redirected" % (dll, ", ".join(offending)))


def carries_self_checked_forwarder(target, dll):
    """Does `target` (an earlier build's) forward one of the exports `dll`
    checks are its own?"""
    table, (low, high) = export_table(target)
    return any(name in table and low <= table[name][1] < high for name in SELF_CHECKED_EXPORTS.get(dll, ()))


def compact_from_pristine(target, dll, pristine_path):
    """Rebuild `target` with every addition it carries in a single section, as
    the installer would build it: the recipe block of (pristine, target) --
    sysdll_recipe's, which records every forwarder, redirect, alias and routine
    whatever tool added it -- applied to the pristine copy by the installer's
    own augmenter (modules/exsetupgui/exaugment.c, compiled for the build host).
    The result exports exactly what `target` exported; only the layout of the
    added data changes. A bare copy of the pristine DLL would lose what the
    earlier tools added."""
    import subprocess
    import sysdll_recipe
    work = tempfile.mkdtemp(prefix="excompact_")
    try:
        driver = os.path.join(work, "exaugment_hostdriver")
        subprocess.check_call(["gcc", "-O1", "-m32", "-w",
                               "-I", os.path.join(REPOSITORY_ROOT, "include"),
                               "-I", os.path.join(REPOSITORY_ROOT, "modules", "exsetupgui"),
                               os.path.join(REPOSITORY_ROOT, "test", "host", "exaugment_hostdriver.c"),
                               os.path.join(REPOSITORY_ROOT, "modules", "exsetupgui", "exaugment.c"),
                               "-o", driver])
        recipe_path = os.path.join(work, "one.recipe")
        with open(recipe_path, "w") as recipe:
            recipe.write(sysdll_recipe.RECIPE_HEADER + "\n".join(
                sysdll_recipe.recipe_for(pristine_path, target, dll)) + "\n")
        compacted = os.path.join(work, dll)
        answer = subprocess.run([driver, pristine_path, recipe_path, dll, compacted], check=True,
                                stdout=subprocess.PIPE).stdout.decode().strip()
        if not answer.startswith("status=0 "):
            raise SystemExit("%s: the installer's augmenter refused to compact it: %s" % (dll, answer))
        if sysdll_recipe.recipe_for(pristine_path, compacted, dll) != \
                sysdll_recipe.recipe_for(pristine_path, target, dll):
            raise SystemExit("%s: the compacted copy does not export what the original did" % dll)
        shutil.copymode(target, compacted)
        shutil.move(compacted, target)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def augment_one(target, dll, additions, pristine_path=None, rebuilt=False):
    """Add the missing additions (forwarders and routines) of `additions` to
    `target` in place, after the run the build appended to the original export
    table (pristine_path: the DLL's original, whose table size starts that
    run). Returns the names added.

    Every extension of an already augmented DLL adds a section, and a DLL's
    headers hold only so many section headers: when they are full, the DLL is
    compacted first (compact_from_pristine) -- everything it carries, whichever
    tool added it, rebuilt into one section -- and then extended."""
    present = exported_names(target)
    for name in NEVER_EXPORTED.get(dll, ()):
        if name in present:
            raise SystemExit("%s exports %s, which must stay unexported (see the notes)" % (dll, name))
    # an addition is (name, "Module.Function") or (name, Routine) or, when
    # programs import it by number, either with the ordinal as a third item
    missing = [(spec[0], spec[1], spec[2] if len(spec) > 2 else None)
               for spec in additions if spec[0] not in present]
    if not missing:
        return []
    handle, temporary = tempfile.mkstemp(suffix=".dll")
    os.close(handle)
    try:
        append_from = None
        if pristine_path is not None:
            append_from = PE(open(pristine_path, "rb").read()).export_table_size()
        try:
            extend(target, temporary, missing, append_from=append_from)
        except ValueError as error:
            if "no header slack" not in str(error) or pristine_path is None or rebuilt:
                raise
            compact_from_pristine(target, dll, pristine_path)
            print("%-13s had no room for another section header: compacted into one section" % dll)
            return augment_one(target, dll, additions, pristine_path, rebuilt=True)
        shutil.copymode(target, temporary)          # keep the set's file mode
        shutil.move(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)
    return [name for name, _, _ in missing]


def apply_redirects(target, redirects):
    """Repoint existing exports at forwarders, keeping each original at its
    ordinal-only alias. Idempotent: an export that is already a forwarder is
    left alone. Returns the names redirected by this run."""
    table, (low, high) = export_table(target)
    pending = []
    for name, forwarder, alias_ordinal in redirects:
        if name not in table:
            raise SystemExit("%s does not export %s" % (os.path.basename(target), name))
        if low <= table[name][1] < high:
            continue                                   # already a forwarder
        pending.append((name, forwarder, alias_ordinal))
    if not pending:
        return []
    handle, temporary = tempfile.mkstemp(suffix=".dll")
    os.close(handle)
    try:
        extend(target, temporary, [],
               redirects={name: forwarder for name, forwarder, _ in pending},
               code_aliases=[(None, name, alias_ordinal) for name, _, alias_ordinal in pending])
        shutil.copymode(target, temporary)
        shutil.move(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)
    return [name for name, _, _ in pending]


def rerouted_state(target, pristine_path, reroutes):
    """For each (name, routine) of `reroutes`: "pending" when `target` still
    exports the name as its original code (the pristine file's), "done" when
    the name already points at that routine calling exactly that original
    code, "other" for anything else (another routine, a forwarder, other code
    -- an earlier build's form: the DLL is then rebuilt from its pristine
    file)."""
    table, (low, high) = export_table(target)
    original, _ = export_table(pristine_path)
    pe = PE(open(target, "rb").read())
    appended = exfwd_section_ranges(pe)

    def bytes_at(rva, length):
        try:
            offset = pe.rva_to_off(rva)
        except ValueError:
            return None
        return bytes(pe.data[offset:offset + length])

    def original_code(name):
        return original[name][1] if name in original else None

    states = {}
    for name, routine in reroutes:
        if name not in table or name not in original:
            raise SystemExit("%s does not export %s" % (os.path.basename(target), name))
        rva = table[name][1]
        if rva == original[name][1]:
            states[name] = "pending"
        elif (any(start <= rva < end for start, end in appended) and not low <= rva < high and
              routine_at(bytes_at, rva, original_code) is routine):
            states[name] = "done"
        else:
            states[name] = "other"
    return states


def apply_reroutes(target, reroutes):
    """Repoint the existing exports of `reroutes` [(name, Routine)] at their
    routines, in place. Idempotent: a name already rerouted is left alone.
    Returns the names rerouted by this run."""
    table, (low, high) = export_table(target)
    appended = exfwd_section_ranges(PE(open(target, "rb").read()))
    pending = {}
    for name, routine in reroutes:
        if name not in table:
            raise SystemExit("%s does not export %s" % (os.path.basename(target), name))
        rva = table[name][1]
        if low <= rva < high or any(start <= rva < end for start, end in appended):
            continue                                   # not its own code any more: rerouted already
        pending[name] = routine
    if not pending:
        return []
    handle, temporary = tempfile.mkstemp(suffix=".dll")
    os.close(handle)
    try:
        extend(target, temporary, [], reroutes=pending)
        shutil.copymode(target, temporary)
        shutil.move(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)
    return sorted(pending)


def name_ordinals(target, names):
    """Give the ordinal-only exports of `names` [(ordinal, name)] their names
    in `target`, in place. Idempotent: a name the DLL exports already must be
    at that very ordinal and is left alone. Returns the names added."""
    present = export_table(target)[0]
    pe = PE(open(target, "rb").read())
    directory = pe.rva_to_off(pe.dir_entry(0)[0])
    base = int.from_bytes(pe.data[directory + 16:directory + 20], "little")
    pending = []
    for ordinal, name in names:
        if name in present:
            if present[name][0] != ordinal - base:
                raise SystemExit("%s exports %s at another ordinal than %d" % (
                    os.path.basename(target), name, ordinal))
            continue
        pending.append((ordinal, name))
    if not pending:
        return []
    handle, temporary = tempfile.mkstemp(suffix=".dll")
    os.close(handle)
    try:
        extend(target, temporary, [], ordinal_names=pending)
        shutil.copymode(target, temporary)
        shutil.move(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)
    return [name for _, name in pending]


def add_synonyms(target, synonyms, pristine_path):
    """Give functions `target` exports under Windows 2000's names the names
    Windows XP gave them (`synonyms` [(Windows XP's name, Windows 2000's
    name)]), in place: each a named export at the very code address of the
    export it renames, appended after the run the build appended to the
    original table (pristine_path: the DLL's original, whose table size starts
    that run). Idempotent: a name the DLL exports already must be that
    synonym -- the original export's address -- and is left alone. Returns the
    names added."""
    present = export_table(target)[0]
    pending = []
    for new_name, original in synonyms:
        if original not in present:
            raise SystemExit("%s does not export %s, which %s renames" % (
                os.path.basename(target), original, new_name))
        if new_name in present:
            if present[new_name][1] != present[original][1]:
                raise SystemExit("%s exports %s, but not as %s's code" % (
                    os.path.basename(target), new_name, original))
            continue
        pending.append((new_name, original))
    if not pending:
        return []
    handle, temporary = tempfile.mkstemp(suffix=".dll")
    os.close(handle)
    try:
        append_from = PE(open(pristine_path, "rb").read()).export_table_size()
        extend(target, temporary, [], code_aliases=pending, append_from=append_from)
        shutil.copymode(target, temporary)
        shutil.move(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)
    return [new_name for new_name, _ in pending]


def report_redirects(dll, target, redirects):
    redirected = apply_redirects(target, redirects)
    if redirected:
        print("%-13s %d exports redirected (originals at ordinals %d..%d): %s" % (
            dll, len(redirected), redirects[0][2], redirects[-1][2], ", ".join(redirected)))
    else:
        print("%-13s redirects up to date" % dll)


def augment_oleaut32_alone(pristine, output):
    """--oleaut32 mode: one augmented oleaut32.dll from a pristine copy."""
    shutil.copyfile(pristine, output)
    if forwarder_at_ordinal(output, OBSOLETE_FORWARDERS["OLEAUT32.DLL"][0]) is not None:
        raise SystemExit("%s is not a pristine oleaut32.dll (ordinal 327 is already a forwarder)" % pristine)
    added = augment_one(output, "OLEAUT32.DLL", FORWARDERS["OLEAUT32.DLL"])
    print("OLEAUT32.DLL  +%d forwarders" % len(added))
    report_redirects("OLEAUT32.DLL", output, REDIRECTS["OLEAUT32.DLL"])
    return 0


def augment_crypt32_alone(pristine, output):
    """--crypt32 mode: one augmented crypt32.dll from a pristine copy."""
    shutil.copyfile(pristine, output)
    table, (low, high) = export_table(output)
    if any(low <= table[name][1] < high for name in CRYPT32_REDIRECTS if name in table):
        raise SystemExit("%s is not a pristine crypt32.dll (already redirected)" % pristine)
    added = augment_one(output, "CRYPT32.DLL", FORWARDERS.get("CRYPT32.DLL", []))
    if added:
        print("CRYPT32.DLL   +%d forwarders" % len(added))
    report_redirects("CRYPT32.DLL", output, REDIRECTS["CRYPT32.DLL"])
    return 0


def main(argv):
    if len(argv) == 4 and argv[1] == "--oleaut32":
        return augment_oleaut32_alone(argv[2], argv[3])
    if len(argv) == 4 and argv[1] == "--crypt32":
        return augment_crypt32_alone(argv[2], argv[3])
    if len(argv) == 4 and argv[1] == "--pristine":
        # every DLL the set needs, from the folder of Windows 2000's originals
        sysrepl = argv[3]
        pristine = {entry.upper(): os.path.join(argv[2], entry) for entry in sorted(os.listdir(argv[2]))}
    elif len(argv) in (4, 5, 6, 7):
        sysrepl, pristine_ole32, pristine_shlwapi = argv[1], argv[2], argv[3]
        pristine = {"OLE32.DLL": pristine_ole32, "SHLWAPI.DLL": pristine_shlwapi}
        if len(argv) >= 5:
            pristine["OLEAUT32.DLL"] = argv[4]
        if len(argv) >= 6:
            pristine["CRYPT32.DLL"] = argv[5]
        if len(argv) == 7:
            pristine["COMCTL32.DLL"] = argv[6]
    else:
        sys.stderr.write(__doc__)
        return 2
    for dll, additions in FORWARDERS.items():
        refuse_self_checked(dll, [spec[0] for spec in additions])
    for dll, redirects in REDIRECTS.items():
        refuse_self_checked(dll, [name for name, _, _ in redirects])
    for dll, reroutes in REROUTES.items():
        refuse_self_checked(dll, [name for name, _ in reroutes])
    for dll in SELF_CHECKED_EXPORTS:
        target = os.path.join(sysrepl, dll)
        if os.path.exists(target) and carries_self_checked_forwarder(target, dll):
            if dll not in pristine:
                raise SystemExit("%s forwards an export it checks is its own: give the pristine %s to rebuild it"
                                 % (dll, dll.lower()))
            shutil.copyfile(pristine[dll], target)
            print("%-13s forwarded an export it checks is its own: rebuilt from %s" % (dll, pristine[dll]))
    for dll, additions in FORWARDERS.items():
        target = os.path.join(sysrepl, dll)
        obsolete = OBSOLETE_FORWARDERS.get(dll)
        if os.path.exists(target) and obsolete and forwarder_at_ordinal(target, obsolete[0]) == obsolete[1]:
            if dll not in pristine:
                raise SystemExit("%s carries the obsolete ordinal-%d forwarder to %s: give the pristine %s "
                                 "as the fourth argument to rebuild it" % (dll, obsolete[0],
                                                                           obsolete[1].decode(), dll.lower()))
            shutil.copyfile(pristine[dll], target)
            print("%-13s carried the obsolete ordinal-%d forwarder: rebuilt from %s" % (
                dll, obsolete[0], pristine[dll]))
        if os.path.exists(target):
            outdated = outdated_additions(target, additions)
            if outdated:
                if dll not in pristine:
                    raise SystemExit("%s exports %s in an earlier form: give the pristine %s to rebuild it"
                                     % (dll, ", ".join(outdated), dll.lower()))
                shutil.copyfile(pristine[dll], target)
                print("%-13s exported %s in an earlier form: rebuilt from %s" % (
                    dll, ", ".join(outdated), pristine[dll]))
        if not os.path.exists(target):
            if dll not in pristine:
                raise SystemExit("%s is not in %s" % (dll, sysrepl))
            shutil.copyfile(pristine[dll], target)
            print("%-13s joins the set (from %s)" % (dll, pristine[dll]))
        added = augment_one(target, dll, additions, pristine.get(dll))
        if added:
            print("%-13s +%d forwarders: %s" % (dll, len(added), ", ".join(added)))
        else:
            print("%-13s up to date" % dll)
    for dll, redirects in REDIRECTS.items():
        target = os.path.join(sysrepl, dll)
        if not os.path.exists(target):
            if dll not in pristine:
                raise SystemExit("%s is not in %s: give the pristine %s (see the usage)" % (
                    dll, sysrepl, dll.lower()))
            shutil.copyfile(pristine[dll], target)
            print("%-13s joins the set (from %s)" % (dll, pristine[dll]))
        report_redirects(dll, target, redirects)
    for dll, reroutes in REROUTES.items():
        target = os.path.join(sysrepl, dll)
        if dll not in pristine:
            raise SystemExit("%s: give the pristine %s (see the usage) -- a reroute is checked against "
                             "the original code" % (dll, dll.lower()))
        if not os.path.exists(target):
            shutil.copyfile(pristine[dll], target)
            print("%-13s joins the set (from %s)" % (dll, pristine[dll]))
        states = rerouted_state(target, pristine[dll], reroutes)
        if "other" in states.values():
            raise SystemExit("%s exports %s in another form than its reroute: rebuild the set from the "
                             "pristine DLLs" % (dll, ", ".join(sorted(name for name, state in states.items()
                                                                      if state == "other"))))
        rerouted = apply_reroutes(target, [(name, routine) for name, routine in reroutes
                                           if states[name] == "pending"])
        if rerouted:
            print("%-13s %d exports rerouted to routines: %s" % (dll, len(rerouted), ", ".join(rerouted)))
        else:
            print("%-13s reroutes up to date" % dll)
    for dll, names in ORDINAL_NAMES.items():
        target = os.path.join(sysrepl, dll)
        if not os.path.exists(target):
            if dll not in pristine:
                raise SystemExit("%s is not in %s: give the pristine %s (see the usage)" % (
                    dll, sysrepl, dll.lower()))
            shutil.copyfile(pristine[dll], target)
            print("%-13s joins the set (from %s)" % (dll, pristine[dll]))
        named = name_ordinals(target, names)
        if named:
            print("%-13s +%d names for ordinal-only exports: %s" % (dll, len(named), ", ".join(named)))
        else:
            print("%-13s names up to date" % dll)
    for dll, synonyms in SYNONYMS.items():
        target = os.path.join(sysrepl, dll)
        if dll not in pristine:
            raise SystemExit("%s: give the pristine %s (see the usage) -- a synonym is placed after the "
                             "original table" % (dll, dll.lower()))
        if not os.path.exists(target):
            shutil.copyfile(pristine[dll], target)
            print("%-13s joins the set (from %s)" % (dll, pristine[dll]))
        added = add_synonyms(target, synonyms, pristine[dll])
        if added:
            print("%-13s +%d Windows XP names for its own functions: %s" % (dll, len(added), ", ".join(added)))
        else:
            print("%-13s synonyms up to date" % dll)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
