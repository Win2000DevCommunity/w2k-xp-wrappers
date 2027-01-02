/*===========================================================================
  exwrapsetup.c -- ExWrapperSetup.exe: the native Windows 2000 GUI installer
  (and uninstaller) for the whole ExWrapper compatibility suite.

  WHAT IT INSTALLS (once, permanently)
  ------------------------------------
    * The ExWrapper API modules      -> %SystemRoot%\system32  (ExCore, ExKernel,
      ExAdvapi, ExNtdll, ... : the 500+ XP/2003-era functions, plus uxtheme).
    * ExWrapper's implementation of Windows XP's WMI path and query parsers
      (wmiutils.dll: CLSID_WbemDefPath, CLSID_WbemQuery, which WMI providers
      written for XP create -- Office 2010's licensing provider among them)
      -> %SystemRoot%\system32\wbem, where XP keeps it, registered as the
      in-process COM server of those two classes.
    * The export-augmented system DLLs (kernel32, user32, advapi32, ntdll,
      oleaut32, ...) -> system32, scheduled with MoveFileEx(...DELAY_UNTIL_REBOOT)
      because they are KnownDLLs and cannot be swapped while Windows is running;
      the originals are backed up first so the uninstaller can restore them.
    * The tools -> %ProgramFiles%\ExWrapper  (ExSpoof, ExSpoofGui, ExCompatCfg,
      ExSvcAcctd, ExSvcHost, ExWerFault), and a copy of this program so the uninstaller
      remains available after the source media is gone.
    * Windows XP SP3's SHA-2 hashes and RSA signatures (and the SERIALNUMBER
      name attribute) in crypt32's algorithm table, registered through
      crypt32's own CryptRegisterOIDInfo (Section 10e, exoidinfo.c), so
      certificates signed with SHA-2 verify -- through the augmented
      advapi32's PROV_RSA_AES provider -- as they do on Windows XP SP3.
    * Windows XP's Network Location Awareness name space provider (ExWsock)
      in the Winsock name space catalog, as XP lists its own (Section 10f,
      exnlareg.c); the service half runs in ExSvcHost.
    * ExWrapper's kernel-mode part, ExNtos.sys -> system32\drivers, the
      boot-start kernel driver service "ExNtos": what Windows XP's kernel
      does for every program that no user-mode code can do (Windows XP's
      processor feature SSE2 in the shared user data, Windows XP's kernel
      exports for XP drivers; Section 10g).
    * Windows XP's HTTP Server API, when the media carries it: httpapi.dll and
      http.sys (Section 10c) and the demand-start kernel driver service
      "HTTP" as Windows XP has it (Section 10j).
    * Windows XP's print environment for x64 machines, "Windows x64", in the
      spooler's environment list (Section 10k), so drivers and print
      processors for x64 clients can be added as on Windows XP SP2 and later.
    * The OS-version spoofer's resident (ExCompat via AppInit_DLLs) and the
      Local Service / Network Service account host service (ExSvcHost).
    * Windows XP's side-by-side assemblies, when the media carries them (GDI+
      and the system default assembly through which XP programs load it)
      -> %SystemRoot%\WinSxS, in XP's own store layout.
    * InkBall from Windows XP Tablet PC Edition 2005, when the media carries
      it, with the Tablet PC ink platform it runs on (InkObj.dll, TpcPs.dll,
      wisptis.exe) where the machine has none of its own -> system32, Help
      and Common Files\Microsoft Shared\Ink, and a shortcut among Windows
      2000's games (Section 10l).
    * MSConfig and the games of Windows XP that Windows 2000 does not have --
      Hearts, Spider Solitaire and the five Internet games --, when the media
      carries them -> where Windows XP's setup puts them, with shortcuts among
      Windows 2000's games (Section 10n).
    * The WMI classes of Windows XP that Windows 2000 does not have, when the
      media carries them, with the providers that serve them and ExWmiPrv.exe,
      the process they run in -> system32\wbem\xp and system32\wbem
      (Section 10p).
    * Windows XP's performance counters of the logical disks: Windows 2000's
      own counting driver above the volumes, too (Section 10q).
    * Windows Installer 4.5: the installer LAUNCHES the separate Microsoft
      redistributable (shipped alongside, not merged into our files) under the
      version spoof and waits for it, then verifies msi.dll really became 4.5.
    * Windows Vista's application recovery and restart: the crash handler
      ExWerFault (a tool) as the AeDebug debugger, the debugger that was set
      before recorded and handed every crash on (Section 10i).
    * Start Menu shortcuts: the spoofer (ExSpoofGui) and an uninstall entry.
    * "Run as newer NT" in Windows Explorer's menu for programs and Windows
      Installer packages: ExSpoofGui, which finds out which Windows the program
      needs (Section 10s).
    * The event source of the software restriction policies, whose texts are in a
      module (Section 10t).
    * Add/Remove Programs registration, so it appears and uninstalls normally.

  ONE BINARY, THREE ROLES
  -----------------------
  Run with no arguments it installs; run with "/uninstall" it reverses every
  step. The Start Menu "Uninstall" shortcut and the Add/Remove Programs entry
  both point at the installed copy with that switch. Run with "/follow" it does
  the installation's part about system DLLs once more for those that Windows
  itself has replaced since -- for another type of computer, by a hotfix. Nobody
  has to do that by hand (Section 10r).

  DESIGN RULES (shared with the rest of the suite)
  ------------------------------------------------
    * It runs on STOCK Windows 2000 -- it is what puts the shims in place -- so
      it imports only functions that plain Windows 2000 already exports.
    * No path is hardcoded: the Windows and system directories come from
      GetSystemDirectoryW / GetWindowsDirectoryW, and the Program Files and
      Start Menu locations from SHGetSpecialFolderPathW, so it is correct on
      every install whether the system drive is C: or not and whether the
      Windows folder is WINNT or Windows.
    * Every visible string comes from exlang.h in the running Windows' own UI
      language (15 languages, English fallback), so one binary localizes itself.
    * It is freestanding and CRT-free (entry point "start"), like the modules.

  The payload lives in folders beside this program on the setup media:
      modules\   -> copied into system32 as-is (new files)
      wbem\      -> copied into system32\wbem and registered (COM in-process
                    servers: DllRegisterServer; DllUnregisterServer on removal);
                    ExWmiPrv.exe goes with xpwmi\
      sysaug\    -> sysdlls.recipe: the export-table edits that add Windows XP's
                    functions to the machine's OWN system DLLs (kernel32, user32,
                    shell32, ...), applied here, on this machine, in its language
                    and at its update level (Section 10d); no system DLL is shipped
      drivers\   -> ExNtos.sys, copied into system32\drivers and registered as
                    a kernel driver service (Section 10g)
      tools\     -> copied into %ProgramFiles%\ExWrapper
      msi45\     -> the Windows Installer 4.5 binaries, swapped into system32
      winsxs\    -> Windows XP's own side-by-side assemblies (GDI+ and the
                    system default), mirrored into the WinSxS store (optional)
      xpsys\     -> Windows XP system32 files Windows 2000 lacks (msvcp60.dll,
                    faultrep.dll, credui.dll, the Direct3D 9 runtime,
                    httpapi.dll, ...) and, in xpsys\drivers\, drivers
                    (http.sys) for system32\drivers, installed as shared files
                    (optional; Sections 10c and 10j)
      tabletpc\  -> InkBall and the Tablet PC ink platform from the user's
                    Tablet PC Edition 2005 media (inkball.exe, inkball.chm,
                    wisptis.exe, InkObj.dll, TpcPs.dll), installed as shared
                    files where Windows XP's setup puts them (optional;
                    Section 10l)
      xpprogs\   -> MSConfig and Windows XP's games from the user's Windows XP
                    SP3 media, installed as shared files where Windows XP's
                    setup puts them (optional; Section 10n)
      xpwmi\     -> Windows XP's WMI providers and the files with their classes
                    from the user's Windows XP SP3 media, copied into
                    system32\wbem\xp (optional; Section 10p)
  The installer processes whatever files it finds in those folders, so the set
  can change without touching this code; it records what it did in the registry
  so the uninstaller can reverse it without the original media.
===========================================================================*/
#include "excore.h"     /* base Win32 scalar types and calling conventions   */
#include "exlang.h"     /* OS-language-aware UI strings (needs excore.h first) */
#include "resource.h"
#include "exaugment.h"     /* the system-DLL recipe applied to the machine's DLLs  */
#include "excatalog.h"     /* Authenticode hashes of the files it replaces         */
#include "exlocaltrust.h"  /* this installation's own WFP root + catalog           */
#include "exwfpverdict.h"  /* what Windows File Protection thinks of a file        */
#include "exoidinfo.h"     /* Windows XP SP3's SHA-2 entries for crypt32's OID table */
#include "exnlareg.h"      /* Windows XP's NLA name space provider in Winsock's catalog */

/*---------------------------------------------------------------------------
  Handle / window / COM typedefs not already in excore.h.
---------------------------------------------------------------------------*/
typedef ULONG_PTR    UINT_PTR;
typedef ULONG_PTR    WPARAM;
typedef LONG_PTR     INT_PTR;
typedef LONG_PTR     LRESULT;
typedef HANDLE       HWND;
typedef HANDLE       HKEY;
typedef HANDLE       HGDIOBJ;
typedef HANDLE       HFONT;
typedef LONG         HRESULT;

typedef INT_PTR (CALLBACK *DLGPROC)(HWND, UINT, WPARAM, LPARAM);

/*---------------------------------------------------------------------------
  Structures (only the fields we use; unused tail fields are zeroed/typed raw).
---------------------------------------------------------------------------*/
typedef struct { LONG x, y; } POINT;

typedef struct {
    HWND   hwnd;
    UINT   message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD  time;
    POINT  pt;
} MSG;

typedef struct {
    DWORD  cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD  dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;

typedef struct {
    HANDLE hProcess, hThread;
    DWORD  dwProcessId, dwThreadId;
} PROCESS_INFORMATION;

typedef struct {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    nFileSizeHigh, nFileSizeLow;
    DWORD    dwReserved0, dwReserved1;
    WCHAR    cFileName[260];
    WCHAR    cAlternateFileName[14];
} WIN32_FIND_DATAW;

/* Logical-font description, for making a bold copy of the dialog's own font. */
typedef struct {
    LONG  lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE  lfItalic, lfUnderline, lfStrikeOut, lfCharSet;
    BYTE  lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
    WCHAR lfFaceName[32];
} LOGFONTW;

/* The fixed version block returned for "\" by VerQueryValueW. */
typedef struct {
    DWORD dwSignature, dwStrucVersion;
    DWORD dwFileVersionMS, dwFileVersionLS;
    DWORD dwProductVersionMS, dwProductVersionLS;
    DWORD dwFileFlagsMask, dwFileFlags, dwFileOS, dwFileType, dwFileSubtype;
    DWORD dwFileDateMS, dwFileDateLS;
} VS_FIXEDFILEINFO;

/* Token privilege structures (EnablePrivilege). */
typedef struct { DWORD LowPart; LONG HighPart; } LUID;
typedef struct { LUID Luid; DWORD Attributes; } LUID_AND_ATTRIBUTES;
typedef struct { DWORD PrivilegeCount; LUID_AND_ATTRIBUTES Privileges[1]; } TOKEN_PRIVILEGES;

/* COM GUID and the two shell interfaces used to create Start Menu shortcuts. */
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } GUID;

typedef struct IShellLinkWVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPath)(void *, WCHAR *, int, void *, DWORD);
    HRESULT (WINAPI *GetIDList)(void *, void **);
    HRESULT (WINAPI *SetIDList)(void *, void *);
    HRESULT (WINAPI *GetDescription)(void *, WCHAR *, int);
    HRESULT (WINAPI *SetDescription)(void *, const WCHAR *);
    HRESULT (WINAPI *GetWorkingDirectory)(void *, WCHAR *, int);
    HRESULT (WINAPI *SetWorkingDirectory)(void *, const WCHAR *);
    HRESULT (WINAPI *GetArguments)(void *, WCHAR *, int);
    HRESULT (WINAPI *SetArguments)(void *, const WCHAR *);
    HRESULT (WINAPI *GetHotkey)(void *, WORD *);
    HRESULT (WINAPI *SetHotkey)(void *, WORD);
    HRESULT (WINAPI *GetShowCmd)(void *, int *);
    HRESULT (WINAPI *SetShowCmd)(void *, int);
    HRESULT (WINAPI *GetIconLocation)(void *, WCHAR *, int, int *);
    HRESULT (WINAPI *SetIconLocation)(void *, const WCHAR *, int);
    HRESULT (WINAPI *SetRelativePath)(void *, const WCHAR *, DWORD);
    HRESULT (WINAPI *Resolve)(void *, HWND, DWORD);
    HRESULT (WINAPI *SetPath)(void *, const WCHAR *);
} IShellLinkWVtbl;
typedef struct IShellLinkW { IShellLinkWVtbl *lpVtbl; } IShellLinkW;

typedef struct IPersistFileVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, const WCHAR *, DWORD);
    HRESULT (WINAPI *Save)(void *, const WCHAR *, BOOL);
    HRESULT (WINAPI *SaveCompleted)(void *, const WCHAR *);
    HRESULT (WINAPI *GetCurFile)(void *, WCHAR **);
} IPersistFileVtbl;
typedef struct IPersistFile { IPersistFileVtbl *lpVtbl; } IPersistFile;

/*---------------------------------------------------------------------------
  Win32 constants (documented numeric values; no <windows.h> in this build).
---------------------------------------------------------------------------*/
#define WM_INITDIALOG         0x0110u
#define WM_COMMAND            0x0111u
#define WM_CLOSE              0x0010u
#define WM_SETFONT            0x0030u
#define WM_GETFONT            0x0031u
#define BN_CLICKED            0u

#define MB_OK                 0x00000000u
#define MB_YESNO              0x00000004u
#define MB_ICONINFORMATION    0x00000040u
#define MB_ICONWARNING        0x00000030u
#define MB_ICONERROR          0x00000010u
#define MB_TOPMOST            0x00040000u
#define MB_SERVICE_NOTIFICATION 0x00200000u    /* on the desktop that is shown, from any process */
#define IDYES                 6
#define SW_HIDE               0
#define SW_SHOW               5

#define GENERIC_READ          0x80000000u
#define GENERIC_WRITE         0x40000000u
#define FILE_SHARE_READ       0x00000001u
#define FILE_SHARE_WRITE      0x00000002u
#define FILE_SHARE_DELETE     0x00000004u
#define OPEN_EXISTING         3u
#define CREATE_ALWAYS         2u
#define OPEN_ALWAYS           4u
#define FILE_END              2u
#define INVALID_FILE_ATTRIBUTES 0xFFFFFFFFu
#define FILE_ATTRIBUTE_READONLY  0x00000001u
#define FILE_ATTRIBUTE_DIRECTORY 0x00000010u
#define FILE_ATTRIBUTE_NORMAL  0x00000080u
#define CREATE_NO_WINDOW      0x08000000u
#define STARTF_USESHOWWINDOW  0x00000001u
#define INFINITE              0xFFFFFFFFu
#define WAIT_OBJECT_0         0u
#define WAIT_ABANDONED        0x00000080u
#define SECURITY_DESCRIPTOR_REVISION 1u

/* MoveFileExW flags. */
#define MOVEFILE_REPLACE_EXISTING   0x00000001u
#define MOVEFILE_COPY_ALLOWED       0x00000002u
#define MOVEFILE_DELAY_UNTIL_REBOOT 0x00000004u

/* Registry. */
#define HKEY_LOCAL_MACHINE    ((HKEY)(ULONG_PTR)0x80000002u)
#define HKEY_CURRENT_USER     ((HKEY)(ULONG_PTR)0x80000001u)
#define HKEY_USERS            ((HKEY)(ULONG_PTR)0x80000003u)
#define KEY_QUERY_VALUE       0x00000001u
#define KEY_ENUMERATE_SUB_KEYS 0x00000008u
#define KEY_SET_VALUE         0x00000002u
#define KEY_READ              0x00020019u
#define KEY_WRITE             0x00020006u
#define KEY_ALL_ACCESS        0x000F003Fu
#define REG_OPTION_NON_VOLATILE 0u
#define REG_SZ                1u
#define REG_EXPAND_SZ         2u
#define REG_DWORD             4u
#define REG_BINARY            3u
#define REG_MULTI_SZ          7u
#define MEM_COMMIT            0x00001000u
#define MEM_RESERVE           0x00002000u
#define MEM_RELEASE           0x00008000u
#define PAGE_READWRITE        0x04u

/* CSIDL folder ids for SHGetSpecialFolderPathW. */
#define CSIDL_PROGRAMS        0x0002   /* current user Start Menu\Programs     */
#define CSIDL_COMMON_PROGRAMS 0x0017   /* All Users Start Menu\Programs         */
#define CSIDL_PROGRAM_FILES   0x0026   /* %ProgramFiles%                        */

/* Window-long indices and extended styles (for the bold heading + RTL). */
#define GWL_STYLE             (-16)
#define GWL_EXSTYLE           (-20)
#define WS_EX_RIGHT           0x00001000u
#define WS_EX_RTLREADING      0x00002000u
#define WS_EX_LAYOUTRTL       0x00400000u
#define FW_BOLD               700

/* PeekMessageW. */
#define PM_REMOVE             0x0001u

/* Progress-bar messages (comctl32 msctls_progress32). */
#define PBM_SETRANGE32        0x0406u
#define PBM_SETPOS            0x0402u
#define PBM_SETSTEP           0x0404u
#define PBM_STEPIT            0x0405u

/* Edit-control messages, for appending to the read-only log. */
#define EM_SETSEL             0x00B1u
#define EM_REPLACESEL         0x00C2u

/* CreateProcess / shutdown. */
#define COINIT_NONE           0u
#define CLSCTX_INPROC_SERVER  1u
#define EWX_REBOOT            0x00000002u
#define EWX_FORCEIFHUNG       0x00000010u
#define TOKEN_ADJUST_PRIVILEGES 0x0020u
#define TOKEN_QUERY           0x0008u
#define SE_PRIVILEGE_ENABLED  0x00000002u

/*---------------------------------------------------------------------------
  Imports -- every one of these is exported by stock Windows 2000.
---------------------------------------------------------------------------*/
/* kernel32 */
__declspec(dllimport) HANDLE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) DWORD  WINAPI GetModuleFileNameW(HANDLE mod, LPWSTR buf, DWORD cch);
__declspec(dllimport) LPWSTR WINAPI GetCommandLineW(void);
__declspec(dllimport) UINT   WINAPI SetErrorMode(UINT mode);
__declspec(dllimport) UINT   WINAPI GetSystemDirectoryW(LPWSTR buf, UINT cch);
__declspec(dllimport) UINT   WINAPI GetWindowsDirectoryW(LPWSTR buf, UINT cch);
__declspec(dllimport) UINT   WINAPI GetSystemWindowsDirectoryW(LPWSTR buf, UINT cch);
__declspec(dllimport) DWORD  WINAPI GetEnvironmentVariableW(LPCWSTR name, LPWSTR buf, DWORD cch);
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, void *sa, DWORD disp, DWORD flags, HANDLE templ);
__declspec(dllimport) BOOL   WINAPI ReadFile(HANDLE h, void *buf, DWORD n, DWORD *read, void *ov);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *wrote, void *ov);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE h);
__declspec(dllimport) DWORD  WINAPI GetFileAttributesW(LPCWSTR name);
__declspec(dllimport) BOOL   WINAPI SetFileAttributesW(LPCWSTR name, DWORD attrs);
__declspec(dllimport) BOOL   WINAPI CopyFileW(LPCWSTR src, LPCWSTR dst, BOOL failIfExists);
__declspec(dllimport) BOOL   WINAPI MoveFileExW(LPCWSTR src, LPCWSTR dst, DWORD flags);
__declspec(dllimport) BOOL   WINAPI CreateDirectoryW(LPCWSTR path, void *sa);
__declspec(dllimport) BOOL   WINAPI RemoveDirectoryW(LPCWSTR path);
__declspec(dllimport) BOOL   WINAPI DeleteFileW(LPCWSTR name);
__declspec(dllimport) HANDLE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) void  *WINAPI GetProcAddress(HANDLE mod, const char *name);
__declspec(dllimport) BOOL   WINAPI FreeLibrary(HANDLE mod);
__declspec(dllimport) void  *WINAPI VirtualAlloc(void *address, SIZE_T size, DWORD type, DWORD protect);
__declspec(dllimport) BOOL   WINAPI VirtualFree(void *address, SIZE_T size, DWORD type);
__declspec(dllimport) DWORD  WINAPI GetFileSize(HANDLE file, DWORD *high);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE file, LONG distance, LONG *distanceHigh, DWORD method);
__declspec(dllimport) DWORD  WINAPI GetTempPathW(DWORD cch, LPWSTR buf);
__declspec(dllimport) VOID   WINAPI GetLocalTime(SYSTEMTIME *time);
/* Durable copies (CopyFileDurably) and the free-space prerequisite (Section 10m). */
__declspec(dllimport) BOOL   WINAPI FlushFileBuffers(HANDLE file);
__declspec(dllimport) BOOL   WINAPI GetDiskFreeSpaceExW(LPCWSTR directory, ULONGLONG *freeToCaller,
                                                        ULONGLONG *totalBytes, ULONGLONG *totalFree);
__declspec(dllimport) BOOL   WINAPI GetVolumePathNameW(LPCWSTR path, LPWSTR volume, DWORD cch);
/* The startup drive's boot.ini and the App Paths entries (Section 10n). */
__declspec(dllimport) UINT   WINAPI GetDriveTypeW(LPCWSTR rootPath);
__declspec(dllimport) DWORD  WINAPI ExpandEnvironmentStringsW(LPCWSTR source, LPWSTR expanded, DWORD capacity);
#ifndef DRIVE_FIXED
#define DRIVE_FIXED 3
#endif
/* Windows File Protection's documented runtime exemption. SfcFileException lives
   in sfc.dll on Windows 2000 (sfc_os.dll on XP). Calling it tells the running WFP
   watcher thread to allow the next change(s) to one protected file without
   restoring it or prompting -- the same mechanism hotfix installers use to drop a
   newer system DLL in place. It is resolved dynamically (sfc.dll is not imported
   so the installer still loads on a hypothetical WFP-less system). Prototype:
   DWORD SfcFileException(HANDLE RpcHandle, PCWSTR FileName, DWORD ExpectedChanges). */
typedef DWORD (WINAPI *PFN_SfcFileException)(HANDLE, LPCWSTR, DWORD);

/* Windows catalog ("security catalog") administration -- wintrust.dll, present on
   stock Windows 2000. A catalog is a signed list of file Authenticode hashes;
   when a protected system file's hash is found in an installed, trusted catalog,
   Windows File Protection accepts the file as genuine and never restores it. This
   is the mechanism a Microsoft service pack / rollup uses to replace ntdll,
   kernel32 and the rest; ExWrapper makes a catalog of the protected files it
   replaces and installs it the same way (Section 6b). The functions are resolved
   dynamically so the installer still loads on a hypothetical system without
   wintrust.dll. CryptCATAdminAddCatalog copies the catalog into
   %SystemRoot%\system32\CatRoot and registers it with WFP; it returns a
   catalog-info handle (0 on failure). */
typedef BOOL   (WINAPI *PFN_CryptCATAdminAcquireContext)(HANDLE *phCatAdmin, const GUID *pgSubsystem, DWORD dwFlags);
typedef HANDLE (WINAPI *PFN_CryptCATAdminAddCatalog)(HANDLE hCatAdmin, LPCWSTR pwszCatalogFile, LPCWSTR pwszSelectBaseName, DWORD dwFlags);
typedef BOOL   (WINAPI *PFN_CryptCATAdminReleaseCatalogContext)(HANDLE hCatAdmin, HANDLE hCatInfo, DWORD dwFlags);
typedef BOOL   (WINAPI *PFN_CryptCATAdminReleaseContext)(HANDLE hCatAdmin, DWORD dwFlags);

/* Certificate-store administration -- crypt32.dll, present on stock Windows 2000.
   CertAddEncodedCertificateToStore adds a DER certificate to a system store (here
   the machine's trusted ROOT), writing the serialized store element and all the
   derived properties exactly the way the OS expects -- more robust than hand-
   writing the registry blob. Resolved dynamically so the installer still loads if
   crypt32 is somehow unavailable (a registry-blob fallback then applies). */
typedef void * HCERTSTORE;
typedef HCERTSTORE (WINAPI *PFN_CertOpenStore)(LPCSTR lpszStoreProvider, DWORD dwEncodingType, HANDLE hCryptProv, DWORD dwFlags, const void *pvPara);
typedef BOOL       (WINAPI *PFN_CertAddEncodedCertificateToStore)(HCERTSTORE hStore, DWORD dwCertEncodingType, const BYTE *pbCert, DWORD cbCert, DWORD dwAddDisposition, const void **ppCertContext);
typedef BOOL       (WINAPI *PFN_CertCloseStore)(HCERTSTORE hStore, DWORD dwFlags);
#define CERT_STORE_PROV_SYSTEM_W        ((LPCSTR)10)
#define CERT_SYSTEM_STORE_LOCAL_MACHINE 0x00020000u
#define X509_ASN_ENCODING               0x00000001u
#define PKCS_7_ASN_ENCODING             0x00010000u
#define CERT_STORE_ADD_REPLACE_EXISTING 3u

__declspec(dllimport) HANDLE WINAPI FindFirstFileW(LPCWSTR pattern, WIN32_FIND_DATAW *data);
__declspec(dllimport) BOOL   WINAPI FindNextFileW(HANDLE h, WIN32_FIND_DATAW *data);
__declspec(dllimport) BOOL   WINAPI FindClose(HANDLE h);
__declspec(dllimport) BOOL   WINAPI CreateProcessW(LPCWSTR app, LPWSTR cmd, void *pa, void *ta, BOOL inherit,
                                                   DWORD flags, void *env, LPCWSTR curDir,
                                                   STARTUPINFOW *si, PROCESS_INFORMATION *pi);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE h, DWORD ms);
typedef struct { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; } SECURITY_ATTRIBUTES;
__declspec(dllimport) HANDLE WINAPI CreateMutexW(const SECURITY_ATTRIBUTES *security, BOOL own, LPCWSTR name);
__declspec(dllimport) BOOL   WINAPI InitializeSecurityDescriptor(void *descriptor, DWORD revision);        /* advapi32 */
__declspec(dllimport) BOOL   WINAPI SetSecurityDescriptorDacl(void *descriptor, BOOL present, void *list, BOOL defaulted);
__declspec(dllimport) BOOL   WINAPI GetExitCodeProcess(HANDLE h, DWORD *code);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD ms);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT code);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE WINAPI CreateThread(void *security, DWORD stack, DWORD (WINAPI *routine)(void *), void *parameter,
                                                 DWORD flags, DWORD *threadId);
__declspec(dllimport) LONG   WINAPI InterlockedIncrement(LONG volatile *addend);
__declspec(dllimport) HANDLE WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) BOOL   WINAPI TerminateProcess(HANDLE process, UINT exitCode);
__declspec(dllimport) BOOL   WINAPI WaitNamedPipeW(LPCWSTR name, DWORD ms);
typedef struct {                                         /* tlhelp32.h's PROCESSENTRY32W */
    DWORD dwSize, cntUsage, th32ProcessID; ULONG_PTR th32DefaultHeapID; DWORD th32ModuleID, cntThreads, th32ParentProcessID;
    LONG pcPriClassBase; DWORD dwFlags; WCHAR szExeFile[MAX_PATH];
} PROCESSENTRY32W;
__declspec(dllimport) HANDLE WINAPI CreateToolhelp32Snapshot(DWORD flags, DWORD processId);
__declspec(dllimport) BOOL   WINAPI Process32FirstW(HANDLE snapshot, PROCESSENTRY32W *entry);
__declspec(dllimport) BOOL   WINAPI Process32NextW(HANDLE snapshot, PROCESSENTRY32W *entry);

/* user32 */
__declspec(dllimport) INT_PTR WINAPI DialogBoxParamW(HANDLE inst, LPCWSTR templ, HWND parent, DLGPROC proc, LPARAM init);
__declspec(dllimport) BOOL    WINAPI EndDialog(HWND dlg, INT_PTR result);
__declspec(dllimport) HWND    WINAPI GetDlgItem(HWND dlg, int id);
__declspec(dllimport) BOOL    WINAPI SetDlgItemTextW(HWND dlg, int id, LPCWSTR str);
__declspec(dllimport) LRESULT WINAPI SendDlgItemMessageW(HWND dlg, int id, UINT msg, WPARAM wp, LPARAM lp);
__declspec(dllimport) LRESULT WINAPI SendMessageW(HWND wnd, UINT msg, WPARAM wp, LPARAM lp);
__declspec(dllimport) BOOL    WINAPI SetWindowTextW(HWND wnd, LPCWSTR str);
__declspec(dllimport) int     WINAPI MessageBoxW(HWND parent, LPCWSTR text, LPCWSTR caption, UINT type);
__declspec(dllimport) BOOL    WINAPI EnableWindow(HWND wnd, BOOL enable);
__declspec(dllimport) BOOL    WINAPI ShowWindow(HWND wnd, int cmd);
__declspec(dllimport) LONG    WINAPI SetWindowLongW(HWND wnd, int index, LONG v);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND wnd, int index);
__declspec(dllimport) HWND    WINAPI SetFocus(HWND wnd);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(MSG *m, HWND wnd, UINT min, UINT max, UINT remove);
__declspec(dllimport) BOOL    WINAPI TranslateMessage(const MSG *m);
__declspec(dllimport) LRESULT WINAPI DispatchMessageW(const MSG *m);
__declspec(dllimport) BOOL    WINAPI UpdateWindow(HWND wnd);
__declspec(dllimport) BOOL    WINAPI ExitWindowsEx(UINT flags, DWORD reason);

/* gdi32 (bold heading only) */
__declspec(dllimport) int    WINAPI GetObjectW(HGDIOBJ obj, int cb, void *out);
__declspec(dllimport) HFONT  WINAPI CreateFontIndirectW(const LOGFONTW *lf);

/* advapi32 */
__declspec(dllimport) LONG WINAPI RegCreateKeyExW(HKEY key, LPCWSTR sub, DWORD res, LPWSTR cls, DWORD opt, DWORD sam, void *sa, HKEY *out, DWORD *disp);
__declspec(dllimport) LONG WINAPI RegOpenKeyExW(HKEY key, LPCWSTR sub, DWORD opt, DWORD sam, HKEY *out);
__declspec(dllimport) LONG WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD res, DWORD type, const BYTE *data, DWORD cb);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *res, DWORD *type, BYTE *data, DWORD *cb);
__declspec(dllimport) LONG WINAPI RegDeleteValueW(HKEY key, LPCWSTR name);
__declspec(dllimport) LONG WINAPI RegDeleteKeyW(HKEY key, LPCWSTR sub);
__declspec(dllimport) LONG WINAPI RegEnumKeyExW(HKEY key, DWORD index, LPWSTR name, DWORD *cchName, DWORD *res, LPWSTR cls, DWORD *cchCls, void *lastWrite);
__declspec(dllimport) LONG WINAPI RegEnumValueW(HKEY key, DWORD index, LPWSTR name, DWORD *cchName, DWORD *res,
                                               DWORD *type, BYTE *data, DWORD *cbData);
__declspec(dllimport) LONG WINAPI RegQueryInfoKeyW(HKEY key, LPWSTR cls, DWORD *cchCls, DWORD *res, DWORD *subKeys,
                                                  DWORD *maxSubKeyLength, DWORD *maxClassLength, DWORD *values,
                                                  DWORD *maxValueNameLength, DWORD *maxValueLength,
                                                  DWORD *securityDescriptorLength, void *lastWrite);
__declspec(dllimport) LONG WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) BOOL WINAPI OpenProcessToken(HANDLE proc, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL WINAPI LookupPrivilegeValueW(LPCWSTR sys, LPCWSTR name, LUID *luid);
__declspec(dllimport) BOOL WINAPI AdjustTokenPrivileges(HANDLE token, BOOL disableAll, TOKEN_PRIVILEGES *newState, DWORD bufLen, TOKEN_PRIVILEGES *prev, DWORD *retLen);
__declspec(dllimport) HANDLE WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) HANDLE WINAPI OpenServiceW(HANDLE manager, LPCWSTR name, DWORD access);
__declspec(dllimport) HANDLE WINAPI CreateServiceW(HANDLE manager, LPCWSTR name, LPCWSTR displayName, DWORD access,
                                                   DWORD serviceType, DWORD startType, DWORD errorControl,
                                                   LPCWSTR imagePath, LPCWSTR loadOrderGroup, DWORD *tagId,
                                                   LPCWSTR dependencies, LPCWSTR account, LPCWSTR password);
__declspec(dllimport) BOOL   WINAPI StartServiceW(HANDLE service, DWORD argumentCount, LPCWSTR *arguments);
__declspec(dllimport) BOOL   WINAPI ControlService(HANDLE service, DWORD control, void *status);
__declspec(dllimport) BOOL   WINAPI QueryServiceStatus(HANDLE service, void *status);
__declspec(dllimport) BOOL   WINAPI DeleteService(HANDLE service);
__declspec(dllimport) BOOL   WINAPI ChangeServiceConfigW(HANDLE service, DWORD serviceType, DWORD startType,
                                                        DWORD errorControl, LPCWSTR imagePath, LPCWSTR loadOrderGroup,
                                                        DWORD *tagId, LPCWSTR dependencies, LPCWSTR account,
                                                        LPCWSTR password, LPCWSTR displayName);
__declspec(dllimport) BOOL   WINAPI CloseServiceHandle(HANDLE handle);
/* A service's configuration (winsvc.h's QUERY_SERVICE_CONFIGW): what
   KernelDriverServiceIsExWrappers reads. */
typedef struct _QUERY_SERVICE_CONFIGW {
    DWORD  dwServiceType;
    DWORD  dwStartType;
    DWORD  dwErrorControl;
    LPWSTR lpBinaryPathName;
    LPWSTR lpLoadOrderGroup;
    DWORD  dwTagId;
    LPWSTR lpDependencies;
    LPWSTR lpServiceStartName;
    LPWSTR lpDisplayName;
} QUERY_SERVICE_CONFIGW;
__declspec(dllimport) BOOL   WINAPI QueryServiceConfigW(HANDLE service, QUERY_SERVICE_CONFIGW *config,
                                                       DWORD bufferBytes, DWORD *bytesNeeded);

/* ole32 + shell32 (Start Menu shortcuts, special folders; OLE for the COM
   servers' own registration, CallServerEntry) */
__declspec(dllimport) HRESULT WINAPI CoInitialize(void *reserved);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const GUID *clsid, void *outer, DWORD ctx, const GUID *iid, void **ppv);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI OleInitialize(void *reserved);
__declspec(dllimport) VOID    WINAPI OleUninitialize(void);
__declspec(dllimport) BOOL    WINAPI SHGetSpecialFolderPathW(HWND owner, LPWSTR path, int csidl, BOOL create);

/* version (verify msi.dll really became 4.5) */
__declspec(dllimport) DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR file, DWORD *handle);
__declspec(dllimport) BOOL  WINAPI GetFileVersionInfoW(LPCWSTR file, DWORD handle, DWORD len, void *data);
__declspec(dllimport) BOOL  WINAPI VerQueryValueW(const void *block, LPCWSTR sub, void **out, UINT *len);

/* comctl32 (register the progress-bar window class) */
__declspec(dllimport) VOID WINAPI InitCommonControls(void);

/*===========================================================================
  Section 1 -- small string / path helpers (no CRT).
===========================================================================*/
static ULONG WLen(const WCHAR *s) { ULONG n = 0; while (s[n]) n++; return n; }

/* TRUE when two file names are the same name to the file system, letter case
   aside. Only A-Z/a-z are folded, independently of the user's locale: lstrcmpiW
   compares by the locale's rules (in Turkish, "I" is not the capital of "i"),
   whereas NTFS matches names with one fixed table -- and the names compared
   here (the ExWrapper payload's) are ASCII. */
static BOOL WSameFileName(const WCHAR *first, const WCHAR *second)
{
    for (;; first++, second++) {
        WCHAR a = *first, b = *second;
        if (a >= L'a' && a <= L'z') a = (WCHAR)(a - L'a' + L'A');
        if (b >= L'a' && b <= L'z') b = (WCHAR)(b - L'a' + L'A');
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

/* TRUE when two texts are the same, character for character. */
static BOOL WSameText(const WCHAR *first, const WCHAR *second)
{
    for (; *first == *second; first++, second++)
        if (*first == 0) return TRUE;
    return FALSE;
}

/* Append src to dst at *pos (advancing it); dst must be large enough. */
static void WAppend(WCHAR *dst, ULONG *pos, const WCHAR *src)
{
    ULONG i = 0;
    while (src[i]) dst[(*pos)++] = src[i++];
    dst[*pos] = 0;
}

/* Append a NUL-terminated ASCII literal, widened one byte at a time. */
static void WAppendAscii(WCHAR *dst, ULONG *pos, const char *src)
{
    ULONG i = 0;
    while (src[i]) dst[(*pos)++] = (WCHAR)(BYTE)src[i++];
    dst[*pos] = 0;
}

/* Append an unsigned decimal. */
static void WAppendUInt(WCHAR *dst, ULONG *pos, unsigned v)
{
    WCHAR tmp[12]; int n = 0;
    if (v == 0) { dst[(*pos)++] = L'0'; dst[*pos] = 0; return; }
    while (v) { tmp[n++] = (WCHAR)(L'0' + v % 10); v /= 10; }
    while (n) dst[(*pos)++] = tmp[--n];
    dst[*pos] = 0;
}

/* Copy a wide string. */
static void WCopy(WCHAR *dst, const WCHAR *src) { ULONG p = 0; WAppend(dst, &p, src); }

/* Does the command line contain the given ASCII option (e.g. "/uninstall")? */
static BOOL HasOption(const WCHAR *cmd, const char *opt)
{
    ULONG i = 0;
    for (; cmd[i]; i++) {
        ULONG k = 0;
        while (opt[k] && cmd[i + k]) {
            WCHAR c = cmd[i + k]; char d = opt[k];
            WCHAR cl = (c >= L'A' && c <= L'Z') ? (WCHAR)(c + 32) : c;
            WCHAR dl = (d >= 'A' && d <= 'Z') ? (WCHAR)(d + 32) : (WCHAR)(BYTE)d;
            if (cl != dl) break;
            k++;
        }
        if (opt[k] == 0) return TRUE;
    }
    return FALSE;
}

/* Join dir + "\" + leaf into out. */
static void PathJoin(WCHAR *out, const WCHAR *dir, const WCHAR *leaf)
{
    ULONG p = 0;
    WAppend(out, &p, dir);
    if (p && out[p - 1] != L'\\') out[p++] = L'\\';
    WAppend(out, &p, leaf);
}

static BOOL FileExists(const WCHAR *p)
{
    DWORD a = GetFileAttributesW(p);
    return (a != INVALID_FILE_ATTRIBUTES) && !(a & FILE_ATTRIBUTE_DIRECTORY);
}
static BOOL DirExists(const WCHAR *p)
{
    DWORD a = GetFileAttributesW(p);
    return (a != INVALID_FILE_ATTRIBUTES) && (a & FILE_ATTRIBUTE_DIRECTORY);
}

/*===========================================================================
  Section 2 -- program-wide state and the on-screen log.

  The install/uninstall work runs on the UI thread, driven by the action
  button. After each line of progress we pump the message queue so the log and
  progress bar repaint and the window stays responsive.
===========================================================================*/
static HWND  g_dlg;              /* the main dialog (0 in silent mode)         */
static HANDLE g_inst;            /* this module's instance handle              */
static BOOL  g_uninstall;        /* TRUE when invoked with /uninstall          */
static BOOL  g_silent;           /* TRUE with /silent: no UI, exit code result  */
static BOOL  g_follow;           /* TRUE with /follow: system DLLs that Windows has replaced (Section 10r) */
static BOOL  g_serialTranscript; /* TRUE with /serial: silent transcript to COM1 */
static HANDLE g_com = 0;         /* COM1 handle (silent mode with /serial only) */
static HANDLE g_setupLog = INVALID_HANDLE_VALUE; /* ExWrapperSetup.log, see OpenSetupLog */
static BOOL  g_rebootNeeded;     /* a step scheduled a reboot-time operation   */
static int   g_problems;         /* count of steps that reported a problem     */
static HFONT g_boldFont;         /* bold copy of the dialog font for the heading */

/* Scratch buffers (file-scope to keep the small stack frames the freestanding
   build requires). They are used one operation at a time. */
static WCHAR g_line[1024];       /* a single composed log line                 */
static WCHAR g_selfPath[520];    /* full path of this running program          */
static WCHAR g_mediaDir[520];    /* folder the program is running from (media) */
static WCHAR g_sysDir[520];      /* %SystemRoot%\system32                      */
static WCHAR g_wbemDir[520];     /* %SystemRoot%\system32\wbem (WMI's folder)   */
static WCHAR g_installDir[520];  /* %ProgramFiles%\ExWrapper                   */
static WCHAR g_backupDir[520];   /* %ProgramFiles%\ExWrapper\backups           */

/* Drain the message queue so the UI keeps up during the work (no-op silent). */
static void Pump(void)
{
    MSG m;
    if (g_silent) return;
    while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void TellOfEndedPrograms(void);          /* Section 2b */

/* Append one already-composed line to the log. Every line goes to the setup
   log file (OpenSetupLog) in the text's own language, so an unattended install
   is fully traceable and a GUI one keeps its record after the window closes.
   With a UI the line also goes to the log control; in silent mode with /serial
   it is also written to COM1 (as ASCII bytes) for a test machine whose serial
   port is captured. */
static void LogAppend(const WCHAR *text)
{
    static const WCHAR kCRLF[] = { '\r', '\n', 0 };
    HWND edit;

    TellOfEndedPrograms();                               /* what another thread has done meanwhile */
    if (g_setupLog != INVALID_HANDLE_VALUE) {
        DWORD textBytes = 0, wrote = 0;
        while (text[textBytes / sizeof(WCHAR)]) textBytes += sizeof(WCHAR);
        WriteFile(g_setupLog, text, textBytes, &wrote, 0);
        WriteFile(g_setupLog, kCRLF, 2 * sizeof(WCHAR), &wrote, 0);
    }

    if (g_silent) {
        BYTE  line[1024];
        ULONG n = 0, i = 0;
        DWORD wrote = 0;
        if (g_com == 0 || g_com == INVALID_HANDLE_VALUE) return;
        while (text[i] && n < sizeof(line) - 2) {         /* widechar -> byte     */
            WCHAR c = text[i++];
            line[n++] = (c < 0x80) ? (BYTE)c : (BYTE)'?';  /* ASCII transcript    */
        }
        line[n++] = '\r'; line[n++] = '\n';
        WriteFile(g_com, line, n, &wrote, 0);
        return;
    }

    edit = GetDlgItem(g_dlg, IDC_LOG);
    /* Move the caret to the very end, then replace the (empty) selection. */
    SendMessageW(edit, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
    SendMessageW(edit, EM_REPLACESEL, 0, (LPARAM)text);
    SendMessageW(edit, EM_REPLACESEL, 0, (LPARAM)kCRLF);
    Pump();
}

/* Log a localized string by id. */
static void LogStr(EX_STR_ID id) { LogAppend(ExLangGet(id)); }

/* Append a number of at least 'digits' decimal digits (zero-padded). */
static void WAppendDecimal(WCHAR *dst, ULONG *pos, ULONG value, ULONG digits)
{
    WCHAR reversed[12];
    ULONG count = 0;
    do { reversed[count++] = (WCHAR)(L'0' + value % 10); value /= 10; } while (value != 0 && count < 10);
    while (count < digits && count < 10) reversed[count++] = L'0';
    while (count > 0) dst[(*pos)++] = reversed[--count];
    dst[*pos] = 0;
}

/* Open the setup log, ExWrapperSetup.log, for this run and write its header.

   Where: the Windows folder, as Windows 2000's own updates keep their logs
   there (Update Rollup 1 writes %SystemRoot%\KB891861.log) -- found with
   GetWindowsDirectoryW, never assumed; when that folder cannot be written
   (setup started without administrator rights, which it then reports), the
   user's temporary folder instead. Each run is appended after a header line
   with the run's kind and local time, so the file keeps the history of
   installs, upgrades and the uninstall, which also leaves it behind for the
   record as Windows' own update logs stay. The text is UTF-16 (a byte-order
   mark starts a new file), so every Windows 2000 language reads back as
   written; Notepad opens it. Best effort: without a log the setup still runs. */
static void OpenSetupLog(void)
{
    static WCHAR logPath[540];
    static const WCHAR kSetupLogName[] = L"ExWrapperSetup.log";
    static const WCHAR kByteOrderMark[] = { 0xFEFF };
    SYSTEMTIME now;
    UINT  folderLength;
    DWORD wrote = 0;
    ULONG pos = 0;
    HANDLE file = INVALID_HANDLE_VALUE;

    folderLength = GetWindowsDirectoryW(logPath, 520);
    if (folderLength != 0 && folderLength < 520) {
        PathJoin(logPath, logPath, kSetupLogName);
        file = CreateFileW(logPath, GENERIC_WRITE, FILE_SHARE_READ, 0, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, 0);
    }
    if (file == INVALID_HANDLE_VALUE) {
        folderLength = GetTempPathW(520, logPath);
        if (folderLength == 0 || folderLength >= 520)
            return;
        PathJoin(logPath, logPath, kSetupLogName);
        file = CreateFileW(logPath, GENERIC_WRITE, FILE_SHARE_READ, 0, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, 0);
        if (file == INVALID_HANDLE_VALUE)
            return;
    }
    if (GetFileSize(file, 0) == 0)
        WriteFile(file, kByteOrderMark, sizeof(kByteOrderMark), &wrote, 0);
    else
        SetFilePointer(file, 0, 0, FILE_END);
    g_setupLog = file;

    /* "==== ExWrapper setup: install, 2026-12-09 21:40:05 ====" -- the kind
       and an ISO date, the same in every language. */
    GetLocalTime(&now);
    g_line[0] = 0;
    WAppendAscii(g_line, &pos, g_uninstall ? "==== ExWrapper setup: uninstall, " :
                               g_follow    ? "==== ExWrapper setup: Windows has replaced system files, "
                                           : "==== ExWrapper setup: install, ");
    WAppendDecimal(g_line, &pos, now.wYear, 4);   WAppendAscii(g_line, &pos, "-");
    WAppendDecimal(g_line, &pos, now.wMonth, 2);  WAppendAscii(g_line, &pos, "-");
    WAppendDecimal(g_line, &pos, now.wDay, 2);    WAppendAscii(g_line, &pos, " ");
    WAppendDecimal(g_line, &pos, now.wHour, 2);   WAppendAscii(g_line, &pos, ":");
    WAppendDecimal(g_line, &pos, now.wMinute, 2); WAppendAscii(g_line, &pos, ":");
    WAppendDecimal(g_line, &pos, now.wSecond, 2); WAppendAscii(g_line, &pos, " ====");
    if (g_line[0] != 0) {
        DWORD textBytes = pos * sizeof(WCHAR);
        static const WCHAR kCRLF[] = { '\r', '\n' };
        WriteFile(g_setupLog, g_line, textBytes, &wrote, 0);
        WriteFile(g_setupLog, kCRLF, sizeof(kCRLF), &wrote, 0);
    }
}

/* Close the setup log (before a restart, and at the end of a silent run). */
static void CloseSetupLog(void)
{
    if (g_setupLog != INVALID_HANDLE_VALUE) {
        CloseHandle(g_setupLog);
        g_setupLog = INVALID_HANDLE_VALUE;
    }
}

/* COM1, for the silent transcript of a test machine (/serial). Never opened
   otherwise: on a real machine COM1 may drive a UPS, whose serial protocol
   takes single letters as commands (and some cables use the transmit line as
   the "turn off" signal), so setup sends nothing there unless asked. */
static void OpenSerialTranscript(void)
{
    if (g_serialTranscript)
        g_com = CreateFileW(L"COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
}

/* Log "  <localized label> ... <ok/failed>", the standard verify/step line. */
static void LogResult(EX_STR_ID label, BOOL ok)
{
    ULONG p = 0;
    WAppendAscii(g_line, &p, "   ");
    WAppend(g_line, &p, ExLangGet(label));
    WAppendAscii(g_line, &p, " ... ");
    WAppend(g_line, &p, ExLangGet(ok ? EX_STR_DONE : EX_STR_FAILED));
    LogAppend(g_line);
    if (!ok) g_problems++;
}

/*===========================================================================
  Section 2a -- the privileges of this process.
===========================================================================*/
static void EnablePrivilege(const WCHAR *privilege)
{
    HANDLE token = 0;
    TOKEN_PRIVILEGES tp;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(0, privilege, &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &tp, 0, 0, 0);
    CloseHandle(token);
}

/*===========================================================================
  Section 2b -- programs that hang while they are ending.

  Setup uses the shell (Section 9), and the shell brings the extensions of the
  programs that are installed: Office 2010's register themselves with Windows
  2000's WMI service. With an ExWrapper from before 2026-12-30, which stays in
  force until the restart, that service could wait for ever for a program that was
  just ending and had no thread left to answer it -- WMI's own second process,
  after it had read the performance counters, on the machine this was found with --,
  and whoever registered after that waited, too (DEFERRED_LOWLEVEL.md B47). Setup would
  stand still in the middle of its work.

  Such a program can be told from every other one: it listens to WMI, so it has
  the pipe \pipe\WMIEP_<process id>, and it has a single thread, while a program that
  is not ending has at least one more, which waits at that pipe. As long as Setup
  runs, a thread of its own looks for one every few seconds, and does for one it
  sees twice in a row what that program was doing itself: it ends it. Everybody goes on
  at once. The thread runs from the start of Setup, as a new one could not begin
  while another one waits inside the loader.
===========================================================================*/
#define HANG_LOOK_INTERVAL_MS   5000u
#define HANGING_AT_MOST         8u
#define TH32CS_SNAPPROCESS      0x00000002u
#define PROCESS_TERMINATE       0x0001u
#define NMPWAIT_NOWAIT          1u
#define ERROR_FILE_NOT_FOUND    2u

typedef struct { DWORD processId; WCHAR name[MAX_PATH]; } ENDED_PROGRAM;
static ENDED_PROGRAM  g_endedPrograms[HANGING_AT_MOST];
static LONG volatile  g_endedProgramCount;       /* counted when the entry is complete */
static LONG           g_endedProgramsTold;       /* ... and in the log */

/* Has the process the pipe by which Windows 2000's WMI service calls it? */
static BOOL ListensToWmi(DWORD processId)
{
    static const char kHexDigits[] = "0123456789abcdef";
    WCHAR pipe[40];
    ULONG position = 0;
    int shift = 28;
    WAppendAscii(pipe, &position, "\\\\.\\pipe\\WMIEP_");
    while (shift > 0 && (processId >> shift) == 0) shift -= 4;
    for (; shift >= 0; shift -= 4) pipe[position++] = (WCHAR)kHexDigits[(processId >> shift) & 0xF];
    pipe[position] = 0;
    return WaitNamedPipeW(pipe, NMPWAIT_NOWAIT) || GetLastError() != ERROR_FILE_NOT_FOUND;
}

static void EndHangingProgram(const PROCESSENTRY32W *entry)
{
    HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, entry->th32ProcessID);
    if (process == 0) return;
    if (TerminateProcess(process, 1) && g_endedProgramCount < (LONG)HANGING_AT_MOST) {
        g_endedPrograms[g_endedProgramCount].processId = entry->th32ProcessID;
        WCopy(g_endedPrograms[g_endedProgramCount].name, entry->szExeFile);
        InterlockedIncrement(&g_endedProgramCount);
    }
    CloseHandle(process);
}

static DWORD WINAPI LookForHangingPrograms(void *unused)
{
    static PROCESSENTRY32W entry;
    DWORD seenBefore[HANGING_AT_MOST], seenNow[HANGING_AT_MOST];
    ULONG seenBeforeCount = 0, seenNowCount, index;
    (void)unused;
    for (;;) {
        HANDLE snapshot;
        BOOL   more;
        Sleep(HANG_LOOK_INTERVAL_MS);
        snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) continue;
        seenNowCount = 0;
        entry.dwSize = sizeof(entry);
        for (more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
            if (entry.cntThreads != 1 || !ListensToWmi(entry.th32ProcessID)) continue;
            for (index = 0; index < seenBeforeCount && seenBefore[index] != entry.th32ProcessID; index++) { }
            if (index < seenBeforeCount) EndHangingProgram(&entry);
            else if (seenNowCount < HANGING_AT_MOST) seenNow[seenNowCount++] = entry.th32ProcessID;
        }
        CloseHandle(snapshot);
        for (index = 0; index < seenNowCount; index++) seenBefore[index] = seenNow[index];
        seenBeforeCount = seenNowCount;
    }
}

/* From the start of Setup to its end. SeDebugPrivilege: a service's process may be ended. */
static void WatchForHangingPrograms(void)
{
    DWORD  threadId;
    HANDLE thread;
    EnablePrivilege(L"SeDebugPrivilege");
    thread = CreateThread(0, 0, LookForHangingPrograms, 0, 0, &threadId);
    if (thread != 0) CloseHandle(thread);
}

/* "   winmgmt.exe (860): hung while it was closing; Setup has ended it", in the log's next line. */
static void TellOfEndedPrograms(void)
{
    static WCHAR line[MAX_PATH + 200];
    while (g_endedProgramsTold < g_endedProgramCount) {
        const ENDED_PROGRAM *program = &g_endedPrograms[g_endedProgramsTold++];     /* first: LogAppend comes here again */
        ULONG p = 0;
        WAppendAscii(line, &p, "   ");
        WAppend(line, &p, program->name);
        WAppendAscii(line, &p, " (");
        WAppendUInt(line, &p, program->processId);
        WAppendAscii(line, &p, "): ");
        WAppend(line, &p, ExLangGet(EX_STR_HUNG_PROGRAM_ENDED));
        LogAppend(line);
    }
}

/*===========================================================================
  Section 3 -- progress bar.
===========================================================================*/
static void ProgressInit(int steps)
{
    if (g_silent) return;
    SendDlgItemMessageW(g_dlg, IDC_PROGRESS, PBM_SETRANGE32, 0, (LPARAM)steps);
    SendDlgItemMessageW(g_dlg, IDC_PROGRESS, PBM_SETPOS, 0, 0);
    SendDlgItemMessageW(g_dlg, IDC_PROGRESS, PBM_SETSTEP, 1, 0);
}
static void ProgressStep(void)
{
    if (g_silent) return;
    SendDlgItemMessageW(g_dlg, IDC_PROGRESS, PBM_STEPIT, 0, 0);
    Pump();
}

/*===========================================================================
  Section 4 -- directory discovery (no hardcoded paths).
===========================================================================*/
/* Fill g_selfPath and g_mediaDir from the running module. */
static void DiscoverSelf(void)
{
    ULONG i, cut = 0;
    GetModuleFileNameW(0, g_selfPath, 520);
    WCopy(g_mediaDir, g_selfPath);
    for (i = 0; g_mediaDir[i]; i++)
        if (g_mediaDir[i] == L'\\') cut = i;
    g_mediaDir[cut] = 0;          /* strip "\ExWrapperSetup.exe"                */
}

/* The Program Files folder as Windows setup recorded it for this installation:
   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion, value ProgramFilesDir -- the
   localized name on its own drive ("D:\Programme" on a German Windows 2000).
   Shell32 itself answers CSIDL_PROGRAM_FILES from this value, which Windows
   2000 setup writes as a plain REG_SZ path. Returns FALSE when the value is
   missing or is not a plain string. */
static BOOL ReadProgramFilesFromRegistry(WCHAR *folder, DWORD folderCapacity)
{
    static const WCHAR kCurrentVersionKey[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion";
    HKEY  key;
    DWORD valueType = 0, valueBytes = (folderCapacity - 1) * sizeof(WCHAR);
    LONG  status;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kCurrentVersionKey, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return FALSE;
    status = RegQueryValueExW(key, L"ProgramFilesDir", 0, &valueType, (BYTE *)folder, &valueBytes);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS || valueType != REG_SZ || valueBytes < sizeof(WCHAR))
        return FALSE;
    folder[valueBytes / sizeof(WCHAR)] = 0;        /* a stored value may lack its NUL */
    return folder[0] != 0;
}

/* Fill g_sysDir, g_installDir, g_backupDir from the OS (locale/drive safe). */
static void DiscoverTargets(void)
{
    static WCHAR progFiles[520];
    g_sysDir[0] = 0;
    GetSystemDirectoryW(g_sysDir, 520);           /* e.g. D:\WINNT\system32     */
    PathJoin(g_wbemDir, g_sysDir, L"wbem");       /* WMI's own folder there      */

    /* The Program Files folder, asked in the order of authority: the shell,
       then the value it is read from, then the %ProgramFiles% environment
       variable. Each names the folder's real, localized name and drive. Only
       if all three fail (a damaged installation) is the folder assumed to be
       "Program Files" on the drive of the system folder -- never a fixed
       drive letter. */
    progFiles[0] = 0;
    if ((!SHGetSpecialFolderPathW(0, progFiles, CSIDL_PROGRAM_FILES, FALSE) || progFiles[0] == 0) &&
        !ReadProgramFilesFromRegistry(progFiles, 520) &&
        GetEnvironmentVariableW(L"ProgramFiles", progFiles, 520) == 0) {
        progFiles[0] = g_sysDir[0];               /* the system folder's drive   */
        progFiles[1] = L':';
        progFiles[2] = 0;
        PathJoin(progFiles, progFiles, L"Program Files");
    }
    PathJoin(g_installDir, progFiles, L"ExWrapper");
    PathJoin(g_backupDir, g_installDir, L"backups");
}

/*===========================================================================
  Section 5 -- file operations.
===========================================================================*/
/* Ask Windows File Protection to allow a protected file to change.

   SfcFileException (exported by sfc.dll on Windows 2000) is the runtime exemption
   the WFP watcher offers legitimate updaters: it accepts the next change(s) to
   one named file without restoring the stock copy from the DLL cache / Driver
   Cache and without raising the "insert your Service Pack CD" dialog. This is the
   piece that lets us replace a protected system DLL LIVE on Windows 2000 SP4,
   where the registry SFCDisable switch has no effect. The export is resolved once
   and cached; on a system without WFP (no sfc.dll) the call is simply skipped.
   ExpectedChanges = -1 has WFP let one change of each kind pass (the file
   changed, renamed away, renamed in, ...). */
static PFN_SfcFileException g_SfcFileException;             /* 0 = absent        */
static BOOL g_sfcResolved;
static void WfpAllow(const WCHAR *path)
{
    if (!g_sfcResolved) {
        /* Windows 2000's sfc.dll exports SfcFileException by ORDINAL ONLY, as
           number 5 (its export table and code: three arguments, "ret 0xC").
           GetProcAddress takes an ordinal when the "name" pointer is just the
           ordinal in its low word (MAKEINTRESOURCE), i.e. a tiny integer cast
           to const char*. */
        HANDLE sfc = LoadLibraryW(L"sfc.dll");
        g_SfcFileException = sfc ? (PFN_SfcFileException)GetProcAddress(sfc, (const char *)5) : 0;
        g_sfcResolved = TRUE;
    }
    if (g_SfcFileException) g_SfcFileException((HANDLE)0, path, (DWORD)-1);
}

/* Forward declarations: the WFP-trust diagnostic logger (Section 6b) and the
   restart-time delete (below). */
static void TrustLog(const char *msg);
static void ScheduleDelete(const WCHAR *path);

/* Let the next boot's Session Manager carry out the restart-time moves that
   involve a file Windows File Protection guards. Returns TRUE when the
   permission is recorded.

   Windows 2000's smss.exe works through PendingFileRenameOperations early in
   each boot, and it checks every queued operation against WFP's list of
   protected files (sfcfiles.dll!SfcGetFiles: kernel32.dll, ntdll.dll, msi.dll
   and the rest). An operation whose source OR target is a protected file is
   not carried out -- and when it is the TARGET that is protected, smss deletes
   the SOURCE file instead, treating it as an unauthorised replacement. The one
   exception is a boot for which
       HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AllowProtectedRenames
   is a nonzero REG_DWORD: smss then performs every queued operation as it was
   written. smss reads that value with RTL_QUERY_REGISTRY_DELETE, so the
   permission is consumed by the very next boot and never lingers. This is the
   mechanism Microsoft's own Windows 2000 update installer uses to replace
   protected files that are in use; ExWrapper sets it only when it has just
   queued such a move. (Reverse engineered from Windows 2000's smss.exe --
   SmpProcessFileRenames and its registry configuration table; see
   DEFERRED_LOWLEVEL.md, "the uninstall left a Windows that no longer started".)

   Without it, an uninstall that queued "the backup of kernel32.dll -> system32"
   had the backup deleted at the restart while the augmented kernel32.dll stayed
   -- forwarding into an ExKernel.dll the same restart removed, so Windows no
   longer started. */
static BOOL AllowProtectedBootRenames(void)
{
    static const WCHAR kSessionManager[] = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    HKEY key;
    DWORD allow = 1;
    BOOL recorded = FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kSessionManager, 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
        recorded = RegSetValueExW(key, L"AllowProtectedRenames", 0, REG_DWORD,
                                  (const BYTE *)&allow, sizeof(allow)) == ERROR_SUCCESS;
        RegCloseKey(key);
    }
    TrustLog(recorded ? "restart moves: protected files allowed for the next boot (AllowProtectedRenames)"
                      : "restart moves: FAILED to set AllowProtectedRenames -- protected moves will be refused");
    return recorded;
}

/* "<path><suffix>" into out (520 WCHARs). */
static void SiblingName(WCHAR *out, const WCHAR *path, const char *suffix)
{
    ULONG p = 0;
    WAppend(out, &p, path);
    WAppendAscii(out, &p, suffix);
}

/* A free name to rename `target` aside to: "<target>.exwold", or -- when an
   earlier replacement's displaced copy still holds that name because it is
   still in use (it is deleted at the restart) -- "<target>.exwold1" ... 9.
   Returns FALSE when all ten are taken. */
static BOOL PickAsideName(const WCHAR *target, WCHAR *aside)
{
    static const char *const kAsideSuffixes[] = {
        ".exwold", ".exwold1", ".exwold2", ".exwold3", ".exwold4",
        ".exwold5", ".exwold6", ".exwold7", ".exwold8", ".exwold9"
    };
    unsigned int i;
    for (i = 0; i < sizeof(kAsideSuffixes) / sizeof(kAsideSuffixes[0]); i++) {
        SiblingName(aside, target, kAsideSuffixes[i]);
        if (!FileExists(aside)) return TRUE;
        SetFileAttributesW(aside, FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileW(aside)) return TRUE;          /* a stale copy no longer in use */
    }
    return FALSE;
}

/* Replacing a file is split in two so that a failure can never leave its name
   empty -- for kernel32.dll or ntdll.dll that would be a Windows that no
   longer starts:

   StageReplacement(src, dst)  copies the new file beside its target as
       "<dst>.exnew". This is the only step that needs disk space, so it is the
       step that can fail -- and when it fails nothing at all has changed.

   CommitReplacement(dst)      puts "<dst>.exnew" in the target's place. Both
       files are in the same folder, so this is renames only (no copying, no
       space needed):
         1. tell WFP to accept the change (WfpAllow) and clear the read-only /
            system / hidden attributes that would block a rename;
         2. rename the current file aside ("<dst>.exwold"). NTFS lets an open or
            image-mapped file be renamed, and every process keeps the copy it
            already mapped, so this works for a DLL in use -- even kernel32.dll;
         3. rename the staged file into the freed name. The new file is in place
            at once, LIVE, in this session. (Should that rename fail, the
            displaced file is renamed straight back, so the name is never left
            empty.) The displaced file is deleted now when nothing uses it, or
            at the next restart;
         4. only when even the rename aside is impossible is the swap queued for
            the next restart -- with AllowProtectedBootRenames(), without which
            Windows 2000's Session Manager would refuse it for a protected file
            and delete the staged copy instead.

   CopyOne(src, dst) is both steps for one file. The uninstall stages EVERY file
   first and commits only when all of them are staged, so it either puts all of
   Windows' files back or changes nothing (StageWindowsFiles and
   CommitWindowsFiles, Section 12). */
/* Copy a file and have its bytes on the disk before anything renames,
   queues or records the copy. CopyFileW leaves the data in Windows' cache,
   and a crash before the cache is written back leaves a file of the right
   size whose clusters were never written: an install that ran out of disk
   space and crashed left system32's winspool.drv and the Windows Media DRM
   client as files full of zeros -- already renamed into place -- and the
   DRM client's backups too (DEFERRED_LOWLEVEL.md B42). FlushFileBuffers
   writes the file's data and its metadata through. A copy that cannot be
   made or flushed is deleted when `removeOnFailure` (a new staged copy, a
   backup); a file that existed before the call is never deleted here (a WFP
   cache copy overwritten in place keeps what CopyFileW left). */
static BOOL CopyFileDurably(const WCHAR *src, const WCHAR *dst, BOOL removeOnFailure)
{
    HANDLE file;
    DWORD attributes;
    BOOL flushed = FALSE;
    if (!CopyFileW(src, dst, FALSE)) {
        if (removeOnFailure) {
            SetFileAttributesW(dst, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(dst);
        }
        return FALSE;
    }
    /* CopyFileW carries the source's attributes over; a read-only copy could
       not be opened for the flush. */
    attributes = GetFileAttributesW(dst);
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(dst, attributes & ~FILE_ATTRIBUTE_READONLY);
    file = CreateFileW(dst, GENERIC_WRITE, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (file != INVALID_HANDLE_VALUE) {
        flushed = FlushFileBuffers(file);
        CloseHandle(file);
    }
    if (!flushed && removeOnFailure) {
        SetFileAttributesW(dst, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(dst);
    }
    return flushed;
}

static BOOL StageReplacement(const WCHAR *src, const WCHAR *dst)
{
    static WCHAR staged[520];
    SiblingName(staged, dst, ".exnew");
    SetFileAttributesW(staged, FILE_ATTRIBUTE_NORMAL);   /* an earlier attempt's copy */
    /* Durable before CommitReplacement renames it into place; a copy that
       fails is deleted -- never a partial copy to swap in. */
    return CopyFileDurably(src, staged, TRUE);
}

/* Undo StageReplacement (when the operation it was staged for is abandoned). */
static void DiscardReplacement(const WCHAR *dst)
{
    static WCHAR staged[520];
    SiblingName(staged, dst, ".exnew");
    SetFileAttributesW(staged, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(staged);
}

static BOOL CommitReplacement(const WCHAR *dst)
{
    static WCHAR staged[520], aside[520];
    SiblingName(staged, dst, ".exnew");
    if (!FileExists(staged)) return FALSE;            /* nothing staged to commit */

    WfpAllow(dst);
    if (!FileExists(dst)) {
        if (MoveFileExW(staged, dst, 0)) return TRUE;  /* a new file: just name it */
    } else {
        SetFileAttributesW(dst, FILE_ATTRIBUTE_NORMAL);
        if (PickAsideName(dst, aside) && MoveFileExW(dst, aside, 0)) {
            if (MoveFileExW(staged, dst, 0)) {
                SetFileAttributesW(aside, FILE_ATTRIBUTE_NORMAL);
                if (!DeleteFileW(aside)) {            /* still mapped somewhere   */
                    ScheduleDelete(aside);
                    g_rebootNeeded = TRUE;
                }
                return TRUE;
            }
            /* Never leave the name empty: the displaced file goes straight
               back. (Should even that fail, the swap below fills the name at
               the restart and the displaced copy is deleted then.) */
            if (!MoveFileExW(aside, dst, 0)) ScheduleDelete(aside);
        }
    }

    /* Even the rename aside is impossible: swap at the next restart. One
       queued move whose source is the staged copy -- should the restart's
       Session Manager ever work through the queue twice (a boot that crashed
       before the emptied queue reached the disk), the second time finds no
       source and changes nothing. */
    if (MoveFileExW(staged, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT)) {
        AllowProtectedBootRenames();
        g_rebootNeeded = TRUE;
        return TRUE;
    }
    return FALSE;
}

/* Copy one file into place, replacing whatever is there -- safely, even when
   the target DLL or EXE is in use (see StageReplacement / CommitReplacement).
   Returns TRUE when the new file is in place, or certainly will be at the next
   restart. */
static BOOL CopyOne(const WCHAR *src, const WCHAR *dst)
{
    if (!StageReplacement(src, dst)) return FALSE;     /* nothing changed */
    if (CommitReplacement(dst)) return TRUE;
    DiscardReplacement(dst);
    return FALSE;
}

/* Do two files hold the same bytes? FALSE when either cannot be read. */
static BOOL SameFileContents(const WCHAR *first, const WCHAR *second)
{
    static BYTE firstBlock[65536], secondBlock[65536];
    HANDLE a, b;
    DWORD sizeA, sizeB, highA = 0, highB = 0, readA, readB, i;
    BOOL same = FALSE;

    a = CreateFileW(first, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, 0);
    if (a == INVALID_HANDLE_VALUE) return FALSE;
    b = CreateFileW(second, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, 0);
    if (b == INVALID_HANDLE_VALUE) { CloseHandle(a); return FALSE; }
    sizeA = GetFileSize(a, &highA);
    sizeB = GetFileSize(b, &highB);
    if (sizeA != 0xFFFFFFFFu && sizeA == sizeB && highA == highB) {
        same = TRUE;
        for (;;) {
            if (!ReadFile(a, firstBlock, sizeof(firstBlock), &readA, 0) ||
                !ReadFile(b, secondBlock, sizeof(secondBlock), &readB, 0) || readA != readB) {
                same = FALSE;
                break;
            }
            if (readA == 0) break;                            /* both at their end */
            for (i = 0; i < readA; i++) if (firstBlock[i] != secondBlock[i]) break;
            if (i != readA) { same = FALSE; break; }
        }
    }
    CloseHandle(a);
    CloseHandle(b);
    return same;
}

/* Put a module (an Ex*.dll in system32) in place.

   On an upgrade the earlier ExWrapper's modules are loaded in every running
   process -- this installer's own among them, for the system DLLs forward
   into them. Replacing a module file at once would let a process that loads
   it for the first time before the restart combine the new module with the
   earlier ones it already holds: a new module that imports a routine the
   earlier ExCore does not have fails to load, with an "Entry Point Not Found"
   message, and with it everything that needed it. (Acceptance run #100: the
   new ExCrypt imports ExCoreGuardedCall; crypt32's CryptProtectData, which
   the CryptoAPI providers import, forwards to ExCrypt; so in this installer,
   after the module copy, no provider would load -- NTE_PROVIDER_DLL_FAIL --
   and the trust step for the augmented system DLLs failed.)

   So a module that replaces an earlier copy takes its place at the restart,
   all of them together and before any process starts, as the augmented system
   DLLs do: it is staged as "<module>.new" beside the earlier one and the swap
   is queued for the restart (the uninstall waits for that restart, as for
   every install swap: InstallRestartPending). Until then every process keeps
   one consistent set of modules. A module no earlier ExWrapper installed is
   copied at once -- nothing can hold an earlier copy of it -- and one that
   already holds these bytes is left as it is. ExWrapper's files in WMI's folder
   (its libraries, ExWmiPrv.exe) run on the modules and follow the same rule. */
static BOOL PendingRenameQueuedFrom(const WCHAR *source);    /* below, with the pending renames */

static BOOL ReplaceModuleAtRestart(const WCHAR *src, const WCHAR *dst)
{
    static WCHAR staged[520];

    if (!FileExists(dst)) return CopyOne(src, dst);           /* a first copy */
    if (SameFileContents(src, dst)) return TRUE;              /* already this version */
    SiblingName(staged, dst, ".new");
    SetFileAttributesW(staged, FILE_ATTRIBUTE_NORMAL);         /* an earlier run's copy */
    if (!CopyFileDurably(src, staged, TRUE)) return FALSE;     /* on the disk, or gone */
    /* An earlier run of this install queued the same swap and the restart has
       not come: the staged copy is refreshed, the swap stays queued once. */
    if (!PendingRenameQueuedFrom(staged) &&
        !MoveFileExW(staged, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT)) {
        DeleteFileW(staged);
        return FALSE;
    }
    g_rebootNeeded = TRUE;
    return TRUE;
}

/* TRUE when a restart-time move of `source` is already queued -- by an earlier
   run of this installer whose restart has not happened yet. Windows keeps the
   queue in HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\
   PendingFileRenameOperations (REG_MULTI_SZ): pairs of NT paths, "\??\<source>"
   then the target (empty for a delete, so the list holds empty strings and only
   its size marks its end). smss performs them in order at the next boot.

   Every restart-time operation the installer queues is one move whose
   source is a copy it staged (or a delete of a displaced copy), so working
   through the queue a second time changes nothing: the source is gone. That
   matters beyond a second run of the installer. The Session Manager empties
   the queue in the registry only after working through it, and a boot that
   crashes before the emptied queue reaches the disk works through it again
   at the next boot. An earlier version queued "rename the target aside, move
   the staged copy in, delete the aside copy" for a few protected files; done
   twice, the second time renamed aside and deleted the very file the first
   had moved in -- a user's machine lost rpcrt4.dll that way and no longer
   started (DEFERRED_LOWLEVEL.md B42). Queuing an operation that is already
   queued is still avoided (PendingRenameQueuedFrom). */
/* Walk the queue: visit(source, target) for every operation, each path
   without its "\??\" prefix (and the target without the '!' that marks a
   replacing move; empty for a delete), until a visit returns TRUE. TRUE when
   one did. */
typedef BOOL (*PENDING_RENAME_VISITOR)(const WCHAR *source, const WCHAR *target);

static const WCHAR *WithoutNtPrefix(const WCHAR *path)
{
    if (path[0] == L'!') path++;
    if (path[0] == L'\\' && path[1] == L'?' && path[2] == L'?' && path[3] == L'\\') path += 4;
    return path;
}

static BOOL FindPendingRename(PENDING_RENAME_VISITOR visit)
{
    static const WCHAR kSessionManager[] = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    static const WCHAR kPendingRenames[] = L"PendingFileRenameOperations";
    HKEY key;
    DWORD type = 0, bytes = 0, count, at = 0;
    WCHAR *list = 0;
    BOOL found = FALSE;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kSessionManager, 0, KEY_READ, &key) != ERROR_SUCCESS) return FALSE;
    if (RegQueryValueExW(key, kPendingRenames, 0, &type, 0, &bytes) == ERROR_SUCCESS &&
        type == REG_MULTI_SZ && bytes >= sizeof(WCHAR)) {
        list = (WCHAR *)VirtualAlloc(0, bytes + 2 * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (list && RegQueryValueExW(key, kPendingRenames, 0, &type, (BYTE *)list, &bytes) == ERROR_SUCCESS) {
            count = bytes / sizeof(WCHAR);
            list[count] = 0;
            list[count + 1] = 0;
            /* Pairs: a source, then its target (an empty string for a delete). */
            while (at < count && !found) {
                const WCHAR *source = list + at;
                const WCHAR *target;
                at += WLen(source) + 1;
                target = (at < count) ? list + at : L"";
                at += WLen(target) + 1;
                if (source[0] == 0) continue;
                found = visit(WithoutNtPrefix(source), WithoutNtPrefix(target));
            }
        }
        if (list) VirtualFree(list, 0, MEM_RELEASE);
    }
    RegCloseKey(key);
    return found;
}

static const WCHAR *g_pendingSourceWanted;      /* the comparand of the two functions below */

static BOOL VisitSourceIsWanted(const WCHAR *source, const WCHAR *target)
{
    (void)target;
    return WSameFileName(source, g_pendingSourceWanted);
}

static BOOL PendingRenameQueuedFrom(const WCHAR *source)
{
    g_pendingSourceWanted = source;
    return FindPendingRename(VisitSourceIsWanted);
}

static BOOL VisitWantedIsDeleted(const WCHAR *source, const WCHAR *target)
{
    return target[0] == 0 && WSameFileName(source, g_pendingSourceWanted);
}

/* Will the restart delete this file? */
static BOOL PendingDeletionQueued(const WCHAR *path)
{
    g_pendingSourceWanted = path;
    return FindPendingRename(VisitWantedIsDeleted);
}

/* Does `path` lie in `directory` (directly) and end in `suffix`? */
static BOOL PathIsInDirectoryWithSuffix(const WCHAR *path, const WCHAR *directory, const char *suffix)
{
    static WCHAR folder[520];
    ULONG length = WLen(path), suffixLength = 0, i, slash = 0;
    while (suffix[suffixLength]) suffixLength++;
    if (length <= suffixLength || length >= 520) return FALSE;
    for (i = 0; i < suffixLength; i++) {
        WCHAR c = path[length - suffixLength + i];
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c - L'A' + L'a');
        if (c != (WCHAR)suffix[i]) return FALSE;
    }
    for (i = 0; i < length; i++) if (path[i] == L'\\') slash = i;
    for (i = 0; i < slash; i++) folder[i] = path[i];
    folder[slash] = 0;
    return WSameFileName(folder, directory);
}

/* Defined with the crash handler (Section 10i). */
static BOOL ReadHklmText(const WCHAR *subKey, const WCHAR *name, WCHAR *value, DWORD capacity);

/* The path of Windows File Protection's own copy of a protected file. An
   administrator can have moved the folder with these copies, to a drive with
   more room for example: Windows File Protection looks for SFCDllCacheDir in
   its policy, then among Winlogon's settings; without one, and when that folder
   is not on a drive of this computer, it uses system32\dllcache (sfc.dll,
   _SfcInitializeDllLists). */
static void WfpCachePath(WCHAR *path, const WCHAR *fileName)
{
    static const WCHAR *const kSettings[] = {
        L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Windows File Protection",
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
    };
    static WCHAR setting[520], folder[520];
    unsigned int i;
    for (i = 0; i < sizeof(kSettings) / sizeof(kSettings[0]); i++) {
        DWORD length;
        if (!ReadHklmText(kSettings[i], L"SFCDllCacheDir", setting, 520)) continue;
        length = ExpandEnvironmentStringsW(setting, folder, 520);
        if (length > 3 && length <= 520 && folder[1] == L':' && DirExists(folder)) {
            PathJoin(path, folder, fileName);
            return;
        }
        break;                                      /* the first one that is there counts */
    }
    PathJoin(folder, g_sysDir, L"dllcache");
    PathJoin(path, folder, fileName);
}

/* The folder in which the replacement of a cache copy waits for the restart when
   Windows File Protection holds that copy open (UpdateDllCache): the one above the
   cache. In the cache itself nobody can make a file while Windows runs; and
   ExWrapper's own folder may be on another drive, while Windows' start moves
   files only within one. */
static void WfpCacheStageFolder(WCHAR *folder)
{
    ULONG length;
    WfpCachePath(folder, L"");                      /* "<cache>\" */
    length = WLen(folder) - 1;
    while (length > 3 && folder[length - 1] != L'\\') length--;
    folder[length > 3 ? length - 1 : 2] = 0;         /* "<folder above>", or "D:" */
}

/* What a cache copy's replacement is called while it waits (UpdateDllCache):
   an install's, and the uninstall's. */
#define CACHE_STAGE_INSTALL   ".cachenew"
#define CACHE_STAGE_UNINSTALL ".cacheback"

/* An install's restart-time swap: a move INTO place of a file an ExWrapper
   install staged -- "<system32 file>.new" (a module, ReplaceModuleAtRestart;
   earlier versions also a protected system file), the same in WMI's folder below
   it (its libraries and ExWmiPrv.exe), or "<file>.cachenew" beside
   Windows File Protection's cache (earlier versions: in ExWrapper's folder).
   The uninstall's own restart-time operations are deletes, ".exnew" and
   ".cacheback" moves; never these. */
static BOOL VisitIsInstallSwap(const WCHAR *source, const WCHAR *target)
{
    static WCHAR stageFolder[520];
    if (target[0] == 0) return FALSE;
    WfpCacheStageFolder(stageFolder);
    return PathIsInDirectoryWithSuffix(source, g_sysDir, ".new") ||
           PathIsInDirectoryWithSuffix(source, g_wbemDir, ".new") ||
           PathIsInDirectoryWithSuffix(source, stageFolder, CACHE_STAGE_INSTALL) ||
           PathIsInDirectoryWithSuffix(source, g_installDir, CACHE_STAGE_INSTALL);
}

/* Is an install's restart still due? Then the uninstall must not run: the
   swaps the install queued would apply at that restart -- after the uninstall
   had put Windows' files back and removed the modules -- and leave, for
   ntdll.dll or kernel32.dll, augmented files forwarding into modules that are
   gone: a Windows that does not start. */
static BOOL InstallRestartPending(void)
{
    return FindPendingRename(VisitIsInstallSwap);
}

/* Point Windows File Protection's own cache at a new file (the augmented DLL
   at install, Windows' own original again at uninstall).

   Windows 2000 keeps a signed copy of every protected system file in its
   cache (WfpCachePath). When a protected file in system32 changes, WFP
   copies the cached version back over it -- so unless the cached copy is the
   augmented file too, WFP reverts our DLL to stock. We therefore replace the
   cached copy as well; then WFP's own restore source IS the augmented file.

   Most dllcache copies can be overwritten directly while Windows runs. The two
   core KnownDLLs, ntdll.dll and kernel32.dll, are the exception: WFP holds their
   cache copies open for the life of the session, so a direct overwrite fails with
   a sharing violation. For those we stage the augmented file beside the cache
   (WfpCacheStageFolder; stageSuffix is CACHE_STAGE_INSTALL or
   CACHE_STAGE_UNINSTALL) and queue a PendingFileRenameOperations swap, which
   smss applies at the next boot BEFORE WFP starts.

   Returns TRUE if the cached copy now holds the new file, FALSE if it can
   only be updated at the next boot. Either way system32's copy is swapped
   live (CommitSystemFile): WFP lets the announced change pass (WfpAllow), this
   installation's catalog makes it accept the new file, and at the restart the
   queued move puts the new file in the cache before WFP starts. */
static BOOL UpdateDllCache(const WCHAR *srcNew, const WCHAR *sysName, const char *stageSuffix)
{
    static WCHAR cache[520], stageFolder[520], cstage[520];
    ULONG p;
    WfpCachePath(cache, sysName);
    if (!FileExists(cache)) return TRUE;            /* not WFP-cached: nothing to do */
    WfpAllow(cache);                                /* WFP also guards its cache     */
    SetFileAttributesW(cache, FILE_ATTRIBUTE_NORMAL);
    if (CopyFileDurably(srcNew, cache, FALSE)) return TRUE;   /* overwrote the cache now */

    /* Locked by WFP (ntdll/kernel32): WFP keeps these two cache copies open AND
       blocks creating files inside the dllcache folder, so stage the new file
       OUTSIDE dllcache and pending-rename it INTO the cache at the next boot --
       before WFP starts, when the cache copy is no longer held. */
    WfpCacheStageFolder(stageFolder);
    PathJoin(cstage, stageFolder, sysName);
    p = WLen(cstage); WAppendAscii(cstage, &p, stageSuffix);
    if (PendingRenameQueuedFrom(cstage)) {
        /* An earlier run queued this move and the restart has not happened yet:
           refresh what it will move, queue nothing more. */
        if (CopyFileDurably(srcNew, cstage, FALSE)) {
            g_rebootNeeded = TRUE;
            TrustLog("dllcache: boot-swap already queued -- staged copy refreshed");
        } else {
            TrustLog("dllcache: FAILED to refresh the already-queued staged copy");
        }
        return FALSE;
    }
    DeleteFileW(cstage);                            /* clear any stale staged copy   */
    /* One queued move whose source is the staged copy: a second pass through
       the queue finds no source and changes nothing. */
    if (CopyFileDurably(srcNew, cstage, TRUE) &&
        MoveFileExW(cstage, cache, MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT)) {
        g_rebootNeeded = TRUE;
        TrustLog("dllcache: locked cache staged outside + boot-swap scheduled");
    } else {
        TrustLog("dllcache: FAILED to stage/schedule boot-swap for locked cache");
    }
    return FALSE;                                   /* cache updated only at boot    */
}

/* An installer's PE image check: is this file a plausible executable image
   -- big enough, "MZ", and a "PE\0\0" header where e_lfanew says? A copy whose
   data never reached the disk reads back as zeros and fails; so does a
   truncated one. Used before a backup is trusted as Windows' original. */
static BOOL FileIsExecutableImage(const WCHAR *path)
{
    static BYTE header[1024];
    HANDLE file;
    DWORD got = 0, lfanew;
    BOOL image = FALSE;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    if (ReadFile(file, header, sizeof(header), &got, 0) && got >= 0x40 && header[0] == 'M' && header[1] == 'Z') {
        lfanew = (DWORD)header[0x3C] | ((DWORD)header[0x3D] << 8) | ((DWORD)header[0x3E] << 16) |
                 ((DWORD)header[0x3F] << 24);
        image = lfanew >= 0x40 && lfanew + 4 <= got && header[lfanew] == 'P' && header[lfanew + 1] == 'E' &&
                header[lfanew + 2] == 0 && header[lfanew + 3] == 0;
    }
    CloseHandle(file);
    return image;
}

/* Defined with the system DLL step (Section 10d): a whole file read into
   memory, a byte comparison, and the fingerprint the install record keeps of
   a file this installation put in system32. */
static BOOL ReadFileData(const WCHAR *path, BYTE **data, DWORD *size);
static void FreeFileData(BYTE *data);
static BOOL SameBytes(const BYTE *first, const BYTE *second, DWORD count);
static BOOL RecordedFingerprint(const WCHAR *fileName, BYTE *fingerprint);

/* The first bytes of a file, which name its format (a compiled help file
   starts with "ITSF"). FALSE when the file cannot be read or is shorter. */
#define FILE_SIGNATURE_BYTES 4
static BOOL ReadFileSignature(const WCHAR *path, BYTE *signature)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD got = 0;
    BOOL read;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    read = ReadFile(file, signature, FILE_SIGNATURE_BYTES, &got, 0) && got == FILE_SIGNATURE_BYTES;
    CloseHandle(file);
    return read;
}

/* Is the file at `path` a damaged copy of `sourcePath`? A crash before Windows
   writes its cache back leaves a file of the right size whose contents never
   reached the disk -- all zeros (DEFERRED_LOWLEVEL.md B42). Such a file has
   no version, so a comparison of versions would keep it for ever. A program
   or library must be an executable image, as its source is; any other file
   must start with the same signature as its source. A file that cannot be
   opened is not called damaged. */
static BOOL FileIsDamagedCopy(const WCHAR *path, const WCHAR *sourcePath)
{
    BYTE found[FILE_SIGNATURE_BYTES], expected[FILE_SIGNATURE_BYTES];
    HANDLE file;
    if (!ReadFileSignature(sourcePath, expected)) return FALSE;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    CloseHandle(file);
    if (FileIsExecutableImage(sourcePath)) return !FileIsExecutableImage(path);
    return !ReadFileSignature(path, found) || !SameBytes(found, expected, FILE_SIGNATURE_BYTES);
}

/* Is the file at `path` (system32's copy of `fileName`, or WFP's cache copy)
   ExWrapper's own -- an augmentation of a system DLL, or a file this
   installation put there and recorded (the Windows Installer 4.5 binaries,
   Windows XP's copies of protected files)? Such a file is never taken as
   Windows' original. */
static BOOL FileIsExWrappers(const WCHAR *path, const WCHAR *fileName)
{
    BYTE recorded[EXCAT_SHA1_BYTES], current[EXCAT_SHA1_BYTES];
    BYTE *image = 0;
    DWORD size = 0;
    BOOL ours = FALSE;
    if (!ReadFileData(path, &image, &size)) return FALSE;
    if (ExAugmentIsAugmented(image, size) == 1) {
        ours = TRUE;
    } else if (RecordedFingerprint(fileName, recorded) && ExCatAuthenticodeSha1(image, size, current)) {
        ours = SameBytes(current, recorded, EXCAT_SHA1_BYTES);
    }
    FreeFileData(image);
    return ours;
}

/* Replace a backup with a new copy of `source`, never losing the old one on
   the way: the copy goes to "<backup>.exnew", is flushed to the disk, and
   only then renamed over the backup. */
static BOOL RefreshBackupDurably(const WCHAR *source, const WCHAR *backupPath)
{
    static WCHAR fresh[520];
    SiblingName(fresh, backupPath, ".exnew");
    SetFileAttributesW(fresh, FILE_ATTRIBUTE_NORMAL);
    if (!CopyFileDurably(source, fresh, TRUE)) return FALSE;
    SetFileAttributesW(backupPath, FILE_ATTRIBUTE_NORMAL);
    if (MoveFileExW(fresh, backupPath, MOVEFILE_REPLACE_EXISTING)) return TRUE;
    DeleteFileW(fresh);
    return FALSE;
}

/* Keep a valid backup of Windows' own copy of a system32 file before the
   file is replaced: the backup the uninstaller restores. Made once -- an
   existing valid backup is Windows' original even when system32 holds
   ExWrapper's file now -- and made again when the existing one is not an
   executable image (an earlier install that crashed before its copy reached
   the disk left backups of zeros). It is taken from system32 only while
   system32 holds Windows' own copy; an invalid backup that cannot be made
   again is deleted, so it is never restored. FALSE only when a backup was
   needed and could not be written (no disk space): nothing has changed then. */
static BOOL KeepValidBackup(const WCHAR *systemPath, const WCHAR *backupPath, const WCHAR *fileName)
{
    if (FileExists(backupPath) && FileIsExecutableImage(backupPath)) return TRUE;   /* kept from before */
    SetFileAttributesW(backupPath, FILE_ATTRIBUTE_NORMAL);
    if (!FileExists(systemPath)) {                       /* a file Windows does not have: no original */
        DeleteFileW(backupPath);
        return TRUE;
    }
    if (!FileIsExecutableImage(systemPath) || FileIsExWrappers(systemPath, fileName)) {
        if (FileExists(backupPath)) {
            TrustLog("backup: an invalid backup was deleted (no original of Windows' to make it again)");
            DeleteFileW(backupPath);
        }
        return TRUE;
    }
    return RefreshBackupDurably(systemPath, backupPath);
}

/* Replacing protected system files is done as a SET (all of the system DLLs
   ExWrapper augments, or all of the Windows Installer 4.5 binaries): every
   file of the set is PREPARED before any is COMMITTED, so a full disk or a
   locked file stops the set with nothing changed -- never half of it in
   place. (A full disk once left a user's machine with five system DLLs
   augmented, the rest Windows' own, and three files of zeros: B42.)

   PrepareSystemFile -- the only step that needs disk space: the backup of
   Windows' own copy (KeepValidBackup) and the new copy staged beside its
   target ("<file>.exnew", StageReplacement, flushed to the disk). Nothing
   visible changes.

   CommitSystemFile -- renames, and the WFP cache copy: first WFP's own cache
   (dllcache) gets the new copy -- at once, or, for the two cache copies WFP
   holds open (ntdll.dll, kernel32.dll), by one queued move at the restart,
   before WFP starts (UpdateDllCache) -- so WFP's restore source is the new
   file; then system32's copy is swapped LIVE (CommitReplacement): the
   current file renamed aside, the staged copy renamed into its name. NTFS
   lets a mapped image be renamed, so this works for ntdll.dll and
   kernel32.dll as for any DLL; running processes keep the images they have,
   and new ones too until the restart (the KnownDLLs sections and the kernel's
   own ntdll section are made at boot), so the new files take effect together
   at the restart. Windows File Protection accepts them: this installation's
   catalog lists them (Sections 6b and 10d).

   Earlier versions deferred the system32 swap of a file whose cache copy WFP
   holds open to the restart, as "rename the target aside, move the staged
   copy in, delete the aside copy" -- three queued operations that, worked
   through twice after a crash, deleted the file (B42). Every operation this
   installer queues now is a single move of a staged copy or a delete. */
static BOOL PrepareSystemFile(const WCHAR *source, const WCHAR *sysName)
{
    static WCHAR dstSys[520], backup[520];
    PathJoin(dstSys, g_sysDir, sysName);
    PathJoin(backup, g_backupDir, sysName);
    if (!KeepValidBackup(dstSys, backup, sysName)) return FALSE;
    return StageReplacement(source, dstSys);
}

static void DiscardSystemFile(const WCHAR *sysName)
{
    static WCHAR dstSys[520];
    PathJoin(dstSys, g_sysDir, sysName);
    DiscardReplacement(dstSys);
}

static BOOL CommitSystemFile(const WCHAR *source, const WCHAR *sysName)
{
    static WCHAR dstSys[520];
    PathJoin(dstSys, g_sysDir, sysName);
    UpdateDllCache(source, sysName, CACHE_STAGE_INSTALL);   /* now, or one queued move at the restart */
    if (!CommitReplacement(dstSys)) {
        DiscardReplacement(dstSys);
        return FALSE;
    }
    g_rebootNeeded = TRUE;                      /* the new images map at the next boot */
    return TRUE;
}

/* Schedule a file for deletion on the next reboot (used for in-use files). */
static void ScheduleDelete(const WCHAR *path)
{
    if (MoveFileExW(path, 0, MOVEFILE_DELAY_UNTIL_REBOOT)) g_rebootNeeded = TRUE;
}

/*===========================================================================
  Section 6 -- registry helpers (HKLM\SOFTWARE\ExWrapper install record +
  Add/Remove Programs). The install record lets the uninstaller reverse the
  work without the original media.
===========================================================================*/
static const WCHAR kExWrapperKey[] = L"SOFTWARE\\ExWrapper";
static const WCHAR kArpKey[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ExWrapper";
static const WCHAR kRunOnceKey[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce";

/* Create-or-open a subkey of HKLM for writing. Returns TRUE and the handle. */
static BOOL OpenHklmWrite(const WCHAR *sub, HKEY *out)
{
    DWORD disp;
    return RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, 0, REG_OPTION_NON_VOLATILE,
                           KEY_WRITE, 0, out, &disp) == ERROR_SUCCESS;
}
static void RegSetSz(HKEY key, const WCHAR *name, const WCHAR *value)
{
    RegSetValueExW(key, name, 0, REG_SZ, (const BYTE *)value, (WLen(value) + 1) * sizeof(WCHAR));
}
static void RegSetDword(HKEY key, const WCHAR *name, DWORD value)
{
    RegSetValueExW(key, name, 0, REG_DWORD, (const BYTE *)&value, sizeof(value));
}

/* Delete a registry key with everything beneath it. Windows 2000's
   RegDeleteKey removes only a key that has no subkeys (RegDeleteTree arrived
   with Windows Vista), and the install record has some: the resident's
   per-program settings, SOFTWARE\ExWrapper\AppCompat and \LoaderRelax. So
   every subkey is deleted first, deepest first, then the key itself. Returns
   the result of deleting the key itself (ERROR_SUCCESS once it is gone). The
   record is only ever a few levels deep, so the recursion is shallow. */
static LONG RegDeleteKeyTree(HKEY root, const WCHAR *subKey)
{
    HKEY key;
    if (RegOpenKeyExW(root, subKey, 0, KEY_ALL_ACCESS, &key) == ERROR_SUCCESS) {
        for (;;) {
            WCHAR child[256];
            DWORD childLength = sizeof(child) / sizeof(child[0]);
            /* Always index 0: each pass deletes the subkey it found. */
            if (RegEnumKeyExW(key, 0, child, &childLength, 0, 0, 0, 0) != ERROR_SUCCESS) break;
            if (RegDeleteKeyTree(key, child) != ERROR_SUCCESS) break;   /* never spin */
        }
        RegCloseKey(key);
    }
    return RegDeleteKeyW(root, subKey);
}

/* Copy everything in one open registry key into another: its values and, with
   everything below them, its subkeys (RegCopyTree arrived with Windows Vista).
   FALSE when something could not be read or written. */
static BOOL RegCopyKeyTree(HKEY source, HKEY target)
{
    DWORD subkeyCount = 0, valueCount = 0, longestName = 0, longestData = 0, index;
    DWORD nameBytes, dataBytes;
    BYTE *buffer;
    BOOL ok = TRUE;

    if (RegQueryInfoKeyW(source, 0, 0, 0, &subkeyCount, 0, 0, &valueCount, &longestName, &longestData, 0, 0) !=
        ERROR_SUCCESS)
        return FALSE;
    nameBytes = (longestName + 1) * sizeof(WCHAR);
    dataBytes = longestData;
    buffer = (BYTE *)VirtualAlloc(0, nameBytes + dataBytes + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (buffer == 0) return FALSE;
    for (index = 0; index < valueCount; index++) {
        DWORD nameLength = longestName + 1, dataLength = dataBytes, type;
        WCHAR *name = (WCHAR *)buffer;
        BYTE *data = buffer + nameBytes;
        if (RegEnumValueW(source, index, name, &nameLength, 0, &type, data, &dataLength) != ERROR_SUCCESS ||
            RegSetValueExW(target, name, 0, type, data, dataLength) != ERROR_SUCCESS)
            ok = FALSE;
    }
    VirtualFree(buffer, 0, MEM_RELEASE);

    for (index = 0; index < subkeyCount; index++) {
        WCHAR name[256];                                     /* a key's name has at most 255 characters */
        DWORD nameLength = sizeof(name) / sizeof(name[0]), disposition;
        HKEY from = 0, to = 0;
        if (RegEnumKeyExW(source, index, name, &nameLength, 0, 0, 0, 0) != ERROR_SUCCESS ||
            RegOpenKeyExW(source, name, 0, KEY_READ, &from) != ERROR_SUCCESS ||
            RegCreateKeyExW(target, name, 0, 0, REG_OPTION_NON_VOLATILE, KEY_WRITE, 0, &to, &disposition) !=
                ERROR_SUCCESS ||
            !RegCopyKeyTree(from, to))
            ok = FALSE;
        if (from) RegCloseKey(from);
        if (to) RegCloseKey(to);
    }
    return ok;
}

/* Windows File Protection and the swaps -- what the installer does, and what it
   no longer does.

   Earlier versions also wrote Winlogon\SFCDisable = 0xFFFFFF9D and SFCScan = 0
   here, believing WFP restored the stock DLLs "moments after smss applied our
   renames". That was a misdiagnosis: a restart-time swap onto a protected file
   is refused by the Session Manager itself, which deletes the staged file (see
   AllowProtectedBootRenames). And the switch does nothing useful on Windows
   2000 SP4 -- sfc.dll maps 0xFFFFFF9D to 1, which disables WFP only while a
   kernel debugger is attached -- so it is no longer written, and the uninstall
   gives the value back Windows' default (RestoreWfpSettings, Section 12).

   What does work is a catalog (Section 6b): WFP then knows the new files, now
   and at every later boot. WfpAllow() spares it the look at each of the changes
   the installer makes itself.

   (Earlier versions also called sfc.dll's SfcTerminateWatcherThread to stop
   WFP's watcher for the session. It never did: the watcher runs in winlogon,
   and the function ends the one of the process that calls it, which has
   none.) */

/*===========================================================================
  Section 6b -- Windows File Protection's trust, by a signed catalog.

  Windows File Protection knows a protected system file by its Authenticode
  hash, which has to be in an installed catalog somebody trusted has signed. A
  protected file it knows is in good hands: when something damages it, WFP puts
  the copy from its cache back. One it does not know is a stranger: it is
  replaced by the cache's copy, and when that is a stranger, too, Windows asks
  for its CD.

  So ExWrapper does what a Microsoft service pack does: it installs a catalog
  of all protected files it replaces -- the system DLLs augmented on this
  machine, Windows Installer 4.5, MSXML 3.0 and the Windows Media DRM client --
  before the first one is replaced. The catalog is made and signed on this
  machine, for this one installation, under a root certificate of its own
  (Section 10d, exlocaltrust.c); nobody can sign anything else with it, for its
  private keys are gone before it is installed. Then the installer asks WFP's
  own question about every one of the files (exwfpverdict.c), and
  wfptrust.log says which one it would not accept, and why.

  (A protected file whose replacement waits for the restart is another matter:
  the Session Manager refuses it unless that boot is allowed protected renames,
  see AllowProtectedBootRenames.)
===========================================================================*/

/* CERT_CERT_PROP_ID is the serialized-store property that carries a DER
   certificate, used only by the registry-blob fallback below. */
#define CERT_CERT_PROP_ID 0x20u

/* The single catalog store Windows 2000 uses for all system and driver catalogs:
   %SystemRoot%\system32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}. WFP
   validates a protected file by looking its Authenticode hash up in the catalogs
   this store indexes, so the catalog must be registered here through
   CryptCATAdminAddCatalog (which both copies it in AND updates the catalog
   database) for WFP to find it. */
static const GUID kCatRootSubsystem =
    { 0xF750E6C3, 0x38EE, 0x11D1, { 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const WCHAR kCatRootGuidDir[] = L"{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";

/* Record one diagnostic line about the WFP trust step, so its outcome can be
   inspected after the fact (the GUI log is transient). Lines accumulate in memory
   and the whole buffer is rewritten to %ProgramFiles%\ExWrapper\wfptrust.log each
   call (the path is derived at runtime, never hardcoded). Best-effort. */
static char  g_trustLogBuf[16384];
static DWORD g_trustLogLen;
static void TrustLog(const char *msg)
{
    static WCHAR path[520];
    HANDLE h; DWORD wrote;
    while (*msg && g_trustLogLen < sizeof(g_trustLogBuf) - 2)
        g_trustLogBuf[g_trustLogLen++] = *msg++;
    g_trustLogBuf[g_trustLogLen++] = '\r';
    g_trustLogBuf[g_trustLogLen++] = '\n';
    PathJoin(path, g_installDir, L"wfptrust.log");
    h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return;
    WriteFile(h, g_trustLogBuf, g_trustLogLen, &wrote, 0);
    CloseHandle(h);
}

/* TrustLog with a Win32 error code: "<msg> (error <decimal>)". */
static void TrustLogError(const char *msg, DWORD error)
{
    char line[256], digits[11];
    DWORD used = 0, count = 0;
    const char *suffix = " (error ";
    while (*msg && used < sizeof(line) - 24) line[used++] = *msg++;
    while (*suffix) line[used++] = *suffix++;
    do { digits[count++] = (char)('0' + error % 10); error /= 10; } while (error != 0);
    while (count != 0) line[used++] = digits[--count];
    line[used++] = ')';
    line[used] = 0;
    TrustLog(line);
}

/* Add a root certificate (DER; its SHA-1 thumbprint as upper-case hex, the name
   the store files it under) to the machine's trusted ROOT store via the proper
   crypt32 API, so a catalog's signature chains to a trusted root. Falls back to a
   hand-written registry blob only if crypt32 cannot be used. Returns TRUE on
   success. */
static BOOL InstallRootCertificate(const BYTE *certificate, DWORD certificateBytes, const WCHAR *thumbprint)
{
    HANDLE crypt32;
    PFN_CertOpenStore                    pOpen;
    PFN_CertAddEncodedCertificateToStore pAddCert;
    PFN_CertCloseStore                   pClose;
    HCERTSTORE store;
    BOOL ok = FALSE;

    crypt32 = LoadLibraryW(L"crypt32.dll");
    if (crypt32) {
        pOpen    = (PFN_CertOpenStore)                    GetProcAddress(crypt32, "CertOpenStore");
        pAddCert = (PFN_CertAddEncodedCertificateToStore) GetProcAddress(crypt32, "CertAddEncodedCertificateToStore");
        pClose   = (PFN_CertCloseStore)                   GetProcAddress(crypt32, "CertCloseStore");
        if (pOpen && pAddCert && pClose) {
            /* The machine's trusted ROOT store (persists to the registry). */
            store = pOpen(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                          CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT");
            if (store) {
                ok = pAddCert(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                              certificate, certificateBytes,
                              CERT_STORE_ADD_REPLACE_EXISTING, 0);
                pClose(store, 0);
            }
        }
        FreeLibrary(crypt32);
    }
    TrustLog(ok ? "trust-root: added via crypt32 CertAddEncodedCertificateToStore"
               : "trust-root: crypt32 path failed -- using registry-blob fallback");
    if (ok) return TRUE;

    /* Fallback: write the serialized certificate element to the ROOT store's
       registry location by hand (one CERT_CERT_PROP_ID property). */
    {
        static WCHAR sub[256];
        static BYTE  blob[16 + 4096];
        ULONG p = 0;
        DWORD cb = 0, disp, i;
        HKEY  key;
        if (certificateBytes > sizeof(blob) - 16) return FALSE;
        WAppendAscii(sub, &p,
            "SOFTWARE\\Microsoft\\SystemCertificates\\ROOT\\Certificates\\");
        WAppend(sub, &p, thumbprint);
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, 0, REG_OPTION_NON_VOLATILE,
                            KEY_WRITE, 0, &key, &disp) != ERROR_SUCCESS)
            return FALSE;
        *(DWORD *)(blob + cb) = CERT_CERT_PROP_ID;   cb += 4;
        *(DWORD *)(blob + cb) = 1;                    cb += 4;
        *(DWORD *)(blob + cb) = certificateBytes;     cb += 4;
        for (i = 0; i < certificateBytes; i++) blob[cb + i] = certificate[i];
        cb += certificateBytes;
        RegSetValueExW(key, L"Blob", 0, REG_BINARY, blob, cb);
        RegCloseKey(key);
        return TRUE;
    }
}

/* Write a whole buffer to a file, replacing any existing one. Returns TRUE iff
   every byte was written and is on the disk (see CopyFileDurably: a file
   whose data never left the cache reads back as zeros after a crash). */
static BOOL WriteWholeFile(const WCHAR *path, const unsigned char *data, DWORD len)
{
    HANDLE h; DWORD wrote = 0; BOOL ok;
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(h, data, len, &wrote, 0) && wrote == len && FlushFileBuffers(h);
    CloseHandle(h);
    return ok;
}

/* Install a catalog (its bytes, and the name it gets in the store) into the
   Windows 2000 catalog store so WFP trusts the hashes it lists.

   The catalog is first written to a STAGING path (under the install directory),
   then registered with CryptCATAdminAddCatalog, which copies it INTO the CatRoot
   store under the chosen base name AND updates the catalog database index WFP
   consults. (Passing a path that is already inside CatRoot makes AddCatalog copy
   a file onto itself and fail, leaving the database un-indexed -- so the source
   must be outside the store.) Only if the admin API is unavailable do we fall
   back to writing the catalog straight into the store folder. Returns TRUE iff
   the catalog is registered (or, failing that, at least present in the store). */
static BOOL InstallCatalogBytes(const BYTE *catalog, DWORD catalogBytes, const WCHAR *catalogName)
{
    static WCHAR stagePath[520], catRoot[520], guidDir[520], catPath[520];
    HANDLE wintrust, hCatAdmin = 0, hCatInfo = 0;
    PFN_CryptCATAdminAcquireContext        pAcquire;
    PFN_CryptCATAdminAddCatalog            pAdd;
    PFN_CryptCATAdminReleaseCatalogContext pRelCat;
    PFN_CryptCATAdminReleaseContext        pRelCtx;
    BOOL registered = FALSE;

    /* Stage the catalog OUTSIDE the CatRoot store (under the install directory). */
    PathJoin(stagePath, g_installDir, catalogName);
    if (!WriteWholeFile(stagePath, catalog, catalogBytes)) {
        TrustLog("catalog: failed to stage the catalog in the install directory");
        return FALSE;
    }

    wintrust = LoadLibraryW(L"wintrust.dll");
    if (wintrust) {
        pAcquire = (PFN_CryptCATAdminAcquireContext)        GetProcAddress(wintrust, "CryptCATAdminAcquireContext");
        pAdd     = (PFN_CryptCATAdminAddCatalog)            GetProcAddress(wintrust, "CryptCATAdminAddCatalog");
        pRelCat  = (PFN_CryptCATAdminReleaseCatalogContext) GetProcAddress(wintrust, "CryptCATAdminReleaseCatalogContext");
        pRelCtx  = (PFN_CryptCATAdminReleaseContext)        GetProcAddress(wintrust, "CryptCATAdminReleaseContext");
        if (!pAcquire || !pAdd) {
            TrustLog("catalog: wintrust.dll lacks CryptCATAdmin* exports");
        } else if (!pAcquire(&hCatAdmin, &kCatRootSubsystem, 0)) {
            TrustLog("catalog: CryptCATAdminAcquireContext failed");
        } else {
            hCatInfo = pAdd(hCatAdmin, stagePath, catalogName, 0);
            registered = (hCatInfo != 0);
            TrustLog(registered ? "catalog: CryptCATAdminAddCatalog OK (copied in + indexed)"
                                : "catalog: CryptCATAdminAddCatalog returned NULL");
            if (hCatInfo && pRelCat) pRelCat(hCatAdmin, hCatInfo, 0);
            if (pRelCtx) pRelCtx(hCatAdmin, 0);
        }
        FreeLibrary(wintrust);
    } else {
        TrustLog("catalog: wintrust.dll could not be loaded");
    }

    /* Fallback: if the admin API did not register it, drop the catalog straight
       into the store folder so at least a directory enumeration can find it. */
    if (!registered) {
        PathJoin(catRoot, g_sysDir, L"CatRoot");
        CreateDirectoryW(catRoot, 0);
        PathJoin(guidDir, catRoot, kCatRootGuidDir);
        CreateDirectoryW(guidDir, 0);
        PathJoin(catPath, guidDir, catalogName);
        if (WriteWholeFile(catPath, catalog, catalogBytes))
            TrustLog("catalog: fell back to a direct copy into CatRoot");
        else {
            TrustLog("catalog: direct CatRoot copy also failed");
            return FALSE;
        }
    }
    return TRUE;
}

/* This installation's catalog in the store. */
static const WCHAR kMachineCatalogName[] = L"exwrapsys.cat";

/* Until December 2026 the package brought a second catalog, for Windows
   Installer 4.5, and with it the root certificate of the build, whose private
   key existed. Both go: with the first installation of this version, and with
   the uninstall. */
static const WCHAR kEarlierBuildCatalogName[]    = L"exwrap.cat";
static const WCHAR kEarlierBuildRootThumbprint[] = L"88420F2EDD491C5C638059EBDEDC6697C3177F04";

/* Remove a root certificate from the machine's ROOT store by its thumbprint
   (its key's only value is "Blob", so the key has no subkeys and RegDeleteKeyW
   removes it directly). */
static void RemoveRootCertificate(const WCHAR *thumbprint)
{
    static WCHAR sub[256];
    ULONG p = 0;
    if (thumbprint == 0 || thumbprint[0] == 0) return;
    WAppendAscii(sub, &p,
        "SOFTWARE\\Microsoft\\SystemCertificates\\ROOT\\Certificates\\");
    WAppend(sub, &p, thumbprint);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub);
}

/* Delete %SystemRoot%\system32\CatRoot\{F750E6C3-...}\<name>. */
static void RemoveCatalogFile(const WCHAR *catalogName)
{
    static WCHAR catPath[520];
    PathJoin(catPath, g_sysDir, L"CatRoot");
    PathJoin(catPath, catPath, kCatRootGuidDir);
    PathJoin(catPath, catPath, catalogName);
    SetFileAttributesW(catPath, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(catPath);
}

/* Forward declaration: the install record's string reader (defined below). */
static BOOL RegGetExWrapperSz(const WCHAR *name, WCHAR *out, DWORD cchOut);

static void RemoveEarlierBuildTrust(void)
{
    static WCHAR staged[520];
    RemoveCatalogFile(kEarlierBuildCatalogName);
    RemoveRootCertificate(kEarlierBuildRootThumbprint);
    PathJoin(staged, g_installDir, kEarlierBuildCatalogName);
    DeleteFileW(staged);                                    /* InstallCatalogBytes' own copy */
}

/* Reverse the install's WFP trust: the catalog and the root certificate (its
   thumbprint is in the install record, "SysAugRoot"). Called from the
   uninstaller before the record is deleted. Best-effort. */
static void RemoveWfpTrust(void)
{
    static WCHAR machineRoot[64];
    RemoveCatalogFile(kMachineCatalogName);
    if (RegGetExWrapperSz(L"SysAugRoot", machineRoot, 64)) RemoveRootCertificate(machineRoot);
    RemoveEarlierBuildTrust();
}

/* Read a REG_SZ from HKLM\SOFTWARE\ExWrapper into out (empty string if absent). */
static BOOL RegGetExWrapperSz(const WCHAR *name, WCHAR *out, DWORD cchOut)
{
    HKEY key; DWORD type = 0, cb = cchOut * sizeof(WCHAR); LONG rc;
    out[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kExWrapperKey, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return FALSE;
    rc = RegQueryValueExW(key, name, 0, &type, (BYTE *)out, &cb);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS) { out[0] = 0; return FALSE; }
    out[cchOut - 1] = 0;
    return TRUE;
}
static DWORD RegGetExWrapperDword(const WCHAR *name)
{
    HKEY key; DWORD type = 0, v = 0, cb = sizeof(v);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kExWrapperKey, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return 0;
    RegQueryValueExW(key, name, 0, &type, (BYTE *)&v, &cb);
    RegCloseKey(key);
    return v;
}

/* Record one installed item under a numbered value, e.g. "Module0", "Replaced3". */
static void RegRecordItem(HKEY key, const char *prefix, int index, const WCHAR *name)
{
    WCHAR vname[32]; ULONG p = 0;
    WAppendAscii(vname, &p, prefix);
    WAppendUInt(vname, &p, (unsigned)index);
    RegSetSz(key, vname, name);
}

/*===========================================================================
  Section 7 -- run a child process and wait for it.
===========================================================================*/
/* Run appPath with the given (writable) command line; wait up to timeoutMs.
   Returns the process exit code, or 0xFFFFFFFF if it could not be launched. */
static DWORD RunWait(const WCHAR *appPath, WCHAR *cmdLine, DWORD timeoutMs)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD code = 0xFFFFFFFFu, i;
    BYTE *z = (BYTE *)&si;
    for (i = 0; i < sizeof(si); i++) z[i] = 0;
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    if (!CreateProcessW(appPath, cmdLine, 0, 0, FALSE, CREATE_NO_WINDOW, 0, 0, &si, &pi))
        return 0xFFFFFFFFu;

    /* Wait, but keep pumping our own UI so the window stays alive. */
    for (;;) {
        DWORD w = WaitForSingleObject(pi.hProcess, 100);
        Pump();
        if (w != 0x00000102u /*WAIT_TIMEOUT*/) break;
        if (timeoutMs != INFINITE) {
            if (timeoutMs <= 100) break;
            timeoutMs -= 100;
        }
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

/* Run one of the installed tools (in g_installDir) by file name + argument tail. */
static DWORD RunTool(const WCHAR *toolName, const WCHAR *argTail, DWORD timeoutMs)
{
    static WCHAR app[520], cmd[1024];
    ULONG p = 0;
    PathJoin(app, g_installDir, toolName);
    /* Command line: "fullpath" <args> (quoted program path). */
    cmd[p++] = L'"'; WAppend(cmd, &p, app); cmd[p++] = L'"';
    if (argTail && argTail[0]) { cmd[p++] = L' '; WAppend(cmd, &p, argTail); }
    return RunWait(app, cmd, timeoutMs);
}

/*===========================================================================
  Section 8 -- read a file's version (to verify msi.dll really became 4.5, and
  to detect Update Rollup 1 by the running ntdll.dll's revision).
===========================================================================*/
/* Read a file's full four-part version (major.minor.build.revision). */
static BOOL GetFileVersion4(const WCHAR *path, unsigned *major, unsigned *minor,
                            unsigned *build, unsigned *revision)
{
    /* A version resource's blocks are DWORD-aligned from its start, and
       VerQueryValueW aligns the addresses it walks: the buffer starts on a
       DWORD boundary (the union), as the resource did in its file. */
    static union { DWORD alignment; BYTE bytes[16384]; } buf;
    DWORD handle = 0, size;
    void *fixed = 0; UINT flen = 0;
    VS_FIXEDFILEINFO *vi;

    *major = *minor = *build = *revision = 0;
    size = GetFileVersionInfoSizeW(path, &handle);
    if (size == 0 || size > sizeof(buf)) return FALSE;
    if (!GetFileVersionInfoW(path, 0, size, buf.bytes)) return FALSE;
    if (!VerQueryValueW(buf.bytes, L"\\", &fixed, &flen) || fixed == 0) return FALSE;
    vi = (VS_FIXEDFILEINFO *)fixed;
    *major    = (vi->dwFileVersionMS >> 16) & 0xFFFF;
    *minor    =  vi->dwFileVersionMS        & 0xFFFF;
    *build    = (vi->dwFileVersionLS >> 16) & 0xFFFF;
    *revision =  vi->dwFileVersionLS        & 0xFFFF;
    return TRUE;
}

/* Three-part convenience wrapper (major.minor.build), used by the MSI 4.5 check. */
static BOOL GetFileVersion(const WCHAR *path, unsigned *major, unsigned *minor, unsigned *build)
{
    unsigned revision;
    return GetFileVersion4(path, major, minor, build, &revision);
}

/*===========================================================================
  Section 8a -- prerequisite: Windows 2000 SP4 Update Rollup 1 (KB891861).

  ExWrapper's augmented system DLLs are built ON Update Rollup 1: ntdll, kernel32,
  advapi32, rpcrt4, shell32, dnsapi and msv1_0 each carry the Rollup 1 code
  (ntdll/kernel32 5.0.2195.7006, advapi32 7038, rpcrt4 7020, shell32 5.0.3900.7032,
  dnsapi 7003, msv1_0 6926) plus the XP-era forwarders. Installing them onto a bare
  SP4 system would REGRESS exactly the DLLs Rollup 1 updates and leave Rollup 1's
  other ~190 files absent, so Rollup 1 is a hard prerequisite, enforced before any
  file is touched (see the gate in wWinMain).

  Detection (either signal suffices; both are numeric / key-presence, so they work
  on every localized Windows 2000):
    (1) the running ntdll.dll is at Rollup 1 or later (revision >= 7006) -- this
        also stays true once our Rollup 1-based augmented ntdll is in place, so a
        re-install over an already-shimmed system is correctly allowed; or
    (2) the KB891861 hotfix key is registered.
===========================================================================*/
#define EXWRAP_ROLLUP1_NTDLL_REVISION 7006u   /* ntdll.dll revision shipped by KB891861 */

static BOOL Rollup1IsInstalled(void)
{
    static WCHAR ntdllPath[520];
    unsigned maj = 0, min_ = 0, bld = 0, rev = 0;
    HKEY key = 0;

    /* (1) The running ntdll.dll is at Rollup 1 (5.0.2195.7006) or later. */
    PathJoin(ntdllPath, g_sysDir, L"ntdll.dll");
    if (GetFileVersion4(ntdllPath, &maj, &min_, &bld, &rev))
        if (maj == 5 && min_ == 0 && bld == 2195 && rev >= EXWRAP_ROLLUP1_NTDLL_REVISION)
            return TRUE;

    /* (2) The KB891861 hotfix key is registered. */
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Hotfix\\KB891861",
                      0, KEY_READ, &key) == ERROR_SUCCESS) {
        RegCloseKey(key);
        return TRUE;
    }
    return FALSE;
}

/*===========================================================================
  Section 8b -- prerequisite: Internet Explorer 6 Service Pack 1.

  Two of the system DLLs ExWrapper augments belong to Internet Explorer:
  shlwapi.dll and urlmon.dll. On Windows 2000 they come from whichever
  Internet Explorer is installed -- 5.01 with Windows, 5.5, or 6 SP1, the last
  version made for Windows 2000 -- and Internet Explorer's setup replaces
  them. ExWrapper requires 6 SP1 (6.0.2800.1106) or later:
    * Office 2010 needs it (InfoPath refuses to start with an older one);
    * the augmentation is then applied to the files Internet Explorer 6 SP1
      installed, after its setup has run, rather than being replaced by them
      later (which would take Windows XP's functions away from Office until
      Setup is run again);
    * it is the configuration ExWrapper is built and tested on.
  Both files must be 6.0.2800.1106 or later. The augmented copies of an
  installed ExWrapper are too (augmenting edits the export table, not the
  version resource), so running Setup again over an installation passes.
  The test is numeric and the files are found through the system directory,
  so it is the same on every language edition of Windows 2000.
===========================================================================*/
#define EXWRAP_IE6SP1_MAJOR    6u
#define EXWRAP_IE6SP1_MINOR    0u
#define EXWRAP_IE6SP1_BUILD    2800u
#define EXWRAP_IE6SP1_REVISION 1106u

/* Is system32's `fileName` at Internet Explorer 6 SP1's version or later? */
static BOOL FileIsInternetExplorer6Sp1OrLater(const WCHAR *fileName)
{
    static WCHAR path[520];
    unsigned major = 0, minor = 0, build = 0, revision = 0;
    PathJoin(path, g_sysDir, fileName);
    if (!GetFileVersion4(path, &major, &minor, &build, &revision)) return FALSE;
    if (major != EXWRAP_IE6SP1_MAJOR) return major > EXWRAP_IE6SP1_MAJOR;
    if (minor != EXWRAP_IE6SP1_MINOR) return minor > EXWRAP_IE6SP1_MINOR;
    if (build != EXWRAP_IE6SP1_BUILD) return build > EXWRAP_IE6SP1_BUILD;
    return revision >= EXWRAP_IE6SP1_REVISION;
}

static BOOL InternetExplorer6Sp1IsInstalled(void)
{
    return FileIsInternetExplorer6Sp1OrLater(L"shlwapi.dll") &&
           FileIsInternetExplorer6Sp1OrLater(L"urlmon.dll");
}

/*===========================================================================
  Section 9 -- Start Menu shortcuts via the shell (IShellLink / IPersistFile).
===========================================================================*/
/* {00021401-0000-0000-C000-000000000046} CLSID_ShellLink  */
static const GUID CLSID_ShellLink  =
    { 0x00021401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
/* {000214F9-0000-0000-C000-000000000046} IID_IShellLinkW   */
static const GUID IID_IShellLinkW  =
    { 0x000214F9, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
/* {0000010B-0000-0000-C000-000000000046} IID_IPersistFile  */
static const GUID IID_IPersistFile =
    { 0x0000010B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* Create (or overwrite) a .lnk pointing at target, with args/description/icon.
   Returns TRUE on success. COM must already be initialized. */
static BOOL CreateShortcut(const WCHAR *lnkPath, const WCHAR *target,
                           const WCHAR *args, const WCHAR *desc,
                           const WCHAR *workDir, const WCHAR *iconPath)
{
    IShellLinkW  *link = 0;
    IPersistFile *file = 0;
    HRESULT hr;
    BOOL ok = FALSE;

    hr = CoCreateInstance(&CLSID_ShellLink, 0, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&link);
    if (hr < 0 || link == 0) return FALSE;

    link->lpVtbl->SetPath(link, target);
    if (args && args[0])       link->lpVtbl->SetArguments(link, args);
    if (desc && desc[0])       link->lpVtbl->SetDescription(link, desc);
    if (workDir && workDir[0]) link->lpVtbl->SetWorkingDirectory(link, workDir);
    if (iconPath && iconPath[0]) link->lpVtbl->SetIconLocation(link, iconPath, 0);

    hr = link->lpVtbl->QueryInterface(link, &IID_IPersistFile, (void **)&file);
    if (hr >= 0 && file != 0) {
        hr = file->lpVtbl->Save(file, lnkPath, TRUE);
        ok = (hr >= 0);
        file->lpVtbl->Release(file);
    }
    link->lpVtbl->Release(link);
    return ok;
}

/* Full path of the ExWrapper Start Menu program group (All Users). Returns
   FALSE if the common-programs folder cannot be found. */
static BOOL StartMenuGroup(WCHAR *outDir)
{
    static WCHAR programs[520];
    if (!SHGetSpecialFolderPathW(0, programs, CSIDL_COMMON_PROGRAMS, TRUE) || programs[0] == 0) {
        /* Fall back to the current user's Programs folder. */
        if (!SHGetSpecialFolderPathW(0, programs, CSIDL_PROGRAMS, TRUE) || programs[0] == 0)
            return FALSE;
    }
    PathJoin(outDir, programs, L"ExWrapper");
    CreateDirectoryW(outDir, 0);
    return TRUE;
}

/*===========================================================================
  Section 10 -- enumerate a media sub-folder and act on each file.
  These drive the data-driven steps: whatever files are present in modules\ /
  wbem\ / tools\ get processed, so the payload can change without code edits.
===========================================================================*/
/* Callback kinds for the enumerator. */
typedef enum { ACT_COPY_MODULE, ACT_COPY_WBEM, ACT_COPY_TOOL } ENUM_ACTION;

/* Call an in-process COM server's DllRegisterServer or DllUnregisterServer
   as regsvr32 does, without a separate process: OLE initialised on this
   thread for the call (OleInitialize, undone afterwards when this call
   initialised it; a thread already in the multithreaded apartment is served
   by it as it is), the module loaded for the call alone. TRUE when the module
   loads, exports the entry and the entry succeeds. The module registers its
   own path as loaded, so the registration names the folder it really is in.

   OLE matters: a server built with ATL writes and removes its keys through
   ATL's registrar, a COM object. Without COM its DllRegisterServer answers
   CO_E_NOTINITIALIZED, and its DllUnregisterServer answers S_OK and removes
   nothing -- the Tablet PC ink objects (InkObj.dll, Section 10l) kept all 32
   classes, read in the lab (session 41e). Windows XP's setup and regsvr32
   both call these entries with OLE initialised. */
typedef LONG (WINAPI *PFN_DLL_SERVER_ENTRY)(void);

static BOOL CallServerEntry(const WCHAR *path, const char *entryName)
{
    HRESULT oleState = OleInitialize(NULL);   /* S_OK / S_FALSE: this call's to undo */
    HANDLE module = LoadLibraryW(path);
    PFN_DLL_SERVER_ENTRY entry;
    LONG hr = -1;
    if (module != 0) {
        entry = (PFN_DLL_SERVER_ENTRY)GetProcAddress(module, entryName);
        if (entry != 0) hr = entry();
        FreeLibrary(module);
    }
    if (oleState >= 0) OleUninitialize();
    return module != 0 && hr >= 0;
}

/* Enumerate mediaDir\subFolder\<pattern>, performing 'action' on each file, and
   recording installed items in the registry under 'key'. Returns files handled. */
static int EnumerateAndAct(const WCHAR *subFolder, const WCHAR *pattern,
                           ENUM_ACTION action, HKEY recordKey, const char *recordPrefix)
{
    static WCHAR folder[520], search[520], src[520], dst[520];
    static WIN32_FIND_DATAW fd;
    HANDLE h;
    int count = 0;

    PathJoin(folder, g_mediaDir, subFolder);
    if (!DirExists(folder)) return 0;            /* nothing of this kind shipped */

    PathJoin(search, folder, pattern);
    h = FindFirstFileW(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        PathJoin(src, folder, fd.cFileName);

        /* Compose "   <filename> ... " progress detail and act. */
        {
            ULONG p = 0; BOOL ok = FALSE;
            WAppendAscii(g_line, &p, "   ");
            if (action == ACT_COPY_WBEM) WAppendAscii(g_line, &p, "wbem\\");
            WAppend(g_line, &p, fd.cFileName);

            if (action == ACT_COPY_MODULE) {
                PathJoin(dst, g_sysDir, fd.cFileName);
                ok = ReplaceModuleAtRestart(src, dst);      /* an upgrade: at the restart */
            } else if (action == ACT_COPY_WBEM) {
                /* Into WMI's folder, and registered from there. In an upgrade the
                   library takes its place at the restart, like the modules: the new
                   one need not load with the earlier modules it would meet before.
                   The one before stays registered until then, and ExWmiPrv.exe
                   /register, in the first start, registers the new one
                   (ScheduleXpWmiClasses). */
                PathJoin(dst, g_wbemDir, fd.cFileName);
                ok = ReplaceModuleAtRestart(src, dst) &&
                     (!SameFileContents(src, dst) || CallServerEntry(dst, "DllRegisterServer"));
            } else { /* ACT_COPY_TOOL */
                PathJoin(dst, g_installDir, fd.cFileName);
                ok = CopyOne(src, dst);
            }
            WAppendAscii(g_line, &p, " ... ");
            WAppend(g_line, &p, ExLangGet(ok ? EX_STR_DONE : EX_STR_FAILED));
            LogAppend(g_line);
            if (!ok) g_problems++;

            if (ok && recordKey) RegRecordItem(recordKey, recordPrefix, count, fd.cFileName);
            count++;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return count;
}

/*===========================================================================
  Section 10a -- upgrade over an earlier install: retire diagnostic modules.

  Early ExWrapper packages also carried DIAGNOSTIC builds of some modules for
  VM test runs (ExRpcrt4-diag.dll, ExRpcrt4-trace.dll, ExCompat-trace.dll, ...;
  a diagnostic build is always named <Module>-<variant>.dll). Current packages
  ship production modules only. When this package is installed over such an
  earlier install, every diagnostic module the PREVIOUS install recorded and
  this package no longer ships is deleted here, before Step 1 rewrites the
  install record -- so the system, the record and a later uninstall agree, and
  no stray diagnostic DLL stays behind.

  It is driven entirely by the previous install record and the media (no list
  of names in this code), and it is deliberately limited to diagnostic
  variants: a production module missing from the media is never deleted,
  because a damaged or partial copy of the setup media must not be able to
  remove a module the augmented system DLLs depend on. A file that is still in
  use is deleted at the next restart.
===========================================================================*/
static BOOL IsDiagnosticModuleName(const WCHAR *name)
{
    ULONG i;
    for (i = 0; name[i] != 0; i++)
        if (name[i] == L'-') return TRUE;
    return FALSE;
}

static void RetireDiagnosticModulesFromEarlierInstall(void)
{
    static WCHAR modulesFolder[520], recordedName[520], shippedPath[520], installedPath[520];
    int index, previousCount = (int)RegGetExWrapperDword(L"ModuleCount");

    PathJoin(modulesFolder, g_mediaDir, L"modules");
    if (previousCount <= 0 || !DirExists(modulesFolder)) return;

    for (index = 0; index < previousCount; index++) {
        WCHAR valueName[32];
        ULONG p = 0;
        WAppendAscii(valueName, &p, "Module");
        WAppendUInt(valueName, &p, (unsigned)index);
        if (!RegGetExWrapperSz(valueName, recordedName, 520) || recordedName[0] == 0) continue;
        if (!IsDiagnosticModuleName(recordedName)) continue;    /* production: never */
        PathJoin(shippedPath, modulesFolder, recordedName);
        if (FileExists(shippedPath)) continue;                   /* Step 1 updates it */
        PathJoin(installedPath, g_sysDir, recordedName);
        if (!FileExists(installedPath)) continue;                /* already gone      */
        if (!DeleteFileW(installedPath)) ScheduleDelete(installedPath);

        p = 0;
        WAppendAscii(g_line, &p, "   ");
        WAppend(g_line, &p, recordedName);
        WAppendAscii(g_line, &p, " ... ");
        WAppend(g_line, &p, ExLangGet(EX_STR_OBSOLETE_REMOVED));
        LogAppend(g_line);
    }
}

/*===========================================================================
  Section 10b -- Windows XP side-by-side assemblies -> the WinSxS store.

  Windows XP keeps some shared components only as side-by-side assemblies in
  its store, %SystemRoot%\WinSxS -- GDI+ above all (XP has no gdiplus.dll in
  system32), together with the system default assembly
  (Microsoft.Windows.SystemCompatible) through which every XP process reaches
  it. ExKernel's Side-by-Side layer reads that store exactly as XP does. The
  media's winsxs\ folder holds those assemblies in XP's own store layout
  (assembly directories, Manifests\, Policies\) under XP SP3's exact names --
  tools/xp_winsxs_payload.py lays them out from the user's own XP SP3 media --
  and this step mirrors that tree into the store of the running system (its
  shared Windows directory, whatever it is called and wherever it lives).

  The store only ever gains assemblies, so a file already there is kept, never
  overwritten -- unless it is a damaged copy, one whose contents never reached
  the disk (FileIsDamagedCopy). Every payload file and directory is recorded (SxsFile<n> and
  SxsDir<n>, relative to the store) so the uninstaller can remove them again:
  files first, then directories in reverse order and only when empty, so
  nothing another program put in the store -- the Visual C++ runtimes that
  Office installs there -- is ever touched. The media's PLACEHOLDER.txt (the
  note on where the files come from) is not part of the store.
===========================================================================*/
#define SXS_PATH_CHARS  264      /* a MAX_PATH path and its terminator, with room */
#define SXS_MAX_DEPTH   4        /* XP's store is three levels deep at most        */

static WCHAR g_storeRoot[520];   /* <shared Windows directory>\WinSxS             */
static HKEY  g_sxsRecord;        /* the install record, while the step runs       */
static int   g_sxsFileCount, g_sxsDirectoryCount;

/* out = first + "\" + second (second may be empty); FALSE when too long. */
static BOOL SxsJoin(WCHAR *out, const WCHAR *first, const WCHAR *second)
{
    ULONG p = 0;
    if (WLen(first) + 1 + WLen(second) + 1 > SXS_PATH_CHARS) return FALSE;
    WAppend(out, &p, first);
    if (second[0] != 0) {
        if (p != 0 && out[p - 1] != L'\\') out[p++] = L'\\';
        WAppend(out, &p, second);
    }
    return TRUE;
}

/* The store root of the running system: %SystemRoot%\WinSxS, as XP's sxs.dll
   names it (the shared Windows directory, also under Terminal Services). */
static BOOL SxsStoreRoot(void)
{
    static WCHAR windowsDirectory[520];
    UINT length = GetSystemWindowsDirectoryW(windowsDirectory, 500);
    if (length == 0 || length >= 500) return FALSE;
    PathJoin(g_storeRoot, windowsDirectory, L"WinSxS");
    return TRUE;
}

/* Mirror media\winsxs\<relative> (a directory) into <store>\<relative>. Each
   directory is recorded before its contents, so the uninstaller -- which takes
   the directories in reverse order -- always empties one before removing it. */
static void SxsMirrorDirectory(const WCHAR *mediaRoot, const WCHAR *relative, int depth)
{
    WCHAR sourceDirectory[SXS_PATH_CHARS], targetPath[SXS_PATH_CHARS];
    WCHAR search[SXS_PATH_CHARS], childRelative[SXS_PATH_CHARS];
    WIN32_FIND_DATAW found;
    HANDLE find;

    if (!SxsJoin(sourceDirectory, mediaRoot, relative) || !SxsJoin(targetPath, g_storeRoot, relative) ||
        !SxsJoin(search, sourceDirectory, L"*"))
        return;
    if (relative[0] != 0) {
        CreateDirectoryW(targetPath, 0);                 /* fails harmlessly if present */
        if (g_sxsRecord) RegRecordItem(g_sxsRecord, "SxsDir", g_sxsDirectoryCount, relative);
        g_sxsDirectoryCount++;
    }
    find = FindFirstFileW(search, &found);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        WCHAR sourceFile[SXS_PATH_CHARS];
        BOOL present;
        ULONG p = 0;
        if (found.cFileName[0] == L'.' &&
            (found.cFileName[1] == 0 || (found.cFileName[1] == L'.' && found.cFileName[2] == 0)))
            continue;
        if (!SxsJoin(childRelative, relative, found.cFileName)) { g_problems++; continue; }
        if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (depth < SXS_MAX_DEPTH) SxsMirrorDirectory(mediaRoot, childRelative, depth + 1);
            continue;
        }
        if (relative[0] == 0) {                          /* the media's note stays on the media */
            static const WCHAR kPlaceholder[] = L"PLACEHOLDER.txt";
            ULONG i = 0;
            while (kPlaceholder[i] != 0 && (found.cFileName[i] | 0x20) == (kPlaceholder[i] | 0x20)) i++;
            if (kPlaceholder[i] == 0 && found.cFileName[i] == 0) continue;
        }
        if (!SxsJoin(sourceFile, sourceDirectory, found.cFileName) ||
            !SxsJoin(targetPath, g_storeRoot, childRelative)) { g_problems++; continue; }
        if (!FileExists(targetPath))                        present = CopyFileDurably(sourceFile, targetPath, TRUE);
        else if (FileIsDamagedCopy(targetPath, sourceFile)) present = CopyOne(sourceFile, targetPath);
        else                                                present = TRUE;
        WAppendAscii(g_line, &p, "   ");
        WAppend(g_line, &p, childRelative);
        WAppendAscii(g_line, &p, " ... ");
        WAppend(g_line, &p, ExLangGet(present ? EX_STR_DONE : EX_STR_FAILED));
        LogAppend(g_line);
        if (!present) { g_problems++; continue; }
        if (g_sxsRecord) RegRecordItem(g_sxsRecord, "SxsFile", g_sxsFileCount, childRelative);
        g_sxsFileCount++;
    } while (FindNextFileW(find, &found));
    FindClose(find);
}

static void InstallSideBySideAssemblies(HKEY record)
{
    static WCHAR mediaRoot[520];
    PathJoin(mediaRoot, g_mediaDir, L"winsxs");
    g_sxsFileCount = g_sxsDirectoryCount = 0;
    if (!DirExists(mediaRoot) || !SxsStoreRoot()) return;   /* nothing of this kind shipped */
    g_sxsRecord = record;
    /* The store root itself is recorded first: removed last, and only if empty. */
    CreateDirectoryW(g_storeRoot, 0);
    SxsMirrorDirectory(mediaRoot, L"", 0);
    if (record) {
        RegSetDword(record, L"SxsFileCount", (DWORD)g_sxsFileCount);
        RegSetDword(record, L"SxsDirCount", (DWORD)g_sxsDirectoryCount);
    }
    g_sxsRecord = 0;
}

/* Remove what InstallSideBySideAssemblies recorded: files (at the next restart
   when one is in use), then directories deepest first, each only once empty;
   finally the store root, should nothing else live in it. */
static void RemoveSideBySideAssemblies(void)
{
    static WCHAR relative[520], path[520];
    int i, count;
    if (!SxsStoreRoot()) return;
    count = (int)RegGetExWrapperDword(L"SxsFileCount");
    for (i = 0; i < count; i++) {
        WCHAR valueName[32]; ULONG p = 0;
        WAppendAscii(valueName, &p, "SxsFile"); WAppendUInt(valueName, &p, (unsigned)i);
        if (RegGetExWrapperSz(valueName, relative, 520) && relative[0] && SxsJoin(path, g_storeRoot, relative)) {
            SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
            if (!DeleteFileW(path)) ScheduleDelete(path);
        }
    }
    count = (int)RegGetExWrapperDword(L"SxsDirCount");
    for (i = count - 1; i >= 0; i--) {
        WCHAR valueName[32]; ULONG p = 0;
        WAppendAscii(valueName, &p, "SxsDir"); WAppendUInt(valueName, &p, (unsigned)i);
        if (RegGetExWrapperSz(valueName, relative, 520) && relative[0] && SxsJoin(path, g_storeRoot, relative) &&
            !RemoveDirectoryW(path))
            MoveFileExW(path, 0, MOVEFILE_DELAY_UNTIL_REBOOT);   /* once its files are gone */
    }
    if (count > 0 && !RemoveDirectoryW(g_storeRoot))
        MoveFileExW(g_storeRoot, 0, MOVEFILE_DELAY_UNTIL_REBOOT); /* kept if anything remains */
}

/*===========================================================================
  Section 10c -- Windows XP system32 files Windows 2000 does not ship.

  Some programs written for Windows XP need a file that every Windows XP has in
  system32 and Windows 2000 lacks altogether -- a whole Microsoft component
  rather than a Windows API ExWrapper could implement:
    * msvcp60.dll, the Visual C++ 6.0 C++ runtime, which Office 2010's ink
      components import (INKOBJ.DLL -- loaded by OneNote --, INKDIV.DLL, the
      pen input service);
    * faultrep.dll, Windows XP's error reporting, which Office's ink analysis
      (IACOM2.DLL) imports, with the two programs it starts, dwwin.exe (the
      report dialog) and dumprep.exe (queued reports). Its ntdll imports that
      Windows 2000 lacks (LdrLockLoaderLock, LdrUnlockLoaderLock, _vsnwprintf)
      are ExNtdll's, through the augmented ntdll.dll (Section 10d);
    * credui.dll, Windows XP's credential prompt, which Outlook's MAPI layer and
      SharePoint Workspace load for their "Connect to" password dialogs. Its
      advapi32 imports that Windows 2000 lacks (the Credential Manager helpers
      CredpConvertCredential, CredpConvertTargetInfo, CredpDecodeCredential) are
      ExAdvapi's, through the augmented advapi32.dll (Section 10d);
    * d3d9.dll, d3d8.dll and d3d8thk.dll, Windows XP's Direct3D 9 and 8
      runtime (DirectX 9.0c), which PowerPoint 2010 loads at start-up and
      DirectX 8/9 programs import. d3d8thk.dll's gdi32 imports, the kernel
      entry points DdEntry1..56, are ExGdi's, through the augmented gdi32.dll
      (Section 10d): each enters Windows 2000's own system call of the same
      DirectDraw / Direct3D kernel service, so Direct3D reaches the display
      driver through Windows 2000's win32k as XP's does through its own;
    * msctf.dll, Windows XP's Text Services Framework, which WPF (.NET
      Framework 3.0 and 4) loads on every WPF thread once a text service is
      registered (Office 2010 registers one). Its imports Windows 2000 lacks
      are ExNtdll's RtlUnhandledExceptionFilter and ExUser's
      IsWindowInDestroy, through the augmented ntdll.dll and user32.dll
      (Section 10d); it is registered as Windows XP's setup registers it (its
      own DllRegisterServer: at once, or after the restart that makes those
      exports active) and unregistered before ExWrapper removes it;
    * the Windows Media Format runtime -- wmvcore.dll and its parts, the
      Windows Media codecs as DirectX Media Objects, the DMO runtime
      (msdmo.dll), the Windows Media DRM client and the error messages --
      which every program that reads or writes Windows Media files through
      the Format SDK needs: After Effects CS4's Windows Media importer, Adobe
      Media Encoder's WMV exporter, editors and games of the Windows XP era.
      It is installed, registered and removed as ONE unit, the way Windows
      XP's wmfsdk.inf sets it up ("The Windows Media Format runtime" below);
    * MSXML 6.0 (msxml6.dll, msxml6r.dll), which the setup of Office 2010
      asks for before anything else, and MSXML 3.0 at Windows XP SP3's level
      ("MSXML, the XML parser" below).
  tools/xp_system_payload.py takes such files from the user's own Windows XP
  SP3 media into the media's xpsys\ folder; this step puts each into system32
  under its own name. (Checked against a stock Windows 2000 SP4: none of them
  is there, none is in Windows File Protection's list (sfcfiles.dll) -- but
  the Windows Media DRM client's drmclien.dll and drmstor.dll and MSXML 3.0's
  msxml3.dll, Windows 2000's own, which Section 10d replaces --, and every
  other function their XP SP3 copies import exists in Windows 2000 with
  Internet Explorer 6 SP1 -- but for credui.dll's delay-loaded
  secur32!SetContextAttributesW, which it calls only for a caller's own SSPI
  context, a parameter Windows XP documents as reserved.)

  msvcp60.dll is also the classic SHARED runtime: many programs' installers
  put their own copy into system32. ExWrapper follows the convention every
  Windows 2000 installer is expected to follow for such files (Windows
  Installer's SharedDllRefCount, InstallShield, the Visual C++ redistributable
  packages), so that neither side removes the runtime while the other still
  needs it:
    * a copy already in system32 is kept, unless it is an older version (the
      newer runtime serves that program as well) -- it is never downgraded;
    * HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs counts, under
      the file's full path, how many installed programs use the file;
      ExWrapper adds its one reference once (an upgrade keeps the one it
      holds), and counts a copy it found there without a count as one more
      user -- its owner;
    * the uninstaller gives the reference back and removes the file only when
      no other user remains -- and only while it is still the version
      ExWrapper counted: a program that replaced it without counting it in
      SharedDLLs (a DirectX redistributable does not) made it its own.
  The names ExWrapper holds a reference for are recorded (XpSysFile<n>),
  each with the version it counted (XpSysFileVersion<n>).

  The Direct3D runtime is the one exception to "an older copy is updated": a
  copy of d3d9.dll, d3d8.dll or d3d8thk.dll another program put there (on
  Windows 2000, Microsoft's DirectX 8.1 or 9.0c redistributable, whose
  d3d8thk.dll makes the system calls itself) is left exactly as it is, with
  no reference and no record. Windows XP's copies need ExWrapper's gdi32
  exports; one left in place of the redistributable's after an uninstall
  would leave that DirectX unable to load.

  faultrep.dll writes its reports to the event log under the sources Windows
  XP registers for it (hivesys.inf): "Application Error" and "Application
  Hang" in the Application log, "System Error" in the System log, each with
  faultrep.dll as its message file. Windows 2000 has none of them. While
  ExWrapper holds faultrep.dll, each source the machine does not have is
  registered as XP does and recorded (XpEventSource<n>); a source of that
  name another program registered is left alone. The uninstaller removes the
  recorded ones -- only while they still are as ExWrapper wrote them.
===========================================================================*/
#define XPSYS_MAX_FILES 48               /* the payload carries 40 files today */

static const WCHAR kSharedDllsKey[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs";

/* The SharedDLLs count of the file at path: TRUE and *count, FALSE when none
   is recorded. (Some older installers wrote it as a 4-byte REG_BINARY.) */
static BOOL SharedDllGetCount(const WCHAR *path, DWORD *count)
{
    HKEY key;
    DWORD type = 0, value = 0, size = sizeof(value);
    LONG rc;
    *count = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kSharedDllsKey, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return FALSE;
    rc = RegQueryValueExW(key, path, 0, &type, (BYTE *)&value, &size);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS || size != sizeof(value) || (type != REG_DWORD && type != REG_BINARY))
        return FALSE;
    *count = value;
    return TRUE;
}

/* Store the SharedDLLs count of the file at path; zero removes the entry. */
static void SharedDllSetCount(const WCHAR *path, DWORD count)
{
    HKEY key;
    if (!OpenHklmWrite(kSharedDllsKey, &key)) return;
    if (count) RegSetDword(key, path, count);
    else       RegDeleteValueW(key, path);
    RegCloseKey(key);
}

/* Add ExWrapper's reference to the shared file at path. wasPresent: the file
   was in system32 before ExWrapper installed it -- without a count, its owner
   is counted as one user, so ExWrapper's uninstall never takes it away. */
static void SharedDllAddReference(const WCHAR *path, BOOL wasPresent)
{
    DWORD count;
    if (!SharedDllGetCount(path, &count)) count = wasPresent ? 1 : 0;
    SharedDllSetCount(path, count + 1);
}

/* Give ExWrapper's reference to the shared file at path back. TRUE when it was
   the last one, so the file may go. A file whose count is missing is kept:
   nothing then says that no other program needs it. */
static BOOL SharedDllReleaseReference(const WCHAR *path)
{
    DWORD count;
    if (!SharedDllGetCount(path, &count) || count == 0) return FALSE;
    SharedDllSetCount(path, count - 1);
    return count == 1;
}

/* >0 when the file first has a higher four-part version than second, <0 when
   lower, 0 when equal or when either version cannot be read. */
static int CompareFileVersions(const WCHAR *first, const WCHAR *second)
{
    unsigned a[4], b[4];
    int part;
    if (!GetFileVersion4(first, &a[0], &a[1], &a[2], &a[3]) ||
        !GetFileVersion4(second, &b[0], &b[1], &b[2], &b[3]))
        return 0;
    for (part = 0; part < 4; part++)
        if (a[part] != b[part]) return a[part] > b[part] ? 1 : -1;
    return 0;
}

/* Append " major.minor.build.revision" of the file at path to a log line (nothing
   when it has no version resource). */
static void AppendFileVersion(WCHAR *line, ULONG *position, const WCHAR *path)
{
    unsigned part[4];
    if (!GetFileVersion4(path, &part[0], &part[1], &part[2], &part[3])) return;
    WAppendAscii(line, position, " ");
    WAppendUInt(line, position, part[0]); WAppendAscii(line, position, ".");
    WAppendUInt(line, position, part[1]); WAppendAscii(line, position, ".");
    WAppendUInt(line, position, part[2]); WAppendAscii(line, position, ".");
    WAppendUInt(line, position, part[3]);
}

/* "major.minor.build.revision" of the file at path, as the install record
   keeps it (text holds XPSYS_VERSION_TEXT_CHARS); an empty text when the file
   has no version resource (or is gone). */
#define XPSYS_VERSION_TEXT_CHARS 24              /* "65535.65535.65535.65535" + NUL */
static void FileVersionText(const WCHAR *path, WCHAR *text)
{
    unsigned part[4];
    ULONG position = 0;
    text[0] = 0;
    if (!GetFileVersion4(path, &part[0], &part[1], &part[2], &part[3])) return;
    WAppendUInt(text, &position, part[0]); WAppendAscii(text, &position, ".");
    WAppendUInt(text, &position, part[1]); WAppendAscii(text, &position, ".");
    WAppendUInt(text, &position, part[2]); WAppendAscii(text, &position, ".");
    WAppendUInt(text, &position, part[3]);
}

/* Must the shared file at targetPath give way to the media's copy of it? When
   it is damaged, when it is older -- and when it is ExWrapper's alone (held by
   an earlier installation, no other program counted) and not the same file:
   running Setup again then repairs it, and brings a file without a version (a
   help file) up to date. */
static BOOL SharedFileIsOutdated(const WCHAR *sourcePath, const WCHAR *targetPath, BOOL heldBefore)
{
    int comparison;
    DWORD count;
    if (FileIsDamagedCopy(targetPath, sourcePath)) return TRUE;
    comparison = CompareFileVersions(sourcePath, targetPath);
    if (comparison != 0) return comparison > 0;
    return heldBefore && SharedDllGetCount(targetPath, &count) && count == 1 &&
           !SameFileContents(sourcePath, targetPath);
}

/* Put the media's copy of a shared file in its place: copied when absent,
   replaced when outdated, and otherwise the one found is kept (*keptExisting).
   ExWrapper's SharedDLLs reference is added unless it holds one already
   (heldBefore). TRUE when the file is in place, its contents on the disk. */
static BOOL InstallSharedFile(const WCHAR *sourcePath, const WCHAR *targetPath, BOOL heldBefore, BOOL *keptExisting)
{
    BOOL present = FileExists(targetPath), done;
    *keptExisting = FALSE;
    if (!present)
        done = CopyFileDurably(sourcePath, targetPath, TRUE);
    else if (SharedFileIsOutdated(sourcePath, targetPath, heldBefore))
        done = CopyOne(sourcePath, targetPath);
    else
        done = *keptExisting = TRUE;
    if (done && !heldBefore) SharedDllAddReference(targetPath, present);
    return done;
}

/*---------------------------------------------------------------------------
  Payload files that are COM servers Windows XP's setup registers, in the
  order it registers them:
    * msctf.dll, the Text Services Framework (syssetup.inf's RegisterDlls) --
      its classes (the thread manager, the input processor profiles, the
      category and display-attribute managers, the language bar managers)
      and its text-service categories under HKLM\SOFTWARE\Microsoft\CTF;
    * msxml6.dll, MSXML 6.0 (syssetup.inf's RegisterDlls, too);
    * the Windows Media Format runtime, as wmfsdk.inf registers it (from
      RunOnce, after the restart, in this order): the network manager, each
      codec -- whose DllRegisterServer registers it with the DMO runtime
      (msdmo!DMORegister: HKCR\DirectShow\MediaObjects) under the media types
      it takes --, the license acquisition proxy, the logging agent (a
      program: "logagent.exe /RegServer") and the Format SDK itself; then
      DirectShow's ASF filters (qasf.dll, syssetup.inf's RegisterDlls) and
      the DRM client of version 7 and later (drmv2clt.dll, wmp.inf). The two
      DRM files that replace Windows 2000's own are registered by Section 10d,
      once their replacement is in place.

  A DLL needs exports Windows 2000 gets from the augmented system DLLs, which
  become active at the restart the installation ends with; until then it
  cannot load. So the registration is made at once when the DLL loads (an
  upgrade whose augmented DLLs already carry them), and otherwise once after
  the restart, by regsvr32 from RunOnce. A program server is always registered
  from RunOnce (starting one that cannot load yet would stop on the loader's
  message box). Each registration is idempotent: a copy another program
  installed and registered is registered again with the same entries. Before
  ExWrapper removes a file, its own unregistration takes its entries away
  again (entries other programs registered under the same keys stay: each
  removes only its own classes, categories and codecs) -- for the Windows
  Media Format runtime all of them before any of its files goes, since a
  codec's DllUnregisterServer needs the DMO runtime and the Format SDK's
  needs Windows XP's DRM client (see UnregisterDepartingXpComServers). Where
  a registration takes over something Windows 2000 had registered itself --
  the logging agent and its proxy, DirectShow's ASF signature, the DMO
  registry --, the uninstall gives it back as it was ("What the runtime's
  registration takes over", below).
---------------------------------------------------------------------------*/
typedef struct _XP_COM_SERVER {
    const WCHAR *Name;           /* the file in system32                                */
    BOOL         IsProgram;      /* an out-of-process server: "/RegServer", "/UnregServer" */
} XP_COM_SERVER;

static const XP_COM_SERVER kXpComServers[] = {
    { L"msctf.dll",    FALSE },
    { L"msxml6.dll",   FALSE },
    /* the Windows Media Format runtime, in wmfsdk.inf's order */
    { L"wmnetmgr.dll", FALSE },
    { L"wmvdmod.dll",  FALSE },
    { L"wmvdmoe2.dll", FALSE },
    { L"wmadmoe.dll",  FALSE },
    { L"wmspdmod.dll", FALSE },
    { L"wmspdmoe.dll", FALSE },
    { L"wmsdmoe.dll",  FALSE },
    { L"wmsdmoe2.dll", FALSE },
    { L"wmadmod.dll",  FALSE },
    { L"mpg4dmod.dll", FALSE },
    { L"mp43dmod.dll", FALSE },
    { L"mp4sdmod.dll", FALSE },
    { L"wmsdmod.dll",  FALSE },
    { L"laprxy.dll",   FALSE },
    { L"logagent.exe", TRUE  },
    { L"wmvcore.dll",  FALSE },
    /* DirectShow's ASF filters (syssetup.inf), the DRM client 7+ (wmp.inf) */
    { L"qasf.dll",     FALSE },
    { L"drmv2clt.dll", FALSE },
};
#define XP_COM_SERVER_COUNT (sizeof(kXpComServers) / sizeof(kXpComServers[0]))
#define XP_COM_SERVER_RUNONCE_PREFIX "ExWrapperRegister_"
#define XP_COM_SERVER_PROGRAM_TIMEOUT_MS 30000

/* The index of system32\name in kXpComServers, or -1 when it is none. */
static int XpComServerIndex(const WCHAR *name)
{
    unsigned i;
    for (i = 0; i < XP_COM_SERVER_COUNT; i++)
        if (WSameFileName(name, kXpComServers[i].Name)) return (int)i;
    return -1;
}

static BOOL IsXpComServerFile(const WCHAR *name)
{
    return XpComServerIndex(name) >= 0;
}

/* The RunOnce value that registers system32\name after the restart. */
static void XpComServerRunOnceName(WCHAR *valueName, const WCHAR *name)
{
    ULONG p = 0;
    WAppendAscii(valueName, &p, XP_COM_SERVER_RUNONCE_PREFIX);
    WAppend(valueName, &p, name);
    valueName[p] = 0;
}

/* Call DllRegisterServer (TRUE) or DllUnregisterServer (FALSE) of the DLL at
   path in this process, as regsvr32 does (CallServerEntry, Section 10).
   FALSE when it cannot be loaded or the call fails. */
static BOOL CallComServerRegistration(const WCHAR *path, BOOL registerServer)
{
    return CallServerEntry(path, registerServer ? "DllRegisterServer" : "DllUnregisterServer");
}

/* The command that registers system32\name: "<system32>\regsvr32.exe /s
   "<path>"" for a DLL, ""<path>" /RegServer" for a program server. */
static void XpComServerRegistrationCommand(WCHAR *command, const WCHAR *path, BOOL isProgram)
{
    ULONG p = 0;
    if (isProgram) {
        command[p++] = L'"'; WAppend(command, &p, path); command[p++] = L'"';
        WAppendAscii(command, &p, " /RegServer");
    } else {
        WAppend(command, &p, g_sysDir);
        WAppendAscii(command, &p, "\\regsvr32.exe /s \"");
        WAppend(command, &p, path);
        command[p++] = L'"';
    }
    command[p] = 0;
}

/* Have the program server at path register ("<path>" /RegServer) or unregister
   ("<path>" /UnregServer) itself, and wait for it; TRUE when it reports
   success. */
static BOOL RunProgramServer(const WCHAR *path, BOOL registerServer)
{
    static WCHAR command[600];
    ULONG p = 0;
    if (!FileExists(path)) return FALSE;
    command[p++] = L'"'; WAppend(command, &p, path); command[p++] = L'"';
    WAppendAscii(command, &p, registerServer ? " /RegServer" : " /UnregServer");
    return RunWait(path, command, XP_COM_SERVER_PROGRAM_TIMEOUT_MS) == 0;
}

/* Register system32\name after the restart, from RunOnce under valueName. */
static void ScheduleRunOnceCommand(const WCHAR *valueName, const WCHAR *command)
{
    HKEY runOnce;
    if (OpenHklmWrite(kRunOnceKey, &runOnce)) {
        RegSetSz(runOnce, valueName, command);
        RegCloseKey(runOnce);
    }
}

static void WithdrawRunOnceCommand(const WCHAR *valueName)
{
    HKEY runOnce;
    if (OpenHklmWrite(kRunOnceKey, &runOnce)) {
        RegDeleteValueW(runOnce, valueName);
        RegCloseKey(runOnce);
    }
}

/* While ExWrapper holds system32\name: register it now, or after the restart. */
static void RegisterXpComServer(const WCHAR *name)
{
    static WCHAR path[520], command[1200], valueName[MAX_PATH];
    int index = XpComServerIndex(name);
    BOOL isProgram = index >= 0 && kXpComServers[index].IsProgram;
    PathJoin(path, g_sysDir, name);
    XpComServerRunOnceName(valueName, name);
    if (!isProgram && CallComServerRegistration(path, TRUE)) {
        WithdrawRunOnceCommand(valueName);                   /* an earlier one is not needed now */
        return;
    }
    XpComServerRegistrationCommand(command, path, isProgram);
    ScheduleRunOnceCommand(valueName, command);
}

static void AfterXpComServerUnregistered(const WCHAR *name);     /* Section 10c, below */

/* Before ExWrapper removes system32\name: its registration goes, and a
   registration still waiting for the restart is withdrawn. */
static void UnregisterXpComServer(const WCHAR *name)
{
    static WCHAR path[520], valueName[MAX_PATH];
    int index = XpComServerIndex(name);
    PathJoin(path, g_sysDir, name);
    XpComServerRunOnceName(valueName, name);
    WithdrawRunOnceCommand(valueName);
    if (index >= 0 && kXpComServers[index].IsProgram) RunProgramServer(path, FALSE);
    else                                              CallComServerRegistration(path, FALSE);
    /* What its registration took over of Windows 2000's own goes back
       ("The Windows Media Format runtime" below). */
    AfterXpComServerUnregistered(name);
}

/* TRUE when system32\name is still the version ExWrapper counted
   (countedVersion; an empty text -- a record an earlier ExWrapper wrote --
   passes). */
static BOOL XpSystemFileIsCountedVersion(const WCHAR *path, const WCHAR *countedVersion)
{
    static WCHAR versionNow[XPSYS_VERSION_TEXT_CHARS];
    if (countedVersion == NULL || countedVersion[0] == 0) return TRUE;
    FileVersionText(path, versionNow);
    return WSameText(versionNow, countedVersion);
}

/* TRUE when releasing ExWrapper's reference to system32\name will remove the
   file: ExWrapper's is the last reference and the file is still the version
   it counted (what ReleaseXpSystemFile decides, without releasing anything). */
static BOOL XpSystemFileWillGo(const WCHAR *name, const WCHAR *countedVersion)
{
    static WCHAR path[520];
    DWORD count;
    PathJoin(path, g_sysDir, name);
    return SharedDllGetCount(path, &count) && count == 1 && XpSystemFileIsCountedVersion(path, countedVersion);
}

/* Defined with "MSXML, the XML parser" below. */
static void AfterXpComServerKept(const WCHAR *name);

/* Give back ExWrapper's reference to system32\name and remove the file when no
   other program uses it (at the next restart when it is in use) and it is
   still the version ExWrapper counted (countedVersion; an empty text -- a
   record an earlier ExWrapper wrote -- skips that test). A file another
   program replaced without counting itself in SharedDLLs is that program's
   now: it stays. A COM server is unregistered before it goes, unless the
   caller did that already (unregister FALSE: the uninstall unregisters the
   departing servers all together first, UnregisterDepartingXpComServers). */
static void ReleaseXpSystemFile(const WCHAR *name, const WCHAR *countedVersion, BOOL unregister)
{
    static WCHAR path[520];
    PathJoin(path, g_sysDir, name);
    if (!SharedDllReleaseReference(path) ||                 /* another program uses it, */
        !XpSystemFileIsCountedVersion(path, countedVersion)) {   /* or has replaced it: kept */
        AfterXpComServerKept(name);
        return;
    }
    if (unregister && IsXpComServerFile(name)) UnregisterXpComServer(name);
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    if (!DeleteFileW(path)) ScheduleDelete(path);
}

/* Windows XP's Direct3D runtime: a copy another program installed is left as it
   is, whatever its version (see the section's notes). */
static BOOL IsDirect3DRuntimeFile(const WCHAR *name)
{
    return WSameFileName(name, L"d3d9.dll") || WSameFileName(name, L"d3d8.dll") ||
           WSameFileName(name, L"d3d8thk.dll");
}

/*---------------------------------------------------------------------------
  MSXML, the XML parser.

  The first thing the setup of Office 2010 does is to make an XML document of
  MSXML 6.0. Without it the setup ends: "This product installation requires
  that MSXML version 6.10.1129.0 be installed on your computer". SharePoint
  Workspace, one of Office's programs, sets a property of its MSXML 3.0
  documents (MaxElementDepth) that Windows 2000's MSXML 3.0 does not know, and
  cannot make an account. Every Windows XP SP3 has both, and so has Windows
  2000 now:
    * MSXML 6.0 -- msxml6.dll 6.20 (Service Pack 2) with its texts in
      msxml6r.dll -- is new to Windows 2000: two shared files like those above,
      registered as Windows XP's setup registers them. A copy somebody has put
      there already, by hand or with Microsoft's own package for Windows 2000
      (msxml6.msi), is kept, or updated when it is older, and stays after the
      uninstall;
    * MSXML 3.0 -- msxml3.dll 8.90 (Service Pack 9) -- takes the place of
      Windows 2000's own 8.50 (Service Pack 5), a protected file: as a service
      pack replaces one, like the Windows Media DRM client below (Section 10d).
      A newer one stays, from an update for Windows 2000 for instance.
      Its texts stay in any case: msxml3r.dll is the same version in both
      systems, message by message, and Windows 2000's speaks the machine's
      language.
  Both import nothing but what Windows 2000 SP4 itself exports. They work, and
  are registered, at once, without the restart.

  Windows XP's setup also writes HKLM\SOFTWARE\Microsoft\MSXML60\Setup, by
  which Microsoft's package for MSXML 6.0 knows that Windows itself has it and
  that it may not touch it. Here it may: nothing is written there.

  The registration of MSXML 3.0 also makes Internet Explorer the program for
  .xml and .xsl files. Windows XP's deletes these file types first, with every
  command, icon handler and association other programs have added to them, and
  so does its unregistration. Windows XP runs it on a system nobody has worked
  with yet; here it would take away what the user and the programs have set. So
  the file types are kept aside while MSXML 3.0 is registered, unregistered and
  registered again, and put back as they were.

  The versions of MSXML count their registrations, each its own and all
  together, to know whether another version still needs what they share. Every
  registration adds one; an unregistration takes the version away, however often
  it was registered. The numbers are to say what is there: one MSXML 3.0 takes
  the place of the other, none is added; MSXML 6.0 is one more, but not again
  with every update of ExWrapper.
---------------------------------------------------------------------------*/
static const WCHAR kMsxml3[] = L"msxml3.dll";
static const WCHAR kMsxml6[] = L"msxml6.dll";
static const WCHAR *const kXmlFileTypes[] = { L".xml", L"xmlfile", L".xsl", L"xslfile" };
#define XML_FILE_TYPE_COUNT (sizeof(kXmlFileTypes) / sizeof(kXmlFileTypes[0]))

/* Where file types are: the machine's, and the user's own, which come first. */
static const struct { HKEY Root; const WCHAR *Classes; const WCHAR *KeptAs; } kFileTypePlaces[] = {
    { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes", L"Machine" },
    { HKEY_CURRENT_USER,  L"Software\\Classes", L"User" }
};
#define FILE_TYPE_PLACE_COUNT (sizeof(kFileTypePlaces) / sizeof(kFileTypePlaces[0]))

static const WCHAR kKeptXmlTypes[]   = L"SOFTWARE\\ExWrapper\\KeptXmlTypes";    /* only while it is needed */
static const WCHAR kKeptCompletely[] = L"Complete";
static const WCHAR kMsxmlVersionsKey[] =
    L"SOFTWARE\\Classes\\CLSID\\{2933BF90-7B36-11D2-B20E-00C04F983E60}\\SideBySide";
static const WCHAR kMsxml3Registrations[]   = L"Version30RefCount";
static const WCHAR kMsxml6Registrations[]   = L"Version60RefCount";
static const WCHAR kMsxmlAllRegistrations[] = L"RefCount";

/* What only Windows XP's MSXML 3.0 describes in its type library, and its
   unregistration leaves behind: IXMLDOMDocument3, IXMLDOMParseError2,
   IXMLDOMParseErrorCollection, IMXXMLFilter and IXMLDocument2. */
static const WCHAR *const kXpMsxml3Interfaces[] = {
    L"{2933BF96-7B36-11D2-B20E-00C04F983E60}", L"{3EFAA428-272F-11D2-836F-0000F87A7782}",
    L"{3EFAA429-272F-11D2-836F-0000F87A7782}", L"{C90352F7-643C-4FBC-BB23-E996EB2D51FD}",
    L"{2B8DE2FE-8D2D-11D1-B2FC-00C04FD915A9}"
};
static const WCHAR kMsxmlTypeLibrary[] = L"{F5078F18-C551-11D3-89B9-0000F81FE221}";

/* <place's classes>\<type>, or its kept copy. */
static void XmlTypeKey(WCHAR *key, unsigned int place, unsigned int type, BOOL kept)
{
    ULONG p = 0;
    WAppend(key, &p, kept ? kKeptXmlTypes : kFileTypePlaces[place].Classes);
    if (kept) { WAppendAscii(key, &p, "\\"); WAppend(key, &p, kFileTypePlaces[place].KeptAs); }
    WAppendAscii(key, &p, "\\");
    WAppend(key, &p, kXmlFileTypes[type]);
}

/* Copy root\source to root\target, which is made anew. FALSE when there is no source, or not all of it could
   be copied. */
static BOOL CopyKeyTreeTo(HKEY sourceRoot, const WCHAR *source, HKEY targetRoot, const WCHAR *target)
{
    HKEY from, to;
    DWORD disposition;
    BOOL ok = FALSE;
    if (RegOpenKeyExW(sourceRoot, source, 0, KEY_READ, &from) != ERROR_SUCCESS) return FALSE;
    RegDeleteKeyTree(targetRoot, target);
    if (RegCreateKeyExW(targetRoot, target, 0, 0, REG_OPTION_NON_VOLATILE, KEY_WRITE, 0, &to, &disposition) ==
        ERROR_SUCCESS) {
        ok = RegCopyKeyTree(from, to);
        RegCloseKey(to);
    }
    RegCloseKey(from);
    return ok;
}

/* A number in an open key; FALSE when there is none. */
static BOOL ReadKeyDword(HKEY key, const WCHAR *name, DWORD *number)
{
    DWORD type = 0, size = sizeof(*number);
    return RegQueryValueExW(key, name, 0, &type, (BYTE *)number, &size) == ERROR_SUCCESS && type == REG_DWORD;
}

/* How often one version of MSXML is registered (`version`: kMsxml3Registrations, kMsxml6Registrations); FALSE when
   nothing says so. */
static BOOL ReadMsxmlRegistrations(const WCHAR *version, DWORD *registrations)
{
    HKEY versions;
    BOOL found;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMsxmlVersionsKey, 0, KEY_READ, &versions) != ERROR_SUCCESS) return FALSE;
    found = ReadKeyDword(versions, version, registrations);
    RegCloseKey(versions);
    return found;
}

/* Correct it; the number for all versions changes with it. */
static void WriteMsxmlRegistrations(const WCHAR *version, DWORD registrations)
{
    HKEY versions;
    DWORD now, all;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMsxmlVersionsKey, 0, KEY_READ | KEY_WRITE, &versions) != ERROR_SUCCESS) return;
    if (ReadKeyDword(versions, version, &now) && ReadKeyDword(versions, kMsxmlAllRegistrations, &all)) {
        RegSetDword(versions, version, registrations);
        RegSetDword(versions, kMsxmlAllRegistrations, all - now + registrations);
    }
    RegCloseKey(versions);
}

/* ExWrapper's registration of a server that stays for another program: MSXML 6.0 has counted it. */
static void AfterXpComServerKept(const WCHAR *name)
{
    DWORD registrations;
    if (WSameFileName(name, kMsxml6) && ReadMsxmlRegistrations(kMsxml6Registrations, &registrations) && registrations > 1)
        WriteMsxmlRegistrations(kMsxml6Registrations, registrations - 1);
}

/* Are the file types kept, all of them? */
static BOOL XmlFileTypesAreKept(void)
{
    HKEY store;
    DWORD isComplete = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kKeptXmlTypes, 0, KEY_READ, &store) != ERROR_SUCCESS) return FALSE;
    if (!ReadKeyDword(store, kKeptCompletely, &isComplete)) isComplete = 0;
    RegCloseKey(store);
    return isComplete != 0;
}

/* Before MSXML 3.0 is registered or unregistered. What an interrupted run has
   kept, completely, is how things were before it: that stays. */
static void KeepXmlFileTypes(void)
{
    static WCHAR key[300], kept[300];
    HKEY store;
    DWORD registrations;
    unsigned int place, type;
    if (XmlFileTypesAreKept()) return;
    RegDeleteKeyTree(HKEY_LOCAL_MACHINE, kKeptXmlTypes);
    if (!OpenHklmWrite(kKeptXmlTypes, &store)) return;
    for (place = 0; place < FILE_TYPE_PLACE_COUNT; place++) {
        for (type = 0; type < XML_FILE_TYPE_COUNT; type++) {
            XmlTypeKey(key, place, type, FALSE);
            XmlTypeKey(kept, place, type, TRUE);
            /* A copy that is not whole must never take the place of the original. */
            if (!CopyKeyTreeTo(kFileTypePlaces[place].Root, key, HKEY_LOCAL_MACHINE, kept))
                RegDeleteKeyTree(HKEY_LOCAL_MACHINE, kept);
        }
    }
    if (ReadMsxmlRegistrations(kMsxml3Registrations, &registrations))
        RegSetDword(store, kMsxml3Registrations, registrations);
    RegSetDword(store, kKeptCompletely, 1);
    RegCloseKey(store);
}

/* Once the right MSXML 3.0 is registered again. */
static void RestoreXmlFileTypes(void)
{
    static WCHAR key[300], kept[300];
    HKEY store;
    DWORD registrations;
    unsigned int place, type;
    if (!XmlFileTypesAreKept() ||
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, kKeptXmlTypes, 0, KEY_READ, &store) != ERROR_SUCCESS)
        return;
    for (place = 0; place < FILE_TYPE_PLACE_COUNT; place++) {
        for (type = 0; type < XML_FILE_TYPE_COUNT; type++) {
            XmlTypeKey(key, place, type, FALSE);
            XmlTypeKey(kept, place, type, TRUE);
            CopyKeyTreeTo(HKEY_LOCAL_MACHINE, kept, kFileTypePlaces[place].Root, key);
        }
    }
    if (ReadKeyDword(store, kMsxml3Registrations, &registrations))
        WriteMsxmlRegistrations(kMsxml3Registrations, registrations);
    RegCloseKey(store);
    RegDeleteKeyTree(HKEY_LOCAL_MACHINE, kKeptXmlTypes);
}

/* Uninstall, once Windows 2000's MSXML 3.0 has registered its own type library again: the interfaces it does
   not have. One that belongs to another version of MSXML by now stays. */
static void RemoveXpMsxml3Interfaces(void)
{
    static WCHAR interfaceKey[200], library[80], version[20];
    unsigned int i;
    for (i = 0; i < sizeof(kXpMsxml3Interfaces) / sizeof(kXpMsxml3Interfaces[0]); i++) {
        ULONG p = 0, interfaceLength;
        WAppendAscii(interfaceKey, &p, "SOFTWARE\\Classes\\Interface\\");
        WAppend(interfaceKey, &p, kXpMsxml3Interfaces[i]);
        interfaceLength = p;
        WAppendAscii(interfaceKey, &p, "\\TypeLib");
        if (!ReadHklmText(interfaceKey, L"", library, 80) || !WSameFileName(library, kMsxmlTypeLibrary) ||
            !ReadHklmText(interfaceKey, L"Version", version, 20) || !WSameFileName(version, L"3.0"))
            continue;
        interfaceKey[interfaceLength] = 0;
        RegDeleteKeyTree(HKEY_LOCAL_MACHINE, interfaceKey);
    }
}

/*---------------------------------------------------------------------------
  The Windows Media Format runtime.

  Windows XP sets it up with wmfsdk.inf: the Format SDK (wmvcore.dll) and its
  parts, the codecs as DirectX Media Objects and, where DirectX 8 has not put
  it there, the DMO runtime (msdmo.dll) go into system32; each codec, the
  network manager, the license acquisition proxy, the logging agent and the
  Format SDK register themselves (kXpComServers); and the Format SDK's lists
  of the codecs it may use are written under HKCR\Windows Media\WMSDK
  (Reg.Codecs: the audio encoders by wave format tag, the video encoders by
  FourCC, and the empty decoder lists). drm.inf and wmp.inf add the Windows
  Media DRM client, and syssetup.inf registers DirectShow's ASF filters
  (qasf.dll). ExWrapper does the same with the files the payload carries
  from the user's own XP SP3 media.

  The runtime is ONE unit: either ExWrapper holds it, or another program
  does. A runtime another program installed -- Windows Media Player 9 Series
  for Windows 2000 or a Windows Media Format runtime redistributable, both
  Microsoft's own Windows 2000 builds of the same code, or Windows Media
  Player 7.1's runtime -- is left exactly as it is, every file of it: a
  wmvcore.dll in system32 that ExWrapper does not hold is the sign. Windows
  XP's copies need the augmented system DLLs; updating that program's copies
  with them would leave it broken once ExWrapper is uninstalled (the reason
  the Direct3D runtime above is left to its owner). For the same reason the
  DMO runtime -- also DirectX 8.1's and 9.0c's -- is left to the program that
  put it there, even when ExWrapper installs the rest.

  Two of the runtime's files are Windows 2000's own, protected copies:
  drmclien.dll 1.1 and drmstor.dll 4.1, of the Windows Media Player 6.4 era.
  wmvcore.dll imports functions they lack (drmclien's ordinals 18-20), so
  Windows XP's copies replace them -- which export ordinals 1-10 under the
  same names, as Windows 2000's dxmasf.dll imports them -- the way a service
  pack replaces a protected system file: Section 10d adds their hashes to
  this installation's catalog, puts them in with the augmented system DLLs,
  backs up Windows 2000's copies and registers XP's (wmp.inf's
  "regsvr32 drmstor.dll / drmclien.dll"); the uninstall unregisters XP's,
  puts Windows 2000's back and registers those again as Windows 2000's
  syssetup.inf does.
---------------------------------------------------------------------------*/
static const WCHAR *const kWindowsMediaFormatFiles[] = {
    L"wmvcore.dll", L"wmasf.dll", L"wmidx.dll", L"wmnetmgr.dll", L"laprxy.dll", L"logagent.exe",
    L"qasf.dll", L"wmvdmod.dll", L"wmadmod.dll", L"wmsdmod.dll", L"wmspdmod.dll", L"mpg4dmod.dll",
    L"mp4sdmod.dll", L"mp43dmod.dll", L"wmvdmoe2.dll", L"wmadmoe.dll", L"wmsdmoe.dll", L"wmsdmoe2.dll",
    L"wmspdmoe.dll", L"msdmo.dll", L"drmv2clt.dll", L"drmclien.dll", L"drmstor.dll", L"wmerror.dll",
    L"asferror.dll",
};
#define WINDOWS_MEDIA_FORMAT_FILE_COUNT (sizeof(kWindowsMediaFormatFiles) / sizeof(kWindowsMediaFormatFiles[0]))
static const WCHAR kWindowsMediaFormatSdk[] = L"wmvcore.dll";   /* the unit's sign */
static const WCHAR kDmoRuntime[]            = L"msdmo.dll";

/* Windows 2000's own files that give way to Windows XP's (Section 10d): the
   Windows Media DRM client, with the runtime, and MSXML 3.0. */
static const WCHAR *const kXpProtectedReplacementFiles[] = { L"drmstor.dll", L"drmclien.dll", kMsxml3 };
#define XP_PROTECTED_REPLACEMENT_COUNT \
    (sizeof(kXpProtectedReplacementFiles) / sizeof(kXpProtectedReplacementFiles[0]))
#define XP_PROTECTED_RUNONCE_PREFIX "ExWrapperRegisterWindows_"

static BOOL IsWindowsMediaFormatFile(const WCHAR *name)
{
    unsigned i;
    for (i = 0; i < WINDOWS_MEDIA_FORMAT_FILE_COUNT; i++)
        if (WSameFileName(name, kWindowsMediaFormatFiles[i])) return TRUE;
    return FALSE;
}

static BOOL IsXpProtectedReplacementFile(const WCHAR *name)
{
    unsigned i;
    for (i = 0; i < XP_PROTECTED_REPLACEMENT_COUNT; i++)
        if (WSameFileName(name, kXpProtectedReplacementFiles[i])) return TRUE;
    return FALSE;
}

/* A runtime file left to the program that put it in system32 when ExWrapper
   finds it there: the Direct3D runtime and the DMO runtime. */
static BOOL IsRuntimeLeftToItsOwner(const WCHAR *name)
{
    return IsDirect3DRuntimeFile(name) || WSameFileName(name, kDmoRuntime);
}

/* Set by InstallXpSystemFiles: the Windows Media Format runtime in system32
   is another program's, so the payload's copy of the unit stays unused. */
static BOOL g_windowsMediaFormatIsAnotherPrograms;

/* The protected files Section 10d replaces with the payload's copies (set by
   InstallXpSystemFiles, which only finds them): their names, where the media
   holds them, and whether their hash is in this installation's catalog. */
typedef struct _XP_PROTECTED_REPLACEMENT {
    WCHAR Name[64];
    WCHAR Source[520];
    BOOL  Hashed;
    BOOL  Prepared;          /* backed up and staged beside its target (Section 10d) */
} XP_PROTECTED_REPLACEMENT;
static XP_PROTECTED_REPLACEMENT g_xpProtectedReplacements[XP_PROTECTED_REPLACEMENT_COUNT];
static unsigned int             g_xpProtectedReplacementCount;

/* The RunOnce value that registers system32\name, a file Section 10d put in
   place of (or put back as) Windows' own, after the restart. */
static void ProtectedRegistrationRunOnceName(WCHAR *valueName, const WCHAR *name)
{
    ULONG p = 0;
    WAppendAscii(valueName, &p, XP_PROTECTED_RUNONCE_PREFIX);
    WAppend(valueName, &p, name);
    valueName[p] = 0;
}

/* Register system32\name, which has just got Windows XP's copy or Windows' own
   back: at once when it loads (MSXML 3.0 does), otherwise with regsvr32 after
   the restart that gives it the system DLLs it needs. A copy this process has
   loaded before would answer for the new one: that waits for the restart, too. */
static void RegisterProtectedFile(const WCHAR *name)
{
    static WCHAR path[520], command[1200], valueName[MAX_PATH];
    BOOL isMsxml = WSameFileName(name, kMsxml3);
    PathJoin(path, g_sysDir, name);
    ProtectedRegistrationRunOnceName(valueName, name);
    if (isMsxml) KeepXmlFileTypes();
    if (GetModuleHandleW(name) == 0 && CallComServerRegistration(path, TRUE)) {
        WithdrawRunOnceCommand(valueName);                   /* an earlier one is not needed now */
    } else {
        XpComServerRegistrationCommand(command, path, FALSE);
        ScheduleRunOnceCommand(valueName, command);
    }
    if (isMsxml) RestoreXmlFileTypes();
}

/*---------------------------------------------------------------------------
  The Format SDK's lists of codecs (wmfsdk.inf's Reg.Codecs), under
  HKLM\SOFTWARE\Classes\Windows Media\WMSDK: the audio encoders by wave
  format tag in decimal (10: Windows Media Audio Voice, 304: ACELP.net, 353:
  Windows Media Audio, 354: its Professional and 355: its Lossless version)
  and the video encoders by FourCC (Windows Media Video 7, 8, 9, Screen and
  Image, and ISO MPEG-4), each an empty string; and the decoder lists, empty
  keys. They are written while ExWrapper holds the runtime ("XpWmfCodecLists"
  in the install record) and removed at uninstall, each value only while it
  is still the empty string written and each key only once empty.
---------------------------------------------------------------------------*/
static const WCHAR kWmsdkClassesKey[] = L"SOFTWARE\\Classes\\Windows Media\\WMSDK";
static const WCHAR kWindowsMediaClassesKey[] = L"SOFTWARE\\Classes\\Windows Media";
static const WCHAR *const kWmsdkAudioEncoders[] = { L"10", L"354", L"355", L"304", L"353" };
static const WCHAR *const kWmsdkVideoEncoders[] = {
    L"MSS2", L"WMV3", L"MP4S", L"WMV1", L"WMV2", L"WMVP", L"MSS1",
};

static void WmsdkListKeyPath(WCHAR *path, const WCHAR *listName)
{
    ULONG p = 0;
    WAppend(path, &p, kWmsdkClassesKey);
    path[p++] = L'\\';
    WAppend(path, &p, listName);
    path[p] = 0;
}

/* One list: its key, with each named value set to the empty string. */
static BOOL WriteWmsdkList(const WCHAR *listName, const WCHAR *const *names, unsigned int nameCount)
{
    static WCHAR keyPath[260];
    static const WCHAR empty[] = L"";
    HKEY key;
    unsigned int i;
    BOOL written = TRUE;
    WmsdkListKeyPath(keyPath, listName);
    if (!OpenHklmWrite(keyPath, &key)) return FALSE;
    for (i = 0; i < nameCount; i++)
        written = RegSetValueExW(key, names[i], 0, REG_SZ, (const BYTE *)empty, sizeof(empty)) == ERROR_SUCCESS &&
                  written;
    RegCloseKey(key);
    return written;
}

static void InstallWindowsMediaCodecLists(HKEY record)
{
    BOOL written = WriteWmsdkList(L"AudioEncode", kWmsdkAudioEncoders,
                                  sizeof(kWmsdkAudioEncoders) / sizeof(kWmsdkAudioEncoders[0]));
    written = WriteWmsdkList(L"VideoEncode", kWmsdkVideoEncoders,
                             sizeof(kWmsdkVideoEncoders) / sizeof(kWmsdkVideoEncoders[0])) && written;
    written = WriteWmsdkList(L"AudioDecode", 0, 0) && written;
    written = WriteWmsdkList(L"VideoDecode", 0, 0) && written;
    if (record) RegSetDword(record, L"XpWmfCodecLists", 1);
    if (!written) g_problems++;
}

/* Delete each value of one list that is still the empty string written, then
   the list's key if nothing else is in it. */
static void RemoveWmsdkList(const WCHAR *listName, const WCHAR *const *names, unsigned int nameCount)
{
    static WCHAR keyPath[260], value[8];
    HKEY key;
    unsigned int i;
    WmsdkListKeyPath(keyPath, listName);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
        for (i = 0; i < nameCount; i++) {
            DWORD type = 0, size = sizeof(value);
            if (RegQueryValueExW(key, names[i], 0, &type, (BYTE *)value, &size) == ERROR_SUCCESS &&
                type == REG_SZ && size <= sizeof(WCHAR))
                RegDeleteValueW(key, names[i]);
        }
        RegCloseKey(key);
    }
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, keyPath);              /* refused while anything is left in it */
}

/* Delete a key only when it holds neither values nor subkeys. */
static void RemoveKeyIfEmpty(const WCHAR *keyPath)
{
    HKEY key;
    DWORD subkeys = 0, values = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return;
    if (RegQueryInfoKeyW(key, 0, 0, 0, &subkeys, 0, 0, &values, 0, 0, 0, 0) != ERROR_SUCCESS) subkeys = 1;
    RegCloseKey(key);
    if (subkeys == 0 && values == 0) RegDeleteKeyW(HKEY_LOCAL_MACHINE, keyPath);
}

static void RemoveWindowsMediaCodecLists(void)
{
    if (RegGetExWrapperDword(L"XpWmfCodecLists") == 0) return;
    RemoveWmsdkList(L"AudioEncode", kWmsdkAudioEncoders, sizeof(kWmsdkAudioEncoders) / sizeof(kWmsdkAudioEncoders[0]));
    RemoveWmsdkList(L"VideoEncode", kWmsdkVideoEncoders, sizeof(kWmsdkVideoEncoders) / sizeof(kWmsdkVideoEncoders[0]));
    RemoveWmsdkList(L"AudioDecode", 0, 0);
    RemoveWmsdkList(L"VideoDecode", 0, 0);
    RemoveKeyIfEmpty(kWmsdkClassesKey);
    RemoveKeyIfEmpty(kWindowsMediaClassesKey);
}

/*---------------------------------------------------------------------------
  What the runtime's registration takes over of Windows 2000's own -- and the
  uninstall gives back.

  Three registrations of Windows XP's runtime meet something Windows 2000
  already has (found by comparing a machine's whole registry before the
  install with the same machine after install and uninstall):
    * the logging agent and its proxy: Windows 2000's Windows Media Player 6.4
      registers its own logagent.exe and laprxy.dll (in the Windows Media
      Player folder) -- the class {07A774A0-6047-11D1-BA20-006097D2898E}, its
      AppID and program ids, and the ILogAgent interface whose proxy is
      laprxy.dll's PSFactoryBuffer -- where Windows XP's copies in system32
      register too: XP's "logagent.exe /RegServer" points the class at XP's
      copy and XP's laprxy.dll the interface at XP's proxy, as on Windows XP;
      their unregistration deletes the class, its AppID, the program ids and
      the interface. The paths Windows 2000's copies are registered under are
      recorded before the first registration ("WindowsOwnServer.<file>"), and
      once XP's copy is unregistered Windows 2000's registers itself again
      ("<path> /RegServer", its DllRegisterServer), as Windows 2000's own
      setup registered it;
    * the ASF file signature DirectShow chooses a source filter by
      (HKCR\Media Type\{e436eb83-...}\{6B6D0801-9ADA-11d0-A520-00A0D10129C0}):
      qasf.dll's registration names its WM ASF Reader there, in place of
      Windows 2000's dxmasf.dll source filter, as on Windows XP, and its
      unregistration leaves the signature naming a class that is gone. The key
      is recorded -- its name as written and every value ("XpWmfPriorAsf*") --
      and written back as it was, unless something else changed it since;
    * the DMO registry: the codecs' DMORegister creates
      HKCR\DirectShow\MediaObjects and its category keys on a Windows 2000 that
      has none, and DMOUnregister removes a codec but not those keys; the ones
      ExWrapper's registration created ("XpWmfPriorDirectShowKey" 0) are removed
      once no codec is listed in them.
  The record is made once, before the first registration, and kept by
  upgrades ("XpWmfPriorStateRecorded"): from then on the registry holds Windows
  XP's registrations, not Windows 2000's.
---------------------------------------------------------------------------*/
/* The payload's servers whose classes Windows 2000 registers for its own
   copies elsewhere, and the class server key that names Windows 2000's copy. */
typedef struct _WINDOWS_OWN_SERVER {
    const WCHAR *XpFile;            /* the payload's server, in system32               */
    const WCHAR *ClassServerKey;    /* the server key naming Windows 2000's own copy    */
    BOOL         IsProgram;         /* registers with "/RegServer", else DllRegisterServer */
} WINDOWS_OWN_SERVER;
static const WINDOWS_OWN_SERVER kWindowsOwnServers[] = {
    { L"logagent.exe", L"SOFTWARE\\Classes\\CLSID\\{07A774A0-6047-11D1-BA20-006097D2898E}\\LocalServer32", TRUE },
    { L"laprxy.dll",   L"SOFTWARE\\Classes\\CLSID\\{F808DF6F-6049-11D1-BA20-006097D2898E}\\InprocServer32", FALSE },
};
#define WINDOWS_OWN_SERVER_COUNT (sizeof(kWindowsOwnServers) / sizeof(kWindowsOwnServers[0]))
#define WINDOWS_OWN_SERVER_RECORD_PREFIX "WindowsOwnServer."
#define WINDOWS_OWN_SERVER_VALUE_PREFIX  "WindowsOwnServerValue."
static const WCHAR kAsfSignatureParentKey[] =
    L"SOFTWARE\\Classes\\Media Type\\{e436eb83-524f-11ce-9f53-0020af0ba770}";
static const WCHAR kAsfSignatureKeyName[] = L"{6B6D0801-9ADA-11d0-A520-00A0D10129C0}";
static const WCHAR kWmAsfReaderClass[]    = L"{187463A0-5BB7-11D3-ACBE-0080C75E246E}";
static const WCHAR kQasfFile[]            = L"qasf.dll";
static const WCHAR kDirectShowClassesKey[] = L"SOFTWARE\\Classes\\DirectShow";
static const WCHAR kDmoObjectsKey[]        = L"SOFTWARE\\Classes\\DirectShow\\MediaObjects";
static const WCHAR kDmoCategoriesKey[]     = L"SOFTWARE\\Classes\\DirectShow\\MediaObjects\\Categories";
#define XP_WMF_PRIOR_ASF_PREFIX "XpWmfPriorAsf."
#define XP_WMF_REGISTRY_TEXT_CHARS 520
#define XP_WMF_REGISTRY_DATA_BYTES 2048

static BOOL HklmKeyExists(const WCHAR *keyPath)
{
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return FALSE;
    RegCloseKey(key);
    return TRUE;
}

/* The name of parentKey's subkey that equals name in any letter case, as it is
   written in the registry (registry names keep the case they were created
   with); FALSE when there is none. */
static BOOL FindSubkeyName(const WCHAR *parentKey, const WCHAR *name, WCHAR *found, DWORD foundCapacity)
{
    HKEY parent;
    DWORD index;
    BOOL matched = FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, parentKey, 0, KEY_ENUMERATE_SUB_KEYS, &parent) != ERROR_SUCCESS)
        return FALSE;
    for (index = 0; !matched; index++) {
        DWORD length = foundCapacity;
        if (RegEnumKeyExW(parent, index, found, &length, 0, 0, 0, 0) != ERROR_SUCCESS) break;
        matched = WSameFileName(found, name);
    }
    RegCloseKey(parent);
    return matched;
}

/* The program a LocalServer32 value names: a quoted path, or the text up to its
   first switch (an unquoted path keeps its spaces -- "C:\Program Files\..." --
   so only a " /switch" or " -switch" ends it). */
static void ServerProgramPath(const WCHAR *serverValue, WCHAR *path, ULONG capacity)
{
    ULONG from = 0, at = 0;
    if (serverValue[0] == L'"') {
        for (from = 1; serverValue[from] && serverValue[from] != L'"' && at + 1 < capacity; from++)
            path[at++] = serverValue[from];
    } else {
        for (; serverValue[from] && at + 1 < capacity; from++) {
            if (serverValue[from] == L' ' && (serverValue[from + 1] == L'/' || serverValue[from + 1] == L'-')) break;
            path[at++] = serverValue[from];
        }
        while (at > 0 && path[at - 1] == L' ') at--;
    }
    path[at] = 0;
}

/* Before the runtime's first registration: what it will take over (see the
   section's notes). */
static void RecordWindowsMediaPriorState(HKEY record)
{
    static WCHAR value[XP_WMF_REGISTRY_TEXT_CHARS], program[XP_WMF_REGISTRY_TEXT_CHARS],
                 systemCopy[520], keyName[128], keyPath[300], recordName[300];
    static BYTE data[XP_WMF_REGISTRY_DATA_BYTES];
    HKEY key;
    DWORD type = 0, size = sizeof(value) - sizeof(WCHAR), index;

    if (record == 0 || RegGetExWrapperDword(L"XpWmfPriorStateRecorded") != 0) return;

    /* the logging agent and its proxy as Windows 2000 registers them (a copy
       registered in system32 is not Windows 2000's) */
    for (index = 0; index < WINDOWS_OWN_SERVER_COUNT; index++) {
        const WINDOWS_OWN_SERVER *server = &kWindowsOwnServers[index];
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, server->ClassServerKey, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
            continue;
        size = sizeof(value) - sizeof(WCHAR);
        if (RegQueryValueExW(key, L"", 0, &type, (BYTE *)value, &size) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ)) {
            ULONG p = 0;
            value[size / sizeof(WCHAR)] = 0;
            ServerProgramPath(value, program, XP_WMF_REGISTRY_TEXT_CHARS);
            PathJoin(systemCopy, g_sysDir, server->XpFile);
            if (program[0] && !WSameFileName(program, systemCopy)) {
                /* the program, and the value exactly as written (Windows 2000's
                   setup quotes some paths its own registration writes bare) */
                WAppendAscii(recordName, &p, WINDOWS_OWN_SERVER_RECORD_PREFIX);
                WAppend(recordName, &p, server->XpFile);
                recordName[p] = 0;
                RegSetSz(record, recordName, program);
                p = 0;
                WAppendAscii(recordName, &p, WINDOWS_OWN_SERVER_VALUE_PREFIX);
                WAppend(recordName, &p, server->XpFile);
                recordName[p] = 0;
                RegSetValueExW(record, recordName, 0, type, (const BYTE *)value, size + sizeof(WCHAR));
            }
        }
        RegCloseKey(key);
    }

    /* the ASF signature's key: its name as written and every value */
    if (FindSubkeyName(kAsfSignatureParentKey, kAsfSignatureKeyName, keyName, sizeof(keyName) / sizeof(WCHAR))) {
        ULONG p = 0;
        RegSetSz(record, L"XpWmfPriorAsfKey", keyName);
        WAppend(keyPath, &p, kAsfSignatureParentKey);
        keyPath[p++] = L'\\';
        WAppend(keyPath, &p, keyName);
        keyPath[p] = 0;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
            for (index = 0;; index++) {
                DWORD nameLength = sizeof(value) / sizeof(WCHAR), dataSize = sizeof(data);
                ULONG q = 0;
                if (RegEnumValueW(key, index, value, &nameLength, 0, &type, data, &dataSize) != ERROR_SUCCESS) break;
                WAppendAscii(recordName, &q, XP_WMF_PRIOR_ASF_PREFIX);
                WAppend(recordName, &q, value);
                RegSetValueExW(record, recordName, 0, type, data, dataSize);
            }
            RegCloseKey(key);
        }
    } else {
        RegSetSz(record, L"XpWmfPriorAsfKey", L"");          /* there was none */
    }

    /* whether the DMO registry existed */
    RegSetDword(record, L"XpWmfPriorDirectShowKey", HklmKeyExists(kDirectShowClassesKey) ? 1 : 0);
    RegSetDword(record, L"XpWmfPriorStateRecorded", 1);
}

/* Once Windows 2000's copy of a server registered itself again: its class's
   server value as Windows 2000's setup had written it -- the same program,
   perhaps quoted where the server's own registration writes it bare -- while
   the value still names that program. */
static void RestoreWindowsOwnServerValue(const WINDOWS_OWN_SERVER *server, const WCHAR *program)
{
    static WCHAR recordName[MAX_PATH], recorded[XP_WMF_REGISTRY_TEXT_CHARS], current[XP_WMF_REGISTRY_TEXT_CHARS],
                 currentProgram[XP_WMF_REGISTRY_TEXT_CHARS];
    HKEY record, key;
    DWORD recordedType = 0, recordedSize = sizeof(recorded) - sizeof(WCHAR), type = 0,
          size = sizeof(current) - sizeof(WCHAR);
    ULONG p = 0;
    BOOL haveRecorded = FALSE;
    WAppendAscii(recordName, &p, WINDOWS_OWN_SERVER_VALUE_PREFIX);
    WAppend(recordName, &p, server->XpFile);
    recordName[p] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kExWrapperKey, 0, KEY_QUERY_VALUE, &record) == ERROR_SUCCESS) {
        haveRecorded = RegQueryValueExW(record, recordName, 0, &recordedType, (BYTE *)recorded, &recordedSize) ==
                           ERROR_SUCCESS && (recordedType == REG_SZ || recordedType == REG_EXPAND_SZ);
        RegCloseKey(record);
    }
    if (!haveRecorded) return;
    recorded[recordedSize / sizeof(WCHAR)] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, server->ClassServerKey, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &key) !=
        ERROR_SUCCESS)
        return;
    if (RegQueryValueExW(key, L"", 0, &type, (BYTE *)current, &size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        current[size / sizeof(WCHAR)] = 0;
        ServerProgramPath(current, currentProgram, XP_WMF_REGISTRY_TEXT_CHARS);
        if (WSameFileName(currentProgram, program))
            RegSetValueExW(key, L"", 0, recordedType, (const BYTE *)recorded, (WLen(recorded) + 1) * sizeof(WCHAR));
    }
    RegCloseKey(key);
}

/* After the payload's server name is unregistered: Windows 2000's own copy of
   it, recorded before the first registration, registers itself again -- a
   program with "/RegServer", a DLL with its DllRegisterServer. */
static void RestoreWindowsOwnServer(const WCHAR *name)
{
    static WCHAR recordName[MAX_PATH], program[XP_WMF_REGISTRY_TEXT_CHARS],
                 command[XP_WMF_REGISTRY_TEXT_CHARS + 32];
    unsigned int index;
    ULONG p = 0;
    for (index = 0; index < WINDOWS_OWN_SERVER_COUNT; index++)
        if (WSameFileName(name, kWindowsOwnServers[index].XpFile)) break;
    if (index == WINDOWS_OWN_SERVER_COUNT) return;
    WAppendAscii(recordName, &p, WINDOWS_OWN_SERVER_RECORD_PREFIX);
    WAppend(recordName, &p, kWindowsOwnServers[index].XpFile);
    recordName[p] = 0;
    if (!RegGetExWrapperSz(recordName, program, XP_WMF_REGISTRY_TEXT_CHARS) || !program[0] || !FileExists(program))
        return;
    if (!kWindowsOwnServers[index].IsProgram) {
        CallComServerRegistration(program, TRUE);
    } else {
        p = 0;
        command[p++] = L'"'; WAppend(command, &p, program); command[p++] = L'"';
        WAppendAscii(command, &p, " /RegServer");
        command[p] = 0;
        RunWait(program, command, XP_COM_SERVER_PROGRAM_TIMEOUT_MS);
    }
    RestoreWindowsOwnServerValue(&kWindowsOwnServers[index], program);
}

/* After qasf.dll is unregistered: the ASF signature's key as it was -- while
   it still names the WM ASF Reader (or is gone), i.e. nothing else changed it
   since. */
static void RestoreAsfSignature(void)
{
    static WCHAR recordedName[128], currentName[128], keyPath[300], value[XP_WMF_REGISTRY_TEXT_CHARS],
                 sourceFilter[64];
    static BYTE data[XP_WMF_REGISTRY_DATA_BYTES];
    HKEY record, key;
    DWORD index, type = 0, size;
    ULONG p = 0;
    BOOL present;

    if (RegGetExWrapperDword(L"XpWmfPriorStateRecorded") == 0 ||
        !RegGetExWrapperSz(L"XpWmfPriorAsfKey", recordedName, sizeof(recordedName) / sizeof(WCHAR)))
        return;
    present = FindSubkeyName(kAsfSignatureParentKey, kAsfSignatureKeyName, currentName,
                             sizeof(currentName) / sizeof(WCHAR));
    if (present) {
        WAppend(keyPath, &p, kAsfSignatureParentKey);
        keyPath[p++] = L'\\';
        WAppend(keyPath, &p, currentName);
        keyPath[p] = 0;
        sourceFilter[0] = 0;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
            size = sizeof(sourceFilter) - sizeof(WCHAR);
            if (RegQueryValueExW(key, L"Source Filter", 0, &type, (BYTE *)sourceFilter, &size) == ERROR_SUCCESS &&
                type == REG_SZ)
                sourceFilter[size / sizeof(WCHAR)] = 0;
            else
                sourceFilter[0] = 0;
            RegCloseKey(key);
        }
        if (!WSameFileName(sourceFilter, kWmAsfReaderClass)) return;      /* changed since: it stays */
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, keyPath);
    }
    if (!recordedName[0]) return;                                         /* Windows had none */

    p = 0;
    WAppend(keyPath, &p, kAsfSignatureParentKey);
    keyPath[p++] = L'\\';
    WAppend(keyPath, &p, recordedName);
    keyPath[p] = 0;
    if (!OpenHklmWrite(keyPath, &key)) return;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kExWrapperKey, 0, KEY_QUERY_VALUE, &record) == ERROR_SUCCESS) {
        for (index = 0;; index++) {
            DWORD nameLength = sizeof(value) / sizeof(WCHAR), dataSize = sizeof(data);
            const ULONG prefixLength = sizeof(XP_WMF_PRIOR_ASF_PREFIX) - 1;
            ULONG i;
            BOOL prefixed = TRUE;
            if (RegEnumValueW(record, index, value, &nameLength, 0, &type, data, &dataSize) != ERROR_SUCCESS) break;
            for (i = 0; i < prefixLength; i++)
                if (value[i] != (WCHAR)(BYTE)XP_WMF_PRIOR_ASF_PREFIX[i]) prefixed = FALSE;
            if (prefixed) RegSetValueExW(key, value + prefixLength, 0, type, data, dataSize);
        }
        RegCloseKey(record);
    }
    RegCloseKey(key);
}

/* Once the codecs are unregistered: the DMO registry's keys ExWrapper's
   registration created, each category only when no codec is listed in it. */
static void RemoveEmptyDmoRegistry(void)
{
    static WCHAR names[16][64], categoryPath[300];
    HKEY categories;
    DWORD index, count = 0, i;
    if (RegGetExWrapperDword(L"XpWmfPriorStateRecorded") == 0 || RegGetExWrapperDword(L"XpWmfPriorDirectShowKey") != 0)
        return;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kDmoCategoriesKey, 0, KEY_ENUMERATE_SUB_KEYS, &categories) == ERROR_SUCCESS) {
        for (index = 0; count < 16; index++) {
            DWORD length = 64;
            if (RegEnumKeyExW(categories, index, names[count], &length, 0, 0, 0, 0) != ERROR_SUCCESS) break;
            count++;
        }
        RegCloseKey(categories);
    }
    for (i = 0; i < count; i++) {
        ULONG p = 0;
        WAppend(categoryPath, &p, kDmoCategoriesKey);
        categoryPath[p++] = L'\\';
        WAppend(categoryPath, &p, names[i]);
        categoryPath[p] = 0;
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, categoryPath);      /* refused while a codec is listed in it */
    }
    RemoveKeyIfEmpty(kDmoCategoriesKey);
    RemoveKeyIfEmpty(kDmoObjectsKey);
    RemoveKeyIfEmpty(kDirectShowClassesKey);
}

/* What the runtime's registration leaves when its files go: the codec lists,
   and the DMO registry's keys ExWrapper's registration created. */
static void RemoveWindowsMediaRegistrations(void)
{
    RemoveWindowsMediaCodecLists();
    RemoveEmptyDmoRegistry();
}

/* After system32\name, a COM server of the payload, is unregistered: what its
   registration took over of Windows 2000's own goes back. */
static void AfterXpComServerUnregistered(const WCHAR *name)
{
    RestoreWindowsOwnServer(name);
    if (WSameFileName(name, kQasfFile)) RestoreAsfSignature();
}

/* The payload's files: the DLLs and programs tools/xp_system_payload.py takes
   from the XP media (the folder can also hold its PLACEHOLDER.txt) -- and, in
   its drivers\ folder, the drivers. */
/* A file of xpsys\ that goes into system32: a DLL, a program, or a control
   panel library (bthprops.cpl, Windows XP's Bluetooth API, is one). */
static BOOL IsXpSystemPayloadFile(const WCHAR *name)
{
    ULONG length = WLen(name);
    return length > 4 && (WSameFileName(name + length - 4, L".dll") ||
                          WSameFileName(name + length - 4, L".exe") ||
                          WSameFileName(name + length - 4, L".cpl"));
}

static BOOL IsXpDriverPayloadFile(const WCHAR *name)
{
    ULONG length = WLen(name);
    return length > 4 && WSameFileName(name + length - 4, L".sys");
}

/* faultrep.dll's event sources, as Windows XP registers them (hivesys.inf):
   "<log>\<source>" under HKLM\SYSTEM\CurrentControlSet\Services\EventLog. The
   message file is written as XP writes it, %SystemRoot% expanded by the Event
   Viewer to the machine's own Windows folder. */
#define XPSYS_MAX_EVENT_SOURCES 4
#define EVENT_SOURCE_TYPES_SUPPORTED 7u       /* error, warning, information */
static const WCHAR kEventLogKey[] = L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\";
static const WCHAR kFaultrepMessageFile[] = L"%SystemRoot%\\System32\\faultrep.dll";
static const WCHAR *const kFaultrepEventSources[] = {
    L"Application\\Application Error",
    L"Application\\Application Hang",
    L"System\\System Error",
};
#define FAULTREP_EVENT_SOURCE_COUNT (sizeof(kFaultrepEventSources) / sizeof(kFaultrepEventSources[0]))

static void EventSourceKeyPath(WCHAR *path, const WCHAR *logAndSource)
{
    ULONG p = 0;
    WAppend(path, &p, kEventLogKey);
    WAppend(path, &p, logAndSource);
    path[p] = 0;
}

static BOOL EventSourceExists(const WCHAR *logAndSource)
{
    static WCHAR path[260];
    HKEY key;
    EventSourceKeyPath(path, logAndSource);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key) != ERROR_SUCCESS) return FALSE;
    RegCloseKey(key);
    return TRUE;
}

/* TRUE when the source is still exactly as RegisterEventSourceFor wrote it. */
static BOOL EventSourceIsExWrappers(const WCHAR *logAndSource, const WCHAR *eventMessageFile)
{
    static WCHAR path[260], messageFile[MAX_PATH];
    HKEY key;
    DWORD type = 0, size = sizeof(messageFile) - sizeof(WCHAR), types = 0, typesSize = sizeof(types);
    BOOL same;
    EventSourceKeyPath(path, logAndSource);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key) != ERROR_SUCCESS) return FALSE;
    same = RegQueryValueExW(key, L"EventMessageFile", 0, &type, (BYTE *)messageFile, &size) == ERROR_SUCCESS &&
           type == REG_EXPAND_SZ;
    if (same) {
        messageFile[size / sizeof(WCHAR)] = 0;
        same = WSameFileName(messageFile, eventMessageFile) &&
               RegQueryValueExW(key, L"TypesSupported", 0, &type, (BYTE *)&types, &typesSize) == ERROR_SUCCESS &&
               type == REG_DWORD && types == EVENT_SOURCE_TYPES_SUPPORTED;
    }
    RegCloseKey(key);
    return same;
}

static BOOL RegisterEventSourceFor(const WCHAR *logAndSource, const WCHAR *eventMessageFile)
{
    static WCHAR path[260];
    HKEY key;
    BOOL written;
    EventSourceKeyPath(path, logAndSource);
    if (!OpenHklmWrite(path, &key)) return FALSE;
    written = RegSetValueExW(key, L"EventMessageFile", 0, REG_EXPAND_SZ, (const BYTE *)eventMessageFile,
                             (WLen(eventMessageFile) + 1) * sizeof(WCHAR)) == ERROR_SUCCESS;
    RegSetDword(key, L"TypesSupported", EVENT_SOURCE_TYPES_SUPPORTED);
    RegCloseKey(key);
    return written;
}

/* The sources an earlier installation recorded as ExWrapper's. */
static int ReadRecordedEventSources(WCHAR names[XPSYS_MAX_EVENT_SOURCES][64])
{
    int count = (int)RegGetExWrapperDword(L"XpEventSourceCount"), i;
    if (count > XPSYS_MAX_EVENT_SOURCES) count = XPSYS_MAX_EVENT_SOURCES;
    for (i = 0; i < count; i++) {
        WCHAR valueName[32]; ULONG p = 0;
        WAppendAscii(valueName, &p, "XpEventSource"); WAppendUInt(valueName, &p, (unsigned)i);
        RegGetExWrapperSz(valueName, names[i], 64);
    }
    return count;
}

/* While ExWrapper holds faultrep.dll: register the sources the machine lacks
   and record those that are ExWrapper's (an earlier installation's stay so). */
static void InstallFaultrepEventSources(HKEY record)
{
    static WCHAR earlier[XPSYS_MAX_EVENT_SOURCES][64];
    int earlierCount = ReadRecordedEventSources(earlier), recorded = 0, i;
    unsigned source;
    for (source = 0; source < FAULTREP_EVENT_SOURCE_COUNT; source++) {
        const WCHAR *name = kFaultrepEventSources[source];
        BOOL heldBefore = FALSE, ours;
        for (i = 0; i < earlierCount; i++)
            if (WSameFileName(earlier[i], name)) heldBefore = TRUE;
        if (EventSourceExists(name))
            ours = heldBefore;                               /* another program's stays its own */
        else
            ours = RegisterEventSourceFor(name, kFaultrepMessageFile);
        if (ours && record && recorded < XPSYS_MAX_EVENT_SOURCES)
            RegRecordItem(record, "XpEventSource", recorded++, name);
    }
    if (record) RegSetDword(record, L"XpEventSourceCount", (DWORD)recorded);
}

/* Remove the sources recorded as ExWrapper's, each only while it is still as
   ExWrapper wrote it; the record itself goes with the install record. */
static void RemoveFaultrepEventSources(HKEY record)
{
    static WCHAR names[XPSYS_MAX_EVENT_SOURCES][64], path[260];
    int count = ReadRecordedEventSources(names), i;
    for (i = 0; i < count; i++) {
        if (!names[i][0] || !EventSourceIsExWrappers(names[i], kFaultrepMessageFile)) continue;
        EventSourceKeyPath(path, names[i]);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, path);
    }
    if (record) RegSetDword(record, L"XpEventSourceCount", 0);
}

/*===========================================================================
  Section 10t -- the event source of the software restriction policies.

  ExAdvapi writes an event when a file is refused by them (SaferRecordEventLogEntry,
  modules/exadvapi/exadvapi_saferevent.c); the Event Viewer finds its text, in the
  reader's language, in the message file of the event's source. The source's name
  and the event's numbers are Windows XP's.

  It names a file of ExWrapper's, so the uninstallation knows it again without a
  record: a source that somebody else has registered is left alone.
===========================================================================*/
static const WCHAR kSaferEventSource[] = L"Application\\Software Restriction Policies";
static const WCHAR kSaferMessageFile[] = L"%SystemRoot%\\System32\\ExAdvapi.dll";

static void RegisterSaferEventSource(void)
{
    if (!EventSourceExists(kSaferEventSource)) RegisterEventSourceFor(kSaferEventSource, kSaferMessageFile);
}

static void UnregisterSaferEventSource(void)
{
    static WCHAR path[260];
    if (!EventSourceIsExWrappers(kSaferEventSource, kSaferMessageFile)) return;
    EventSourceKeyPath(path, kSaferEventSource);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, path);
}

/* The state of one InstallXpSystemFiles run, shared by its two passes (the
   system32 files, then the drivers). */
typedef struct _XPSYS_INSTALL_STATE {
    HKEY  Record;
    int   EarlierCount;                                      /* names an earlier install holds */
    WCHAR Earlier[XPSYS_MAX_FILES][MAX_PATH];
    WCHAR EarlierVersion[XPSYS_MAX_FILES][XPSYS_VERSION_TEXT_CHARS];
    BOOL  EarlierStillShipped[XPSYS_MAX_FILES];
    int   Recorded;                                          /* names this install holds */
    BOOL  FaultrepHeld;
    BOOL  ComServerHeld[XP_COM_SERVER_COUNT];                /* this install holds kXpComServers[i] */
} XPSYS_INSTALL_STATE;

/* TRUE when the earlier installation's record holds system32\name. */
static BOOL EarlierInstallHolds(const XPSYS_INSTALL_STATE *state, const WCHAR *name)
{
    int i;
    for (i = 0; i < state->EarlierCount; i++)
        if (state->Earlier[i][0] && WSameFileName(state->Earlier[i], name)) return TRUE;
    return FALSE;
}

/* "   <name> <version> ... Done|Failed" in the setup log: the version of the
   file at versionPath, the one now serving. */
static void LogXpSystemFileLine(const WCHAR *name, const WCHAR *versionPath, BOOL done)
{
    ULONG p = 0;
    WAppendAscii(g_line, &p, "   ");
    WAppend(g_line, &p, name);
    AppendFileVersion(g_line, &p, versionPath);
    WAppendAscii(g_line, &p, " ... ");
    WAppend(g_line, &p, ExLangGet(done ? EX_STR_DONE : EX_STR_FAILED));
    LogAppend(g_line);
}

/* A protected Windows 2000 file the payload replaces (kXpProtectedReplacement-
   Files): noted for Section 10d when the payload's copy is newer than
   system32's -- or the same version, put there by an earlier ExWrapper whose
   backup of Windows' own copy is kept. Windows' own copy of the same or a
   newer version stays, and so does the Windows Media DRM client while the
   Windows Media Format runtime is another program's. */
static void NoteXpProtectedReplacement(const WCHAR *sourcePath, const WCHAR *name)
{
    static WCHAR target[520], backup[520];
    XP_PROTECTED_REPLACEMENT *replacement;
    int comparison;
    if (g_windowsMediaFormatIsAnotherPrograms && IsWindowsMediaFormatFile(name)) return;
    if (g_xpProtectedReplacementCount >= XP_PROTECTED_REPLACEMENT_COUNT) return;
    PathJoin(target, g_sysDir, name);
    PathJoin(backup, g_backupDir, name);
    if (!FileExists(target)) return;                         /* every Windows 2000 has it */
    comparison = CompareFileVersions(sourcePath, target);
    if (comparison < 0 || (comparison == 0 && !FileExists(backup))) {
        LogXpSystemFileLine(name, target, TRUE);             /* Windows' own copy serves */
        return;
    }
    replacement = &g_xpProtectedReplacements[g_xpProtectedReplacementCount++];
    WCopy(replacement->Name, name);
    WCopy(replacement->Source, sourcePath);
    replacement->Hashed = FALSE;
}

/* One payload file: sourcePath on the media, its place under system32
   (relativeName: "msvcp60.dll", "drivers\http.sys"). */
static void InstallOneXpSystemFile(XPSYS_INSTALL_STATE *state, const WCHAR *sourcePath, const WCHAR *relativeName)
{
    static WCHAR target[520], heldVersion[XPSYS_VERSION_TEXT_CHARS];
    BOOL heldBefore = FALSE, kept = FALSE, done;
    int i;

    PathJoin(target, g_sysDir, relativeName);
    for (i = 0; i < state->EarlierCount; i++)
        if (state->Earlier[i][0] && WSameFileName(state->Earlier[i], relativeName)) {
            heldBefore = TRUE;
            state->EarlierStillShipped[i] = TRUE;
        }

    /* Another program's Windows Media Format runtime: none of the unit's
       files is touched, counted or recorded; the log names the Format SDK
       that serves. */
    if (g_windowsMediaFormatIsAnotherPrograms && IsWindowsMediaFormatFile(relativeName)) {
        if (WSameFileName(relativeName, kWindowsMediaFormatSdk)) LogXpSystemFileLine(relativeName, target, TRUE);
        return;
    }

    /* A Direct3D or DMO runtime file ExWrapper did not put there: not
       touched, not counted, not recorded. */
    if (FileExists(target) && !heldBefore && IsRuntimeLeftToItsOwner(relativeName)) {
        LogXpSystemFileLine(relativeName, target, TRUE);
        return;
    }
    done = InstallSharedFile(sourcePath, target, heldBefore, &kept);

    /* "   msvcp60.dll 6.2.3104.0 ... Done" -- the version now serving. */
    LogXpSystemFileLine(relativeName, kept ? target : sourcePath, done);
    if (!done) g_problems++;
    if ((done || heldBefore) && state->Record && state->Recorded < XPSYS_MAX_FILES) {
        /* the name, and the version ExWrapper's reference counts: the media's
           copy when ExWrapper put it there (a swap the file in use defers to
           the restart included), else the one found */
        FileVersionText(done && !kept ? sourcePath : target, heldVersion);
        RegRecordItem(state->Record, "XpSysFileVersion", state->Recorded, heldVersion);
        RegRecordItem(state->Record, "XpSysFile", state->Recorded++, relativeName);
    }
    if ((done || heldBefore) && WSameFileName(relativeName, L"faultrep.dll")) state->FaultrepHeld = TRUE;
    /* A COM server is registered once every file is in place, in the order
       Windows XP's setup registers them (InstallXpSystemFiles). */
    if ((done || heldBefore) && IsXpComServerFile(relativeName))
        state->ComServerHeld[XpComServerIndex(relativeName)] = TRUE;
}

/* Every payload file of one media folder: the DLLs and programs of xpsys\,
   or the drivers of xpsys\drivers\ (relativePrefix "drivers\"). */
static void InstallXpSystemFolder(XPSYS_INSTALL_STATE *state, const WCHAR *mediaFolder, const WCHAR *relativePrefix,
                                  BOOL drivers)
{
    static WCHAR search[520], source[520], relativeName[MAX_PATH];
    static WIN32_FIND_DATAW found;
    HANDLE find;

    PathJoin(search, mediaFolder, L"*.*");
    find = FindFirstFileW(search, &found);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        ULONG p = 0;
        if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (drivers ? !IsXpDriverPayloadFile(found.cFileName) : !IsXpSystemPayloadFile(found.cFileName)) continue;
        PathJoin(source, mediaFolder, found.cFileName);
        if (!drivers && IsXpProtectedReplacementFile(found.cFileName)) {
            NoteXpProtectedReplacement(source, found.cFileName);     /* Section 10d replaces it */
            continue;
        }
        WAppend(relativeName, &p, relativePrefix);
        WAppend(relativeName, &p, found.cFileName);
        relativeName[p] = 0;
        InstallOneXpSystemFile(state, source, relativeName);
    } while (FindNextFileW(find, &found));
    FindClose(find);
}

static void InstallXpSystemFiles(HKEY record)
{
    static WCHAR mediaFolder[520], mediaDrivers[520], mediaFormatSdk[520], systemFormatSdk[520];
    static XPSYS_INSTALL_STATE state;
    int formatSdkIndex = XpComServerIndex(kWindowsMediaFormatSdk);
    unsigned int server;
    int i;

    g_windowsMediaFormatIsAnotherPrograms = FALSE;
    g_xpProtectedReplacementCount = 0;
    PathJoin(mediaFolder, g_mediaDir, L"xpsys");
    /* Media built without the user's XP media carries no xpsys\ folder: what an
       earlier installation added stays, and so does its record. */
    if (!DirExists(mediaFolder)) return;

    /* The names an earlier installation holds a reference for (read before the
       record is rewritten). */
    state.Record = record;
    state.Recorded = 0;
    state.FaultrepHeld = FALSE;
    for (server = 0; server < XP_COM_SERVER_COUNT; server++) state.ComServerHeld[server] = FALSE;
    state.EarlierCount = (int)RegGetExWrapperDword(L"XpSysFileCount");
    if (state.EarlierCount > XPSYS_MAX_FILES) state.EarlierCount = XPSYS_MAX_FILES;
    for (i = 0; i < state.EarlierCount; i++) {
        WCHAR valueName[32]; ULONG p = 0;
        WAppendAscii(valueName, &p, "XpSysFile"); WAppendUInt(valueName, &p, (unsigned)i);
        RegGetExWrapperSz(valueName, state.Earlier[i], MAX_PATH);
        p = 0;
        WAppendAscii(valueName, &p, "XpSysFileVersion"); WAppendUInt(valueName, &p, (unsigned)i);
        RegGetExWrapperSz(valueName, state.EarlierVersion[i], XPSYS_VERSION_TEXT_CHARS);
        state.EarlierStillShipped[i] = FALSE;
    }

    /* Whose Windows Media Format runtime system32 holds: a Format SDK there
       that ExWrapper does not hold is another program's (see "The Windows
       Media Format runtime" above). */
    PathJoin(mediaFormatSdk, mediaFolder, kWindowsMediaFormatSdk);
    PathJoin(systemFormatSdk, g_sysDir, kWindowsMediaFormatSdk);
    g_windowsMediaFormatIsAnotherPrograms = FileExists(mediaFormatSdk) && FileExists(systemFormatSdk) &&
                                            !EarlierInstallHolds(&state, kWindowsMediaFormatSdk);

    /* system32's files, then system32\drivers's (Section 10j gives a driver
       its service). */
    InstallXpSystemFolder(&state, mediaFolder, L"", FALSE);
    PathJoin(mediaDrivers, mediaFolder, L"drivers");
    if (DirExists(mediaDrivers)) InstallXpSystemFolder(&state, mediaDrivers, L"drivers\\", TRUE);

    /* A file an earlier installation added that this media no longer carries:
       its reference is given back like at uninstall. */
    for (i = 0; i < state.EarlierCount; i++)
        if (state.Earlier[i][0] && !state.EarlierStillShipped[i])
            ReleaseXpSystemFile(state.Earlier[i], state.EarlierVersion[i], TRUE);

    if (record) RegSetDword(record, L"XpSysFileCount", (DWORD)state.Recorded);

    /* Every file in place: the COM servers ExWrapper holds are registered, in
       Windows XP's order -- first, while ExWrapper holds the Format SDK, what
       their registration will take over of Windows 2000's own is recorded --
       and the Format SDK's lists of codecs are written as wmfsdk.inf writes
       them. */
    if (formatSdkIndex >= 0 && state.ComServerHeld[formatSdkIndex]) RecordWindowsMediaPriorState(record);
    for (server = 0; server < XP_COM_SERVER_COUNT; server++) {
        const WCHAR *name = kXpComServers[server].Name;
        DWORD registrations;
        BOOL countsAlready;
        if (!state.ComServerHeld[server]) continue;
        countsAlready = WSameFileName(name, kMsxml6) && EarlierInstallHolds(&state, name) &&
                        ReadMsxmlRegistrations(kMsxml6Registrations, &registrations);
        RegisterXpComServer(name);
        if (countsAlready) WriteMsxmlRegistrations(kMsxml6Registrations, registrations);
    }
    if (formatSdkIndex >= 0 && state.ComServerHeld[formatSdkIndex]) {
        InstallWindowsMediaCodecLists(record);
    } else if (!g_windowsMediaFormatIsAnotherPrograms) {
        RemoveWindowsMediaRegistrations();                   /* an earlier install's, no longer held */
        if (record) RegSetDword(record, L"XpWmfCodecLists", 0);
    }

    /* faultrep.dll's event sources follow ExWrapper's hold on faultrep.dll. */
    if (state.FaultrepHeld) InstallFaultrepEventSources(record);
    else                    RemoveFaultrepEventSources(record);
}

/* The install record's payload entry i: its name and the version counted
   (an empty text when the record has none). FALSE when there is no name. */
static BOOL ReadRecordedXpSystemFile(int index, WCHAR *name, WCHAR *countedVersion)
{
    WCHAR valueName[32];
    ULONG p = 0;
    WAppendAscii(valueName, &p, "XpSysFile"); WAppendUInt(valueName, &p, (unsigned)index);
    if (!RegGetExWrapperSz(valueName, name, MAX_PATH) || !name[0]) return FALSE;
    p = 0;
    countedVersion[0] = 0;
    WAppendAscii(valueName, &p, "XpSysFileVersion"); WAppendUInt(valueName, &p, (unsigned)index);
    RegGetExWrapperSz(valueName, countedVersion, XPSYS_VERSION_TEXT_CHARS);
    return TRUE;
}

/* Set by UnregisterDepartingXpComServers: kXpComServers[i] is unregistered
   already, so RemoveXpSystemFiles only removes the file. */
static BOOL g_xpComServerUnregistered[XP_COM_SERVER_COUNT];

/* Uninstall, before Windows' own files go back (CommitWindowsFiles): each COM
   server of the payload that the uninstall will remove is unregistered while
   everything it runs on is still in place -- in the reverse of Windows XP's
   order: the DRM client and the ASF filters, then the Format SDK, then the
   codecs, while the DMO runtime they unregister through is there, and all of
   them while Windows XP's DRM client, which Windows 2000's copy is about to
   replace again, still serves wmvcore.dll. Then the Format SDK's lists of
   codecs go, when the Format SDK does. */
static void UnregisterDepartingXpComServers(void)
{
    static WCHAR name[MAX_PATH], countedVersion[XPSYS_VERSION_TEXT_CHARS];
    int count = (int)RegGetExWrapperDword(L"XpSysFileCount"), i;
    int formatSdkIndex = XpComServerIndex(kWindowsMediaFormatSdk);
    unsigned int server;
    BOOL formatSdkGoes = FALSE;
    if (count > XPSYS_MAX_FILES) count = XPSYS_MAX_FILES;
    for (server = 0; server < XP_COM_SERVER_COUNT; server++) g_xpComServerUnregistered[server] = FALSE;
    for (server = XP_COM_SERVER_COUNT; server-- > 0;) {
        for (i = 0; i < count; i++) {
            if (!ReadRecordedXpSystemFile(i, name, countedVersion) ||
                !WSameFileName(name, kXpComServers[server].Name))
                continue;
            if (XpSystemFileWillGo(name, countedVersion)) {
                UnregisterXpComServer(name);
                g_xpComServerUnregistered[server] = TRUE;
                if ((int)server == formatSdkIndex) formatSdkGoes = TRUE;
            }
            break;
        }
    }
    if (formatSdkGoes) RemoveWindowsMediaRegistrations();
}

/* Uninstall: give back every reference InstallXpSystemFiles recorded; a file is
   removed only when no other program uses it (a COM server among them is
   unregistered first, unless UnregisterDepartingXpComServers did it). */
static void RemoveXpSystemFiles(void)
{
    static WCHAR name[MAX_PATH], countedVersion[XPSYS_VERSION_TEXT_CHARS];
    int i, count = (int)RegGetExWrapperDword(L"XpSysFileCount");
    for (i = 0; i < count && i < XPSYS_MAX_FILES; i++) {
        int server;
        if (!ReadRecordedXpSystemFile(i, name, countedVersion)) continue;
        server = XpComServerIndex(name);
        ReleaseXpSystemFile(name, countedVersion, server < 0 || !g_xpComServerUnregistered[server]);
    }
}

/*===========================================================================
  Section 10d -- the machine's own system DLLs, augmented here.

  ExWrapper adds Windows XP's functions to Windows 2000's system DLLs
  (kernel32, user32, shell32, ...) by editing their export tables only:
  forwarders to the ExWrapper modules, a few exports redirected to them (each
  original kept reachable at an ordinal-only alias), names Windows XP gave
  functions Windows 2000 exports by ordinal only. The code, data and resources
  of every DLL stay its own. The package carries those edits as a RECIPE
  (sysaug\sysdlls.recipe, derived at build time by tools/sysdll_recipe.py),
  and the installer applies it to the DLLs it finds on THIS machine -- in the
  machine's language, at the machine's update level -- instead of shipping one
  build machine's copies (DEFERRED_LOWLEVEL.md, "the shipped system DLLs carried
  one language and one update level"):

    1. for each DLL the recipe names, the machine's own original -- the
       system32 file, or, when system32 already holds an augmentation (an
       earlier ExWrapper), the backup of the original -- is augmented in memory
       (exaugment.c) and the result staged in <install dir>\sysaug. The
       original becomes (or stays) the backup the uninstaller restores. A DLL
       the recipe does not fit is left as Windows installed it (an earlier
       augmentation of it is undone), and the log says why;
       1b. each staged DLL is kept out of the other system DLLs' way: the new
       section makes a DLL longer, and one whose image now reaches the range
       another system DLL is linked for would be relocated -- copied into
       private memory -- in every process that loads both (on Windows 2000
       SP4 + Rollup 1, gdi32 reaches ntdll). The ranges of every DLL in the
       system directory are read from their headers, and a staged DLL that
       collides is moved to the nearest free place in the system DLLs' area
       (exaugment.c: ExAugmentChooseBase, ExAugmentRebase). ntdll, kernel32
       and user32 never move -- Windows keeps them at one address in every
       process -- so when one of them collides, the DLL in its way moves,
       provided it is one this installer writes;
    2. Windows File Protection is made to know the results (Section 6b): a
       catalog of their hashes, and of every other protected file the package
       replaces -- the payload's (Section 10c) and Windows Installer 4.5's
       (Step 6) --, signed under a root made for this one installation, whose
       private keys are destroyed as soon as the catalog is signed
       (exlocaltrust.c, excatalog.c). What an earlier installation has put into
       system32 is listed, too: should nothing be replaced this time, WFP still
       knows what is there. The root goes into the machine's ROOT store (its
       thumbprint into the install record, "SysAugRoot", so the uninstaller and
       the next upgrade remove exactly it), the catalog into the catalog store
       as exwrapsys.cat;
    3. the staged DLLs replace the system32 files as one set: every file is
       prepared first -- its original backed up, the new copy staged beside
       its target, both flushed to the disk -- and only when all are prepared
       is any committed (WFP's cache copy, then the live rename-aside:
       PrepareSystemFile / CommitSystemFile, Section 5). A file that cannot
       be prepared leaves Windows' own files in place, all of them.
  The staged copies stay in <install dir>\sysaug: they are what was installed
  on this machine (the acceptance test compares system32 with them). The recipe
  stays with them: when Windows puts another version of one of the files into
  system32, all this is done once more from there (Section 10r).
===========================================================================*/
#define SYSAUG_RECIPE_NAME    L"sysdlls.recipe"
#define SYSAUG_MAX_DLLS       40u             /* the recipe names 31 today           */
#define SYSAUG_MAX_FILE_BYTES (32u << 20)     /* shell32, the largest, is ~2.3 MB    */
#define SYSAUG_OUTPUT_SLACK   (1u << 20)      /* room for the appended .exfwd section */
#define SYSAUG_CATALOG_BYTES  (256u << 10)

typedef struct _SYSAUG_DLL {
    WCHAR name[64];          /* as the recipe names it, e.g. KERNEL32.DLL        */
    BOOL  staged;            /* the augmented copy is in <install dir>\sysaug      */
    BOOL  wasAugmented;      /* system32 holds an earlier ExWrapper augmentation   */
    EXA_UINT32 base;         /* the staged image's ImageBase (step 1b may move it) */
    EXA_UINT32 size;         /* ...and its SizeOfImage                             */
    EXA_UINT32 originalSize; /* the original's SizeOfImage: what Windows laid out  */
    WCHAR source[520];       /* what goes into system32: the staged augmentation,
                                or Windows' original back from the backups        */
    BOOL  prepared;          /* backed up and staged beside its target (step 3a)  */
    BOOL  inPlace;           /* system32 has this very file already: nothing to do */
    BOOL  isAugmented;       /* at the end: system32 holds the augmentation        */
} SYSAUG_DLL;

/* Step 1b: the preferred ranges of the system directory's DLL images. */
#define SYSAUG_MAX_SYSTEM_IMAGES   4096u
#define SYSAUG_IMAGE_NAME_CHARS    40u        /* enough to name a DLL in the log    */
#define SYSAUG_HEADER_BYTES        4096u      /* the PE headers fit the first page  */
#define SYSAUG_IMAGE_FILE_DLL      0x2000u    /* IMAGE_FILE_DLL                     */
#define SYSAUG_USER_SPACE_END      0x80000000u
/* Where a system DLL may be moved: the area Windows 2000's own system DLLs are
   linked in, clear of ExWrapper's module block (0x5C000000, build/build.sh)
   and of what Windows maps near the top of the user address space (the CSRSS
   shared section, the NLS tables, the PEB and TEBs, KUSER_SHARED_DATA). */
#define SYSAUG_SYSTEM_DLL_AREA_START 0x60000000u
#define SYSAUG_SYSTEM_DLL_AREA_END   0x7F000000u
/* ExWrapper's module block: every module has a slot there (build/build.sh,
   "WHERE THE MODULES LIVE IN A PROCESS"; tools/check_module_slots.py). */
#define EXW_MODULE_BLOCK_START       0x5C000000u
#define EXW_MODULE_BLOCK_END         0x5D000000u

typedef struct _SYSAUG_IMAGE {
    WCHAR name[SYSAUG_IMAGE_NAME_CHARS];     /* file name (cut short for the log) */
    BOOL  fullName;                          /* name holds the whole file name    */
} SYSAUG_IMAGE;

static SYSAUG_DLL g_sysAugDlls[SYSAUG_MAX_DLLS];
static unsigned int g_sysAugDllCount;        /* those the recipe names */
static SYSAUG_IMAGE g_systemImages[SYSAUG_MAX_SYSTEM_IMAGES];
static EXA_RANGE    g_systemImageRanges[SYSAUG_MAX_SYSTEM_IMAGES + 1];   /* + ExWrapper's block */
static BOOL       g_sysAugComplete;   /* every recipe DLL augmented and trusted (verify line) */

/* Read a whole file into memory from VirtualAlloc (FreeFileData releases it). */
static BOOL ReadFileData(const WCHAR *path, BYTE **data, DWORD *size)
{
    HANDLE file;
    DWORD high = 0, length, read = 0;
    BYTE *buffer;
    *data = 0;
    *size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    length = GetFileSize(file, &high);
    if (length == 0xFFFFFFFFu || high != 0 || length == 0 || length > SYSAUG_MAX_FILE_BYTES) {
        CloseHandle(file);
        return FALSE;
    }
    buffer = (BYTE *)VirtualAlloc(0, length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (buffer == 0) { CloseHandle(file); return FALSE; }
    if (!ReadFile(file, buffer, length, &read, 0) || read != length) {
        VirtualFree(buffer, 0, MEM_RELEASE);
        CloseHandle(file);
        return FALSE;
    }
    CloseHandle(file);
    *data = buffer;
    *size = length;
    return TRUE;
}
static void FreeFileData(BYTE *data) { if (data) VirtualFree(data, 0, MEM_RELEASE); }

/* The core Windows Installer 4.5 binaries the install puts into system32 in
   place of Windows' own (Step 6), by their real system32 names. */
#define MSI45_BINARY_COUNT 5
static const WCHAR *const kMsiBins[MSI45_BINARY_COUNT] =
    { L"msi.dll", L"msiexec.exe", L"msihnd.dll", L"msimsg.dll", L"msisip.dll" };

static BOOL IsWindowsInstallerBinary(const WCHAR *fileName)
{
    int i;
    for (i = 0; i < MSI45_BINARY_COUNT; i++) if (WSameFileName(fileName, kMsiBins[i])) return TRUE;
    return FALSE;
}

/* The package's copy of one of them. */
static void WindowsInstallerBinaryOnMedia(WCHAR *path, int binary)
{
    PathJoin(path, g_mediaDir, L"msi45");
    PathJoin(path, path, kMsiBins[binary]);
}

/* Windows Installer registers itself after the restart, whichever version is in system32 then. */
static const WCHAR kMsiRegistration[] = L"ExWrapperMsiRegister";        /* the RunOnce value */
static void ScheduleWindowsInstallerRegistration(void)
{
    static WCHAR command[600];
    ULONG p = 0;
    WAppend(command, &p, g_sysDir);
    WAppendAscii(command, &p, "\\msiexec.exe /regserver");
    ScheduleRunOnceCommand(kMsiRegistration, command);
}

/* Until 2026-12-31 setup gave msiexec.exe Windows XP SP3, and with it every
   package of every program, those made for Windows 2000 too. Now Windows
   Installer tells each package the Windows its own program sees, or one that it
   takes (modules/exmsi/exmsi_private.h), so that entry of ExCompat's goes. An
   entry with any other version is somebody's own choice, and stays. */
static void WithdrawInstallerVersion(void)
{
    static const WCHAR settingsKey[] = L"SOFTWARE\\ExWrapper\\AppCompat";
    static const WCHAR program[] = L"msiexec.exe", formerVersion[] = L"5.1.2600.3";
    WCHAR version[64];
    DWORD type = 0, bytes = sizeof(version) - sizeof(WCHAR);
    HKEY  settings;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, settingsKey, 0, KEY_READ | KEY_WRITE, &settings) != ERROR_SUCCESS) return;
    if (RegQueryValueExW(settings, program, 0, &type, (BYTE *)version, &bytes) == ERROR_SUCCESS && type == REG_SZ) {
        version[bytes / sizeof(WCHAR)] = 0;
        if (WSameText(version, formerVersion) && RegDeleteValueW(settings, program) == ERROR_SUCCESS)
            LogAppend(L"   - HKLM\\SOFTWARE\\ExWrapper\\AppCompat: msiexec.exe = 5.1.2600.3");    /* taken out; for every language */
    }
    RegCloseKey(settings);
}

static BOOL SameBytes(const BYTE *first, const BYTE *second, DWORD count)
{
    DWORD i;
    for (i = 0; i < count; i++) if (first[i] != second[i]) return FALSE;
    return TRUE;
}

/* A file's fingerprint: its Authenticode SHA-1, as the catalogs use. The
   install records the fingerprint of each file it copies into system32 in
   place of Windows' own (the Windows Installer binaries), so the uninstall
   can tell whether system32 still holds that very file (BackupStillApplies).
   The record value is "Fingerprint.<file name>", REG_BINARY. */
static BOOL FileFingerprint(const WCHAR *path, BYTE *fingerprint)
{
    BYTE *data = 0;
    DWORD size = 0;
    BOOL ok;
    if (!ReadFileData(path, &data, &size)) return FALSE;
    ok = ExCatAuthenticodeSha1(data, size, fingerprint) != 0;
    FreeFileData(data);
    return ok;
}

static void FingerprintValueName(WCHAR *valueName, const WCHAR *fileName)
{
    ULONG p = 0;
    WAppendAscii(valueName, &p, "Fingerprint.");
    WAppend(valueName, &p, fileName);
}

static void RecordInstalledFingerprint(HKEY record, const WCHAR *fileName, const WCHAR *installedFrom)
{
    static WCHAR valueName[300];
    BYTE fingerprint[EXCAT_SHA1_BYTES];
    if (record == 0 || !FileFingerprint(installedFrom, fingerprint)) return;
    FingerprintValueName(valueName, fileName);
    RegSetValueExW(record, valueName, 0, REG_BINARY, fingerprint, sizeof(fingerprint));
}

static BOOL RecordedFingerprint(const WCHAR *fileName, BYTE *fingerprint)
{
    static WCHAR valueName[300];
    HKEY key;
    DWORD type = 0, size = EXCAT_SHA1_BYTES;
    BOOL found = FALSE;
    FingerprintValueName(valueName, fileName);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kExWrapperKey, 0, KEY_READ, &key) != ERROR_SUCCESS) return FALSE;
    if (RegQueryValueExW(key, valueName, 0, &type, fingerprint, &size) == ERROR_SUCCESS &&
        type == REG_BINARY && size == EXCAT_SHA1_BYTES)
        found = TRUE;
    RegCloseKey(key);
    return found;
}

/* Does system32 still hold the copy an earlier installation has put there in
   the place of Windows' own? */
static BOOL HoldsRecordedReplacement(const WCHAR *fileName)
{
    static WCHAR path[520];
    BYTE recorded[EXCAT_SHA1_BYTES], present[EXCAT_SHA1_BYTES];
    PathJoin(path, g_sysDir, fileName);
    return RecordedFingerprint(fileName, recorded) && FileFingerprint(path, present) &&
           SameBytes(present, recorded, EXCAT_SHA1_BYTES);
}

/* One line of the installer's diagnostic log (wfptrust.log):
   "sysaug: [<DLL>: ]<what>[ -- <detail>]", plain ASCII. */
static void SysAugLog(const WCHAR *dllName, const char *what, const char *detail)
{
    static char line[400];
    unsigned int at = 0, i;
    const char *prefix = "sysaug: ";
    for (i = 0; prefix[i] && at < sizeof(line) - 1; i++) line[at++] = prefix[i];
    for (i = 0; dllName && dllName[i] && at < sizeof(line) - 1; i++)
        line[at++] = (char)(dllName[i] < 0x80 ? dllName[i] : '?');
    if (dllName && at < sizeof(line) - 3) { line[at++] = ':'; line[at++] = ' '; }
    for (i = 0; what[i] && at < sizeof(line) - 1; i++) line[at++] = what[i];
    if (detail && detail[0] && at < sizeof(line) - 5) {
        line[at++] = ' '; line[at++] = '-'; line[at++] = '-'; line[at++] = ' ';
        for (i = 0; detail[i] && at < sizeof(line) - 1; i++) line[at++] = detail[i];
    }
    line[at] = 0;
    TrustLog(line);
}

/* Upper-case hex of a SHA-1 thumbprint (the ROOT store's key name). */
static void ThumbprintText(const BYTE *thumbprint, WCHAR *text)
{
    static const char kDigits[] = "0123456789ABCDEF";
    unsigned int i;
    for (i = 0; i < EXLT_THUMBPRINT_BYTES; i++) {
        text[2 * i] = (WCHAR)kDigits[thumbprint[i] >> 4];
        text[2 * i + 1] = (WCHAR)kDigits[thumbprint[i] & 15];
    }
    text[2 * EXLT_THUMBPRINT_BYTES] = 0;
}

/* Step 1 for one DLL: augment the machine's original into the staging folder,
   recording the staged image's range. TRUE when staged. */
static BOOL StageAugmentedDll(SYSAUG_DLL *dll, const char *recipeName, const BYTE *recipe, DWORD recipeSize,
                              const WCHAR *stageDir)
{
    static WCHAR systemPath[520], backupPath[520], stagePath[520];
    static EXA_REPORT report;
    BYTE *image = 0, *output = 0;
    DWORD imageSize = 0;
    EXA_UINT32 outputSize = 0, capacity;
    EXA_STATUS status;
    int augmentation;
    BOOL staged = FALSE;

    PathJoin(systemPath, g_sysDir, dll->name);
    PathJoin(backupPath, g_backupDir, dll->name);
    PathJoin(stagePath, stageDir, dll->name);

    if (!ReadFileData(systemPath, &image, &imageSize)) {
        SysAugLog(dll->name, "cannot read the system32 file", 0);
        return FALSE;
    }
    augmentation = ExAugmentIsAugmented(image, imageSize);
    if (augmentation == 1) {
        /* An earlier ExWrapper's augmentation: the original is its backup. */
        dll->wasAugmented = TRUE;
        FreeFileData(image);
        if (!ReadFileData(backupPath, &image, &imageSize) || ExAugmentIsAugmented(image, imageSize) != 0) {
            SysAugLog(dll->name, "system32 holds an augmentation and there is no original to redo it from", 0);
            FreeFileData(image);
            return FALSE;
        }
    } else if (augmentation == 0) {
        /* Windows' own file (maybe newer than an earlier backup): it is the
           original from now on -- the file the uninstaller restores. The new
           backup is written beside the old one and renamed over it only once
           it is on the disk, so a copy that fails (no disk space) leaves the
           earlier backup as it was. */
        if (!RefreshBackupDurably(systemPath, backupPath)) {
            SysAugLog(dll->name, "cannot back up the original", 0);
            FreeFileData(image);
            return FALSE;
        }
    } else {
        SysAugLog(dll->name, "the system32 file is not a Windows DLL image", 0);
        FreeFileData(image);
        return FALSE;
    }

    {
        EXA_UINT32 originalBase;
        if (!ExAugmentImageRange(image, imageSize, &originalBase, &dll->originalSize)) dll->originalSize = 0;
    }
    capacity = imageSize + SYSAUG_OUTPUT_SLACK;
    output = (BYTE *)VirtualAlloc(0, capacity, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (output == 0) {
        SysAugLog(dll->name, "out of memory", 0);
        FreeFileData(image);
        return FALSE;
    }
    status = ExAugmentApply(image, imageSize, (const char *)recipe, recipeSize, recipeName,
                            output, capacity, &outputSize, &report);
    if (status == EXA_OK) {
        if (ExAugmentImageRange(output, outputSize, &dll->base, &dll->size) &&
            WriteWholeFile(stagePath, output, outputSize)) {
            staged = TRUE;
            SysAugLog(dll->name, "augmented", 0);
        } else {
            SysAugLog(dll->name, "cannot write the augmented copy", 0);
        }
    } else {
        static const char *const kStatusText[] = {
            "", "not in the recipe", "not a PE32 DLL with exports", "malformed recipe block",
            "the recipe does not fit this DLL", "too large for the augmenter", "output buffer too small",
            "already augmented"
        };
        SysAugLog(dll->name, (unsigned)status < sizeof(kStatusText) / sizeof(kStatusText[0])
                             ? kStatusText[status] : "failed", report.message);
    }
    VirtualFree(output, 0, MEM_RELEASE);
    FreeFileData(image);
    return staged;
}

/* "0x" and eight upper-case hex digits, NUL-terminated, into text[11]. */
static void HexAddressText(EXA_UINT32 value, char *text)
{
    static const char kDigits[] = "0123456789ABCDEF";
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = kDigits[(value >> (28 - 4 * i)) & 15];
    text[10] = 0;
}

/* An ASCII detail for the log: "<prefix><name><suffix>", names cut to fit. */
static void DetailWithName(char *detail, unsigned int capacity, const char *prefix,
                           const WCHAR *name, const char *suffix)
{
    unsigned int at = 0, i;
    for (i = 0; prefix[i] && at + 1 < capacity; i++) detail[at++] = prefix[i];
    for (i = 0; name[i] && at + 1 < capacity; i++) detail[at++] = (char)(name[i] < 0x80 ? name[i] : '?');
    for (i = 0; suffix[i] && at + 1 < capacity; i++) detail[at++] = suffix[i];
    detail[at] = 0;
}

/* Windows keeps these at one address in every process (the kernel maps ntdll
   at its base; kernel32's process and thread start routines and user32's
   client routines are addresses shared across processes), so step 1b never
   moves them. */
static BOOL MustStayAtItsBase(const WCHAR *name)
{
    return WSameFileName(name, L"NTDLL.DLL") || WSameFileName(name, L"KERNEL32.DLL") ||
           WSameFileName(name, L"USER32.DLL");
}

/* The preferred range of one PE32 DLL image from its headers; FALSE for
   anything else (EXEs, drivers, files that are not images). */
static BOOL ReadDllImageRange(const WCHAR *path, EXA_RANGE *range)
{
    static BYTE header[SYSAUG_HEADER_BYTES];
    HANDLE file;
    DWORD read = 0, peOffset;
    EXA_UINT32 base, size;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    if (!ReadFile(file, header, sizeof(header), &read, 0)) read = 0;
    CloseHandle(file);
    if (!ExAugmentImageRange(header, read, &base, &size)) return FALSE;
    peOffset = (DWORD)header[0x3C] | ((DWORD)header[0x3D] << 8) | ((DWORD)header[0x3E] << 16) |
               ((DWORD)header[0x3F] << 24);                    /* checked by ExAugmentImageRange */
    if (!((header[peOffset + 4 + 18] | (header[peOffset + 4 + 19] << 8)) & SYSAUG_IMAGE_FILE_DLL))
        return FALSE;
    if (size == 0 || base >= SYSAUG_USER_SPACE_END || size > SYSAUG_USER_SPACE_END - base) return FALSE;
    range->start = base;
    range->end = base + size;
    return TRUE;
}

/* Every DLL image in the system directory, with its preferred range; the
   staged DLLs count with their augmented ranges. Returns the number found. */
static unsigned int CollectSystemImageRanges(unsigned int dllCount)
{
    static WCHAR pattern[520], path[520];
    WIN32_FIND_DATAW found;
    HANDLE search;
    unsigned int count = 0, i, k;

    PathJoin(pattern, g_sysDir, L"*.*");
    search = FindFirstFileW(pattern, &found);
    if (search != INVALID_HANDLE_VALUE) {
        do {
            if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (count >= SYSAUG_MAX_SYSTEM_IMAGES) break;
            PathJoin(path, g_sysDir, found.cFileName);
            if (!ReadDllImageRange(path, &g_systemImageRanges[count])) continue;
            /* A file in use that was renamed aside for its successor -- by
               Windows' own copy queue as OLD<number>.tmp, for one -- goes with
               the restart, and leaves its place to it. */
            if (PendingDeletionQueued(path)) continue;
            for (k = 0; found.cFileName[k] && k + 1 < SYSAUG_IMAGE_NAME_CHARS; k++)
                g_systemImages[count].name[k] = found.cFileName[k];
            g_systemImages[count].name[k] = 0;
            g_systemImages[count].fullName = found.cFileName[k] == 0;
            count++;
        } while (FindNextFileW(search, &found));
        FindClose(search);
    }
    for (i = 0; i < dllCount; i++) {
        SYSAUG_DLL *dll = &g_sysAugDlls[i];
        if (!dll->staged) continue;
        for (k = 0; k < count; k++)
            if (g_systemImages[k].fullName && WSameFileName(g_systemImages[k].name, dll->name)) break;
        if (k == count) {
            if (count >= SYSAUG_MAX_SYSTEM_IMAGES) continue;
            WCopy(g_systemImages[count].name, dll->name);
            g_systemImages[count].fullName = TRUE;
            count++;
        }
        g_systemImageRanges[k].start = dll->base;
        g_systemImageRanges[k].end = dll->base + dll->size;
    }
    return count;
}

/* The staged DLL a system image is, or 0. */
static SYSAUG_DLL *StagedDllForImage(unsigned int image, unsigned int dllCount)
{
    unsigned int i;
    if (!g_systemImages[image].fullName) return 0;
    for (i = 0; i < dllCount; i++)
        if (g_sysAugDlls[i].staged && WSameFileName(g_sysAugDlls[i].name, g_systemImages[image].name))
            return &g_sysAugDlls[i];
    return 0;
}

/* The image index of a staged DLL (CollectSystemImageRanges put each there). */
static unsigned int ImageForStagedDll(const SYSAUG_DLL *dll, unsigned int imageCount)
{
    unsigned int k;
    for (k = 0; k < imageCount; k++)
        if (g_systemImages[k].fullName && WSameFileName(g_systemImages[k].name, dll->name)) return k;
    return imageCount;
}

/* Move one staged DLL to the nearest free place; TRUE when moved. The image
   table (with ExWrapper's module block after its last entry) is updated. */
static BOOL MoveStagedDll(SYSAUG_DLL *dll, unsigned int image, unsigned int imageCount,
                          const WCHAR *stageDir, const WCHAR *reachedName)
{
    static WCHAR stagePath[520];
    static EXA_REPORT report;
    static char detail[160];
    char from[11], to[11];
    EXA_RANGE own = g_systemImageRanges[image];
    EXA_UINT32 newBase;
    BYTE *data = 0;
    DWORD size = 0;
    EXA_STATUS status;
    BOOL moved = FALSE;
    unsigned int at;

    /* The DLL's own entry does not count while its new place is chosen. */
    g_systemImageRanges[image].start = g_systemImageRanges[image].end = 0;
    if (!ExAugmentChooseBase(g_systemImageRanges, imageCount + 1, dll->size, dll->base,
                             SYSAUG_SYSTEM_DLL_AREA_START, SYSAUG_SYSTEM_DLL_AREA_END, &newBase)) {
        g_systemImageRanges[image] = own;
        SysAugLog(dll->name, "no free place to move it to; it is relocated where it collides", 0);
        return FALSE;
    }
    PathJoin(stagePath, stageDir, dll->name);
    if (!ReadFileData(stagePath, &data, &size)) {
        g_systemImageRanges[image] = own;
        SysAugLog(dll->name, "cannot read the staged copy to move it", 0);
        return FALSE;
    }
    status = ExAugmentRebase(data, size, newBase, &report);
    if (status == EXA_OK && WriteWholeFile(stagePath, data, size)) {
        HexAddressText(dll->base, from);
        HexAddressText(newBase, to);
        DetailWithName(detail, sizeof(detail), "its additions reached the range of ", reachedName, "");
        at = 0;
        while (detail[at]) at++;
        if (at + 30 < sizeof(detail)) {
            const char *middle = "; from ";
            unsigned int i;
            for (i = 0; middle[i]; i++) detail[at++] = middle[i];
            for (i = 0; from[i]; i++) detail[at++] = from[i];
            detail[at++] = ' '; detail[at++] = 't'; detail[at++] = 'o'; detail[at++] = ' ';
            for (i = 0; to[i]; i++) detail[at++] = to[i];
            detail[at] = 0;
        }
        SysAugLog(dll->name, "moved", detail);
        dll->base = newBase;
        g_systemImageRanges[image].start = newBase;
        g_systemImageRanges[image].end = newBase + dll->size;
        moved = TRUE;
    } else {
        g_systemImageRanges[image] = own;
        SysAugLog(dll->name, status == EXA_OK ? "cannot write the moved copy" : "cannot be moved",
                  status == EXA_OK ? 0 : report.message);
    }
    FreeFileData(data);
    return moved;
}

/* Step 1b (see the section header). */
static void PlaceAugmentedDlls(const WCHAR *stageDir, unsigned int dllCount)
{
    static char detail[160];
    unsigned int imageCount = CollectSystemImageRanges(dllCount), i;

    /* ExWrapper's own module block, after the last image: nothing moves there. */
    g_systemImageRanges[imageCount].start = EXW_MODULE_BLOCK_START;
    g_systemImageRanges[imageCount].end = EXW_MODULE_BLOCK_END;

    for (i = 0; i < dllCount; i++) {
        SYSAUG_DLL *dll = &g_sysAugDlls[i], *mover;
        unsigned int image, other, moverImage;
        if (!dll->staged) continue;
        image = ImageForStagedDll(dll, imageCount);
        if (image == imageCount) continue;
        /* Only what the additions reach counts: [base + original size, base +
           size). A range two of Windows' own DLLs already shared (DLLs never
           loaded together) is Windows' layout, not ExWrapper's to change. */
        for (other = 0; other < imageCount; other++) {
            EXA_RANGE grown;
            if (other == image) continue;
            grown.start = g_systemImageRanges[image].start + dll->originalSize;
            grown.end = g_systemImageRanges[image].end;
            if (grown.start < grown.end &&
                g_systemImageRanges[other].start < grown.end && grown.start < g_systemImageRanges[other].end)
                break;
        }
        if (other == imageCount) continue;                         /* out of everyone's way */
        mover = dll;
        moverImage = image;
        if (MustStayAtItsBase(dll->name)) {
            mover = StagedDllForImage(other, dllCount);
            if (mover == 0 || MustStayAtItsBase(mover->name)) {
                DetailWithName(detail, sizeof(detail), "its additions reach the range of ",
                               g_systemImages[other].name, ", which is relocated where both load");
                SysAugLog(dll->name, "kept at its base", detail);
                continue;
            }
            moverImage = ImageForStagedDll(mover, imageCount);
            MoveStagedDll(mover, moverImage, imageCount, stageDir, dll->name);
        } else {
            MoveStagedDll(mover, moverImage, imageCount, stageDir, g_systemImages[other].name);
        }
    }
}

/* Step 2: what this installation's catalog lists -- each file once as it will be
   in system32 and, on an upgrade, once as it is there now. */
#define CATALOG_MAX_MEMBERS (2 * (SYSAUG_MAX_DLLS + XP_PROTECTED_REPLACEMENT_COUNT + MSI45_BINARY_COUNT + 1))

/* The co-installer that starts Section 10r for another type of computer. */
#define COMPUTER_TYPE_CO_INSTALLER_FILE L"ExSetup.dll"

typedef struct _CATALOG_MEMBER {
    const WCHAR *Name;       /* the protected file's name */
    WCHAR        Path[520];  /* where the bytes are that count */
} CATALOG_MEMBER;

static CATALOG_MEMBER g_catalogMembers[CATALOG_MAX_MEMBERS];
static BYTE           g_catalogHashes[CATALOG_MAX_MEMBERS * EXCAT_SHA1_BYTES];
static unsigned int   g_catalogMemberCount;
static BOOL           g_catalogTrusted;      /* the catalog and its root are installed */

/* `name` has to stay valid. FALSE, and a line in the log, when the file cannot be read. */
static BOOL AddCatalogMember(const WCHAR *name, const WCHAR *path)
{
    if (g_catalogMemberCount >= CATALOG_MAX_MEMBERS ||
        !FileFingerprint(path, g_catalogHashes + EXCAT_SHA1_BYTES * g_catalogMemberCount)) {
        SysAugLog(name, "cannot be read for the catalog", 0);
        return FALSE;
    }
    g_catalogMembers[g_catalogMemberCount].Name = name;
    WCopy(g_catalogMembers[g_catalogMemberCount].Path, path);
    g_catalogMemberCount++;
    return TRUE;
}

/* The copy that is in system32 now, when an earlier ExWrapper has put it there. */
static void AddPresentCatalogMember(const WCHAR *name, BOOL isExWrappers)
{
    static WCHAR path[520];
    if (!isExWrappers) return;
    PathJoin(path, g_sysDir, name);
    AddCatalogMember(name, path);
}

static void CollectCatalogMembers(const WCHAR *stageDir, unsigned int dllCount)
{
    static WCHAR path[520];
    unsigned int i;

    g_catalogMemberCount = 0;
    /* What will be there: the augmented system DLLs ... */
    for (i = 0; i < dllCount; i++) {
        SYSAUG_DLL *dll = &g_sysAugDlls[i];
        if (!dll->staged) continue;
        PathJoin(path, stageDir, dll->name);
        dll->staged = AddCatalogMember(dll->name, path);
    }
    /* ... Windows XP's copies of protected files the payload brings (Section 10c, "The Windows Media
       Format runtime", "MSXML") ... */
    for (i = 0; i < g_xpProtectedReplacementCount; i++)
        g_xpProtectedReplacements[i].Hashed =
            AddCatalogMember(g_xpProtectedReplacements[i].Name, g_xpProtectedReplacements[i].Source);
    /* ... and Windows Installer 4.5 (Step 6). */
    for (i = 0; i < MSI45_BINARY_COUNT; i++) {
        WindowsInstallerBinaryOnMedia(path, (int)i);
        if (FileExists(path)) AddCatalogMember(kMsiBins[i], path);
    }

    /* What an earlier installation has put there. It stays when this one cannot replace it, or brings
       no file for it, and the catalog this one takes the place of is the only one that lists it. */
    for (i = 0; i < dllCount; i++) AddPresentCatalogMember(g_sysAugDlls[i].name, g_sysAugDlls[i].wasAugmented);
    for (i = 0; i < XP_PROTECTED_REPLACEMENT_COUNT; i++)
        AddPresentCatalogMember(kXpProtectedReplacementFiles[i], HoldsRecordedReplacement(kXpProtectedReplacementFiles[i]));
    for (i = 0; i < MSI45_BINARY_COUNT; i++)
        AddPresentCatalogMember(kMsiBins[i], HoldsRecordedReplacement(kMsiBins[i]));

    /* And ExSetup.dll, which is no protected file but a co-installer (Section 10r): Windows asks for
       the signature of a co-installer before it loads it, and its settings may refuse one without. */
    PathJoin(path, g_mediaDir, L"modules");
    PathJoin(path, path, COMPUTER_TYPE_CO_INSTALLER_FILE);
    if (FileExists(path)) AddCatalogMember(COMPUTER_TYPE_CO_INSTALLER_FILE, path);
    PathJoin(path, g_sysDir, COMPUTER_TYPE_CO_INSTALLER_FILE);
    if (FileExists(path)) AddCatalogMember(COMPUTER_TYPE_CO_INSTALLER_FILE, path);
}

/* This installation's root and catalog, made and installed. Replaces (after the
   new one is in) the root an earlier install made. */
static BOOL InstallMachineTrust(HKEY record)
{
    static EXLT_TRUST trust;
    static WCHAR thumbprint[2 * EXLT_THUMBPRINT_BYTES + 1], previous[64];
    BYTE *catalog;
    BOOL ok = FALSE;

    catalog = (BYTE *)VirtualAlloc(0, SYSAUG_CATALOG_BYTES, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (catalog == 0) return FALSE;
    if (!ExLocalTrustBuild(g_catalogHashes, g_catalogMemberCount, catalog, SYSAUG_CATALOG_BYTES, &trust)) {
        SysAugLog(0, "this installation's trust could not be made", trust.detail);
    } else {
        SysAugLog(0, "this installation's root and catalog made", trust.detail);
        ThumbprintText(trust.rootThumbprint, thumbprint);
        RegGetExWrapperSz(L"SysAugRoot", previous, 64);       /* an earlier install's root */
        ok = InstallRootCertificate(trust.rootCertificate, trust.rootCertificateBytes, thumbprint) &&
             InstallCatalogBytes(catalog, trust.catalogBytes, kMachineCatalogName);
        if (ok) {
            if (record) RegSetSz(record, L"SysAugRoot", thumbprint);
            if (previous[0] && !WSameFileName(previous, thumbprint)) RemoveRootCertificate(previous);
            RemoveEarlierBuildTrust();
        } else {
            RemoveRootCertificate(thumbprint);                /* a root without its catalog is of no use */
        }
    }
    VirtualFree(catalog, 0, MEM_RELEASE);
    return ok;
}

/* Ask Windows File Protection's own question about every file the catalog
   lists. The log names each one it does not accept, with the reason
   (wintrust.dll's error). */
static BOOL WindowsFileProtectionAcceptsAll(void)
{
    BOOL acceptsAll = TRUE;
    unsigned int i;
    ExWfpForgetCatalog();                                     /* an earlier installation's */
    for (i = 0; i < g_catalogMemberCount; i++) {
        LONG verdict = ExWfpVerdict(g_catalogMembers[i].Path, g_catalogMembers[i].Name);
        char reason[11];
        if (verdict == 0) continue;
        HexAddressText((EXA_UINT32)verdict, reason);
        SysAugLog(g_catalogMembers[i].Name, "Windows File Protection would not accept it", reason);
        acceptsAll = FALSE;
    }
    ExWfpForgetCatalog();
    return acceptsAll;
}

/* The recipe of this package, or, when Windows is followed (Section 10r), the
   one the installation has kept: this program runs from ExWrapper's folder
   then, so it is the same place beside it. */
static BOOL ReadRecipe(BYTE **recipe, DWORD *recipeSize)
{
    static WCHAR recipePath[520];
    PathJoin(recipePath, g_mediaDir, L"sysaug");
    PathJoin(recipePath, recipePath, SYSAUG_RECIPE_NAME);
    return ReadFileData(recipePath, recipe, recipeSize);
}

/* Does system32, and Windows File Protection's cache where it has a copy, hold
   the very file that is to go there? */
static BOOL SystemFileIsInPlace(const WCHAR *source, const WCHAR *sysName)
{
    static WCHAR path[520];
    PathJoin(path, g_sysDir, sysName);
    if (!SameFileContents(source, path)) return FALSE;
    WfpCachePath(path, sysName);
    return !FileExists(path) || SameFileContents(source, path);
}

/* Steps 1-3 (see the section header). Problems are counted, never hidden. */
static void AugmentSystemDlls(HKEY record)
{
    static WCHAR stageDir[520], backupPath[520];
    static char recipeName[64];
    BYTE *recipe = 0;
    DWORD recipeSize = 0;
    unsigned int dllCount = 0, replacedCount = 0, index, i;
    BOOL trusted, allPrepared = TRUE;

    g_sysAugComplete = FALSE;
    g_catalogTrusted = FALSE;
    g_sysAugDllCount = 0;
    if (!ReadRecipe(&recipe, &recipeSize)) {
        SysAugLog(0, "the package has no sysaug\\sysdlls.recipe", 0);
        LogResult(EX_STR_V_SYSDLL, FALSE);
        g_problems++;
        return;
    }
    PathJoin(stageDir, g_installDir, L"sysaug");
    CreateDirectoryW(stageDir, 0);
    if (!g_follow) {
        PathJoin(backupPath, stageDir, SYSAUG_RECIPE_NAME);
        if (!WriteWholeFile(backupPath, recipe, recipeSize)) {
            SysAugLog(0, "the recipe cannot be kept for later", 0);
            g_problems++;
        }
    }

    /* 1. Augment each DLL the recipe names. */
    for (index = 0; dllCount < SYSAUG_MAX_DLLS &&
                    ExAugmentRecipeDll((const char *)recipe, recipeSize, index, recipeName, sizeof(recipeName));
         index++) {
        SYSAUG_DLL *dll = &g_sysAugDlls[dllCount++];
        for (i = 0; recipeName[i] && i < 63; i++) dll->name[i] = (WCHAR)(BYTE)recipeName[i];
        dll->name[i] = 0;
        dll->staged = dll->wasAugmented = dll->inPlace = dll->isAugmented = FALSE;
        dll->base = dll->size = 0;
        dll->staged = StageAugmentedDll(dll, recipeName, recipe, recipeSize, stageDir);
        Pump();                                   /* keep the window responsive */
    }
    FreeFileData(recipe);
    g_sysAugDllCount = dllCount;

    /* 1b. Keep each of them out of the other system DLLs' way. */
    PlaceAugmentedDlls(stageDir, dllCount);
    Pump();

    /* 2. Make Windows File Protection know them, and every other protected file
       the package replaces, before the first one is in place. That it would not
       accept one after all is a problem to report, but no reason to stop: such
       a file works, and only what happens to it later goes unseen. */
    CollectCatalogMembers(stageDir, dllCount);
    trusted = g_catalogMemberCount > 0 && InstallMachineTrust(record);
    g_catalogTrusted = trusted;
    if (g_catalogMemberCount > 0) {
        BOOL accepted = trusted && WindowsFileProtectionAcceptsAll();
        LogResult(EX_STR_V_WFPTRUST, accepted);
        if (!accepted) g_problems++;
    }
    if (g_follow && !trusted) {
        /* The installation's catalog and root are still there, and the files it
           has put in place stay with them. */
        SysAugLog(0, "Windows' files stay as they are", 0);
        return;
    }

    /* 3. Put them in place (the ordinary replacement) -- only with WFP's trust:
       a protected file WFP does not know would be "restored" from a cache copy
       it does not know either, and Windows would ask for its CD. Where no
       trusted augmentation can be put in place, an earlier ExWrapper's
       augmentation goes too and Windows' own original comes back (Microsoft's
       catalogs vouch for it), so the machine is always in a state WFP
       accepts. */

    /* 3a. Prepare the whole set -- every system DLL that has a trusted
       augmentation (or, where none could be made, an earlier ExWrapper's
       augmentation going back to Windows' original), and Windows XP's copies
       of the protected files the payload replaces (3b below) -- before any
       of them is put in place. Preparing is the only step that needs disk
       space; one that fails stops the whole set with nothing changed. */
    for (i = 0; i < dllCount; i++) {
        SYSAUG_DLL *dll = &g_sysAugDlls[i];
        dll->source[0] = 0;
        dll->prepared = FALSE;
        if (dll->staged && trusted) {
            PathJoin(dll->source, stageDir, dll->name);
            dll->inPlace = SystemFileIsInPlace(dll->source, dll->name);
            if (dll->inPlace) continue;
        } else if (dll->wasAugmented && !g_follow) {
            PathJoin(backupPath, g_backupDir, dll->name);
            if (FileIsExecutableImage(backupPath)) WCopy(dll->source, backupPath);
        }
        if (!dll->source[0]) continue;
        dll->prepared = PrepareSystemFile(dll->source, dll->name);
        if (!dll->prepared) {
            SysAugLog(dll->name, "cannot be prepared (backup and staged copy); nothing is replaced", 0);
            allPrepared = FALSE;
            break;
        }
        Pump();
    }
    for (i = 0; allPrepared && i < g_xpProtectedReplacementCount; i++) {
        XP_PROTECTED_REPLACEMENT *replacement = &g_xpProtectedReplacements[i];
        replacement->Prepared = replacement->Hashed && trusted &&
                                PrepareSystemFile(replacement->Source, replacement->Name);
        if (replacement->Hashed && trusted && !replacement->Prepared) {
            SysAugLog(replacement->Name, "cannot be prepared (backup and staged copy); nothing is replaced", 0);
            allPrepared = FALSE;
        }
    }
    if (!allPrepared) {
        /* Take every staged copy back: Windows keeps all of its own files. */
        for (i = 0; i < dllCount; i++) {
            if (g_sysAugDlls[i].prepared) DiscardSystemFile(g_sysAugDlls[i].name);
            g_sysAugDlls[i].prepared = FALSE;
        }
        for (i = 0; i < g_xpProtectedReplacementCount; i++) {
            if (g_xpProtectedReplacements[i].Prepared) DiscardSystemFile(g_xpProtectedReplacements[i].Name);
            g_xpProtectedReplacements[i].Prepared = FALSE;
        }
    }

    /* 3c. Commit the set: WFP's cache copy, then the live rename-aside. */
    for (i = 0; i < dllCount; i++) {
        SYSAUG_DLL *dll = &g_sysAugDlls[i];
        BOOL ok = dll->inPlace;
        ULONG p = 0;
        if (dll->prepared) {
            ok = CommitSystemFile(dll->source, dll->name);
            if (ok && !(dll->staged && trusted)) {
                SysAugLog(dll->name, "Windows' own original restored", 0);
                ok = FALSE;                         /* restored, not augmented: still a problem */
            }
        }
        dll->isAugmented = ok;
        if (ok) {
            if (record && !g_follow) RegRecordItem(record, "Replaced", (int)replacedCount, dll->name);
            replacedCount++;
        }
        if (g_follow && dll->inPlace) continue;     /* nothing to tell of */
        WAppendAscii(g_line, &p, "   ");
        WAppend(g_line, &p, dll->name);
        WAppendAscii(g_line, &p, " ... ");
        WAppend(g_line, &p, ExLangGet(ok ? EX_STR_DONE : EX_STR_FAILED));
        LogAppend(g_line);
        if (!ok) g_problems++;
    }
    g_sysAugComplete = dllCount > 0 && replacedCount == dllCount && trusted;

    /* 3b. The protected files the payload replaces, committed with the set
       and only with the same trust. Each is recorded with its fingerprint --
       the uninstall puts Windows' own copy back only while system32 still
       holds this very file (BackupStillApplies) -- and registered, as Windows
       XP's setup registers it (syssetup.inf, wmp.inf). */
    for (i = 0; i < g_xpProtectedReplacementCount; i++) {
        XP_PROTECTED_REPLACEMENT *replacement = &g_xpProtectedReplacements[i];
        BOOL ok = replacement->Prepared && CommitSystemFile(replacement->Source, replacement->Name);
        if (ok) {
            RecordInstalledFingerprint(record, replacement->Name, replacement->Source);
            if (record) RegRecordItem(record, "Replaced", (int)replacedCount, replacement->Name);
            replacedCount++;
            RegisterProtectedFile(replacement->Name);
        }
        LogXpSystemFileLine(replacement->Name, replacement->Source, ok);
        if (!ok) g_problems++;
    }
    if (record && !g_follow) RegSetDword(record, L"ReplacedCount", (DWORD)replacedCount);
}

/*===========================================================================
  Section 10e -- Windows XP SP3's algorithm entries in crypt32's OID table.

  Windows XP SP3's crypt32 knows the SHA-2 hashes and RSA signatures every
  web site's certificate is signed with today (and the X.500 SERIALNUMBER
  attribute of Extended Validation certificates); Windows 2000's does not, so
  there every such certificate has an invalid signature and no secure page
  opens -- in Steam's browser, or in any program that asks crypt32. The ten
  entries XP SP3 has and Windows 2000 lacks are registered through crypt32's
  own CryptRegisterOIDInfo, exactly as XP has them; crypt32's unchanged code
  then verifies SHA-2 signatures through the PROV_RSA_AES provider of the
  augmented advapi32 (ExAdvapi). exoidinfo.c says which entries, how they
  were found and where crypt32 puts them.

  Like the event sources (Section 10c): a registration the machine already
  has is never touched -- another program's stays that program's, an
  earlier ExWrapper installation's stays ExWrapper's while it is unchanged;
  the entries ExWrapper registers are recorded ("XpOidInfo<n>", their
  "<OID>!<group>" key names), and the uninstall removes each one that is
  still exactly as registered.
  Each entry's outcome goes to the trust log (wfptrust.log), and one line to
  the setup log.
===========================================================================*/
#define XP_OID_INFO_RECORD_PREFIX "XpOidInfo"

/* The key names an earlier installation recorded as ExWrapper's. */
static unsigned int ReadRecordedOidEntries(WCHAR names[EXOID_ENTRY_COUNT][EXOID_KEY_NAME_CAPACITY])
{
    unsigned int count = (unsigned int)RegGetExWrapperDword(L"XpOidInfoCount"), i;
    if (count > EXOID_ENTRY_COUNT) count = EXOID_ENTRY_COUNT;
    for (i = 0; i < count; i++) {
        WCHAR valueName[32]; ULONG p = 0;
        WAppendAscii(valueName, &p, XP_OID_INFO_RECORD_PREFIX); WAppendUInt(valueName, &p, i);
        RegGetExWrapperSz(valueName, names[i], EXOID_KEY_NAME_CAPACITY);
    }
    return count;
}

/* "oidinfo: <name> (<OID>!<group>): <what>" in the trust log. */
static void OidInfoLog(unsigned int index, const WCHAR *keyName, const char *what)
{
    static char line[160];
    const char *name = ExOidEntryDisplayName(index), *prefix = "oidinfo: ";
    unsigned int at = 0, i;
    for (i = 0; prefix[i] && at < sizeof(line) - 1; i++) line[at++] = prefix[i];
    for (i = 0; name && name[i] && at < sizeof(line) - 1; i++) line[at++] = name[i];
    if (at < sizeof(line) - 2) { line[at++] = ' '; line[at++] = '('; }
    for (i = 0; keyName[i] && at < sizeof(line) - 1; i++) line[at++] = (char)keyName[i];
    if (at < sizeof(line) - 3) { line[at++] = ')'; line[at++] = ':'; line[at++] = ' '; }
    for (i = 0; what[i] && at < sizeof(line) - 1; i++) line[at++] = what[i];
    line[at] = 0;
    TrustLog(line);
}

static void InstallXpAlgorithmEntries(HKEY record)
{
    static WCHAR earlier[EXOID_ENTRY_COUNT][EXOID_KEY_NAME_CAPACITY];
    WCHAR keyName[EXOID_KEY_NAME_CAPACITY];
    unsigned int earlierCount = ReadRecordedOidEntries(earlier), recorded = 0, index, i;
    BOOL allInPlace = TRUE;

    for (index = 0; index < EXOID_ENTRY_COUNT; index++) {
        BOOL heldBefore = FALSE, ours = FALSE;
        if (!ExOidEntryKeyName(index, keyName, EXOID_KEY_NAME_CAPACITY)) { allInPlace = FALSE; continue; }
        for (i = 0; i < earlierCount; i++)
            if (WSameText(earlier[i], keyName)) heldBefore = TRUE;
        if (ExOidEntryIsRegistered(index)) {
            /* A registration that is there stays as it is: an earlier
               installation's, unchanged, stays ExWrapper's; anything else
               belongs to whoever made or changed it. */
            ours = heldBefore && ExOidEntryIsXps(index);
            OidInfoLog(index, keyName,
                       ours ? "registered by an earlier installation, kept" :
                       heldBefore ? "changed since ExWrapper registered it, left to its owner" :
                       ExOidEntryIsXps(index) ? "already registered as Windows XP SP3 has it, kept" :
                                                "registered by another program, kept");
        } else {
            ours = ExOidEntryRegister(index);
            OidInfoLog(index, keyName, ours ? "registered" : "could not be registered");
            if (!ours) allInPlace = FALSE;
        }
        if (ours && record) RegRecordItem(record, XP_OID_INFO_RECORD_PREFIX, (int)recorded++, keyName);
    }
    if (record) RegSetDword(record, L"XpOidInfoCount", (DWORD)recorded);
    LogResult(EX_STR_V_XP_ALGORITHMS, allInPlace);
    if (!allInPlace) g_problems++;
}

/* Remove the entries recorded as ExWrapper's, each only while it is still as
   ExWrapper registered it; the record itself goes with the install record. */
static void RemoveXpAlgorithmEntries(void)
{
    static WCHAR names[EXOID_ENTRY_COUNT][EXOID_KEY_NAME_CAPACITY];
    WCHAR keyName[EXOID_KEY_NAME_CAPACITY];
    unsigned int count = ReadRecordedOidEntries(names), recordedIndex, index;
    for (recordedIndex = 0; recordedIndex < count; recordedIndex++) {
        for (index = 0; index < EXOID_ENTRY_COUNT; index++) {
            if (!ExOidEntryKeyName(index, keyName, EXOID_KEY_NAME_CAPACITY) ||
                !WSameText(names[recordedIndex], keyName)) continue;
            if (!ExOidEntryIsXps(index))
                OidInfoLog(index, keyName, "changed since ExWrapper registered it, kept");
            else
                OidInfoLog(index, keyName, ExOidEntryUnregister(index) ? "removed" : "could not be removed");
        }
    }
}

/*===========================================================================
  Section 10f -- Windows XP's Network Location Awareness (NLA).

  Windows XP's NS_NLA name space tells a program which networks the machine
  is connected to and when that changes (Chromium -- Steam's web browser --
  asks it whether there is any network at all; Office 2010's document cache
  waits for its change notification). On Windows 2000 the name space
  provider is ExWsock's NSPStartup and the service behind it runs in
  ExSvcHost (include/exnla.h). The install lists the provider in the Winsock
  name space catalog as Windows XP lists its own (exnlareg.c, through ws2_32's
  WSCInstallNameSpace) and creates the all-users friendly-names key the
  service watches.

  Like the other registrations: a catalog entry the machine already has for
  XP's provider identifier is kept -- an earlier installation's (it names
  ExWsock.dll) stays ExWrapper's, another program's stays that program's --
  and the friendly-names key counts as ExWrapper's only when this or an
  earlier installation created it ("NlaNameSpace", "NlaFriendlyNamesKey" in
  the install record). The uninstall removes ExWrapper's entry (one that
  names ExWsock.dll, which goes) and its key, and the current user's key
  when it holds no name.
===========================================================================*/
static void InstallNetworkLocationAwareness(HKEY record)
{
    static WCHAR libraryPath[EXNLAREG_PATH_CAPACITY];
    BOOL providerOurs, inPlace;
    BOOL keyOurs = RegGetExWrapperDword(L"NlaFriendlyNamesKey") == 1;

    if (ExNlaFindNameSpace(libraryPath, EXNLAREG_PATH_CAPACITY)) {
        providerOurs = ExNlaIsExWrapperProvider(libraryPath);
        TrustLog(providerOurs ? "nla: name space provider registered by an earlier installation, kept"
                              : "nla: name space provider registered by another program, kept");
        inPlace = TRUE;
    } else {
        providerOurs = ExNlaInstallNameSpace();
        TrustLog(providerOurs ? "nla: name space provider registered"
                              : "nla: name space provider could not be registered");
        inPlace = providerOurs;
    }
    if (!ExNlaFriendlyNamesKeyExists())
        keyOurs = ExNlaCreateFriendlyNamesKey();
    if (record) {
        RegSetDword(record, L"NlaNameSpace", providerOurs ? 1u : 0u);
        RegSetDword(record, L"NlaFriendlyNamesKey", keyOurs ? 1u : 0u);
    }
    LogResult(EX_STR_V_NLA, inPlace);
    if (!inPlace) g_problems++;
}

static void RemoveNetworkLocationAwareness(void)
{
    static WCHAR libraryPath[EXNLAREG_PATH_CAPACITY];
    if (ExNlaFindNameSpace(libraryPath, EXNLAREG_PATH_CAPACITY) && ExNlaIsExWrapperProvider(libraryPath))
        TrustLog(ExNlaUninstallNameSpace() ? "nla: name space provider removed"
                                           : "nla: name space provider could not be removed");
    if (RegGetExWrapperDword(L"NlaFriendlyNamesKey") == 1 && ExNlaFriendlyNamesKeyExists())
        TrustLog(ExNlaRemoveFriendlyNamesKey() ? "nla: friendly-names key removed"
                                               : "nla: friendly-names key could not be removed");
    ExNlaRemoveEmptyUserFriendlyNamesKey();
}

/*===========================================================================
  Section 10g -- ExWrapper's kernel-mode part: ExNtos.sys.

  What Windows XP's kernel does for every program and no user-mode code can
  do in its place (modules/exntos/exntos.c): today Windows XP's processor
  feature SSE2 in the shared user data (DEFERRED_LOWLEVEL.md, A9), Windows
  XP's kernel exports for drivers built for Windows XP (A19, A21), ... The
  driver goes to system32\drivers and is registered as the kernel driver
  service "ExNtos", a boot-start driver (SERVICE_BOOT_START: the OS loader
  loads it with the boot drivers, every boot), and started at once so this
  session has it too. On an upgrade the running driver is stopped first -- it
  then puts back what it set -- so the new file replaces the old one, and
  started again.

  Boot start, in the load order group "System Reserved" -- the first group of
  Windows 2000's ServiceGroupOrder (and of Windows XP's) -- because Windows
  XP's names must be in the kernel's tables before the kernel loads any
  driver built for Windows XP: the kernel binds a driver's imports when it
  loads it, and loads the system-start drivers group by group (Kaspersky
  Anti-Virus's file system filter in "FSFilter Activity Monitor", its hooking
  driver in "Port") and the Plug and Play drivers as it finds their devices
  -- the class filters among them (Kaspersky's keyboard and mouse filters, a
  driver that does not load there leaves the keyboard without its stack).
  The kernel starts the boot drivers before all of these; ExNtos publishes
  what needs no file in its DriverEntry and the rest in the boot-driver
  reinitialization, still before them (modules/exntos/exntos.c), and starts
  the boot drivers built for Windows XP that the OS loader -- which binds
  boot drivers against the kernel's file -- left out
  (exntos_bootdrivers.c). An upgrade moves an earlier installation's service
  to boot start, into the group -- naming the image path again: Windows
  2000's service controller, asked to make a service boot-start without a
  new image path, converts the one it has to a path under \SystemRoot
  (RChangeServiceConfigW -> ScConvertToBootPathName, services.exe
  5.0.2195.6700), which knows absolute paths only and refuses the relative
  one Windows writes for its own drivers (ERROR_INVALID_ENVIRONMENT); given
  the path, it keeps it as it is (ScCanonDriverImagePath).

  Once the driver has put Windows XP's fast system calls in service it cannot
  be stopped until the restart, as Windows XP's kernel keeps its own
  (modules/exntos/exntos_fastcall.c, STOPPING): an upgrade then puts the new
  file in place as for any file in use -- the running one renamed aside and
  deleted at the restart -- and the new driver runs from the restart.

  A service of that name counts as ExWrapper's when an earlier installation
  recorded it ("KernelDriver" in the install record) -- or, the record
  aside, when it is the very service this installer creates: a kernel
  driver with ExWrapper's display name and image path. An install that
  stopped part-way (a crash, DEFERRED_LOWLEVEL.md B42) leaves its service
  without the record's entry, and a Recovery Console "disable ExNtos" may
  have disabled it since; Setup then makes it a boot driver again. Any other
  program's service of that name is left alone. The uninstall stops
  ExWrapper's driver, deletes its service and removes the file (at the
  restart, should Windows still hold it). A driver that cannot be stopped is first set to SERVICE_DISABLED: the
  OS loader starts boot drivers itself, before the service control manager
  deletes a service marked for deletion, so without that the restart would
  load it once more and keep its file from being deleted.

  As Windows XP's atapi.sys, the driver remembers in the registry key of an
  IDE channel that the channel has no second drive (exntos_idesearch.c:
  SlaveDeviceDetectionTimeout = 1). The next start would learn it; Setup
  writes it at once where Windows 2000's own record of its last search
  (MasterDeviceType, SlaveDeviceType) says the same, so that the restart it
  asks for is a quick one already. Windows 2000 never reads the value; the
  uninstall takes it away from every channel. Another number was put there by
  somebody else and stays.
===========================================================================*/
#define EXNTOS_SERVICE_NAME         L"ExNtos"
#define EXNTOS_DISPLAY_NAME         L"ExWrapper kernel additions"
#define EXNTOS_FILE_NAME            L"ExNtos.sys"
/* ImagePath as Windows writes it for its own kernel drivers: relative to the
   Windows folder, whatever its name and drive. */
#define EXNTOS_IMAGE_PATH           L"System32\\drivers\\ExNtos.sys"
/* The first load order group of ServiceGroupOrder on Windows 2000 and XP
   alike (an English group name, the same on every localized Windows). */
#define EXNTOS_LOAD_ORDER_GROUP     L"System Reserved"

#define SC_MANAGER_ALL_ACCESS_      0x000F003FUL
#define SERVICE_ALL_ACCESS_         0x000F01FFUL
#define SERVICE_KERNEL_DRIVER_      0x00000001UL
#define SERVICE_BOOT_START_         0x00000000UL
#define SERVICE_AUTO_START_         0x00000002UL
#define SERVICE_DEMAND_START_       0x00000003UL
#define SERVICE_DISABLED_           0x00000004UL
#define SERVICE_NO_CHANGE_          0xFFFFFFFFUL
#define SERVICE_ERROR_NORMAL_       0x00000001UL
#define SERVICE_CONTROL_STOP_       0x00000001UL
#define SERVICE_STOPPED_            0x00000001UL
#define SERVICE_RUNNING_            0x00000004UL
#define ERROR_SERVICE_ALREADY_RUNNING_  1056UL

/* The devices of the class "hard disk controllers" (GUID_DEVCLASS_HDC), the
   IDE channels among them: one key each, named by a number. */
#define DISK_CONTROLLERS_KEY        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E96A-E325-11CE-BFC1-08002BE10318}"
#define SLAVE_DETECTION_VALUE       L"SlaveDeviceDetectionTimeout"
#define SLAVE_DETECTION_LEARNED     1UL

/* SERVICE_STATUS: dwServiceType, dwCurrentState, ... (seven DWORDs). */
typedef struct { DWORD serviceType, currentState, controlsAccepted, win32ExitCode,
                 serviceSpecificExitCode, checkPoint, waitHint; } SERVICE_STATUS_;

static void KernelDriverPath(WCHAR *path)
{
    static WCHAR driversDir[520];
    PathJoin(driversDir, g_sysDir, L"drivers");
    PathJoin(path, driversDir, EXNTOS_FILE_NAME);
}

/* Stop the driver and wait (briefly) until the service reports it stopped.
   TRUE once it is not running; FALSE while it still runs -- a driver whose
   fast system calls are in service refuses the stop (see above). */
static BOOL StopKernelDriver(HANDLE service)
{
    SERVICE_STATUS_ status;
    int wait;
    if (QueryServiceStatus(service, &status) && status.currentState == SERVICE_STOPPED_) return TRUE;
    if (!ControlService(service, SERVICE_CONTROL_STOP_, &status)) {
        TrustLog("kernel driver: ExNtos stays until the restart");
        return FALSE;
    }
    for (wait = 0; wait < 50; wait++) {
        if (QueryServiceStatus(service, &status) && status.currentState == SERVICE_STOPPED_) return TRUE;
        Sleep(100);
    }
    return FALSE;
}

/* Is the existing ExNtos service ExWrapper's own (see above)? The buffer
   QueryServiceConfigW fills must be aligned as the structure is: the RPC
   runtime puts the structure at the next aligned address while advapi32
   reads it -- and turns its string offsets into pointers -- from the address
   it was given, so a byte buffer at an odd place crashes inside advapi32
   (it did: lab session 47, the stopped install's service). */
static BOOL KernelDriverServiceIsExWrappers(HANDLE service)
{
    static union {
        QUERY_SERVICE_CONFIGW config;               /* the structure's own alignment */
        BYTE                  bytes[4096];          /* room for its strings after it  */
    } configBuffer;
    QUERY_SERVICE_CONFIGW *config = &configBuffer.config;
    DWORD bytesNeeded = 0;
    if (RegGetExWrapperDword(L"KernelDriver") == 1) return TRUE;
    if (!QueryServiceConfigW(service, config, sizeof(configBuffer), &bytesNeeded)) return FALSE;
    return config->dwServiceType == SERVICE_KERNEL_DRIVER_ &&
           config->lpDisplayName != 0 && WSameText(config->lpDisplayName, EXNTOS_DISPLAY_NAME) &&
           config->lpBinaryPathName != 0 && WSameFileName(config->lpBinaryPathName, EXNTOS_IMAGE_PATH);
}

/* A device key's REG_DWORD value; FALSE when there is none. */
static BOOL ReadDeviceDword(HKEY device, const WCHAR *valueName, DWORD *value)
{
    DWORD type = 0, size = sizeof(*value);
    return RegQueryValueExW(device, valueName, 0, &type, (BYTE *)value, &size) == ERROR_SUCCESS && type == REG_DWORD;
}

/* The channel's last search found a master and no slave: the short limit
   from the next start on, as the driver learns it itself. */
static void LearnFromLastIdeSearch(HKEY device)
{
    DWORD masterType, slaveType, seconds;
    if (ReadDeviceDword(device, L"MasterDeviceType", &masterType) && masterType != 0 &&
        ReadDeviceDword(device, L"SlaveDeviceType", &slaveType) && slaveType == 0 &&
        !ReadDeviceDword(device, SLAVE_DETECTION_VALUE, &seconds))
        RegSetDword(device, SLAVE_DETECTION_VALUE, SLAVE_DETECTION_LEARNED);
}

static void ForgetLearnedIdeTimeLimit(HKEY device)
{
    DWORD seconds;
    if (ReadDeviceDword(device, SLAVE_DETECTION_VALUE, &seconds) && seconds == SLAVE_DETECTION_LEARNED)
        RegDeleteValueW(device, SLAVE_DETECTION_VALUE);
}

/* The class's "Properties" key belongs to the system alone and is passed by,
   as is every key that cannot be opened. */
static void ForEachDiskController(void (*action)(HKEY device))
{
    WCHAR name[64];
    HKEY devices, device;
    DWORD index, length;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, DISK_CONTROLLERS_KEY, 0, KEY_READ, &devices) != ERROR_SUCCESS) return;
    for (index = 0; ; index++) {
        length = sizeof(name) / sizeof(name[0]);
        if (RegEnumKeyExW(devices, index, name, &length, 0, 0, 0, 0) != ERROR_SUCCESS) break;
        if (RegOpenKeyExW(devices, name, 0, KEY_READ | KEY_WRITE, &device) != ERROR_SUCCESS) continue;
        action(device);
        RegCloseKey(device);
    }
    RegCloseKey(devices);
}

static void InstallKernelDriver(HKEY record)
{
    static WCHAR source[520], mediaDrivers[520], target[520];
    BOOL ours = FALSE;
    BOOL copied, running = FALSE;
    HANDLE manager, service;

    PathJoin(mediaDrivers, g_mediaDir, L"drivers");
    PathJoin(source, mediaDrivers, EXNTOS_FILE_NAME);
    if (!FileExists(source)) return;                       /* a package without it */
    KernelDriverPath(target);

    manager = OpenSCManagerW(0, 0, SC_MANAGER_ALL_ACCESS_);
    if (manager == 0) { LogResult(EX_STR_V_KERNEL_FEATURES, FALSE); return; }
    service = OpenServiceW(manager, EXNTOS_SERVICE_NAME, SERVICE_ALL_ACCESS_);
    if (service != 0) ours = KernelDriverServiceIsExWrappers(service);
    if (service != 0 && !ours) {
        TrustLog("kernel driver: a service named ExNtos belongs to another program; kept");
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        LogResult(EX_STR_V_KERNEL_FEATURES, FALSE);
        return;
    }
    if (service != 0) StopKernelDriver(service);           /* an upgrade: free the file */

    copied = CopyOne(source, target);
    if (copied && service == 0)
        service = CreateServiceW(manager, EXNTOS_SERVICE_NAME, EXNTOS_DISPLAY_NAME, SERVICE_ALL_ACCESS_,
                                 SERVICE_KERNEL_DRIVER_, SERVICE_BOOT_START_, SERVICE_ERROR_NORMAL_,
                                 EXNTOS_IMAGE_PATH, EXNTOS_LOAD_ORDER_GROUP, 0, 0, 0, 0);
    else if (service != 0 &&
             !ChangeServiceConfigW(service, SERVICE_NO_CHANGE_, SERVICE_BOOT_START_, SERVICE_NO_CHANGE_,
                                   EXNTOS_IMAGE_PATH, EXNTOS_LOAD_ORDER_GROUP, 0, 0, 0, 0, 0))
        TrustLogError("kernel driver: ExNtos could not be made a boot driver of its load order group",
                      GetLastError());
    if (service != 0) {
        /* Started (again) also when an upgrade could not copy the new file:
           the machine then keeps the driver it had. */
        ours = TRUE;
        running = StartServiceW(service, 0, 0) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING_;
        TrustLog(running ? "kernel driver: ExNtos started" : "kernel driver: ExNtos could not be started");
        CloseServiceHandle(service);
        ForEachDiskController(LearnFromLastIdeSearch);
    }
    CloseServiceHandle(manager);
    if (record) RegSetDword(record, L"KernelDriver", ours ? 1u : 0u);
    LogResult(EX_STR_V_KERNEL_FEATURES, copied && running);
}

static void RemoveKernelDriver(void)
{
    static WCHAR target[520];
    HANDLE manager, service;
    if (RegGetExWrapperDword(L"KernelDriver") != 1) return;
    ForEachDiskController(ForgetLearnedIdeTimeLimit);
    manager = OpenSCManagerW(0, 0, SC_MANAGER_ALL_ACCESS_);
    if (manager != 0) {
        service = OpenServiceW(manager, EXNTOS_SERVICE_NAME, SERVICE_ALL_ACCESS_);
        if (service != 0) {
            /* The driver puts back what it set as it stops; one that stays
               until the restart must not start again then. */
            if (!StopKernelDriver(service) &&
                !ChangeServiceConfigW(service, SERVICE_NO_CHANGE_, SERVICE_DISABLED_, SERVICE_NO_CHANGE_,
                                      0, 0, 0, 0, 0, 0, 0))
                TrustLog("kernel driver: ExNtos could not be disabled");
            TrustLog(DeleteService(service) ? "kernel driver: ExNtos removed"
                                            : "kernel driver: ExNtos could not be removed");
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
    }
    KernelDriverPath(target);
    if (FileExists(target) && !DeleteFileW(target)) ScheduleDelete(target);
}

/*===========================================================================
  Section 10h -- Windows XP's session-change notifications: ExWinlogon.dll,
  ExWrapper's winlogon notification package (include/exsession.h).

  Windows XP tells services (SERVICE_CONTROL_SESSIONCHANGE) and windows
  (WM_WTSSESSION_CHANGE) when a user logs on, logs off, locks or unlocks the
  workstation; Windows 2000's winlogon tells only its notification packages.
  ExWinlogon.dll -- copied to system32 with the other modules -- is
  registered as one: winlogon loads it at the next start and calls its
  handlers on a thread of their own (Asynchronous = 1), as the LocalSystem
  account (Impersonate = 0). Each handler records its event under
  SOFTWARE\ExWrapper\SessionChange, which the install creates so that the
  services that start before the first logon find it; ExAdvapi and ExUser
  tell the services and windows of every process.

  The package key is ExWrapper's when an earlier installation recorded it
  ("SessionNotify" in the install record) or when it names ExWinlogon.dll;
  another program's key of that name is left alone. The uninstall removes
  ExWrapper's key before the restart, so the next winlogon no longer looks
  for the DLL (removed at that restart when winlogon still holds it); the
  record key goes with the install record.
===========================================================================*/
#define EXWINLOGON_NOTIFY_KEY     L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify\\ExWrapper"
#define EXWINLOGON_DLL_NAME       L"ExWinlogon.dll"

/* TRUE when the package key names ExWrapper's DLL. */
static BOOL SessionNotifyKeyIsOurs(void)
{
    WCHAR dllName[64];
    DWORD type = 0, size = sizeof(dllName) - sizeof(WCHAR);
    HKEY key;
    BOOL ours = FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, EXWINLOGON_NOTIFY_KEY, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return FALSE;
    if (RegQueryValueExW(key, L"DllName", 0, &type, (BYTE *)dllName, &size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        dllName[size / sizeof(WCHAR)] = 0;
        ours = WSameFileName(dllName, EXWINLOGON_DLL_NAME);
    }
    RegCloseKey(key);
    return ours;
}

static BOOL SessionNotifyKeyExists(void)
{
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, EXWINLOGON_NOTIFY_KEY, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return FALSE;
    RegCloseKey(key);
    return TRUE;
}

static void InstallSessionNotifications(HKEY record)
{
    static const struct { const WCHAR *event; const WCHAR *handler; } kHandlers[] = {
        { L"Logon",  L"ExWinlogonLogon"  },
        { L"Logoff", L"ExWinlogonLogoff" },
        { L"Lock",   L"ExWinlogonLock"   },
        { L"Unlock", L"ExWinlogonUnlock" },
    };
    static WCHAR dllPath[520];
    BOOL ours = RegGetExWrapperDword(L"SessionNotify") == 1 || SessionNotifyKeyIsOurs();
    BOOL registered = FALSE;
    HKEY key, recordKey;
    unsigned i;

    PathJoin(dllPath, g_sysDir, EXWINLOGON_DLL_NAME);
    if (!FileExists(dllPath)) return;                       /* a package without it */

    /* The record the handlers write, so that every service finds it. */
    if (OpenHklmWrite(L"SOFTWARE\\ExWrapper\\SessionChange", &recordKey)) RegCloseKey(recordKey);

    if (SessionNotifyKeyExists() && !ours) {
        TrustLog("session notifications: a winlogon package named ExWrapper belongs to another program; kept");
    } else if (OpenHklmWrite(EXWINLOGON_NOTIFY_KEY, &key)) {
        RegSetValueExW(key, L"DllName", 0, REG_EXPAND_SZ, (const BYTE *)EXWINLOGON_DLL_NAME,
                       sizeof(EXWINLOGON_DLL_NAME));
        for (i = 0; i < sizeof(kHandlers) / sizeof(kHandlers[0]); i++)
            RegSetSz(key, kHandlers[i].event, kHandlers[i].handler);
        RegSetDword(key, L"Asynchronous", 1);
        RegSetDword(key, L"Impersonate", 0);
        RegCloseKey(key);
        ours = registered = TRUE;
        TrustLog("session notifications: ExWinlogon registered with winlogon");
    }
    if (record) RegSetDword(record, L"SessionNotify", ours ? 1u : 0u);
    LogResult(EX_STR_V_SESSION_NOTIFY, registered);
    if (!registered) g_problems++;
}

static void RemoveSessionNotifications(void)
{
    if (RegGetExWrapperDword(L"SessionNotify") != 1 && !SessionNotifyKeyIsOurs()) return;
    TrustLog(RegDeleteKeyW(HKEY_LOCAL_MACHINE, EXWINLOGON_NOTIFY_KEY) == ERROR_SUCCESS
                 ? "session notifications: ExWinlogon unregistered from winlogon"
                 : "session notifications: the winlogon package key could not be removed");
}

/*===========================================================================
  Section 10o -- Windows XP's service start order for the logon: the security
  accounts manager before everybody else's services, and the registry of event
  trace providers and the network connections ready before the first program asks
  for them.

  THE LOGON
  winlogon lets nobody log on until the service "SamSs" runs; it waits up to 15
  seconds for it. Windows 2000 starts that service late: SamSs has no load
  order group, so the service controller comes to it only among the rest, one
  after the other in alphabetical order. Every service whose name comes first
  is started before it, and the service controller waits for each to report in.
  A service that takes its time holds up the logon for as long: AnyDesk's
  unpacks itself for three thousand million instructions before it reports in,
  on Windows XP exactly as on Windows 2000 (measured on both).

  Windows XP SP3 has SamSs in the load order group "LocalValidation" and
  dependent on RPCSS, the other service winlogon waits for. This section gives
  Windows 2000 the same two settings -- plain service configuration, which
  Windows 2000's own service controller has always understood -- and the group
  its place in the list the controller works through
  (HKLM\SYSTEM\CurrentControlSet\Control\ServiceGroupOrder, "List"):

    * Windows XP has the group before those of the network. Windows 2000 loads
      afd.sys, which RPCSS needs to listen on the network, with the group
      "TDI", so the group goes further down here: right before "SpoolerGroup",
      the place at which Windows 2000 starts RPCSS today, for the spooler.
    * Without a "SpoolerGroup" in the list it goes behind "PlugPlay", and
      without that to the end: still before the services without a group.

  THE DESKTOP
  A program that can write event traces registers as a provider when it starts
  (advapi32's RegisterTraceGuids). Windows XP registers it in the kernel
  (\\.\WMIDataDevice): nothing has to be started, nobody waits. Windows 2000
  keeps the providers in a service, "Wmi" (wmicore.dll in services.exe), that
  starts on demand -- and a demand costs far more than the start: advapi32 (SP4
  and Update Rollup 1, 0x340C) first waits until the service controller's
  database is not locked, asking again after 50, 100, 150 ... milliseconds. While
  Windows starts, the database stays locked until the last automatic service has
  reported in: the Workstation service with the network's address, then the
  Browser and the Messenger, and whatever else is installed.

  Microsoft Office 2010 brings such a program into Explorer itself: GROOVEEX.DLL,
  the shell extension of SharePoint Workspace (Groove), registers its provider
  while Explorer starts, before the desktop is there. A user looked at an empty
  screen for about 15 seconds after the startup sound, and for 40 in the start he
  recorded (test/logonrecorder.c): Explorer's main thread was in that loop until
  the Messenger service, the last one, ran.

  Windows 2000's own service does what Windows XP's kernel does; it only has to be
  there from the start, as the kernel is. So it starts with the system here, in
  the last load order group before SamSs's: it runs before anybody can log on, and
  no program of a logon ever comes to the loop.

  THE NETWORK ICON
  The icon of a network connection, next to the clock, is Explorer's, and Explorer
  asks the service "Netman" (Network Connections) for the connections as soon as
  it runs. On Windows XP that service is there from the start: the firewall
  service (SharedAccess), which starts with the system, needs it. On Windows 2000
  the demand of Explorer starts it, and a demand waits for the service controller
  -- until all automatic services have been started, or, since the controller
  serves programs in between (modules/exadvapi/exadvapi_servicestart.c), at least
  until it is done with the service it is starting: one that takes its time
  before it reports in, as AnyDesk's does, holds the icon up for as long.

  So Netman starts with the system here, too, in the load order group behind
  SamSs's ("SpoolerGroup"): the logon does not wait for it, and it runs when
  Explorer asks. Where the list has no such group behind SamSs's, it starts among
  the services without a group.

  Safe Mode is not affected: there the service controller looks each service up
  by its own name under Control\SafeBoot. SamSs and Wmi are not among them on
  either system; Netman is, for Safe Mode with networking, on both.

  What a machine already has stays: a group or a dependency somebody else gave a
  service, a "LocalValidation" that is in the list, a service that somebody has
  disabled. The install record's "LogonServiceOrder" says which of the settings
  this installation made, and the uninstall takes exactly those back. Service and
  group names are the same in every language of Windows.
===========================================================================*/
#define SAMSS_SERVICE_KEY          L"SYSTEM\\CurrentControlSet\\Services\\SamSs"
#define TRACE_SERVICE_KEY          L"SYSTEM\\CurrentControlSet\\Services\\Wmi"
#define CONNECTIONS_SERVICE_KEY    L"SYSTEM\\CurrentControlSet\\Services\\Netman"
#define SERVICE_GROUP_ORDER_KEY    L"SYSTEM\\CurrentControlSet\\Control\\ServiceGroupOrder"
#define LOGON_SERVICE_GROUP        L"LocalValidation"
#define LOGON_SERVICE_DEPENDENCY   L"RPCSS"

#ifndef ERROR_MORE_DATA
#define ERROR_MORE_DATA            234L
#endif
#ifndef ERROR_FILE_NOT_FOUND
#define ERROR_FILE_NOT_FOUND       2L
#endif

/* "LogonServiceOrder" in the install record: the settings made here. */
#define LOGON_ORDER_GROUP_SET       0x01u    /* SamSs: Group                       */
#define LOGON_ORDER_DEPENDENCY_SET  0x02u    /* SamSs: DependOnService             */
#define LOGON_ORDER_LIST_ENTRY      0x04u    /* SamSs's group in the list          */
#define LOGON_ORDER_TRACE_GROUP_SET 0x08u    /* Wmi: Group                         */
#define LOGON_ORDER_TRACE_START_SET 0x10u    /* Wmi: Start, automatic for on demand */
#define LOGON_ORDER_CONNECTIONS_GROUP_SET 0x20u  /* Netman: Group                         */
#define LOGON_ORDER_CONNECTIONS_START_SET 0x40u  /* Netman: Start, automatic for on demand */

static DWORD ReadHklmDword(const WCHAR *subKey, const WCHAR *name);      /* Section 10i, below */

/* A list of texts of the registry (REG_MULTI_SZ) in memory, with room for one
   entry more. Entries are compared without regard to case. */
typedef struct {
    HKEY         key;
    const WCHAR *valueName;
    WCHAR       *text;                       /* strings, each with its terminator ...  */
    DWORD        characters;                 /* ... this many, without the final empty one */
} TEXT_LIST;
#define TEXT_LIST_ENTRY_ROOM       64        /* characters of the one more, with its terminator */

/* A value that is missing is an empty list; one of another type is none. */
static BOOL OpenTextList(TEXT_LIST *list, const WCHAR *keyName, const WCHAR *valueName)
{
    DWORD type = REG_MULTI_SZ, bytes = 0, at = 0, length;
    LONG found;
    list->valueName = valueName;
    list->text = 0;
    list->characters = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyName, 0, KEY_READ | KEY_WRITE, &list->key) != ERROR_SUCCESS) return FALSE;
    found = RegQueryValueExW(list->key, valueName, 0, &type, 0, &bytes);
    if (found != ERROR_SUCCESS) bytes = 0;
    if ((found == ERROR_SUCCESS && type == REG_MULTI_SZ) || found == ERROR_FILE_NOT_FOUND)
        list->text = (WCHAR *)VirtualAlloc(0, bytes + (TEXT_LIST_ENTRY_ROOM + 2) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (list->text != 0 && bytes != 0 &&
        RegQueryValueExW(list->key, valueName, 0, &type, (BYTE *)list->text, &bytes) != ERROR_SUCCESS) {
        VirtualFree(list->text, 0, MEM_RELEASE);
        list->text = 0;
    }
    if (list->text == 0) {
        RegCloseKey(list->key);
        return FALSE;
    }
    /* The memory behind the value is zero, so a list that lacks its end is
       still read as one. */
    while (at < bytes / sizeof(WCHAR) && (length = WLen(list->text + at)) != 0) at += length + 1;
    list->characters = at;
    return TRUE;
}

static void CloseTextList(TEXT_LIST *list)
{
    VirtualFree(list->text, 0, MEM_RELEASE);
    RegCloseKey(list->key);
}

/* Where an entry begins in the list; FALSE when it is not there. */
static BOOL FindInTextList(const TEXT_LIST *list, const WCHAR *entry, DWORD *position)
{
    DWORD at;
    for (at = 0; at < list->characters; at += WLen(list->text + at) + 1) {
        if (WSameFileName(list->text + at, entry)) { *position = at; return TRUE; }
    }
    return FALSE;
}

/* An entry of fewer than TEXT_LIST_ENTRY_ROOM characters put in at `position`. */
static void InsertIntoTextList(TEXT_LIST *list, DWORD position, const WCHAR *entry)
{
    const DWORD characters = WLen(entry) + 1;               /* with its terminator */
    DWORD index;
    for (index = list->characters; index > position; index--) list->text[index - 1 + characters] = list->text[index - 1];
    for (index = 0; index < characters; index++) list->text[position + index] = entry[index];
    list->characters += characters;
}

static void RemoveFromTextList(TEXT_LIST *list, DWORD position)
{
    const DWORD characters = WLen(list->text + position) + 1;
    DWORD index;
    for (index = position; index + characters < list->characters; index++) list->text[index] = list->text[index + characters];
    list->characters -= characters;
}

/* A list without an entry is no value at all. */
static BOOL WriteTextList(TEXT_LIST *list)
{
    if (list->characters == 0) return RegDeleteValueW(list->key, list->valueName) == ERROR_SUCCESS;
    list->text[list->characters] = 0;                      /* the empty string that ends the list */
    return RegSetValueExW(list->key, list->valueName, 0, REG_MULTI_SZ, (const BYTE *)list->text,
                          (list->characters + 1) * sizeof(WCHAR)) == ERROR_SUCCESS;
}

/* The service controller's list of load order groups; every Windows has one. */
static BOOL OpenGroupOrder(TEXT_LIST *order)
{
    if (!OpenTextList(order, SERVICE_GROUP_ORDER_KEY, L"List")) return FALSE;
    if (order->characters != 0) return TRUE;
    CloseTextList(order);
    return FALSE;
}

/* Puts LOGON_SERVICE_GROUP into the list unless it is there; *added says
   whether it was put in now. */
static BOOL AddLogonGroupToOrder(BOOL *added)
{
    TEXT_LIST order;
    DWORD position;
    BOOL written = TRUE;

    *added = FALSE;
    if (!OpenGroupOrder(&order)) return FALSE;
    if (!FindInTextList(&order, LOGON_SERVICE_GROUP, &position)) {
        if (!FindInTextList(&order, L"SpoolerGroup", &position)) {
            if (FindInTextList(&order, L"PlugPlay", &position)) position += WLen(order.text + position) + 1;
            else position = order.characters;
        }
        InsertIntoTextList(&order, position, LOGON_SERVICE_GROUP);
        *added = written = WriteTextList(&order);
    }
    CloseTextList(&order);
    return written;
}

static void RemoveLogonGroupFromOrder(void)
{
    TEXT_LIST order;
    DWORD position;
    if (!OpenGroupOrder(&order)) return;
    if (FindInTextList(&order, LOGON_SERVICE_GROUP, &position)) {
        RemoveFromTextList(&order, position);
        TrustLog(WriteTextList(&order) ? "logon service order: the group left the service controller's list"
                                       : "logon service order: the group could not be taken from the list");
    }
    CloseTextList(&order);
}

/* TRUE when a text value of a service's key holds something. */
static BOOL ServiceHasText(HKEY service, const WCHAR *valueName)
{
    WCHAR first = 0;
    DWORD type = 0, bytes = sizeof(first);
    LONG result = RegQueryValueExW(service, valueName, 0, &type, (BYTE *)&first, &bytes);
    return result == ERROR_MORE_DATA || (result == ERROR_SUCCESS && first != 0);
}

/* The first of these load order groups that the service controller comes to
   before SamSs's group (beforeLogon) or after it; NULL when there is none. */
static const WCHAR *ServiceGroupBesideLogon(const WCHAR *const *candidates, DWORD candidateCount, BOOL beforeLogon)
{
    const WCHAR *group = 0;
    TEXT_LIST order;
    DWORD logonPosition, position, index;
    if (!OpenGroupOrder(&order)) return 0;
    if (FindInTextList(&order, LOGON_SERVICE_GROUP, &logonPosition)) {
        for (index = 0; index < candidateCount && group == 0; index++)
            if (FindInTextList(&order, candidates[index], &position) && (position < logonPosition) == beforeLogon)
                group = candidates[index];
    }
    CloseTextList(&order);
    return group;
}

/* A service that Windows 2000 starts on demand and that starts with the system
   here, in a load order group beside SamSs's. */
typedef struct {
    const WCHAR *serviceKey;
    const WCHAR *groups[2];                  /* of those Windows 2000 has services in, the nearest first */
    BOOL         beforeLogon;                /* before SamSs, or right behind it                         */
    BOOL         needsGroup;                 /* of no use among the services without a group             */
    DWORD        groupSetBit, startSetBit;   /* in "LogonServiceOrder"                                   */
    const char  *startsEarlyMessage, *failureMessage, *disabledMessage, *restoredMessage;
} EARLY_SERVICE;

/* "PlugPlay" comes before SamSs's group in Windows 2000's own list; "Event log",
   the first group of them all, where the list has "LocalValidation" at Windows
   XP's place, before the network. */
static const EARLY_SERVICE kTraceService = {
    TRACE_SERVICE_KEY, { L"PlugPlay", L"Event log" }, TRUE, TRUE,
    LOGON_ORDER_TRACE_GROUP_SET, LOGON_ORDER_TRACE_START_SET,
    "logon service order: trace providers can register from the start (service Wmi), as on Windows XP",
    "logon service order: the Wmi service could not be given an early start",
    "logon service order: the Wmi service is disabled, and stays so",
    "logon service order: the Wmi service as Windows 2000 had it"
};
static const EARLY_SERVICE kConnectionsService = {
    CONNECTIONS_SERVICE_KEY, { L"SpoolerGroup", L"NetDDEGroup" }, FALSE, FALSE,
    LOGON_ORDER_CONNECTIONS_GROUP_SET, LOGON_ORDER_CONNECTIONS_START_SET,
    "logon service order: the network connections are there from the start (service Netman), as on Windows XP",
    "logon service order: the Netman service could not be given an early start",
    "logon service order: the Netman service is disabled, and stays so",
    "logon service order: the Netman service as Windows 2000 had it"
};

/* Lets a service start with the system; what this changes is noted in *changes.
   TRUE when it will start early, and when somebody has disabled it: that is the
   administrator's decision. */
static BOOL StartServiceWithSystem(const EARLY_SERVICE *early, DWORD *changes)
{
    const WCHAR *group = ServiceGroupBesideLogon(early->groups, sizeof(early->groups) / sizeof(early->groups[0]),
                                                 early->beforeLogon);
    DWORD startType = ReadHklmDword(early->serviceKey, L"Start");
    HKEY service;
    BOOL startsEarly;

    if (startType == SERVICE_DISABLED_) {
        TrustLog(early->disabledMessage);
        return TRUE;
    }
    if ((group == 0 && early->needsGroup) ||
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, early->serviceKey, 0, KEY_READ | KEY_WRITE, &service) != ERROR_SUCCESS) {
        TrustLog(early->failureMessage);
        return FALSE;
    }
    if (group != 0 && !ServiceHasText(service, L"Group")) {
        RegSetSz(service, L"Group", group);
        if (ServiceHasText(service, L"Group")) *changes |= early->groupSetBit;
    }
    if (startType == SERVICE_DEMAND_START_ && (!early->needsGroup || ServiceHasText(service, L"Group"))) {
        RegSetDword(service, L"Start", SERVICE_AUTO_START_);
        if (ReadHklmDword(early->serviceKey, L"Start") == SERVICE_AUTO_START_) *changes |= early->startSetBit;
    }
    startsEarly = ReadHklmDword(early->serviceKey, L"Start") == SERVICE_AUTO_START_ &&
                  (!early->needsGroup || ServiceHasText(service, L"Group"));
    RegCloseKey(service);
    TrustLog(startsEarly ? early->startsEarlyMessage : early->failureMessage);
    return startsEarly;
}

/* The service as Windows 2000 had it. A start type that somebody has chosen
   since the installation stays. */
static void StartServiceOnDemand(const EARLY_SERVICE *early, DWORD changes)
{
    HKEY service;
    if ((changes & (early->groupSetBit | early->startSetBit)) == 0 ||
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, early->serviceKey, 0, KEY_READ | KEY_WRITE, &service) != ERROR_SUCCESS) return;
    if ((changes & early->startSetBit) != 0 && ReadHklmDword(early->serviceKey, L"Start") == SERVICE_AUTO_START_)
        RegSetDword(service, L"Start", SERVICE_DEMAND_START_);
    if ((changes & early->groupSetBit) != 0) RegDeleteValueW(service, L"Group");
    RegCloseKey(service);
    TrustLog(early->restoredMessage);
}

static void InstallLogonServiceOrder(HKEY record)
{
    /* DependOnService is a list of strings: one name, then the empty string. */
    static const WCHAR dependencyList[] = LOGON_SERVICE_DEPENDENCY L"\0";
    DWORD changes = RegGetExWrapperDword(L"LogonServiceOrder");
    BOOL inList, addedToList = FALSE, inGroup = FALSE, tracesFromStart, connectionsFromStart;
    HKEY samService;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SAMSS_SERVICE_KEY, 0, KEY_READ | KEY_WRITE, &samService) != ERROR_SUCCESS) {
        TrustLog("logon service order: this Windows has no SamSs service");
        return;
    }
    inList = AddLogonGroupToOrder(&addedToList);
    if (addedToList) changes |= LOGON_ORDER_LIST_ENTRY;
    if (ServiceHasText(samService, L"Group")) {
        inGroup = TRUE;                                    /* ours of an earlier installation, or somebody else's */
    } else if (inList) {
        RegSetSz(samService, L"Group", LOGON_SERVICE_GROUP);
        inGroup = ServiceHasText(samService, L"Group");
        if (inGroup) changes |= LOGON_ORDER_GROUP_SET;
    }
    if (inGroup && !ServiceHasText(samService, L"DependOnService") &&
        RegSetValueExW(samService, L"DependOnService", 0, REG_MULTI_SZ, (const BYTE *)dependencyList,
                       sizeof(dependencyList)) == ERROR_SUCCESS)
        changes |= LOGON_ORDER_DEPENDENCY_SET;
    RegCloseKey(samService);
    TrustLog(inList && inGroup ? "logon service order: SamSs starts before the services without a group, as on Windows XP"
                               : "logon service order: could not be set");
    tracesFromStart = StartServiceWithSystem(&kTraceService, &changes);
    connectionsFromStart = StartServiceWithSystem(&kConnectionsService, &changes);
    if (record) RegSetDword(record, L"LogonServiceOrder", changes);
    LogResult(EX_STR_V_LOGON_ORDER, inList && inGroup && tracesFromStart && connectionsFromStart);
}

static void RemoveLogonServiceOrder(void)
{
    DWORD changes = RegGetExWrapperDword(L"LogonServiceOrder");
    HKEY samService;
    if (changes == 0) return;
    if ((changes & (LOGON_ORDER_GROUP_SET | LOGON_ORDER_DEPENDENCY_SET)) != 0 &&
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, SAMSS_SERVICE_KEY, 0, KEY_READ | KEY_WRITE, &samService) == ERROR_SUCCESS) {
        if ((changes & LOGON_ORDER_GROUP_SET) != 0) RegDeleteValueW(samService, L"Group");
        if ((changes & LOGON_ORDER_DEPENDENCY_SET) != 0) RegDeleteValueW(samService, L"DependOnService");
        RegCloseKey(samService);
        TrustLog("logon service order: SamSs as Windows 2000 had it");
    }
    StartServiceOnDemand(&kTraceService, changes);
    StartServiceOnDemand(&kConnectionsService, changes);
    if ((changes & LOGON_ORDER_LIST_ENTRY) != 0) RemoveLogonGroupFromOrder();
}

/*===========================================================================
  Section 10q -- the performance counters of the logical disks.

  Windows XP counts for every volume what is read and written, how long it takes
  and how much waits: its volume manager does it, as soon as somebody asks. The
  System Monitor's object "LogicalDisk" and WMI's classes for it are always
  there, the free space in percent among them
  (Win32_PerfFormattedData_PerfDisk_LogicalDisk). On Windows 2000 a driver counts,
  diskperf.sys, and Windows 2000 puts it above the physical disks only. For the
  volumes an administrator has to say "diskperf -yv" and start Windows again;
  until then "LogicalDisk" is missing, and a program that asks for it does not say
  why.

  This section does what that command does: diskperf.sys's name goes to the end of
  the filters above the devices of the class "Volume" (UpperFilters). The list
  belongs to everybody who has a filter there: the other entries and their order
  stay. A driver that does not start with the system -- an administrator has
  switched it off -- is not put there: Windows would look for it above every
  volume. After the restart the counters are there, and Windows 2000's WMI makes
  their class. It looks at a library of counters again only when that has changed
  since the last time; that the library of the disks is the same and has more
  counters it cannot know, so what it noted about it is taken away
  (ForgetDiskCounterClasses).

  The install record's "VolumeCounters" says that the entry is ours; the uninstall
  takes exactly that one out. Windows 2000's WMI never deletes a class whose counters
  are gone: wmicookr.dll does it when it is unregistered
  (exwmicookr_maker.c, RemoveFormattedClasses). WMI's notes stay then; without them
  it would make the class again before the restart.
===========================================================================*/
#define VOLUME_CLASS_KEY           L"SYSTEM\\CurrentControlSet\\Control\\Class\\{71A27CDD-812A-11D0-BEC7-08002BE2092F}"
#define COUNTING_DRIVER_KEY        L"SYSTEM\\CurrentControlSet\\Services\\DiskPerf"
#define COUNTING_DRIVER            L"DiskPerf"

/* Whether diskperf.sys is there and starts with the system, as Windows 2000's
   setup leaves it. */
static BOOL CountingDriverStarts(void)
{
    static WCHAR path[520];
    HKEY service;
    DWORD type = 0, startType = SERVICE_DISABLED_, bytes = sizeof(startType);
    PathJoin(path, g_sysDir, L"drivers\\diskperf.sys");
    if (!FileExists(path) || RegOpenKeyExW(HKEY_LOCAL_MACHINE, COUNTING_DRIVER_KEY, 0, KEY_READ, &service) != ERROR_SUCCESS) return FALSE;
    if (RegQueryValueExW(service, L"Start", 0, &type, (BYTE *)&startType, &bytes) != ERROR_SUCCESS || type != REG_DWORD)
        startType = SERVICE_DISABLED_;
    RegCloseKey(service);
    return startType == SERVICE_BOOT_START_;
}

/* WMI's notes about the library of the disks' counters: when they are missing, it
   compares the classes with the counters in its next start. */
static void ForgetDiskCounterClasses(void)
{
    static const WCHAR *const notes[] = { L"WbemAdapFileTime", L"WbemAdapFileSize", L"WbemAdapStatus" };
    HKEY library;
    unsigned index;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\PerfDisk\\Performance", 0, KEY_ALL_ACCESS,
                      &library) != ERROR_SUCCESS) return;
    for (index = 0; index < sizeof(notes) / sizeof(notes[0]); index++) RegDeleteValueW(library, notes[index]);
    RegCloseKey(library);
}

static void InstallVolumeCounters(HKEY record)
{
    DWORD isOurs = RegGetExWrapperDword(L"VolumeCounters");        /* of an earlier installation */
    BOOL counts = FALSE;
    TEXT_LIST filters;
    DWORD position;

    if (!CountingDriverStarts()) {
        TrustLog("logical disk counters: Windows 2000's driver for them (DiskPerf) is switched off, and stays so");
        if (record) RegSetDword(record, L"VolumeCounters", isOurs);
        return;
    }
    if (OpenTextList(&filters, VOLUME_CLASS_KEY, L"UpperFilters")) {
        counts = FindInTextList(&filters, COUNTING_DRIVER, &position);
        if (!counts) {
            InsertIntoTextList(&filters, filters.characters, COUNTING_DRIVER);
            counts = WriteTextList(&filters);
            isOurs = counts;
            if (counts) ForgetDiskCounterClasses();
        }
        CloseTextList(&filters);
    }
    if (record) RegSetDword(record, L"VolumeCounters", isOurs);
    TrustLog(counts ? "logical disk counters: there from the restart on, as on Windows XP"
                    : "logical disk counters: the list of the volumes' filters could not be changed");
    if (!counts) g_problems++;
}

static void RemoveVolumeCounters(void)
{
    TEXT_LIST filters;
    DWORD position;
    if (RegGetExWrapperDword(L"VolumeCounters") == 0 || !OpenTextList(&filters, VOLUME_CLASS_KEY, L"UpperFilters")) return;
    if (FindInTextList(&filters, COUNTING_DRIVER, &position)) {
        RemoveFromTextList(&filters, position);
        TrustLog(WriteTextList(&filters) ? "logical disk counters: the volumes' filters as Windows 2000 had them"
                                         : "logical disk counters: the volumes' filters could not be changed back");
    }
    CloseTextList(&filters);
}

/*===========================================================================
  Section 10i -- Windows Vista's application recovery and restart: ExWerFault
  as the AeDebug crash handler (modules/exwerfault/).

  A program built for Windows Vista registers a recovery callback and a
  restart command line (ExKernel keeps them, exkernel_apprecovery.c); when it
  crashes, Vista runs the callback, ends the program and starts it again.
  Windows 2000's UnhandledExceptionFilter starts the debugger of the AeDebug
  key (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug) -- without
  asking when "Auto" is "1", from the Cancel button of its "Application
  Error" message otherwise -- with "Debugger" formatted with the process ID
  and an event. ExWerFault.exe, among the tools, becomes that debugger:
      Debugger = "<install dir>\ExWerFault.exe" -p %ld -e %ld
  and hands each crash on, after the recovery, to what was there before
  (exwerfault_handover.c), which this install records under
  SOFTWARE\ExWrapper\AeDebug: PreviousDebugger / PreviousAuto and whether each
  value existed (PreviousDebuggerPresent / PreviousAutoPresent).
    * "Auto" becomes "1" when the previous debugger started without asking
      (Windows 2000's Dr. Watson, the usual case) or when there was none
      (ExWerFault then shows Windows 2000's own "Application Error" message);
    * a previous debugger that asked first keeps its "Auto": Windows 2000
      still asks, and the Cancel button reaches that debugger through
      ExWerFault.
  An upgrade finds ExWerFault already there and keeps the record of the first
  installation. The uninstall puts the recorded values back -- a value that
  did not exist is removed -- while the key still names ExWerFault; a
  debugger another program set since is left alone. The command is at most
  255 characters, as Windows 2000 reads it (GetProfileStringA).
===========================================================================*/
#define AEDEBUG_KEY               L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug"
#define CRASH_HANDLER_RECORD_KEY  L"SOFTWARE\\ExWrapper\\AeDebug"
#define CRASH_HANDLER_FILE        L"ExWerFault.exe"
#define AEDEBUG_COMMAND_LIMIT     255

/* A REG_SZ / REG_EXPAND_SZ value of an HKLM key; FALSE when it is absent. */
static BOOL ReadHklmText(const WCHAR *subKey, const WCHAR *name, WCHAR *value, DWORD capacity)
{
    HKEY key;
    DWORD type = 0, size = (capacity - 1) * sizeof(WCHAR);
    LONG status;
    value[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_READ, &key) != ERROR_SUCCESS) return FALSE;
    status = RegQueryValueExW(key, name, 0, &type, (BYTE *)value, &size);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) { value[0] = 0; return FALSE; }
    value[size / sizeof(WCHAR)] = 0;
    return TRUE;
}

/* A REG_DWORD value of an HKLM key, 0 when it is absent. */
static DWORD ReadHklmDword(const WCHAR *subKey, const WCHAR *name)
{
    HKEY key;
    DWORD type = 0, value = 0, size = sizeof(value);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_READ, &key) != ERROR_SUCCESS) return 0;
    if (RegQueryValueExW(key, name, 0, &type, (BYTE *)&value, &size) != ERROR_SUCCESS || type != REG_DWORD)
        value = 0;
    RegCloseKey(key);
    return value;
}

/* TRUE when an AeDebug command starts ExWerFault (its first word's file name). */
static BOOL AeDebugCommandIsOurs(const WCHAR *command)
{
    static WCHAR program[520];
    const WCHAR *start = command, *end, *position;
    ULONG length, i;
    while (*start == L' ' || *start == L'\t') start++;
    if (*start == L'"') { start++; for (end = start; *end && *end != L'"'; end++) { } }
    else { for (end = start; *end && *end != L' ' && *end != L'\t'; end++) { } }
    for (position = start; position < end; position++)
        if (*position == L'\\' || *position == L'/' || *position == L':') start = position + 1;
    length = (ULONG)(end - start);
    if (length >= 520) return FALSE;
    for (i = 0; i < length; i++) program[i] = start[i];
    program[length] = 0;
    return WSameFileName(program, CRASH_HANDLER_FILE);
}

static void InstallCrashHandler(HKEY record)
{
    static WCHAR handlerPath[520], command[600], currentDebugger[600], currentAuto[16];
    BOOL debuggerPresent, autoPresent, registered = FALSE;
    ULONG p = 0;
    HKEY aeDebug, recordKey;

    PathJoin(handlerPath, g_installDir, CRASH_HANDLER_FILE);
    if (!FileExists(handlerPath)) return;                    /* a package without it */
    command[p++] = L'"'; WAppend(command, &p, handlerPath); command[p++] = L'"';
    WAppendAscii(command, &p, " -p %ld -e %ld");
    command[p] = 0;
    if (WLen(command) > AEDEBUG_COMMAND_LIMIT) {
        TrustLog("crash handler: the AeDebug command would be longer than Windows 2000 reads; not registered");
        LogResult(EX_STR_V_CRASH_RECOVERY, FALSE);
        g_problems++;
        return;
    }

    debuggerPresent = ReadHklmText(AEDEBUG_KEY, L"Debugger", currentDebugger, 600);
    autoPresent = ReadHklmText(AEDEBUG_KEY, L"Auto", currentAuto, 16);
    if (!OpenHklmWrite(AEDEBUG_KEY, &aeDebug)) {
        LogResult(EX_STR_V_CRASH_RECOVERY, FALSE);
        g_problems++;
        return;
    }
    if (debuggerPresent && AeDebugCommandIsOurs(currentDebugger)) {
        /* An upgrade: the record of the first installation stays; only the
           command is written again (the install folder may differ). */
        TrustLog("crash handler: ExWerFault already the AeDebug debugger (record kept)");
    } else if (OpenHklmWrite(CRASH_HANDLER_RECORD_KEY, &recordKey)) {
        RegSetDword(recordKey, L"PreviousDebuggerPresent", debuggerPresent ? 1u : 0u);
        RegSetDword(recordKey, L"PreviousAutoPresent", autoPresent ? 1u : 0u);
        if (debuggerPresent) RegSetSz(recordKey, L"PreviousDebugger", currentDebugger);
        else RegDeleteValueW(recordKey, L"PreviousDebugger");
        if (autoPresent) RegSetSz(recordKey, L"PreviousAuto", currentAuto);
        else RegDeleteValueW(recordKey, L"PreviousAuto");
        RegCloseKey(recordKey);
        /* Windows 2000 asks first only for a debugger that asked before
           ("Auto" not "1": a missing "Auto" reads as "0"). */
        if (!debuggerPresent || (autoPresent && currentAuto[0] == L'1' && currentAuto[1] == 0))
            RegSetSz(aeDebug, L"Auto", L"1");
        TrustLog(debuggerPresent ? "crash handler: the previous AeDebug debugger recorded"
                                 : "crash handler: no previous AeDebug debugger");
    }
    registered = RegSetValueExW(aeDebug, L"Debugger", 0, REG_SZ, (const BYTE *)command,
                                (WLen(command) + 1) * sizeof(WCHAR)) == ERROR_SUCCESS;
    RegCloseKey(aeDebug);
    if (record) RegSetDword(record, L"CrashHandler", registered ? 1u : 0u);
    TrustLog(registered ? "crash handler: ExWerFault registered as the AeDebug debugger"
                        : "crash handler: the AeDebug debugger could not be set");
    LogResult(EX_STR_V_CRASH_RECOVERY, registered);
    if (!registered) g_problems++;
}

static void RemoveCrashHandler(void)
{
    static WCHAR currentDebugger[600], previous[600];
    HKEY aeDebug;

    if (!ReadHklmText(AEDEBUG_KEY, L"Debugger", currentDebugger, 600) || !AeDebugCommandIsOurs(currentDebugger))
        return;                                              /* not ExWerFault's (any more) */
    if (!OpenHklmWrite(AEDEBUG_KEY, &aeDebug)) return;
    if (ReadHklmDword(CRASH_HANDLER_RECORD_KEY, L"PreviousDebuggerPresent") == 1 &&
        ReadHklmText(CRASH_HANDLER_RECORD_KEY, L"PreviousDebugger", previous, 600))
        RegSetSz(aeDebug, L"Debugger", previous);
    else
        RegDeleteValueW(aeDebug, L"Debugger");
    if (ReadHklmDword(CRASH_HANDLER_RECORD_KEY, L"PreviousAutoPresent") == 1 &&
        ReadHklmText(CRASH_HANDLER_RECORD_KEY, L"PreviousAuto", previous, 16))
        RegSetSz(aeDebug, L"Auto", previous);
    else
        RegDeleteValueW(aeDebug, L"Auto");
    RegCloseKey(aeDebug);
    TrustLog("crash handler: the previous AeDebug settings put back");
}

/*===========================================================================
  Section 10j -- Windows XP's HTTP Server API: the "HTTP" driver service.

  The HTTP Server API is httpapi.dll (user mode) over http.sys (the kernel
  HTTP listener), both Windows XP SP3's own, taken from the user's XP media
  into xpsys\ and xpsys\drivers\ and put into system32 and system32\drivers
  by Section 10c. httpapi.dll starts the driver on demand (StartService of the
  service "HTTP" when a program first opens the HTTP Server API), so the
  service must exist as Windows XP has it:
      Type 1 (SERVICE_KERNEL_DRIVER), Start 3 (SERVICE_DEMAND_START),
      ErrorControl 1, ImagePath "System32\Drivers\HTTP.sys",
      DisplayName "HTTP"
  -- created here when ExWrapper holds http.sys (Section 10c's record) and no
  service of that name exists. The kernel routines http.sys imports that
  Windows 2000 lacks are ExNtos.sys's (Section 10g), which runs from boot,
  long before any program can start the HTTP service.

  The service counts as ExWrapper's only when this step created it
  ("HttpService" in the install record); another program's is left alone.
  The uninstall stops the driver -- it unloads once no program uses the HTTP
  Server API any more; otherwise it stays until the restart -- and deletes the
  service; Section 10c's record removes http.sys and httpapi.dll.

  The service's configuration store comes with it, as Windows XP's setup
  creates it (hivesys.inf): the keys Parameters\SslBindingInfo and
  Parameters\UrlAclInfo under the service's key. http.sys reads the namespace
  reservations from UrlAclInfo when the driver starts; when the key is not
  there it logs event 15009 ("An error occured while initializing namespace
  reservations", status 0xC0000034) and, until the driver is started again,
  refuses every reservation and every URL a program registers
  (ERROR_INVALID_PARAMETER). httpapi.dll's HttpInitialize(HTTP_INITIALIZE_
  CONFIG) creates the keys too, but only after it has started the driver --
  so on the first start after the installation, the reservations WCF's
  registration writes would fail. The keys go with the service when it is
  deleted.
===========================================================================*/
#define HTTP_SERVICE_NAME           L"HTTP"
#define HTTP_SERVICE_DISPLAY_NAME   L"HTTP"
#define HTTP_DRIVER_RELATIVE_NAME   L"drivers\\http.sys"
/* ImagePath as Windows XP writes it: relative to the Windows folder,
   whatever its name and drive. */
#define HTTP_SERVICE_IMAGE_PATH     L"System32\\Drivers\\HTTP.sys"

/* Does ExWrapper hold system32\drivers\http.sys (Section 10c recorded it)? */
static BOOL HoldsHttpDriver(void)
{
    static WCHAR name[MAX_PATH];
    int i, count = (int)RegGetExWrapperDword(L"XpSysFileCount");
    for (i = 0; i < count && i < XPSYS_MAX_FILES; i++) {
        WCHAR valueName[32]; ULONG p = 0;
        WAppendAscii(valueName, &p, "XpSysFile"); WAppendUInt(valueName, &p, (unsigned)i);
        if (RegGetExWrapperSz(valueName, name, MAX_PATH) && WSameFileName(name, HTTP_DRIVER_RELATIVE_NAME))
            return TRUE;
    }
    return FALSE;
}

/* The HTTP service's configuration store, as Windows XP's setup creates it:
   Parameters\SslBindingInfo (the SSL certificate bindings) and
   Parameters\UrlAclInfo (the namespace reservations), empty. Existing keys
   and their reservations are kept. */
static void CreateHttpConfigurationStore(void)
{
    static const WCHAR *const kStoreKeys[] = {
        L"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\SslBindingInfo",
        L"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\UrlAclInfo",
    };
    unsigned i;
    for (i = 0; i < sizeof(kStoreKeys) / sizeof(kStoreKeys[0]); i++) {
        HKEY key;
        if (OpenHklmWrite(kStoreKeys[i], &key)) {
            RegCloseKey(key);
        } else {
            TrustLog("http service: its configuration store could not be created");
            g_problems++;
        }
    }
}

static void InstallHttpService(HKEY record)
{
    BOOL ours = RegGetExWrapperDword(L"HttpService") == 1;
    HANDLE manager, service;

    if (!HoldsHttpDriver()) return;                         /* a package without the XP media's http.sys */
    manager = OpenSCManagerW(0, 0, SC_MANAGER_ALL_ACCESS_);
    if (manager == 0) { TrustLog("http service: no service controller"); return; }
    service = OpenServiceW(manager, HTTP_SERVICE_NAME, SERVICE_ALL_ACCESS_);
    if (service != 0) {
        /* Ours from an earlier installation (kept as it is: httpapi.dll
           starts it when needed), or another program's (left alone). */
        TrustLog(ours ? "http service: kept" : "http service: belongs to another program; kept");
        CloseServiceHandle(service);
    } else {
        service = CreateServiceW(manager, HTTP_SERVICE_NAME, HTTP_SERVICE_DISPLAY_NAME, SERVICE_ALL_ACCESS_,
                                 SERVICE_KERNEL_DRIVER_, SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_,
                                 HTTP_SERVICE_IMAGE_PATH, 0, 0, 0, 0, 0);
        ours = service != 0;
        TrustLog(ours ? "http service: created" : "http service: could not be created");
        if (!ours) g_problems++;
        if (service != 0) CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    if (ours) CreateHttpConfigurationStore();
    if (record) RegSetDword(record, L"HttpService", ours ? 1u : 0u);
}

static void RemoveHttpService(void)
{
    HANDLE manager, service;
    SERVICE_STATUS_ status;
    int wait;

    if (RegGetExWrapperDword(L"HttpService") != 1) return;
    manager = OpenSCManagerW(0, 0, SC_MANAGER_ALL_ACCESS_);
    if (manager == 0) return;
    service = OpenServiceW(manager, HTTP_SERVICE_NAME, SERVICE_ALL_ACCESS_);
    if (service != 0) {
        /* The driver unloads when no program uses it; one still in use stays
           until the restart (its file goes then: Section 10c). */
        if (ControlService(service, SERVICE_CONTROL_STOP_, &status))
            for (wait = 0; wait < 50; wait++) {
                if (QueryServiceStatus(service, &status) && status.currentState == SERVICE_STOPPED_) break;
                Sleep(100);
            }
        TrustLog(DeleteService(service) ? "http service: removed" : "http service: could not be removed");
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
}

/*===========================================================================
  Section 10k -- Windows XP's print environment for x64 machines.

  The spooler knows the processor architectures it can hold printer drivers
  and print processors for from its environment list in the registry,
  SYSTEM\CurrentControlSet\Control\Print\Environments: one key per
  environment, its "Directory" value naming the environment's folder under
  spool\drivers and spool\prtprocs, and its "Drivers" and "Print Processors"
  subkeys (read when the spooler starts; Windows 2000's localspl.dll keeps no
  list of its own -- the folder of even its own "Windows NT x86" comes from
  there). Windows 2000's setup lists Windows 4.0, Windows NT x86, Alpha,
  MIPS, PowerPC and IA64; Windows XP SP2 and later list "Windows x64" too
  (Directory "x64"), for the drivers and print processors a print server
  hands to x64 clients.

  Programs written for Windows XP SP2 and later install their x64 files
  there as a matter of course: the XML Paper Specification pack of .NET
  Framework 3.0 (printfilterpipelinesvc.exe /RegServer) copies its x64 print
  processor into GetPrintProcessorDirectory(NULL, "Windows x64") and stops
  with an error when the spooler does not know the environment -- after its
  x86 steps, but before it reports success.

  Installed here as Windows XP SP3's registry has it: the key with
  Directory "x64" and the empty Drivers and Print Processors subkeys, when no
  "Windows x64" environment is listed (another program's is kept). The
  spooler reads it from the next start (the installation ends in a restart).
  It counts as ExWrapper's only when this step created it
  ("PrintEnvironmentX64" in the install record). The uninstall removes it
  only while it is as created -- no driver, print processor or other value
  added since: drivers and print processors installed for x64 machines keep
  their environment.
===========================================================================*/
#define PRINT_ENVIRONMENT_X64_KEY \
    L"SYSTEM\\CurrentControlSet\\Control\\Print\\Environments\\Windows x64"
#define PRINT_ENVIRONMENT_X64_DIRECTORY  L"x64"
static const WCHAR *const kPrintEnvironmentSubkeys[] = { L"Drivers", L"Print Processors" };

static BOOL PrintEnvironmentX64Listed(void)
{
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, PRINT_ENVIRONMENT_X64_KEY, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return FALSE;
    RegCloseKey(key);
    return TRUE;
}

static void InstallPrintEnvironmentX64(HKEY record)
{
    BOOL ours = RegGetExWrapperDword(L"PrintEnvironmentX64") == 1;

    if (PrintEnvironmentX64Listed()) {
        TrustLog(ours ? "print environment Windows x64: kept"
                      : "print environment Windows x64: listed by Windows or another program; kept");
    } else {
        HKEY key;
        unsigned i;
        ours = OpenHklmWrite(PRINT_ENVIRONMENT_X64_KEY, &key);
        if (ours) {
            RegSetSz(key, L"Directory", PRINT_ENVIRONMENT_X64_DIRECTORY);
            RegCloseKey(key);
            for (i = 0; i < sizeof(kPrintEnvironmentSubkeys) / sizeof(kPrintEnvironmentSubkeys[0]); i++) {
                static WCHAR subkey[160];
                HKEY child;
                ULONG p = 0;
                WAppend(subkey, &p, PRINT_ENVIRONMENT_X64_KEY);
                WAppend(subkey, &p, L"\\");
                WAppend(subkey, &p, kPrintEnvironmentSubkeys[i]);
                if (OpenHklmWrite(subkey, &child)) RegCloseKey(child);
                else ours = FALSE;
            }
        }
        TrustLog(ours ? "print environment Windows x64: listed"
                      : "print environment Windows x64: could not be listed");
        if (!ours) g_problems++;
    }
    if (record) RegSetDword(record, L"PrintEnvironmentX64", ours ? 1u : 0u);
}

/* Whether the key still holds only what Section 10k created: the Directory
   value and the two subkeys, each without subkeys or values of its own. */
static BOOL PrintEnvironmentX64AsCreated(void)
{
    HKEY key;
    DWORD subkeys = 0, values = 0, i;
    BOOL asCreated;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, PRINT_ENVIRONMENT_X64_KEY, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return FALSE;
    asCreated = RegQueryInfoKeyW(key, 0, 0, 0, &subkeys, 0, 0, &values, 0, 0, 0, 0) == ERROR_SUCCESS &&
                values <= 1 && subkeys <= 2;
    for (i = 0; asCreated && i < sizeof(kPrintEnvironmentSubkeys) / sizeof(kPrintEnvironmentSubkeys[0]); i++) {
        HKEY child;
        DWORD childSubkeys = 0, childValues = 0;
        if (RegOpenKeyExW(key, kPrintEnvironmentSubkeys[i], 0, KEY_READ, &child) != ERROR_SUCCESS) continue;
        asCreated = RegQueryInfoKeyW(child, 0, 0, 0, &childSubkeys, 0, 0, &childValues, 0, 0, 0, 0) ==
                    ERROR_SUCCESS && childSubkeys == 0 && childValues == 0;
        RegCloseKey(child);
    }
    RegCloseKey(key);
    return asCreated;
}

static void RemovePrintEnvironmentX64(void)
{
    if (RegGetExWrapperDword(L"PrintEnvironmentX64") != 1 || !PrintEnvironmentX64Listed()) return;
    if (!PrintEnvironmentX64AsCreated()) {
        TrustLog("print environment Windows x64: holds drivers or print processors installed since; kept");
        return;
    }
    TrustLog(RegDeleteKeyTree(HKEY_LOCAL_MACHINE, PRINT_ENVIRONMENT_X64_KEY) == ERROR_SUCCESS
                 ? "print environment Windows x64: removed"
                 : "print environment Windows x64: could not be removed");
}

/*===========================================================================
  Section 10l -- InkBall from Windows XP Tablet PC Edition 2005, and the
  Tablet PC ink platform it runs on (the media's tabletpc\ folder, taken from
  the user's own Tablet PC Edition 2005 Disc 2 by tools/tabletpc_payload.py).

  InkBall runs on Windows 2000 + ExWrapper as it is (DEFERRED_LOWLEVEL.md
  B41): what it uses -- DirectDraw 7, GDI+ from the side-by-side store through
  Windows XP's system default activation context (Section 10b), the pen input
  server's low-level mouse hook -- is all there. This section sets it up as
  Windows XP's own setup does (Disc 1's TABLETPC.INF and its handler
  TABLETOC.DLL):

    inkball.exe  -> system32                (TABLETPC.INF's InkballFiles, 11)
    inkball.chm  -> <Windows>\Help          (InkballHelpFiles, 18)
    wisptis.exe  -> system32                (System32Files, 11), registered with
                    "wisptis.exe /regserver" as TABLETOC.DLL runs it
    InkObj.dll   -> <Common Files>\Microsoft Shared\Ink (InkFiles: 16427,
    TpcPs.dll       "Microsoft Shared\Ink"), registered (TABLETPC.INF's
                    TPG.reg and complete.reg hold the very entries their own
                    DllRegisterServer writes)
    the shortcut "InkBall" among the games: Windows XP puts it in its Start
    menu's "Games" (InkballItems); Windows 2000 keeps its own games in
    Accessories\Games, whose localized name its games.inf gives
    (Games_GROUP: "Accessories\Games", German "Zubeh\u00f6r\Spiele", ...), so the
    shortcut lands beside FreeCell and Solitaire in every language.

  The ink platform -- InkObj.dll, TpcPs.dll, wisptis.exe -- is shared: Office
  2010 installs the same three files for Windows XP (its "WISPHidden"
  feature), and other programs bring the Tablet PC runtime too. A machine
  whose ink platform ExWrapper did not set up keeps its own -- not touched,
  not counted, not registered again -- and gets InkBall alone. The ink
  platform is registered once ExWrapper is active -- InkObj.dll gets GDI+
  from the side-by-side store, which needs ExWrapper's loader --: from
  RunOnce after the restart, or at once for the two DLLs when ExWrapper is
  active already (an upgrade).

  The install record (HKLM\SOFTWARE\ExWrapper), besides the files and folders
  of the program set ("What this section and Section 10n share", below):
    TabletPcInkPlatform   1 while the ink platform is ExWrapper's
    TabletPcShortcut      the InkBall shortcut ExWrapper made
===========================================================================*/

/*---------------------------------------------------------------------------
  What this section and Section 10n (MSConfig and the games of Windows XP)
  share: a set of programs taken from another edition of Windows.

  A set has a folder on the media and its own entries in the install record,
  all of whose names start with the set's prefix ("TabletPc", "XpProgram"):
    <prefix>FileCount, <prefix>File<i>, <prefix>FileVersion<i>
                          each file ExWrapper holds a reference for: its full
                          path and the version that reference counts
    <prefix>FolderCount, <prefix>Folder<i>
                          the folders ExWrapper created for them (a program's
                          own folder, the games group), outermost first: the
                          uninstall removes each one that is empty, last
                          first
  Every file ExWrapper puts in place is a shared file counted in SharedDLLs,
  as in Section 10c (InstallSharedFile): a copy of the same or a newer version
  found there is kept, an older or a damaged one replaced, and the uninstall
  removes a file only when no other program counts it and it is still the
  version ExWrapper counted.
---------------------------------------------------------------------------*/
#define CSIDL_PROGRAM_FILES_COMMON 0x002B      /* <Program Files>\Common Files   */
#define LOAD_LIBRARY_AS_DATAFILE   0x00000002
#define INF_STYLE_WIN4             0x00000002
#define PROGRAM_SET_MAX_FILES      128         /* each set's own list is checked against it (SET_FITS) */
#define PROGRAM_SET_MAX_FOLDERS    8
#define PROGRAM_TEXT_CHARS         260         /* a shortcut's name or tip       */
#define RECORD_NAME_CHARS          48          /* a value name of the record     */

typedef PVOID HINF;
typedef struct { PVOID Inf; PVOID CurrentInf; UINT Section; UINT Line; } INFCONTEXT;

__declspec(dllimport) HANDLE WINAPI LoadLibraryExW(LPCWSTR fileName, HANDLE reserved, DWORD flags);
__declspec(dllimport) int    WINAPI LoadStringW(HANDLE module, UINT id, LPWSTR buffer, int capacity);
__declspec(dllimport) HINF   WINAPI SetupOpenInfFileW(LPCWSTR fileName, LPCWSTR infClass, DWORD style,
                                                     UINT *errorLine);
__declspec(dllimport) BOOL   WINAPI SetupFindFirstLineW(HINF inf, LPCWSTR section, LPCWSTR key, INFCONTEXT *line);
__declspec(dllimport) BOOL   WINAPI SetupGetStringFieldW(INFCONTEXT *line, DWORD field, LPWSTR buffer,
                                                        DWORD capacity, DWORD *needed);
__declspec(dllimport) VOID   WINAPI SetupCloseInfFile(HINF inf);

/* A set with more files than the record has room for would leave the last ones behind at the
   uninstall: such a list is no program. */
#define SET_FITS(files) _Static_assert((files) <= PROGRAM_SET_MAX_FILES, "the install record has no room for all files of the set")

typedef struct _PROGRAM_SET {
    const char  *RecordPrefix;                 /* of its entries in the install record */
    const WCHAR *MediaFolder;                  /* its folder on the media              */
} PROGRAM_SET;

/* The folders ExWrapper created for a set's files, outermost first. */
typedef struct _CREATED_FOLDERS {
    int   Count;
    WCHAR Path[PROGRAM_SET_MAX_FOLDERS][520];
} CREATED_FOLDERS;

/* One installation of a set (BeginProgramSet ... FinishProgramSet). */
typedef struct _PROGRAM_SET_INSTALL {
    const PROGRAM_SET *Set;
    HKEY  Record;                              /* the install record (0: none)          */
    WCHAR MediaPath[520];                      /* the set's folder on the media         */
    int   EarlierCount;                        /* the files an earlier install held ... */
    WCHAR EarlierPath[PROGRAM_SET_MAX_FILES][520];
    WCHAR EarlierVersion[PROGRAM_SET_MAX_FILES][XPSYS_VERSION_TEXT_CHARS];
    BOOL  EarlierStillHeld[PROGRAM_SET_MAX_FILES];   /* ... and this one holds too      */
    int   Recorded;                            /* the files this install holds          */
    CREATED_FOLDERS Folders;
} PROGRAM_SET_INSTALL;

/* What to do for a file of a set before ExWrapper removes it (0: nothing). */
typedef void (*BEFORE_PROGRAM_FILE_GOES)(const WCHAR *path);

static WCHAR g_commonFilesDir[520];            /* <Program Files>\Common Files, localized */
static WCHAR g_programFilesDir[520];           /* <Program Files>, localized              */
static WCHAR g_helpDir[520];                   /* <Windows>\Help                          */
static WCHAR g_windowsDir[520];                /* the Windows directory                   */

/* The folders the programs go to, from the running system. Common Files is
   asked in the order DiscoverTargets asks for Program Files: the shell, the
   value it reads (CommonFilesDir, the localized name on its own drive), the
   %CommonProgramFiles% variable; failing all three, "Common Files" beside the
   ExWrapper folder in Program Files. "Help" is the same on every language. */
static void DiscoverProgramFolders(void)
{
    ULONG i, cut = 0;
    WCopy(g_programFilesDir, g_installDir);                 /* <Program Files>\ExWrapper */
    for (i = 0; g_programFilesDir[i]; i++)
        if (g_programFilesDir[i] == L'\\') cut = i;
    g_programFilesDir[cut] = 0;
    g_commonFilesDir[0] = 0;
    if ((!SHGetSpecialFolderPathW(0, g_commonFilesDir, CSIDL_PROGRAM_FILES_COMMON, FALSE) || !g_commonFilesDir[0]) &&
        !ReadHklmText(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion", L"CommonFilesDir", g_commonFilesDir, 520) &&
        GetEnvironmentVariableW(L"CommonProgramFiles", g_commonFilesDir, 520) == 0)
        PathJoin(g_commonFilesDir, g_programFilesDir, L"Common Files");
    g_windowsDir[0] = 0;
    GetWindowsDirectoryW(g_windowsDir, 520);
    PathJoin(g_helpDir, g_windowsDir, L"Help");
}

/* The file name at the end of a path. */
static const WCHAR *PathFileName(const WCHAR *path)
{
    const WCHAR *name = path;
    for (; *path; path++)
        if (*path == L'\\') name = path + 1;
    return name;
}

/* "<prefix><entry>" or "<prefix><entry><index>" (index >= 0), a value name of
   a set in the install record. */
static void ProgramRecordName(WCHAR *valueName, const PROGRAM_SET *set, const char *entry, int index)
{
    ULONG p = 0;
    WAppendAscii(valueName, &p, set->RecordPrefix);
    WAppendAscii(valueName, &p, entry);
    if (index >= 0) WAppendUInt(valueName, &p, (unsigned)index);
}

/* The set's "<prefix><entry>" number in the install record, at most limit. */
static int ReadProgramRecordCount(const PROGRAM_SET *set, const char *entry, int limit)
{
    WCHAR valueName[RECORD_NAME_CHARS];
    int count;
    ProgramRecordName(valueName, set, entry, -1);
    count = (int)RegGetExWrapperDword(valueName);
    return count < 0 ? 0 : count > limit ? limit : count;
}

static void WriteProgramRecordCount(HKEY record, const PROGRAM_SET *set, const char *entry, int count)
{
    WCHAR valueName[RECORD_NAME_CHARS];
    if (!record) return;
    ProgramRecordName(valueName, set, entry, -1);
    RegSetDword(record, valueName, (DWORD)count);
}

/* The set's "<prefix><entry><index>" text in the install record; FALSE when
   there is none. */
static BOOL ReadProgramRecordText(const PROGRAM_SET *set, const char *entry, int index, WCHAR *text, DWORD capacity)
{
    WCHAR valueName[RECORD_NAME_CHARS];
    ProgramRecordName(valueName, set, entry, index);
    return RegGetExWrapperSz(valueName, text, capacity) && text[0];
}

static void WriteProgramRecordText(HKEY record, const PROGRAM_SET *set, const char *entry, int index, const WCHAR *text)
{
    WCHAR valueName[RECORD_NAME_CHARS];
    if (!record) return;
    ProgramRecordName(valueName, set, entry, index);
    RegSetSz(record, valueName, text);
}

/* The install record's file i of a set: its path and the version its
   reference counts. FALSE when there is no path. */
static BOOL ReadRecordedProgramFile(const PROGRAM_SET *set, int index, WCHAR *path, WCHAR *countedVersion)
{
    countedVersion[0] = 0;
    if (!ReadProgramRecordText(set, "File", index, path, 520)) return FALSE;
    ReadProgramRecordText(set, "FileVersion", index, countedVersion, XPSYS_VERSION_TEXT_CHARS);
    return TRUE;
}

/* The folders an earlier installation recorded for a set, those still there. */
static void ReadRecordedProgramFolders(const PROGRAM_SET *set, CREATED_FOLDERS *folders)
{
    static WCHAR path[520];
    int count = ReadProgramRecordCount(set, "FolderCount", PROGRAM_SET_MAX_FOLDERS), i;
    folders->Count = 0;
    for (i = 0; i < count; i++)
        if (ReadProgramRecordText(set, "Folder", i, path, 520) && DirExists(path))
            WCopy(folders->Path[folders->Count++], path);
}

/* Create folder with every missing folder above it, noting each one made
   here in made (outermost first). TRUE when the folder exists afterwards. */
static BOOL CreateFolderChain(const WCHAR *folder, CREATED_FOLDERS *made)
{
    static WCHAR partial[520];
    ULONG i;
    if (DirExists(folder)) return TRUE;
    for (i = 0; ; i++) {
        if (folder[i] == L'\\' || folder[i] == 0) {
            BOOL driveRoot = (i == 2 && folder[1] == L':');
            if (i > 0 && !driveRoot) {
                ULONG k;
                for (k = 0; k < i && k < 519; k++) partial[k] = folder[k];
                partial[k] = 0;
                if (!DirExists(partial)) {
                    if (!CreateDirectoryW(partial, 0)) return FALSE;
                    if (made->Count < PROGRAM_SET_MAX_FOLDERS) WCopy(made->Path[made->Count++], partial);
                }
            }
            if (folder[i] == 0) break;
        }
    }
    return DirExists(folder);
}

/* TRUE when the media carries the set: its folder with `file` in it. */
static BOOL ProgramSetOnMedia(const PROGRAM_SET *set, const WCHAR *file)
{
    static WCHAR path[520];
    PathJoin(path, g_mediaDir, set->MediaFolder);
    PathJoin(path, path, file);
    return FileExists(path);
}

/* Start installing a set: what an earlier installation holds is read before
   the record is rewritten. */
static void BeginProgramSet(PROGRAM_SET_INSTALL *install, const PROGRAM_SET *set, HKEY record)
{
    int i;
    install->Set = set;
    install->Record = record;
    install->Recorded = 0;
    PathJoin(install->MediaPath, g_mediaDir, set->MediaFolder);
    install->EarlierCount = ReadProgramRecordCount(set, "FileCount", PROGRAM_SET_MAX_FILES);
    for (i = 0; i < install->EarlierCount; i++) {
        if (!ReadRecordedProgramFile(set, i, install->EarlierPath[i], install->EarlierVersion[i]))
            install->EarlierPath[i][0] = 0;
        install->EarlierStillHeld[i] = FALSE;
    }
    ReadRecordedProgramFolders(set, &install->Folders);
}

/* One file of a set: `name` in its folder on the media, targetPath its place.
   Installed as a shared file, logged and recorded; a failure counts as a
   problem. TRUE when ExWrapper holds the file now. */
static BOOL InstallProgramFile(PROGRAM_SET_INSTALL *install, const WCHAR *name, const WCHAR *targetPath)
{
    static WCHAR source[520], countedVersion[XPSYS_VERSION_TEXT_CHARS];
    BOOL heldBefore = FALSE, kept = FALSE, done;
    int i;
    for (i = 0; i < install->EarlierCount; i++)
        if (install->EarlierPath[i][0] && WSameFileName(install->EarlierPath[i], targetPath)) {
            heldBefore = TRUE;
            install->EarlierStillHeld[i] = TRUE;
        }
    PathJoin(source, install->MediaPath, name);
    done = FileExists(source) && InstallSharedFile(source, targetPath, heldBefore, &kept);
    /* "   inkball.exe 1.7.2600.2180 ... Done" -- the version now serving. */
    LogXpSystemFileLine(name, kept ? targetPath : source, done);
    if (!done) g_problems++;
    if (!done && !heldBefore) return FALSE;
    if (install->Recorded < PROGRAM_SET_MAX_FILES) {
        FileVersionText(done && !kept ? source : targetPath, countedVersion);
        WriteProgramRecordText(install->Record, install->Set, "FileVersion", install->Recorded, countedVersion);
        WriteProgramRecordText(install->Record, install->Set, "File", install->Recorded, targetPath);
        install->Recorded++;
    }
    return TRUE;
}

/* TRUE when giving ExWrapper's reference back will remove the file at path:
   it is the last reference and the file is still the version counted. */
static BOOL ProgramFileWillGo(const WCHAR *path, const WCHAR *countedVersion)
{
    DWORD count;
    return SharedDllGetCount(path, &count) && count == 1 && XpSystemFileIsCountedVersion(path, countedVersion);
}

/* Give ExWrapper's reference to the file at path back, and remove the file
   when that was the last one and it is still the version counted (at the
   restart when it is in use: FALSE then, for the folder it is in). */
static BOOL ReleaseProgramFile(const WCHAR *path, const WCHAR *countedVersion)
{
    if (!SharedDllReleaseReference(path)) return TRUE;       /* another program counts it: kept */
    if (!XpSystemFileIsCountedVersion(path, countedVersion)) return TRUE;   /* replaced since: kept */
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    if (DeleteFileW(path) || !FileExists(path)) return TRUE;
    ScheduleDelete(path);
    return FALSE;
}

/* Every file of the set is in place: a file an earlier installation added
   that this one no longer holds is released, as at uninstall (beforeFileGoes
   is called for one that will be removed), and the counts are recorded. */
static void FinishProgramSetFiles(PROGRAM_SET_INSTALL *install, BEFORE_PROGRAM_FILE_GOES beforeFileGoes)
{
    int i;
    for (i = 0; i < install->EarlierCount; i++) {
        if (!install->EarlierPath[i][0] || install->EarlierStillHeld[i]) continue;
        if (beforeFileGoes && ProgramFileWillGo(install->EarlierPath[i], install->EarlierVersion[i]))
            beforeFileGoes(install->EarlierPath[i]);
        ReleaseProgramFile(install->EarlierPath[i], install->EarlierVersion[i]);
    }
    WriteProgramRecordCount(install->Record, install->Set, "FileCount", install->Recorded);
}

/* ... and the shortcuts are made too: the folders created are recorded. */
static void FinishProgramSetFolders(PROGRAM_SET_INSTALL *install)
{
    int i;
    for (i = 0; i < install->Folders.Count; i++)
        WriteProgramRecordText(install->Record, install->Set, "Folder", i, install->Folders.Path[i]);
    WriteProgramRecordCount(install->Record, install->Set, "FolderCount", install->Folders.Count);
}

/* Uninstall, while everything the programs run on is still in place (before
   Windows' own files go back): beforeFileGoes for each of a set's files that
   will be removed, in the reverse of the order they were installed in. */
static void ForEachDepartingProgramFile(const PROGRAM_SET *set, BEFORE_PROGRAM_FILE_GOES beforeFileGoes)
{
    static WCHAR path[520], countedVersion[XPSYS_VERSION_TEXT_CHARS];
    int i = ReadProgramRecordCount(set, "FileCount", PROGRAM_SET_MAX_FILES);
    while (i-- > 0)
        if (ReadRecordedProgramFile(set, i, path, countedVersion) && ProgramFileWillGo(path, countedVersion))
            beforeFileGoes(path);
}

/* Uninstall: every reference a set's installation recorded is given back (a
   file goes when no other program counts it), then the folders ExWrapper
   created -- each one that is empty, last first. A folder that only waits for
   a file in use goes at the restart, after it. */
static void RemoveProgramSet(const PROGRAM_SET *set)
{
    static WCHAR path[520], countedVersion[XPSYS_VERSION_TEXT_CHARS];
    static CREATED_FOLDERS folders;
    int count = ReadProgramRecordCount(set, "FileCount", PROGRAM_SET_MAX_FILES), i;
    BOOL fileWaitsForRestart = FALSE;
    for (i = 0; i < count; i++)
        if (ReadRecordedProgramFile(set, i, path, countedVersion) && !ReleaseProgramFile(path, countedVersion))
            fileWaitsForRestart = TRUE;
    ReadRecordedProgramFolders(set, &folders);
    for (i = folders.Count; i-- > 0;)
        if (!RemoveDirectoryW(folders.Path[i]) && fileWaitsForRestart)
            MoveFileExW(folders.Path[i], 0, MOVEFILE_DELAY_UNTIL_REBOOT);
}

/* The Start menu folder of Windows 2000's own games: the All Users Programs
   folder and, under it, the group games.inf names (Games_GROUP) -- read
   with Windows 2000's own INF parser from <Windows>\inf\games.inf, which a
   localized Windows 2000 carries in its language. When games.inf does not
   name it, the Programs folder itself. FALSE when there is no Programs
   folder. */
static BOOL GamesStartMenuFolder(WCHAR *folder)
{
    static WCHAR programs[520], gamesInf[520], group[PROGRAM_TEXT_CHARS];
    INFCONTEXT line;
    UINT errorLine = 0;
    DWORD needed = 0;
    HINF inf;

    if (!SHGetSpecialFolderPathW(0, programs, CSIDL_COMMON_PROGRAMS, TRUE) || !programs[0]) return FALSE;
    group[0] = 0;
    PathJoin(gamesInf, g_windowsDir, L"inf\\games.inf");
    inf = SetupOpenInfFileW(gamesInf, NULL, INF_STYLE_WIN4, &errorLine);
    if (inf != INVALID_HANDLE_VALUE) {
        if (!SetupFindFirstLineW(inf, L"Strings", L"Games_GROUP", &line) ||
            !SetupGetStringFieldW(&line, 1, group, PROGRAM_TEXT_CHARS, &needed))
            group[0] = 0;
        SetupCloseInfFile(inf);
    }
    if (group[0]) PathJoin(folder, programs, group);
    else          WCopy(folder, programs);
    return TRUE;
}

/* A shortcut's file name and tip, from the string table of the program or
   library Windows XP's setup takes them from (DisplayResource and InfoTip);
   fallbackName and no tip when it cannot be read. A character a file name
   cannot hold becomes '_'. */
static void ReadShortcutTexts(const WCHAR *textFile, UINT nameId, UINT tipId, const WCHAR *fallbackName,
                              WCHAR *name, WCHAR *tip)
{
    HANDLE module = LoadLibraryExW(textFile, 0, LOAD_LIBRARY_AS_DATAFILE);
    ULONG i;
    name[0] = tip[0] = 0;
    if (module) {
        LoadStringW(module, nameId, name, PROGRAM_TEXT_CHARS);
        LoadStringW(module, tipId, tip, PROGRAM_TEXT_CHARS);
        FreeLibrary(module);
    }
    if (!name[0]) WCopy(name, fallbackName);
    for (i = 0; name[i]; i++)
        if (name[i] < 0x20 || name[i] == L'\\' || name[i] == L'/' || name[i] == L':' || name[i] == L'*' ||
            name[i] == L'?' || name[i] == L'"' || name[i] == L'<' || name[i] == L'>' || name[i] == L'|')
            name[i] = L'_';
}

typedef enum {
    GAME_SHORTCUT_FAILED,
    GAME_SHORTCUT_MADE,
    GAME_SHORTCUT_IS_ANOTHERS              /* one of that name ExWrapper did not make: kept */
} GAME_SHORTCUT_RESULT;

/* A game's shortcut in Windows 2000's games group (gamesFolder), started in
   the folder the game is in; shortcutPath receives its path. A shortcut of
   that name already there is made again only when it is one of ExWrapper's
   (earlier: the earlierCount paths an earlier installation recorded). COM must
   be initialized. */
static GAME_SHORTCUT_RESULT CreateGameShortcut(WCHAR *shortcutPath, const WCHAR *gamesFolder, const WCHAR *gamePath,
                                               const WCHAR *textFile, UINT nameId, UINT tipId,
                                               const WCHAR *fallbackName, WCHAR (*earlier)[520], int earlierCount)
{
    static WCHAR name[PROGRAM_TEXT_CHARS], tip[PROGRAM_TEXT_CHARS], fileName[PROGRAM_TEXT_CHARS + 8];
    static WCHAR workingFolder[520];
    BOOL isOwn = FALSE;
    ULONG p = 0;
    int i;
    ReadShortcutTexts(textFile, nameId, tipId, fallbackName, name, tip);
    WAppend(fileName, &p, name);
    WAppendAscii(fileName, &p, ".lnk");
    PathJoin(shortcutPath, gamesFolder, fileName);
    for (i = 0; i < earlierCount; i++)
        if (WSameText(earlier[i], shortcutPath)) isOwn = TRUE;
    if (FileExists(shortcutPath) && !isOwn) return GAME_SHORTCUT_IS_ANOTHERS;
    WCopy(workingFolder, gamePath);
    p = (ULONG)(PathFileName(workingFolder) - workingFolder);      /* past the folder's last "\" */
    workingFolder[p > 0 ? p - 1 : 0] = 0;
    return CreateShortcut(shortcutPath, gamePath, L"", tip, workingFolder, gamePath) ? GAME_SHORTCUT_MADE
                                                                                     : GAME_SHORTCUT_FAILED;
}

/*---------------------------------------------------------------------------
  InkBall and the ink platform.
---------------------------------------------------------------------------*/
/* inkball.exe's string table: the name Windows XP shows for its shortcut
   (DisplayResource 15051) and the shortcut's tip (InfoTip -15052). */
#define INKBALL_NAME_STRING_ID     15051
#define INKBALL_TIP_STRING_ID      15052

static const PROGRAM_SET kTabletPcSet = { "TabletPc", L"tabletpc" };

typedef enum { TABLETPC_IN_SYSTEM, TABLETPC_IN_HELP, TABLETPC_IN_INK_FOLDER } TABLETPC_PLACE;
typedef enum { TABLETPC_NOT_REGISTERED, TABLETPC_DLL_SERVER, TABLETPC_PROGRAM_SERVER } TABLETPC_REGISTRATION;

typedef struct _TABLETPC_FILE {
    const WCHAR          *Name;           /* in tabletpc\ and at its place        */
    TABLETPC_PLACE        Place;          /* where TABLETPC.INF puts it           */
    BOOL                  InkPlatform;    /* the shared platform, kept to its owner */
    TABLETPC_REGISTRATION Registration;   /* how Windows XP's setup registers it  */
} TABLETPC_FILE;

/* In Windows XP's registration order: the ink objects and their proxy/stub
   (TABLETPC.INF's AddReg), then the pen input server (TABLETOC.DLL). */
static const TABLETPC_FILE kTabletPcFiles[] = {
    { L"InkObj.dll",  TABLETPC_IN_INK_FOLDER, TRUE,  TABLETPC_DLL_SERVER },
    { L"TpcPs.dll",   TABLETPC_IN_INK_FOLDER, TRUE,  TABLETPC_DLL_SERVER },
    { L"wisptis.exe", TABLETPC_IN_SYSTEM,     TRUE,  TABLETPC_PROGRAM_SERVER },
    { L"inkball.exe", TABLETPC_IN_SYSTEM,     FALSE, TABLETPC_NOT_REGISTERED },
    { L"inkball.chm", TABLETPC_IN_HELP,       FALSE, TABLETPC_NOT_REGISTERED },
};
#define TABLETPC_FILE_COUNT  (sizeof(kTabletPcFiles) / sizeof(kTabletPcFiles[0]))
SET_FITS(TABLETPC_FILE_COUNT);
#define TABLETPC_INK_OBJECTS 0                 /* kTabletPcFiles: InkObj.dll     */
#define TABLETPC_PEN_SERVER  2                 /*                 wisptis.exe    */
#define TABLETPC_GAME        3                 /*                 inkball.exe    */

/* <Common Files>\Microsoft Shared\Ink, the same name on every language. */
static void InkFolder(WCHAR *folder)
{
    PathJoin(folder, g_commonFilesDir, L"Microsoft Shared\\Ink");
}

/* Where Windows XP's setup puts kTabletPcFiles[index]. */
static void TabletPcTargetPath(WCHAR *path, unsigned index)
{
    static WCHAR inkFolder[520];
    const TABLETPC_FILE *file = &kTabletPcFiles[index];
    InkFolder(inkFolder);
    PathJoin(path, file->Place == TABLETPC_IN_SYSTEM ? g_sysDir :
                   file->Place == TABLETPC_IN_HELP   ? g_helpDir : inkFolder, file->Name);
}

/* The kTabletPcFiles entry whose file the path names, or -1. */
static int TabletPcFileIndexOfPath(const WCHAR *path)
{
    unsigned index;
    for (index = 0; index < TABLETPC_FILE_COUNT; index++)
        if (WSameFileName(PathFileName(path), kTabletPcFiles[index].Name)) return (int)index;
    return -1;
}

/* Register a server of the ink platform as Windows XP's setup does: a DLL
   with its DllRegisterServer -- now when it can load (ExWrapper active),
   else from RunOnce after the restart --, the pen input server with
   "wisptis.exe /RegServer" from RunOnce. The RunOnce value is named as
   Section 10c names its own ("ExWrapperRegister_<file>"). */
static void RegisterTabletPcServer(unsigned index, const WCHAR *path)
{
    static WCHAR command[1200], valueName[MAX_PATH];
    const TABLETPC_FILE *file = &kTabletPcFiles[index];
    XpComServerRunOnceName(valueName, file->Name);
    if (file->Registration == TABLETPC_DLL_SERVER && CallComServerRegistration(path, TRUE)) {
        WithdrawRunOnceCommand(valueName);                   /* an earlier one is not needed now */
        return;
    }
    XpComServerRegistrationCommand(command, path, file->Registration == TABLETPC_PROGRAM_SERVER);
    ScheduleRunOnceCommand(valueName, command);
}

/* What the ink platform's own unregistration leaves in the registry: the
   names of InkObj.dll's classes, with their descriptions but without a class;
   its entry among the text services, a category list nobody else has made on
   a Windows 2000 without them; the pen input server's event parameters. */
static void RemoveInkPlatformRemains(unsigned index)
{
    static const WCHAR *const kClassNames[] = {
        L"SketchObj.SketchInk", L"SketchObj.SketchInk.1", L"TpcCom.DrawAttrs",   L"TpcCom.DrawAttrs.1",
        L"TpcCom.InkObject",    L"TpcCom.InkObject.1",    L"TpcCom.InkSettings", L"TpcCom.InkSettings.1",
    };
    static WCHAR keyPath[260];
    unsigned int i;
    if (index == TABLETPC_PEN_SERVER) {
        RegDeleteKeyTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Wisp\\Pen\\SysEventParameters");
        RemoveKeyIfEmpty(L"SOFTWARE\\Microsoft\\Wisp\\Pen");
        RemoveKeyIfEmpty(L"SOFTWARE\\Microsoft\\Wisp");
        return;
    }
    if (index != TABLETPC_INK_OBJECTS) return;
    for (i = 0; i < sizeof(kClassNames) / sizeof(kClassNames[0]); i++) {
        ULONG end = 0;
        WAppendAscii(keyPath, &end, "SOFTWARE\\Classes\\");
        WAppend(keyPath, &end, kClassNames[i]);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, keyPath);          /* refused while it names a class: that is a subkey */
    }
    RegDeleteKeyTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\CTF\\TIP\\{78CB5B0E-26ED-4FCC-854C-77E8F3D1AA80}");
    RemoveKeyIfEmpty(L"SOFTWARE\\Microsoft\\CTF\\TIP");
    RemoveKeyIfEmpty(L"SOFTWARE\\Microsoft\\CTF");
}

/* Unregister the ink platform's server at path (nothing for another file)
   before it goes: a registration still waiting in RunOnce is withdrawn, then
   the DLL's DllUnregisterServer or "wisptis.exe /UnregServer"; what they leave
   goes, too. */
static void UnregisterTabletPcServer(const WCHAR *path)
{
    static WCHAR valueName[MAX_PATH];
    int index = TabletPcFileIndexOfPath(path);
    if (index < 0 || kTabletPcFiles[index].Registration == TABLETPC_NOT_REGISTERED) return;
    XpComServerRunOnceName(valueName, kTabletPcFiles[index].Name);
    WithdrawRunOnceCommand(valueName);
    if (!FileExists(path)) return;
    if (kTabletPcFiles[index].Registration == TABLETPC_PROGRAM_SERVER) RunProgramServer(path, FALSE);
    else                                                               CallComServerRegistration(path, FALSE);
    RemoveInkPlatformRemains((unsigned)index);
}

/* TRUE when the media carries the Tablet PC payload (tabletpc\inkball.exe). */
static BOOL TabletPcPayloadOnMedia(void)
{
    return ProgramSetOnMedia(&kTabletPcSet, kTabletPcFiles[TABLETPC_GAME].Name);
}

/* The InkBall shortcut among the games (an earlier one elsewhere goes). */
static void InstallInkBallShortcut(PROGRAM_SET_INSTALL *install)
{
    static WCHAR games[520], game[520], shortcut[520], earlier[1][520];
    GAME_SHORTCUT_RESULT result = GAME_SHORTCUT_FAILED;
    BOOL made;

    TabletPcTargetPath(game, TABLETPC_GAME);
    RegGetExWrapperSz(L"TabletPcShortcut", earlier[0], 520);
    if (CoInitialize(0) >= 0) {
        if (GamesStartMenuFolder(games) && CreateFolderChain(games, &install->Folders))
            result = CreateGameShortcut(shortcut, games, game, game, INKBALL_NAME_STRING_ID, INKBALL_TIP_STRING_ID,
                                        L"InkBall", earlier, 1);
        CoUninitialize();
    }
    made = result == GAME_SHORTCUT_MADE;
    if (earlier[0][0] && (!made || !WSameText(earlier[0], shortcut))) DeleteFileW(earlier[0]);
    if (install->Record) {
        if (made) RegSetSz(install->Record, L"TabletPcShortcut", shortcut);
        else      RegDeleteValueW(install->Record, L"TabletPcShortcut");
    }
    if (result == GAME_SHORTCUT_FAILED) g_problems++;
}

/* Install: Windows XP Tablet PC Edition 2005's InkBall and, where the
   machine has none of its own, the ink platform (see the section header). */
static void InstallTabletPcFiles(HKEY record)
{
    static WCHAR target[520], inkFolder[520], inkObjects[520], penServer[520];
    static PROGRAM_SET_INSTALL install;
    BOOL platformHeldBefore, platformIsAnotherPrograms, platformHeld = FALSE;
    unsigned index;

    /* Media built without the Tablet PC media carries no payload: what an
       earlier installation added stays, and so does its record. */
    if (!TabletPcPayloadOnMedia()) return;
    DiscoverProgramFolders();
    BeginProgramSet(&install, &kTabletPcSet, record);

    /* Whose ink platform the machine has: one ExWrapper did not set up --
       InkObj.dll in the Ink folder or wisptis.exe in system32 -- belongs to
       the program that installed it. */
    platformHeldBefore = RegGetExWrapperDword(L"TabletPcInkPlatform") == 1;
    TabletPcTargetPath(inkObjects, TABLETPC_INK_OBJECTS);
    TabletPcTargetPath(penServer, TABLETPC_PEN_SERVER);
    platformIsAnotherPrograms = !platformHeldBefore && (FileExists(inkObjects) || FileExists(penServer));
    InkFolder(inkFolder);
    if (!platformIsAnotherPrograms && !CreateFolderChain(inkFolder, &install.Folders)) {
        LogXpSystemFileLine(L"Microsoft Shared\\Ink", inkFolder, FALSE);
        g_problems++;
    }

    for (index = 0; index < TABLETPC_FILE_COUNT; index++) {
        const WCHAR *name = kTabletPcFiles[index].Name;
        TabletPcTargetPath(target, index);
        /* Another program's ink platform: its files are not touched, counted
           or recorded; the log names each one that serves, with its version. */
        if (kTabletPcFiles[index].InkPlatform && platformIsAnotherPrograms) {
            if (FileExists(target)) LogXpSystemFileLine(name, target, TRUE);
            continue;
        }
        if (InstallProgramFile(&install, name, target) && kTabletPcFiles[index].InkPlatform) platformHeld = TRUE;
    }
    FinishProgramSetFiles(&install, UnregisterTabletPcServer);
    if (record) RegSetDword(record, L"TabletPcInkPlatform", platformHeld ? 1u : 0u);

    /* Every file in place: the ink platform ExWrapper holds is registered,
       in Windows XP's order. */
    if (platformHeld)
        for (index = 0; index < TABLETPC_FILE_COUNT; index++)
            if (kTabletPcFiles[index].InkPlatform && kTabletPcFiles[index].Registration != TABLETPC_NOT_REGISTERED) {
                TabletPcTargetPath(target, index);
                RegisterTabletPcServer(index, target);
            }

    /* The shortcut, for an InkBall in place. */
    TabletPcTargetPath(target, TABLETPC_GAME);
    if (FileExists(target)) InstallInkBallShortcut(&install);
    FinishProgramSetFolders(&install);
}

/* The verify summary's line: InkBall in system32, and the ink objects where
   the platform is ExWrapper's. */
static BOOL TabletPcFilesInPlace(void)
{
    static WCHAR game[520], inkObjects[520];
    DiscoverProgramFolders();
    TabletPcTargetPath(game, TABLETPC_GAME);
    TabletPcTargetPath(inkObjects, TABLETPC_INK_OBJECTS);
    return FileExists(game) && (RegGetExWrapperDword(L"TabletPcInkPlatform") != 1 || FileExists(inkObjects));
}

/* Uninstall, while everything the ink platform runs on is still in place:
   each server among ExWrapper's Tablet PC files that will go is
   unregistered, in the reverse of Windows XP's registration order. A server
   whose file stays -- another program counts it -- keeps its registration. */
static void UnregisterDepartingTabletPcServers(void)
{
    ForEachDepartingProgramFile(&kTabletPcSet, UnregisterTabletPcServer);
}

/* Uninstall: the InkBall shortcut, then the files and the folders ExWrapper
   created for them. */
static void RemoveTabletPcFiles(void)
{
    static WCHAR shortcut[520];
    if (RegGetExWrapperSz(L"TabletPcShortcut", shortcut, 520) && shortcut[0])
        DeleteFileW(shortcut);
    RemoveProgramSet(&kTabletPcSet);
}

/*===========================================================================
  Section 10n -- MSConfig and the games of Windows XP that Windows 2000 does
  not have (the media's xpprogs\ folder, taken from the user's own Windows XP
  SP3 CD by tools/xp_programs_payload.py).

  Windows 2000 has Solitaire, FreeCell, Minesweeper and Pinball. Windows XP
  adds Hearts, Spider Solitaire and five games played over the Internet, and
  the System Configuration Utility, MSConfig. They run on Windows 2000 +
  ExWrapper as they are (DEFERRED_LOWLEVEL.md B46). This section sets them up
  as Windows XP's own setup does:

    MSConfig (pchealth.inf, layout.inf)
      msconfig.exe -> <Windows>\PCHealth\HelpCtr\Binaries, which Start -> Run
                      finds through App Paths\msconfig.exe (Windows XP makes no
                      shortcut for it either)
      msconfig.chm -> <Windows>\Help
      xpsp3res.dll -> system32: the texts of its "Tools" page, a page MSConfig
                      leaves out without them
    Hearts and Spider Solitaire (games.inf)
      mshearts.exe, spider.exe -> system32, their help -> <Windows>\Help
    the Internet games (igames.inf and its handler zoneoc.dll)
      their programs and libraries -> <Program Files>\MSN Gaming Zone\Windows,
      their help -> <Windows>\Help; the client the five share, zClientm.exe,
      is registered ("/regserver"); App Paths for each game
    the games' shortcuts, whose names and tips are the programs' own texts
      (the INFs' DisplayResource and InfoTip), in Windows 2000's games group
      (GamesStartMenuFolder), beside FreeCell and Solitaire in every language

  What another program brought stays: its copy of a file (InstallSharedFile),
  an App Paths entry that leads to a program of its own, a shortcut of the
  same name.

  MSConfig and boot.ini. MSConfig edits "c:\boot.ini" -- unless its own key,
  HKLM\SOFTWARE\Microsoft\Shared Tools\MSConfig, names another file in the
  value "boot.ini" (it reads that value as it creates its pages and when the
  BOOT.INI page opens). Windows 2000 does not always start from C:, so on a
  machine whose startup drive has another letter this section writes the path
  of that drive's boot.ini there.

  The Internet games and their servers. Each game looks for its server under
  the names in its own texts ("hearts.freegames.zone.com", then
  "freegames.zone.com"; "spades...", "backgammon...", "checkers...",
  "reversi...") and connects to its TCP port 28805. Microsoft shut those
  servers down on 31 July 2019; the games reach a server somebody else runs
  when system32\drivers\etc\hosts gives those names its address. Setup does not
  touch that file: whose server to use is the user's choice (README.md).

  The install record (HKLM\SOFTWARE\ExWrapper), besides the files and folders
  of the program set (Section 10l, "What this section and Section 10n share"):
    XpProgramShortcutCount, XpProgramShortcut<i>
                          the games' shortcuts ExWrapper made
    XpProgramAppPathCount, XpProgramAppPath<i>
                          the programs ExWrapper wrote an App Paths entry for
    XpProgramBootIni      the boot.ini ExWrapper named to MSConfig
===========================================================================*/
static const PROGRAM_SET kXpProgramSet = { "XpProgram", L"xpprogs" };

typedef enum {
    XP_PROGRAM_IN_SYSTEM,                  /* system32                               */
    XP_PROGRAM_IN_HELP,                    /* <Windows>\Help                         */
    XP_PROGRAM_IN_HELP_CENTER,             /* <Windows>\PCHealth\HelpCtr\Binaries    */
    XP_PROGRAM_IN_GAMING_ZONE              /* <Program Files>\MSN Gaming Zone\Windows */
} XP_PROGRAM_PLACE;

typedef struct _XP_PROGRAM_FILE {
    const WCHAR     *Name;                 /* in xpprogs\ and at its place           */
    XP_PROGRAM_PLACE Place;                /* where Windows XP's setup puts it       */
    BOOL             HasAppPath;           /* Start -> Run finds it by its name      */
} XP_PROGRAM_FILE;

static const XP_PROGRAM_FILE kXpProgramFiles[] = {
    /* MSConfig */
    { L"msconfig.exe", XP_PROGRAM_IN_HELP_CENTER, TRUE  },
    { L"msconfig.chm", XP_PROGRAM_IN_HELP,        FALSE },
    { L"xpsp3res.dll", XP_PROGRAM_IN_SYSTEM,      FALSE },
    /* Hearts and Spider Solitaire (system32 is on the search path: no entry) */
    { L"mshearts.exe", XP_PROGRAM_IN_SYSTEM,      FALSE },
    { L"mshearts.chm", XP_PROGRAM_IN_HELP,        FALSE },
    { L"spider.exe",   XP_PROGRAM_IN_SYSTEM,      FALSE },
    { L"spider.chm",   XP_PROGRAM_IN_HELP,        FALSE },
    /* The client the five Internet games share (igames.inf's ShellFiles) */
    { L"zClientm.exe", XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"ZNetM.dll",    XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"Cmnclim.dll",  XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"zoneclim.dll", XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"Cmnresm.dll",  XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"ZCorem.dll",   XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"zonelibM.dll", XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"UniAnsi.dll",  XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"zeeverm.dll",  XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    /* Each game: its rules, its pictures and texts, the program that starts it */
    { L"bckg.dll",     XP_PROGRAM_IN_GAMING_ZONE, FALSE },   /* Backgammon */
    { L"bckgres.dll",  XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"bckgzm.exe",   XP_PROGRAM_IN_GAMING_ZONE, TRUE  },
    { L"bckg.chm",     XP_PROGRAM_IN_HELP,        FALSE },
    { L"chkr.dll",     XP_PROGRAM_IN_GAMING_ZONE, FALSE },   /* Checkers */
    { L"chkrres.dll",  XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"chkrzm.exe",   XP_PROGRAM_IN_GAMING_ZONE, TRUE  },
    { L"chkr.chm",     XP_PROGRAM_IN_HELP,        FALSE },
    { L"hrtz.dll",     XP_PROGRAM_IN_GAMING_ZONE, FALSE },   /* Hearts */
    { L"hrtzres.dll",  XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"hrtzzm.exe",   XP_PROGRAM_IN_GAMING_ZONE, TRUE  },
    { L"hrtz.chm",     XP_PROGRAM_IN_HELP,        FALSE },
    { L"rvse.dll",     XP_PROGRAM_IN_GAMING_ZONE, FALSE },   /* Reversi */
    { L"rvseres.dll",  XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"rvsezm.exe",   XP_PROGRAM_IN_GAMING_ZONE, TRUE  },
    { L"rvse.chm",     XP_PROGRAM_IN_HELP,        FALSE },
    { L"shvl.dll",     XP_PROGRAM_IN_GAMING_ZONE, FALSE },   /* Spades */
    { L"shvlres.dll",  XP_PROGRAM_IN_GAMING_ZONE, FALSE },
    { L"shvlzm.exe",   XP_PROGRAM_IN_GAMING_ZONE, TRUE  },
    { L"shvl.chm",     XP_PROGRAM_IN_HELP,        FALSE },
};
#define XP_PROGRAM_FILE_COUNT (sizeof(kXpProgramFiles) / sizeof(kXpProgramFiles[0]))
SET_FITS(XP_PROGRAM_FILE_COUNT);

static const WCHAR kMsConfigProgram[]    = L"msconfig.exe";
static const WCHAR kGamingZoneClient[]   = L"zClientm.exe";      /* a COM server program */

/* A game's shortcut: the program it starts, and the file whose string table
   holds its name (DisplayResource) and tip (InfoTip) in the INF. */
typedef struct _XP_GAME_SHORTCUT {
    const WCHAR *Program;
    const WCHAR *TextFile;
    UINT         NameId;
    UINT         TipId;
    const WCHAR *FallbackName;             /* should the text not be readable */
} XP_GAME_SHORTCUT;

static const XP_GAME_SHORTCUT kXpGameShortcuts[] = {
    { L"mshearts.exe", L"mshearts.exe", 413,  414,  L"Hearts" },
    { L"spider.exe",   L"spider.exe",   56,   57,   L"Spider Solitaire" },
    { L"bckgzm.exe",   L"bckgres.dll",  1212, 1213, L"Internet Backgammon" },
    { L"chkrzm.exe",   L"chkrres.dll",  1212, 1213, L"Internet Checkers" },
    { L"hrtzzm.exe",   L"hrtzres.dll",  1212, 1213, L"Internet Hearts" },
    { L"rvsezm.exe",   L"rvseres.dll",  1212, 1213, L"Internet Reversi" },
    { L"shvlzm.exe",   L"shvlres.dll",  1212, 1213, L"Internet Spades" },
};
#define XP_GAME_SHORTCUT_COUNT (sizeof(kXpGameShortcuts) / sizeof(kXpGameShortcuts[0]))

static const WCHAR kAppPathsKey[]  = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths";
static const WCHAR kMsConfigKey[]  = L"SOFTWARE\\Microsoft\\Shared Tools\\MSConfig";
static const WCHAR kBootIniValue[] = L"boot.ini";
static const WCHAR kRunKey[]       = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";

/* The folder of a place, on the running system. */
static void XpProgramFolder(WCHAR *folder, XP_PROGRAM_PLACE place)
{
    switch (place) {
    case XP_PROGRAM_IN_HELP:        WCopy(folder, g_helpDir); break;
    case XP_PROGRAM_IN_HELP_CENTER: PathJoin(folder, g_windowsDir, L"PCHealth\\HelpCtr\\Binaries"); break;
    case XP_PROGRAM_IN_GAMING_ZONE: PathJoin(folder, g_programFilesDir, L"MSN Gaming Zone\\Windows"); break;
    default:                        WCopy(folder, g_sysDir); break;
    }
}

/* Where Windows XP's setup puts kXpProgramFiles[index]. */
static void XpProgramTargetPath(WCHAR *path, unsigned index)
{
    static WCHAR folder[520];
    XpProgramFolder(folder, kXpProgramFiles[index].Place);
    PathJoin(path, folder, kXpProgramFiles[index].Name);
}

/* The place of the program file `name` (one of kXpProgramFiles). */
static void XpProgramPathOf(WCHAR *path, const WCHAR *name)
{
    unsigned index;
    path[0] = 0;
    for (index = 0; index < XP_PROGRAM_FILE_COUNT; index++)
        if (WSameFileName(name, kXpProgramFiles[index].Name)) {
            XpProgramTargetPath(path, index);
            return;
        }
}

/* TRUE when the media carries the payload (xpprogs\msconfig.exe). */
static BOOL XpProgramsOnMedia(void)
{
    return ProgramSetOnMedia(&kXpProgramSet, kMsConfigProgram);
}

/* The Internet games' client registers itself -- at once: it needs nothing
   that waits for the restart; should it fail now, once more after it. */
static void RegisterGamingZoneClient(void)
{
    static WCHAR client[520], command[1200], valueName[MAX_PATH];
    XpProgramPathOf(client, kGamingZoneClient);
    if (!FileExists(client)) return;
    XpComServerRunOnceName(valueName, kGamingZoneClient);
    if (RunProgramServer(client, TRUE)) {
        WithdrawRunOnceCommand(valueName);
        return;
    }
    XpComServerRegistrationCommand(command, client, TRUE);
    ScheduleRunOnceCommand(valueName, command);
}

/* The Internet games' client at path unregisters itself before it goes. */
static void UnregisterGamingZoneClient(const WCHAR *path)
{
    static WCHAR valueName[MAX_PATH];
    XpComServerRunOnceName(valueName, kGamingZoneClient);
    WithdrawRunOnceCommand(valueName);
    RunProgramServer(path, FALSE);
}

/* The App Paths key of the program at path: "...\App Paths\msconfig.exe". */
static void AppPathKeyOf(WCHAR *key, const WCHAR *path)
{
    PathJoin(key, kAppPathsKey, PathFileName(path));
}

/* TRUE when the App Paths entry there leads to another program than path, one
   that exists: it is that program's own. (The text may be quoted and may name
   environment variables.) */
static BOOL AppPathIsAnotherPrograms(const WCHAR *key, const WCHAR *path)
{
    static WCHAR text[520], expanded[520];
    const WCHAR *program = expanded;
    ULONG i;
    DWORD length;
    if (!ReadHklmText(key, L"", text, 520) || !text[0]) return FALSE;
    length = ExpandEnvironmentStringsW(text, expanded, 520);
    if (length == 0 || length > 520) WCopy(expanded, text);
    if (expanded[0] == L'"') {
        program = expanded + 1;
        for (i = 1; expanded[i] && expanded[i] != L'"'; i++) { }
        expanded[i] = 0;
    }
    return !WSameFileName(program, path) && FileExists(program);
}

/* Start -> Run finds MSConfig and the Internet games by their names, through
   the App Paths entries Windows XP's INFs write. */
static void InstallXpAppPaths(const PROGRAM_SET_INSTALL *install)
{
    static WCHAR path[520], key[520];
    unsigned index;
    int recorded = 0;
    HKEY entry;
    for (index = 0; index < XP_PROGRAM_FILE_COUNT; index++) {
        if (!kXpProgramFiles[index].HasAppPath) continue;
        XpProgramTargetPath(path, index);
        AppPathKeyOf(key, path);
        if (!FileExists(path) || AppPathIsAnotherPrograms(key, path)) continue;
        if (!OpenHklmWrite(key, &entry)) { g_problems++; continue; }
        RegSetSz(entry, L"", path);
        RegCloseKey(entry);
        WriteProgramRecordText(install->Record, install->Set, "AppPath", recorded++, path);
    }
    WriteProgramRecordCount(install->Record, install->Set, "AppPathCount", recorded);
}

/* Uninstall: the App Paths entries ExWrapper wrote, while they still lead to
   the program it wrote them for. */
static void RemoveXpAppPaths(void)
{
    static WCHAR path[520], key[520], current[520];
    int count = ReadProgramRecordCount(&kXpProgramSet, "AppPathCount", XP_PROGRAM_FILE_COUNT), i;
    for (i = 0; i < count; i++) {
        if (!ReadProgramRecordText(&kXpProgramSet, "AppPath", i, path, 520)) continue;
        AppPathKeyOf(key, path);
        if (ReadHklmText(key, L"", current, 520) && WSameFileName(current, path))
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, key);
    }
}

/* The games' shortcuts in Windows 2000's games group. An earlier
   installation's shortcut this one does not make again (another name, another
   place) goes. */
static void InstallXpGameShortcuts(PROGRAM_SET_INSTALL *install)
{
    static WCHAR earlier[XP_GAME_SHORTCUT_COUNT][520], made[XP_GAME_SHORTCUT_COUNT][520];
    static WCHAR games[520], program[520], textFile[520];
    int earlierCount = ReadProgramRecordCount(install->Set, "ShortcutCount", XP_GAME_SHORTCUT_COUNT);
    int madeCount = 0, i, k;
    unsigned index;

    for (i = 0; i < earlierCount; i++)
        if (!ReadProgramRecordText(install->Set, "Shortcut", i, earlier[i], 520)) earlier[i][0] = 0;

    if (CoInitialize(0) >= 0) {
        if (GamesStartMenuFolder(games) && CreateFolderChain(games, &install->Folders)) {
            for (index = 0; index < XP_GAME_SHORTCUT_COUNT; index++) {
                const XP_GAME_SHORTCUT *shortcut = &kXpGameShortcuts[index];
                XpProgramPathOf(program, shortcut->Program);
                XpProgramPathOf(textFile, shortcut->TextFile);
                if (!FileExists(program)) continue;
                switch (CreateGameShortcut(made[madeCount], games, program, textFile, shortcut->NameId,
                                           shortcut->TipId, shortcut->FallbackName, earlier, earlierCount)) {
                case GAME_SHORTCUT_MADE:   madeCount++; break;
                case GAME_SHORTCUT_FAILED: g_problems++; break;
                default:                   break;                /* another program's: kept */
                }
            }
        } else {
            g_problems++;
        }
        CoUninitialize();
    } else {
        g_problems++;
    }

    for (i = 0; i < earlierCount; i++) {
        BOOL madeAgain = FALSE;
        for (k = 0; k < madeCount; k++)
            if (WSameText(earlier[i], made[k])) madeAgain = TRUE;
        if (earlier[i][0] && !madeAgain) DeleteFileW(earlier[i]);
    }
    for (i = 0; i < madeCount; i++)
        WriteProgramRecordText(install->Record, install->Set, "Shortcut", i, made[i]);
    WriteProgramRecordCount(install->Record, install->Set, "ShortcutCount", madeCount);
}

/* The boot.ini this machine starts with: on the drive Windows 2000's setup
   recorded as the startup drive (BootDir, "C:\"), else on the fixed drive
   that has it beside NTLDR. FALSE when none is found. */
static BOOL FindStartupBootIni(WCHAR *bootIni)
{
    static WCHAR startupDrive[520], loader[520];
    WCHAR root[4];
    if (ReadHklmText(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Setup", L"BootDir", startupDrive, 520) &&
        startupDrive[0]) {
        PathJoin(bootIni, startupDrive, kBootIniValue);
        if (FileExists(bootIni)) return TRUE;
    }
    root[1] = L':'; root[2] = L'\\'; root[3] = 0;
    for (root[0] = L'C'; root[0] <= L'Z'; root[0]++) {
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
        PathJoin(bootIni, root, kBootIniValue);
        PathJoin(loader, root, L"ntldr");
        if (FileExists(bootIni) && FileExists(loader)) return TRUE;
    }
    bootIni[0] = 0;
    return FALSE;
}

/* MSConfig edits c:\boot.ini by itself: on a machine whose startup drive has
   another letter, name its boot.ini in MSConfig's own key (see the section
   header). A path the administrator put there stays. */
static void NameBootIniToMsConfig(HKEY record)
{
    static WCHAR bootIni[520], current[520], earlier[520];
    HKEY key;
    BOOL named, namedByExWrapper;
    named = ReadHklmText(kMsConfigKey, kBootIniValue, current, 520) && current[0];
    namedByExWrapper = named && RegGetExWrapperSz(L"XpProgramBootIni", earlier, 520) &&
                       WSameFileName(current, earlier);
    if (named && !namedByExWrapper) return;
    if (!FindStartupBootIni(bootIni) || WSameFileName(bootIni, L"C:\\boot.ini")) return;
    if (!OpenHklmWrite(kMsConfigKey, &key)) { g_problems++; return; }
    RegSetSz(key, kBootIniValue, bootIni);
    RegCloseKey(key);
    if (record) RegSetSz(record, L"XpProgramBootIni", bootIni);
}

/* Before MSConfig goes (path is where it is): the boot.ini ExWrapper named to
   it, and the Run entry it writes for itself while a changed startup is in
   effect ("...\msconfig.exe /auto": it reminds the user at every logon), which
   would lead nowhere. What the user turned off with it stays off, as he left
   it. */
static void RemoveMsConfigSettings(const WCHAR *path)
{
    static WCHAR text[520], named[520];
    ULONG length = WLen(path);
    HKEY key;
    if (RegGetExWrapperSz(L"XpProgramBootIni", named, 520) && named[0] &&
        ReadHklmText(kMsConfigKey, kBootIniValue, text, 520) && WSameFileName(text, named) &&
        OpenHklmWrite(kMsConfigKey, &key)) {
        RegDeleteValueW(key, kBootIniValue);
        RegCloseKey(key);
        RemoveKeyIfEmpty(kMsConfigKey);
    }
    if (ReadHklmText(kRunKey, L"MSConfig", text, 520) && WLen(text) >= length) {
        text[length] = 0;                                    /* without " /auto" */
        if (WSameFileName(text, path) && OpenHklmWrite(kRunKey, &key)) {
            RegDeleteValueW(key, L"MSConfig");
            RegCloseKey(key);
        }
    }
}

/* What there is to do before ExWrapper removes one of the programs' files. */
static void BeforeXpProgramGoes(const WCHAR *path)
{
    const WCHAR *name = PathFileName(path);
    if (WSameFileName(name, kGamingZoneClient)) UnregisterGamingZoneClient(path);
    if (WSameFileName(name, kMsConfigProgram))  RemoveMsConfigSettings(path);
}

/* Install: MSConfig and the games of Windows XP (see the section header). */
static void InstallXpPrograms(HKEY record)
{
    static const XP_PROGRAM_PLACE kFoldersToMake[] = { XP_PROGRAM_IN_HELP_CENTER, XP_PROGRAM_IN_GAMING_ZONE };
    static PROGRAM_SET_INSTALL install;
    static WCHAR folder[520], target[520];
    unsigned index;

    /* Media built without the Windows XP media carries no payload: what an
       earlier installation added stays, and so does its record. */
    if (!XpProgramsOnMedia()) return;
    DiscoverProgramFolders();
    BeginProgramSet(&install, &kXpProgramSet, record);
    for (index = 0; index < sizeof(kFoldersToMake) / sizeof(kFoldersToMake[0]); index++) {
        XpProgramFolder(folder, kFoldersToMake[index]);
        if (!CreateFolderChain(folder, &install.Folders)) {
            LogXpSystemFileLine(folder, folder, FALSE);
            g_problems++;
        }
    }
    for (index = 0; index < XP_PROGRAM_FILE_COUNT; index++) {
        XpProgramTargetPath(target, index);
        InstallProgramFile(&install, kXpProgramFiles[index].Name, target);
    }
    FinishProgramSetFiles(&install, BeforeXpProgramGoes);

    RegisterGamingZoneClient();
    InstallXpAppPaths(&install);
    InstallXpGameShortcuts(&install);
    NameBootIniToMsConfig(record);
    FinishProgramSetFolders(&install);
}

/* The verify summary's line: every program and library in place. */
static BOOL XpProgramsInPlace(void)
{
    static WCHAR path[520];
    unsigned index;
    DiscoverProgramFolders();
    for (index = 0; index < XP_PROGRAM_FILE_COUNT; index++) {
        XpProgramTargetPath(path, index);
        if (!FileExists(path)) return FALSE;
    }
    return TRUE;
}

/* Uninstall, while everything the programs run on is still in place: the
   Internet games' client unregisters itself, and MSConfig's settings go, when
   those programs will. */
static void PrepareDepartingXpPrograms(void)
{
    ForEachDepartingProgramFile(&kXpProgramSet, BeforeXpProgramGoes);
}

/* Uninstall: the shortcuts, the App Paths entries, then the files and the
   folders ExWrapper created for them. */
static void RemoveXpPrograms(void)
{
    static WCHAR shortcut[520];
    int count = ReadProgramRecordCount(&kXpProgramSet, "ShortcutCount", XP_GAME_SHORTCUT_COUNT), i;
    for (i = 0; i < count; i++)
        if (ReadProgramRecordText(&kXpProgramSet, "Shortcut", i, shortcut, 520)) DeleteFileW(shortcut);
    RemoveXpAppPaths();
    RemoveProgramSet(&kXpProgramSet);
}

/*===========================================================================
  Section 10p -- the WMI classes of Windows XP that Windows 2000 does not have
  (the media's xpwmi\ folder, taken from the user's own Windows XP SP3 CD by
  tools/xp_wmi_payload.py).

  Windows XP's WMI knows Win32_PingStatus, Win32_LoggedOnUser,
  Win32_PhysicalMedia, the command line of a process, the name of a network
  connection and much more that Windows 2000's does not. The classes are
  described in Windows XP's class files (.mof) and served by its provider DLLs,
  which run in a process of their own, ExWmiPrv.exe (modules/exwmiprv says why
  and how; DEFERRED_LOWLEVEL.md A34). With them come the two ways to ask WMI
  that Windows XP has and Windows 2000 does not: its scripting objects
  (wbemdisp.dll 1.2: SWbemRefresher, SWbemDateTime) and the command wmic. Five class
  files are ExWrapper's own and always there (kOwnWmiClassFiles): xpdrivers.mof, what
  ExNtos.sys has added to the data of Windows 2000's drivers, xptrace.mof, what the
  events in Windows XP's trace files mean, xpdecoupled.mof, where programs register
  WMI providers of their own, xpservices.mof, the events of the service controller,
  and xpproviders.mof, which providers WMI has loaded; so are the providers for them,
  parts of ExWmiPrv.exe (kOwnWmiProviders) and, for the last file, of ExWbem.dll,
  which registers itself. This section
    * puts what Windows 2000 has under the same name, or may get from a program,
      into system32\wbem\xp, wmic.exe with what it reads into system32\wbem, its
      help into <Windows>\Help, and ExWmiPrv.exe into system32\wbem;
    * tells COM and ExWmiPrv.exe about each provider (kXpWmiProviders):
        HKLM\SOFTWARE\Classes\CLSID\{class WMI asks for}\LocalServer32
                                              ExWmiPrv.exe
        HKLM\SOFTWARE\ExWrapper\WmiProviders\{the same class}
                                              Module, Provider, HostingModel
      -- a name COM already has for another server stays as it is;
    * tells COM about the library with which events go to other computers
      (kMessageClasses);
    * writes the class files' names, in the order they build on each other, into
      WmiProviders' value ClassFiles, and leaves their compilation to the first
      start of Windows (exsvchost_installer.c): Windows XP's cimwin32.dll needs
      functions the system DLLs have only from the restart on;
    * has the scripting library register itself, in Windows 2000's place
      ("The scripting objects", below).
  (wmic makes its namespace, root\cli, itself, when it is started first.)
  The uninstall has ExWmiPrv.exe take the classes out of WMI's database, while
  everything it runs on is still in place, gives the scripting objects back to
  Windows 2000's library, and then removes the rest.
===========================================================================*/
static const PROGRAM_SET kXpWmiSet = { "XpWmi", L"xpwmi" };

static const WCHAR kWmiHostProgram[]   = L"ExWmiPrv.exe";
static const WCHAR kWmiProvidersKey[]  = L"SOFTWARE\\ExWrapper\\WmiProviders";
static const WCHAR kComClassesKey[]    = L"SOFTWARE\\Classes\\CLSID";
static const WCHAR kLocalServerKey[]   = L"LocalServer32";
static const WCHAR kInProcessKey[]     = L"InprocServer32";
static const WCHAR kWmiClassesDue[]    = L"RegisterWmiClasses";     /* exsvchost_installer.c */
static const WCHAR kWmiRunOnceValue[]  = L"ExWrapperWmiRegister";

/* The class files, in the order in which they are compiled: cimwin32.mof has
   classes the others build on. */
static const WCHAR *const kXpWmiClassFiles[] = {
    L"cimwin32.mof", L"wmipcima.mof", L"wmipdskq.mof", L"wmipicmp.mof", L"wmipiprt.mof", L"wmipjobj.mof",
    L"wmipsess.mof", L"wmitimep.mof", L"krnlprov.mof", L"wbemcons.mof", L"scrcons.mof",  L"smtpcons.mof",
    L"wscenter.mof", L"whqlprov.mof", L"CmdEvTgProv.mof", L"evntrprv.mof",
    L"trnsprov.mof", L"updprov.mof",  L"tmplprov.mof", L"fconprov.mof", L"fevprov.mof",
};
#define XP_WMI_CLASS_FILE_COUNT (sizeof(kXpWmiClassFiles) / sizeof(kXpWmiClassFiles[0]))

/* Where a file of the payload goes. */
typedef enum _XP_WMI_FOLDER {
    BESIDE_WINDOWS_OWN,          /* system32\wbem\xp                 */
    WITH_WINDOWS_OWN,            /* system32\wbem, as on Windows XP  */
    WINDOWS_HELP                 /* <Windows>\Help                   */
} XP_WMI_FOLDER;

/* ExWrapper's own files for the same folder, from the media's wbem\ folder: the
   class files and what takes their classes out again. */
static const WCHAR *const kOwnWmiClassFiles[] = { L"xpdrivers.mof", L"xptrace.mof", L"xpdecoupled.mof", L"xpservices.mof",
                                                L"xpproviders.mof" };
static const WCHAR *const kOwnWmiFiles[]      = {
    L"xpdrivers.mof",   L"xpdrivers-remove.mof",   L"xptrace.mof",    L"xptrace-remove.mof",
    L"xpdecoupled.mof", L"xpdecoupled-remove.mof", L"xpservices.mof", L"xpservices-remove.mof",
    L"xpproviders.mof", L"xpproviders-remove.mof"
};
#define OWN_WMI_CLASS_FILE_COUNT (sizeof(kOwnWmiClassFiles) / sizeof(kOwnWmiClassFiles[0]))
#define OWN_WMI_FILE_COUNT       (sizeof(kOwnWmiFiles) / sizeof(kOwnWmiFiles[0]))

/* The other files. */
static const struct { const WCHAR *Name; XP_WMI_FOLDER Folder; } kXpWmiFiles[] = {
    { L"framedyn.dll", BESIDE_WINDOWS_OWN }, { L"provthrd.dll", BESIDE_WINDOWS_OWN },   /* the providers' libraries */
    { L"cimwin32.dll", BESIDE_WINDOWS_OWN }, { L"wmipcima.dll", BESIDE_WINDOWS_OWN },
    { L"wmipdskq.dll", BESIDE_WINDOWS_OWN }, { L"wmipicmp.dll", BESIDE_WINDOWS_OWN },
    { L"wmipiprt.dll", BESIDE_WINDOWS_OWN }, { L"wmipjobj.dll", BESIDE_WINDOWS_OWN },
    { L"wmipsess.dll", BESIDE_WINDOWS_OWN }, { L"wmitimep.dll", BESIDE_WINDOWS_OWN },
    { L"krnlprov.dll", BESIDE_WINDOWS_OWN }, { L"wbemcons.dll", BESIDE_WINDOWS_OWN },
    { L"msinfo.dll",   BESIDE_WINDOWS_OWN }, { L"CmdEvTgProv.dll", BESIDE_WINDOWS_OWN },
    { L"evntrprv.dll", BESIDE_WINDOWS_OWN }, { L"pdh.dll", BESIDE_WINDOWS_OWN },
    { L"trnsprov.dll", BESIDE_WINDOWS_OWN }, { L"updprov.dll", BESIDE_WINDOWS_OWN },
    { L"tmplprov.dll", BESIDE_WINDOWS_OWN }, { L"fwdprov.dll", BESIDE_WINDOWS_OWN },
    { L"wmimsg.dll",   BESIDE_WINDOWS_OWN },
    { L"remove.mof",   BESIDE_WINDOWS_OWN }, { L"remove-consumers.mof", BESIDE_WINDOWS_OWN },  /* deletes them again */
    { L"wmi2xml.dll",  BESIDE_WINDOWS_OWN },                                    /* the scripting objects     */
    { L"wbemdisp.tlb", BESIDE_WINDOWS_OWN }, { L"wbemdisp.dll", BESIDE_WINDOWS_OWN },
    { L"wmic.exe",     WITH_WINDOWS_OWN   }, { L"wmic.chm", WINDOWS_HELP },     /* the command wmic: its ... */
    { L"cli.mof",      WITH_WINDOWS_OWN   },                                    /* ... aliases and ...       */
    { L"cliegaliases.mof", WITH_WINDOWS_OWN }, { L"cliegaliases.mfl", WITH_WINDOWS_OWN },
    { L"xsl-mappings.xml", WITH_WINDOWS_OWN },                                  /* ... output formats        */
    { L"csv.xsl",      WITH_WINDOWS_OWN   }, { L"hform.xsl", WITH_WINDOWS_OWN },
    { L"htable.xsl",   WITH_WINDOWS_OWN   }, { L"htable-sortby.xsl", WITH_WINDOWS_OWN },
    { L"mof.xsl",      WITH_WINDOWS_OWN   }, { L"rawxml.xsl", WITH_WINDOWS_OWN },
    { L"texttable.xsl", WITH_WINDOWS_OWN  }, { L"texttablewsys.xsl", WITH_WINDOWS_OWN },
    { L"textvaluelist.xsl", WITH_WINDOWS_OWN }, { L"wmiclimofformat.xsl", WITH_WINDOWS_OWN },
    { L"wmiclitableformat.xsl", WITH_WINDOWS_OWN }, { L"wmiclitableformatnosys.xsl", WITH_WINDOWS_OWN },
    { L"wmiclivalueformat.xsl", WITH_WINDOWS_OWN }, { L"xml.xsl", WITH_WINDOWS_OWN },
};
#define XP_WMI_FILE_COUNT (sizeof(kXpWmiFiles) / sizeof(kXpWmiFiles[0]))
SET_FITS(XP_WMI_CLASS_FILE_COUNT + XP_WMI_FILE_COUNT);

typedef struct _XP_WMI_PROVIDER {
    const WCHAR *Name;           /* the provider's in its class file, and the COM class's here */
    const WCHAR *AskedClass;     /* the class WMI asks COM for                                 */
    const WCHAR *OwnClass;       /* the provider's own in the DLL (0: the same)                */
    const WCHAR *Module;         /* the DLL; 0: it is a part of ExWmiPrv.exe                   */
    BOOL         IsInsideWmi;    /* Windows XP runs it in WMI's service (HostingModel "WmiCore") */
} XP_WMI_PROVIDER;

/* ExWrapper's own (exwmiprv_drivers.c). */
static const XP_WMI_PROVIDER kOwnWmiProviders[] = {
    { L"ExWrapperDriverMethods",            L"{06CD0BE4-3BF1-4910-88D9-D223CE2DF1BF}", 0, 0 },
    { L"ExWrapperDecoupledProviders",       L"{8BD5E7E9-4B58-4FD2-9A35-701C7E0B51E4}", 0, 0 },
    { L"ExWrapperDecoupledProvider",        L"{54D8502C-527D-43F7-A506-A9DA075E229C}", 0, 0 },     /* the class .NET's registrations name */
};
#define OWN_WMI_PROVIDER_COUNT (sizeof(kOwnWmiProviders) / sizeof(kOwnWmiProviders[0]))

static const XP_WMI_PROVIDER kXpWmiProviders[] = {
    /* Windows 2000 has a cimwin32.dll with the same class: another one is asked for */
    { L"CIMWin32XP",                        L"{2B91D977-8D3B-4F71-9D83-B4044ABAA5A2}",
      L"{d63a5850-8f16-11cf-9f47-00aa00bf345c}",                                        L"cimwin32.dll" },
    { L"SystemConfigurationChangeEvents",   L"{D31B6A3F-9350-40de-A3FC-A7EDEB9B7C63}", 0, L"cimwin32.dll" },
    { L"Cimwin32A",                         L"{04788120-12C2-498d-83C1-A7D92E677AC6}", 0, L"wmipcima.dll" },
    { L"VolumeChangeEvents",                L"{E2CBCB87-9C07-4523-A78F-061499C83987}", 0, L"wmipcima.dll" },
    { L"MS_Shutdown_Event_Provider",        L"{A3E41207-BE04-492a-AFF0-19E880FF7545}", 0, L"wmipcima.dll" },
    { L"DskQuotaProvider",                  L"{4AF3F4A4-06C8-4b79-A523-633CC65CE297}", 0, L"wmipdskq.dll" },
    { L"WMIPingProvider",                   L"{734AC5AE-68E1-4fb5-B8DA-1D92F7FC6661}", 0, L"wmipicmp.dll" },
    { L"RouteProvider",                     L"{23b77e99-5c2d-482d-a795-62ca3ae5b673}", 0, L"wmipiprt.dll" },
    { L"RouteEventProvider",                L"{6D7A4B0E-66D5-4ac3-A7ED-0189E8CF5E77}", 0, L"wmipiprt.dll" },
    { L"NamedJobObjectProv",                L"{7FB1D98A-F895-4761-8DC2-774969C84D10}", 0, L"wmipjobj.dll" },
    { L"NamedJobObjectActgInfoProv",        L"{C0AA9D93-2EF5-47fb-960C-F90FC644B48E}", 0, L"wmipjobj.dll" },
    { L"NamedJobObjectLimitSettingProv",    L"{6515834D-6125-4878-A3A3-6B0A73B809A2}", 0, L"wmipjobj.dll" },
    { L"NamedJobObjectSecLimitSettingProv", L"{AB40A5C1-804B-40bd-9DFE-A640691C6956}", 0, L"wmipjobj.dll" },
    { L"SessionProvider",                   L"{6E78DAD9-E187-4d6e-BA63-760256D6F405}", 0, L"wmipsess.dll" },
    { L"Win32ClockProvider",                L"{C4819C8D-9AB8-4b2f-B8AE-C77DABF553D5}", 0, L"wmitimep.dll" },
    { L"WMI Kernel Trace Event Provider",   L"{9877D8A7-FDA1-43F9-AEEA-F90747EA66B0}", 0, L"krnlprov.dll" },
    { L"LogFileEventConsumer",              L"{266c72d4-62e8-11d1-ad89-00c04fd8fdff}", 0, L"wbemcons.dll" },
    { L"CommandLineEventConsumer",          L"{266c72e5-62e8-11d1-ad89-00c04fd8fdff}", 0, L"wbemcons.dll" },
    { L"NTEventLogEventConsumer",           L"{266c72e6-62e8-11d1-ad89-00c04fd8fdff}", 0, L"wbemcons.dll" },
    { L"WhqlProvider",                      L"{A0F93E27-F05D-4153-A151-F3720369A4C7}", 0, L"msinfo.dll" },
    { L"CmdTriggerConsumer",                L"{797ef3b3-127b-4283-8096-1e8084bf67a6}", 0, L"CmdEvTgProv.dll" },
    { L"EventTraceProv",                    L"{9a5dd473-d410-11d1-b829-00c04f94c7c3}", 0, L"evntrprv.dll" },
    { L"SmonlogProv",                       L"{f95e1664-7979-44f2-a040-496e7f500043}", 0, L"evntrprv.dll" },
    /* root\subscription's: objects in memory, statements, templates, events for other computers */
    { L"Microsoft WMI Transient Provider",  L"{405595AA-1E14-11d3-B33D-00105A1F4AAF}", 0, L"trnsprov.dll", TRUE },
    { L"Microsoft WMI Transient Reboot Event Provider", L"{405595AB-1E14-11d3-B33D-00105A1F4AAF}", 0, L"trnsprov.dll", TRUE },
    { L"Microsoft WMI Updating Consumer Provider", L"{A3A16907-227B-11d3-865D-00C04F63049B}", 0, L"updprov.dll", TRUE },
    { L"Microsoft WMI Updating Consumer Assoc Provider", L"{74E3B84C-C7BE-4e0a-9BD2-853CA72CD435}", 0, L"updprov.dll", TRUE },
    { L"Microsoft WMI Template Provider",   L"{C486ABD2-27F6-11d3-865E-00C04F63049B}", 0, L"tmplprov.dll", TRUE },
    { L"Microsoft WMI Template Association Provider", L"{FD18A1B2-9E61-4e8e-8501-DB0B07846396}", 0, L"tmplprov.dll", TRUE },
    { L"Microsoft WMI Forwarding Consumer Provider", L"{AD1B46E8-0AAC-401b-A3B8-FCDCF8186F55}", 0, L"fwdprov.dll", TRUE },
    { L"Microsoft WMI Forwarding Event Provider", L"{7879E40D-9FB5-450a-8A6D-00C89F349FCE}", 0, L"fwdprov.dll", TRUE },
};
#define XP_WMI_PROVIDER_COUNT (sizeof(kXpWmiProviders) / sizeof(kXpWmiProviders[0]))

/* The classes of wmimsg.dll, which the providers of fwdprov.dll make in their own process.
   (The library's own registration has to wait for functions the system DLLs have only
   from the restart on.) */
static const WCHAR kMessageLibrary[] = L"wmimsg.dll";
static const struct { const WCHAR *Name, *ClassText; } kMessageClasses[] = {
    { L"Microsoft WBEM Rpc Message Sender",          L"{622D47B6-CEEC-4DE1-8056-B6D16F29BC97}" },
    { L"Microsoft WBEM Rpc Message Receiver",        L"{9F007F18-9C24-4630-8B3E-61F96280C593}" },
    { L"Microsoft WBEM Message Multi SendReceive",   L"{89F9F7B0-8DE3-4AE0-8B41-109ABAB32151}" },
    { L"Microsoft WBEM Message Service",             L"{CE69CC1E-1EC0-4847-9C0D-D2F2D80D07CF}" },
    { L"Microsoft WBEM Smart Object Marshaler",      L"{958C59A0-3670-4FE0-B893-6998BB494402}" },
    { L"Microsoft WBEM Smart Object Marshaler",      L"{C169CC11-1EC1-4847-9C0D-D2F2D80D07CF}" },
    { L"Microsoft WBEM Smart Object Access Factory", L"{C1692211-1EC1-4847-9C0D-D2F2D80D07CF}" },
};
#define MESSAGE_CLASS_COUNT (sizeof(kMessageClasses) / sizeof(kMessageClasses[0]))

/* TRUE when the media carries Windows XP's files. */
static BOOL XpWmiOnMedia(void)
{
    return ProgramSetOnMedia(&kXpWmiSet, kXpWmiClassFiles[0]);
}

/* The path of a file of the payload once it is installed: a provider's or a class
   file's, and any other's by its place in kXpWmiFiles. */
static void XpWmiTargetPath(WCHAR *path, const WCHAR *name)
{
    PathJoin(path, g_wbemDir, L"xp");
    PathJoin(path, path, name);
}

static void XpWmiFilePath(WCHAR *path, unsigned index)
{
    switch (kXpWmiFiles[index].Folder) {
        case WITH_WINDOWS_OWN: PathJoin(path, g_wbemDir, kXpWmiFiles[index].Name); break;
        case WINDOWS_HELP:     PathJoin(path, g_helpDir, kXpWmiFiles[index].Name); break;
        default:               XpWmiTargetPath(path, kXpWmiFiles[index].Name); break;
    }
}

/* The command COM starts the providers' host with: "<system32\wbem>\ExWmiPrv.exe". */
static void WmiHostCommand(WCHAR *command)
{
    static WCHAR host[520];
    ULONG p = 0;
    PathJoin(host, g_wbemDir, kWmiHostProgram);
    command[p++] = L'"'; WAppend(command, &p, host); command[p++] = L'"'; command[p] = 0;
}

/* The keys of a provider's COM class. */
static void WmiComClassKeys(const WCHAR *classText, WCHAR *classKey, WCHAR *serverKey)
{
    PathJoin(classKey, kComClassesKey, classText);
    PathJoin(serverKey, classKey, kLocalServerKey);
}

static BOOL RegisterWmiProvider(const XP_WMI_PROVIDER *provider)
{
    static WCHAR classKey[520], serverKey[520], providerKey[520], module[520], command[540], present[540];
    HKEY key;
    WmiComClassKeys(provider->AskedClass, classKey, serverKey);
    WmiHostCommand(command);
    if (!ReadHklmText(classKey, L"", present, 540) || !present[0]) {        /* the class is new to COM */
        if (!OpenHklmWrite(classKey, &key)) return FALSE;
        RegSetSz(key, L"", provider->Name);
        RegCloseKey(key);
    }
    if (!OpenHklmWrite(serverKey, &key)) return FALSE;
    RegSetSz(key, L"", command);
    RegCloseKey(key);

    PathJoin(providerKey, kWmiProvidersKey, provider->AskedClass);
    if (!OpenHklmWrite(providerKey, &key)) return FALSE;
    if (provider->Module) {
        XpWmiTargetPath(module, provider->Module);
        RegSetSz(key, L"Module", module);
    }
    RegSetSz(key, L"Provider", provider->OwnClass ? provider->OwnClass : provider->AskedClass);
    if (provider->IsInsideWmi) RegSetSz(key, L"HostingModel", L"WmiCore");
    RegCloseKey(key);
    return TRUE;
}

/* Every provider this installation or an earlier one has told COM about: the
   COM class's server while it is still ExWmiPrv.exe, and the provider's key.
   (WmiProviders' own values stay: ExWmiPrv.exe keeps one there.) */
static void UnregisterWmiProviders(void)
{
    static WCHAR classText[64], classKey[520], serverKey[520], providerKey[520], command[540], present[540];
    DWORD length;
    HKEY list;
    LONG found;
    WmiHostCommand(command);
    for (;;) {
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kWmiProvidersKey, 0, KEY_ALL_ACCESS, &list) != ERROR_SUCCESS) return;
        length = sizeof(classText) / sizeof(classText[0]);
        found = RegEnumKeyExW(list, 0, classText, &length, 0, 0, 0, 0);     /* the first: it is deleted below */
        RegCloseKey(list);
        if (found != ERROR_SUCCESS) return;
        WmiComClassKeys(classText, classKey, serverKey);
        if (ReadHklmText(serverKey, L"", present, 540) && WSameFileName(present, command)) {
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, serverKey);
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, classKey);         /* refused while another server is registered there */
        }
        PathJoin(providerKey, kWmiProvidersKey, classText);
        if (RegDeleteKeyTree(HKEY_LOCAL_MACHINE, providerKey) != ERROR_SUCCESS) return;             /* never spin */
    }
}

/* The keys of a class of the message library, and the library's path. */
static void MessageClassKeys(unsigned index, WCHAR *classKey, WCHAR *serverKey, WCHAR *module)
{
    PathJoin(classKey, kComClassesKey, kMessageClasses[index].ClassText);
    PathJoin(serverKey, classKey, kInProcessKey);
    XpWmiTargetPath(module, kMessageLibrary);
}

static BOOL RegisterMessageClasses(void)
{
    static WCHAR classKey[520], serverKey[520], module[520];
    unsigned index;
    HKEY key;
    for (index = 0; index < MESSAGE_CLASS_COUNT; index++) {
        MessageClassKeys(index, classKey, serverKey, module);
        if (!OpenHklmWrite(classKey, &key)) return FALSE;
        RegSetSz(key, L"", kMessageClasses[index].Name);
        RegCloseKey(key);
        if (!OpenHklmWrite(serverKey, &key)) return FALSE;
        RegSetSz(key, L"", module);
        RegSetSz(key, L"ThreadingModel", L"Both");
        RegCloseKey(key);
    }
    return TRUE;
}

/* Those that still name our library go. */
static void UnregisterMessageClasses(void)
{
    static WCHAR classKey[520], serverKey[520], module[520], present[540];
    unsigned index;
    for (index = 0; index < MESSAGE_CLASS_COUNT; index++) {
        MessageClassKeys(index, classKey, serverKey, module);
        if (ReadHklmText(serverKey, L"", present, 540) && WSameFileName(present, module)) RegDeleteKeyTree(HKEY_LOCAL_MACHINE, classKey);
    }
}

/* WmiProviders' value ClassFiles, a list: ours, and those of Windows XP that this
   installation or an earlier one has put there. */
static BOOL WriteWmiClassFileList(void)
{
    static WCHAR list[(OWN_WMI_CLASS_FILE_COUNT + XP_WMI_CLASS_FILE_COUNT) * 32], path[520];
    ULONG p = 0;
    unsigned index;
    BOOL written;
    HKEY key;
    for (index = 0; index < OWN_WMI_CLASS_FILE_COUNT + XP_WMI_CLASS_FILE_COUNT; index++) {
        const WCHAR *name = index < OWN_WMI_CLASS_FILE_COUNT ? kOwnWmiClassFiles[index] : kXpWmiClassFiles[index - OWN_WMI_CLASS_FILE_COUNT];
        XpWmiTargetPath(path, name);
        if (!FileExists(path)) continue;
        WAppend(list, &p, name);
        list[++p] = 0;                                       /* behind the name's own NUL */
    }
    if (!OpenHklmWrite(kWmiProvidersKey, &key)) return FALSE;
    written = RegSetValueExW(key, L"ClassFiles", 0, REG_MULTI_SZ, (const BYTE *)list, (p + 1) * sizeof(WCHAR)) == ERROR_SUCCESS;
    RegCloseKey(key);
    return written;
}

/*---------------------------------------------------------------------------
  The scripting objects.

  A script's "winmgmts:" and WbemScripting.SWbemLocator lead to wbemdisp.dll.
  Windows XP's knows everything Windows 2000's does (its type library is 1.2
  where that one's is 1.1) and three kinds of object more, and its
  SWbemObjectEx.GetText_ gives an object as XML, for which it asks wmi2xml.dll,
  through ExWbem.dll (modules/exwbem/exwbem_text.c). Both libraries register
  themselves, with the path they stand in; Windows 2000's own stays where it is
  and does the same again at the uninstall.

  Both write the namespace and the impersonation level a script gets when it names
  none (HKLM\SOFTWARE\Microsoft\WBEM\Scripting), which an administrator may
  have set to something else (the property page of WMI Control has the first): what
  stood there is put back.
---------------------------------------------------------------------------*/
static const WCHAR kScriptingKey[]  = L"SOFTWARE\\Microsoft\\WBEM\\Scripting";
static const WCHAR kScriptingName[] = L"wbemdisp.dll";
static const WCHAR kTextName[]      = L"wmi2xml.dll";

typedef struct _SCRIPTING_DEFAULTS {
    WCHAR Namespace[520];
    BOOL  HasNamespace;
    DWORD ImpersonationLevel;
    BOOL  HasImpersonationLevel;
} SCRIPTING_DEFAULTS;

static void ReadScriptingDefaults(SCRIPTING_DEFAULTS *defaults)
{
    DWORD type = 0, bytes = sizeof(defaults->ImpersonationLevel);
    HKEY key;
    defaults->HasNamespace = ReadHklmText(kScriptingKey, L"Default Namespace", defaults->Namespace, 520) && defaults->Namespace[0];
    defaults->HasImpersonationLevel = FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kScriptingKey, 0, KEY_READ, &key) != ERROR_SUCCESS) return;
    defaults->HasImpersonationLevel = RegQueryValueExW(key, L"Default Impersonation Level", 0, &type,
                                                       (BYTE *)&defaults->ImpersonationLevel, &bytes) == ERROR_SUCCESS &&
                                      type == REG_DWORD;
    RegCloseKey(key);
}

static void WriteScriptingDefaults(const SCRIPTING_DEFAULTS *defaults)
{
    HKEY key;
    if (!defaults->HasNamespace && !defaults->HasImpersonationLevel) return;
    if (!OpenHklmWrite(kScriptingKey, &key)) return;
    if (defaults->HasNamespace)          RegSetSz(key, L"Default Namespace", defaults->Namespace);
    if (defaults->HasImpersonationLevel) RegSetDword(key, L"Default Impersonation Level", defaults->ImpersonationLevel);
    RegCloseKey(key);
}

/* Windows XP's scripting library in Windows 2000's place. */
static BOOL RegisterXpScripting(void)
{
    static SCRIPTING_DEFAULTS defaults;
    static WCHAR path[520];
    BOOL registered;
    ReadScriptingDefaults(&defaults);
    XpWmiTargetPath(path, kTextName);
    registered = CallComServerRegistration(path, TRUE);
    XpWmiTargetPath(path, kScriptingName);
    registered = CallComServerRegistration(path, TRUE) && registered;
    WriteScriptingDefaults(&defaults);
    return registered;
}

/* ... and Windows 2000's own again. */
static BOOL RegisterWindowsScripting(void)
{
    static SCRIPTING_DEFAULTS defaults;
    static WCHAR path[520];
    BOOL registered;
    ReadScriptingDefaults(&defaults);
    XpWmiTargetPath(path, kScriptingName);
    CallComServerRegistration(path, FALSE);
    XpWmiTargetPath(path, kTextName);
    CallComServerRegistration(path, FALSE);
    PathJoin(path, g_wbemDir, kScriptingName);
    registered = CallComServerRegistration(path, TRUE);
    WriteScriptingDefaults(&defaults);
    return registered;
}

static BOOL RegisterWmiProviders(const XP_WMI_PROVIDER *providers, unsigned count)
{
    unsigned index;
    BOOL registered = TRUE;
    for (index = 0; index < count; index++)
        if (!RegisterWmiProvider(&providers[index])) registered = FALSE;
    return registered;
}

/*---------------------------------------------------------------------------
  Who may set something at a driver.

  Windows 2000 lets everybody ask a driver through WMI and give it orders, block by
  block, unless the registry has a security descriptor for the block's GUID
  (Control\WMI\Security; Windows 2000's own setup enters some). The blocks
  ExNtos.sys has added to network adapters (exntos_ndiswmi.c) can take a wireless
  adapter out of its network and change its keys: that is for administrators, as on
  Windows XP, where ndis.sys asks for the privilege to load drivers. Reading stays
  open. A descriptor that is there already stays.
---------------------------------------------------------------------------*/
static const WCHAR kBlockSecurityKey[] = L"SYSTEM\\CurrentControlSet\\Control\\WMI\\Security";
static const WCHAR *const kAdministratorsBlocks[] = {
    L"765dc702-c5e8-4b67-843b-3f5a4ff2648b",                 /* the VLAN                                 */
    L"4307bff0-2129-11d4-97eb-00c04f79c403", L"433c345c-2129-11d4-97eb-00c04f79c403",   /* a WEP key: given, taken away */
    L"43671f40-2129-11d4-97eb-00c04f79c403", L"0d9e01e1-ba70-11d4-b675-002048570337",   /* leave the network, search    */
    L"748b14e8-32ee-4425-b91b-c9848c58b55a",                 /* the stored keys loaded                   */
    L"ab8b5a62-1d51-49d8-ba5c-fa980be03a1d", L"73cb28e9-3188-42d5-b553-b21237e6088c",   /* a WPA key: given, taken away */
    L"a08d4dd0-960e-40bd-8cf6-c538af98f2e3", L"4b9ca16a-6a60-4e9d-920c-6335953fa0b5",   /* association, a test          */
    L"0a56af66-d84b-49eb-a28d-5282cbb6d0cd",                 /* the kind of stream                       */
};
#define ADMINISTRATORS_BLOCK_COUNT (sizeof(kAdministratorsBlocks) / sizeof(kAdministratorsBlocks[0]))

/* The descriptor, as it stands in the registry: the system and the administrators
   may do everything (WMIGUID_ALL_ACCESS), everyone may read, listen and look at the
   description. Owner and group are the administrators. */
static const BYTE kAdministratorsSet[] = {
    0x01, 0x00, 0x04, 0x80, 0x5C, 0x00, 0x00, 0x00, 0x5C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x48, 0x00, 0x03, 0x00, 0x00, 0x00,                                                         /* three entries  */
    0x00, 0x00, 0x14, 0x00, 0xFF, 0x0F, 0x12, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x18, 0x00, 0xFF, 0x0F, 0x12, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00,
    0x20, 0x02, 0x00, 0x00,
    0x00, 0x00, 0x14, 0x00, 0x0D, 0x00, 0x12, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,          /* administrators */
};

/* The descriptor of a block: TRUE when it is there, `*isOurs` when it is this one. */
static BOOL BlockIsProtected(HKEY key, const WCHAR *block, BOOL *isOurs)
{
    BYTE present[sizeof(kAdministratorsSet)];
    DWORD type = 0, bytes = sizeof(present), index;
    LONG error = RegQueryValueExW(key, block, 0, &type, present, &bytes);
    *isOurs = FALSE;
    if (error == ERROR_MORE_DATA) return TRUE;
    if (error != ERROR_SUCCESS) return FALSE;
    for (index = 0; index < bytes && present[index] == kAdministratorsSet[index]; index++) { }
    *isOurs = bytes == sizeof(kAdministratorsSet) && index == bytes;
    return TRUE;
}

static BOOL ProtectDriverBlocks(void)
{
    unsigned index;
    BOOL isOurs, isProtected = TRUE;
    HKEY key;
    if (!OpenHklmWrite(kBlockSecurityKey, &key)) return FALSE;
    for (index = 0; index < ADMINISTRATORS_BLOCK_COUNT; index++)
        if (!BlockIsProtected(key, kAdministratorsBlocks[index], &isOurs) &&
            RegSetValueExW(key, kAdministratorsBlocks[index], 0, REG_BINARY, kAdministratorsSet, sizeof(kAdministratorsSet)) != ERROR_SUCCESS)
            isProtected = FALSE;
    RegCloseKey(key);
    return isProtected;
}

/* The descriptors of an installation go; what somebody has changed since stays. */
static void UnprotectDriverBlocks(void)
{
    unsigned index;
    BOOL isOurs;
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kBlockSecurityKey, 0, KEY_ALL_ACCESS, &key) != ERROR_SUCCESS) return;
    for (index = 0; index < ADMINISTRATORS_BLOCK_COUNT; index++)
        if (BlockIsProtected(key, kAdministratorsBlocks[index], &isOurs) && isOurs) RegDeleteValueW(key, kAdministratorsBlocks[index]);
    RegCloseKey(key);
}

/* Install, always: the host and ExWrapper's own class files. FALSE when the host is
   not there. */
static BOOL InstallWmiHost(HKEY record)
{
    static WCHAR media[520], source[520], target[520];
    unsigned index;
    BOOL installed;
    PathJoin(media, g_mediaDir, L"wbem");
    PathJoin(source, media, kWmiHostProgram);
    if (!FileExists(source)) return FALSE;
    PathJoin(target, g_wbemDir, kWmiHostProgram);
    installed = ReplaceModuleAtRestart(source, target);      /* it runs on the modules: an upgrade at the restart, with them */
    LogXpSystemFileLine(kWmiHostProgram, target, installed);
    PathJoin(target, g_wbemDir, L"xp");
    CreateDirectoryW(target, 0);
    for (index = 0; index < OWN_WMI_FILE_COUNT; index++) {
        PathJoin(source, media, kOwnWmiFiles[index]);
        XpWmiTargetPath(target, kOwnWmiFiles[index]);
        if (!CopyOne(source, target)) installed = FALSE;
    }
    if (record) RegSetDword(record, L"XpWmiHost", 1);
    if (!installed) g_problems++;
    if (!ProtectDriverBlocks()) {
        TrustLog("WMI: the settings of network adapters could not be kept for administrators");
        g_problems++;
    }
    return installed;
}

/* Install: Windows XP's files, the providers' registrations, the scripting
   library's. */
static void InstallXpWmi(HKEY record)
{
    static PROGRAM_SET_INSTALL install;
    static WCHAR folder[520], target[520];
    unsigned index;
    BOOL registered, scripting, hostInstalled;

    /* Before anything else: without Windows XP's files on the media, what an earlier
       installation added stays, and so does its record. */
    hostInstalled = InstallWmiHost(record);
    if (!XpWmiOnMedia()) {
        if (hostInstalled && (!RegisterWmiProviders(kOwnWmiProviders, OWN_WMI_PROVIDER_COUNT) || !WriteWmiClassFileList())) g_problems++;
        return;
    }
    BeginProgramSet(&install, &kXpWmiSet, record);
    PathJoin(folder, g_wbemDir, L"xp");
    if (!CreateFolderChain(folder, &install.Folders)) {
        LogXpSystemFileLine(folder, folder, FALSE);
        g_problems++;
    }
    for (index = 0; index < XP_WMI_FILE_COUNT; index++) {
        XpWmiFilePath(target, index);
        InstallProgramFile(&install, kXpWmiFiles[index].Name, target);
    }
    for (index = 0; index < XP_WMI_CLASS_FILE_COUNT; index++) {
        XpWmiTargetPath(target, kXpWmiClassFiles[index]);
        InstallProgramFile(&install, kXpWmiClassFiles[index], target);
    }
    FinishProgramSetFiles(&install, 0);
    FinishProgramSetFolders(&install);

    UnregisterWmiProviders();                                /* an earlier version's list may differ */
    registered = hostInstalled && RegisterWmiProviders(kOwnWmiProviders, OWN_WMI_PROVIDER_COUNT);
    registered = registered && RegisterWmiProviders(kXpWmiProviders, XP_WMI_PROVIDER_COUNT) && RegisterMessageClasses();
    registered = WriteWmiClassFileList() && registered;
    TrustLog(registered ? "WMI: Windows XP's providers are registered" : "WMI: Windows XP's providers could not be registered");
    if (!registered) g_problems++;
    scripting = RegisterXpScripting();
    TrustLog(scripting ? "WMI scripting: Windows XP's objects (SWbemRefresher, SWbemDateTime) and wmic"
                       : "WMI scripting: Windows XP's library could not be registered");
    if (!scripting) g_problems++;
}

/* The class files are compiled in the first start of Windows: by ExWrapper's
   service, beside the desktop, or, where that could not be installed, from
   RunOnce, as Windows Installer 4.5's registration is (Step 6). */
static void ScheduleXpWmiClasses(HKEY record, BOOL serviceHostInstalled)
{
    static WCHAR command[560];
    ULONG p;
    if (RegGetExWrapperDword(L"XpWmiHost") == 0) return;
    if (serviceHostInstalled && record) {
        RegSetDword(record, kWmiClassesDue, 1);
        WithdrawRunOnceCommand(kWmiRunOnceValue);
        return;
    }
    WmiHostCommand(command);
    p = WLen(command);
    WAppendAscii(command, &p, " /register");
    ScheduleRunOnceCommand(kWmiRunOnceValue, command);
}

/* The verify summary's line: every file in place, the first provider known to COM. */
static BOOL XpWmiInPlace(void)
{
    static WCHAR path[540], classKey[520], serverKey[520], command[540];
    unsigned index;
    for (index = 0; index < XP_WMI_FILE_COUNT; index++) {
        XpWmiFilePath(path, index);
        if (!FileExists(path)) return FALSE;
    }
    for (index = 0; index < XP_WMI_CLASS_FILE_COUNT; index++) {
        XpWmiTargetPath(path, kXpWmiClassFiles[index]);
        if (!FileExists(path)) return FALSE;
    }
    WmiHostCommand(command);
    WmiComClassKeys(kXpWmiProviders[0].AskedClass, classKey, serverKey);
    return ReadHklmText(serverKey, L"", path, 540) && WSameFileName(path, command);
}

/* Uninstall, while everything the host and the libraries run on is still in place:
   the classes leave WMI's database, Windows 2000's own are as they were, and
   scripts get Windows 2000's objects. */
#define WMI_REMOVAL_LIMIT_MS 600000
static void RemoveXpWmiClasses(void)
{
    static WCHAR host[520], command[560];
    ULONG p;
    if (RegGetExWrapperDword(L"XpWmiHost") == 0) return;
    WithdrawRunOnceCommand(kWmiRunOnceValue);
    PathJoin(host, g_wbemDir, kWmiHostProgram);
    WmiHostCommand(command);
    p = WLen(command);
    WAppendAscii(command, &p, " /unregister");
    if (RunWait(host, command, WMI_REMOVAL_LIMIT_MS) != 0) g_problems++;
    UnregisterWmiProviders();
    UnregisterMessageClasses();
    XpWmiTargetPath(host, kScriptingName);
    if (FileExists(host) && !RegisterWindowsScripting()) {
        TrustLog("WMI scripting: Windows 2000's own library could not be registered again");
        g_problems++;
    }
}

/* What wmic.exe and the libraries wrote for themselves and leave behind. wmic's
   note says that its namespace is there, which has gone with the classes: it
   would not make it again. When another program counts wmic.exe, it keeps it. */
static void RemoveXpWmiNotes(void)
{
    static const WCHAR *const emptiedKeys[] = {
        L"SOFTWARE\\Microsoft\\WBEM\\TextSource", L"SOFTWARE\\Microsoft\\WBEM\\XML\\Decoders",
        L"SOFTWARE\\Microsoft\\WBEM\\XML\\Encoders", L"SOFTWARE\\Microsoft\\WBEM\\XML",
    };
    static WCHAR wmic[520];
    DWORD count = 0;
    unsigned index;
    PathJoin(wmic, g_wbemDir, L"wmic.exe");
    if (!SharedDllGetCount(wmic, &count) || count == 0)
        RegDeleteKeyTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\WBEM\\WMIC");
    for (index = 0; index < sizeof(emptiedKeys) / sizeof(emptiedKeys[0]); index++) RemoveKeyIfEmpty(emptiedKeys[index]);
}

/* The folder of WMI's logs as Windows 2000's setup has entered it. The WMI service has
   made plain text of it, with a backslash at its end (modules/exwbem/exwbem_logfolder.c), as
   Windows XP's providers do, too. A folder somebody has chosen stays: Windows 2000 reads both
   forms. */
static void RestoreLogFolderSetting(void)
{
    static const WCHAR settingsKey[] = L"SOFTWARE\\Microsoft\\WBEM\\CIMOM", valueName[] = L"Logging Directory";
    static WCHAR folder[520], usualFolder[520];
    ULONG length;
    HKEY key;
    if (!ReadHklmText(settingsKey, valueName, folder, 520)) return;
    length = WLen(folder);
    if (length == 0 || folder[length - 1] != L'\\') return;
    folder[--length] = 0;
    PathJoin(usualFolder, g_wbemDir, L"Logs");
    if (!WSameFileName(folder, usualFolder) || !OpenHklmWrite(settingsKey, &key)) return;
    RegSetValueExW(key, valueName, 0, REG_EXPAND_SZ, (const BYTE *)folder, (length + 1) * sizeof(WCHAR));
    RegCloseKey(key);
}

/* Uninstall: the host and the files; WMI may still hold them, then they go at
   the restart. */
static void RemoveXpWmi(void)
{
    static WCHAR path[520];
    unsigned index;
    if (RegGetExWrapperDword(L"XpWmiHost") == 0) return;
    PathJoin(path, g_wbemDir, kWmiHostProgram);
    if (!DeleteFileW(path)) ScheduleDelete(path);
    for (index = 0; index < OWN_WMI_FILE_COUNT; index++) {
        XpWmiTargetPath(path, kOwnWmiFiles[index]);
        if (!DeleteFileW(path)) ScheduleDelete(path);
    }
    RemoveProgramSet(&kXpWmiSet);
    PathJoin(path, g_wbemDir, L"xp");
    if (DirExists(path) && !RemoveDirectoryW(path)) ScheduleDelete(path);    /* a file in it goes at the restart, and then it */
    RemoveXpWmiNotes();
    RestoreLogFolderSetting();
    UnprotectDriverBlocks();
}

/*===========================================================================
  Section 10b -- Windows Installer 4.5 message resource for the OS language.

  Windows Installer 4.5's message strings -- every message it formats from its
  own resources: the action texts, the errors, "The installer must restart
  your system ..." -- live in per-language resource files
  (msimsg.dll.<locale>.mui) beside a resource-less msimsg.dll. msi.dll loads
  them with the downlevel MUI loader it carries for Windows XP and Windows
  2000 (its own LoadMUILibraryW), which looks, for a language, at

      system32\MUI\<language id, four lower-case hex digits>\msimsg.dll.mui

  -- the layout of Windows 2000's and Windows XP's own MUI files -- and, for
  the neutral language only, beside msimsg.dll. msi.dll asks in turn for the
  package's language, the user's UI language, the system's default language,
  English (0009) and the neutral language (MsiSwitchLanguage); the service
  that runs the installations asks with the system's UI language. Read live
  (gdb on the Windows 2000 machine): with the file only beside msimsg.dll, no
  message had a text, and msi.dll then strips a question's buttons and takes
  no answer -- the restart question of an installation run with an external
  user interface (the .NET Framework 4 setup with /norestart, test/msiuitest.c)
  went unanswered, and Windows Installer restarted the machine itself.

  So the resource for the running Windows' language (English when the package
  carries none for it) goes into system32\MUI\<the system's default UI
  language>, and -- for a user whose own UI language differs (a Windows 2000
  MUI installation) -- into that language's folder too when the package has
  the language; the copy beside msimsg.dll, system32\MSIMSG.DLL.MUI, stays as
  the neutral language's. Folders the install creates are recorded
  ("MsiMuiFolderN"), and the uninstall removes the files and those folders.
===========================================================================*/

static const WCHAR *MsiMuiFor(int lang)
{
    switch (lang) {
        case EX_LANG_FR:    return L"msimsg.dll.fr-fr.mui";
        case EX_LANG_DE:    return L"msimsg.dll.de-de.mui";
        case EX_LANG_ES:    return L"msimsg.dll.es-es.mui";
        case EX_LANG_IT:    return L"msimsg.dll.it-it.mui";
        case EX_LANG_PT:    return L"msimsg.dll.pt-br.mui";
        case EX_LANG_NL:    return L"msimsg.dll.nl-nl.mui";
        case EX_LANG_RU:    return L"msimsg.dll.ru-ru.mui";
        case EX_LANG_PL:    return L"msimsg.dll.pl-pl.mui";
        case EX_LANG_TR:    return L"msimsg.dll.tr-tr.mui";
        case EX_LANG_JA:    return L"msimsg.dll.ja-jp.mui";
        case EX_LANG_KO:    return L"msimsg.dll.ko-kr.mui";
        case EX_LANG_ZH_CN: return L"msimsg.dll.zh-cn.mui";
        case EX_LANG_ZH_TW: return L"msimsg.dll.zh-tw.mui";
        case EX_LANG_AR:    return L"msimsg.dll.ar-sa.mui";
        default:            return L"msimsg.dll.en-us.mui";   /* EN + fallback    */
    }
}

#define MSI_MUI_FILE_NAME           L"msimsg.dll.mui"
#define MSI_MUI_MAX_LANGUAGES       2

__declspec(dllimport) WORD WINAPI GetSystemDefaultUILanguage(void);

/* system32\MUI\<language id in four lower-case hex digits>, as msi.dll's
   loader builds it ("MUI\%04hx"). */
static void MsiMuiLanguageFolder(WCHAR *folder, WORD language)
{
    static const char kHex[] = "0123456789abcdef";
    ULONG p = 0;
    int shift;
    WAppend(folder, &p, g_sysDir);
    WAppendAscii(folder, &p, "\\MUI\\");
    for (shift = 12; shift >= 0; shift -= 4) folder[p++] = (WCHAR)kHex[(language >> shift) & 0xF];
    folder[p] = 0;
}

/* The package's resource file for a language (English when it has none). */
static void MsiMuiSource(WCHAR *source, const WCHAR *msiFolder, WORD language)
{
    PathJoin(source, msiFolder, MsiMuiFor(ExLangIndexFor(language)));
    if (!FileExists(source)) PathJoin(source, msiFolder, L"msimsg.dll.en-us.mui");
}

/* Put the resource where msi.dll's loader looks for each language Windows
   Installer's processes use: the system's UI language (the service), and the
   installing user's when it differs and the package has that language. */
static void InstallMsiLanguageResources(HKEY record, const WCHAR *msiFolder)
{
    static WCHAR muiRoot[MAX_PATH], folder[MAX_PATH], source[520], target[520];
    WORD languages[MSI_MUI_MAX_LANGUAGES];
    DWORD count = 0, folderIndex = 0, i;
    BOOL rootCreated;

    languages[count++] = GetSystemDefaultUILanguage();
    if (GetUserDefaultUILanguage() != languages[0]) {
        WORD user = GetUserDefaultUILanguage();
        if (ExLangIndexFor(user) != EX_LANG_EN || (user & 0x3FF) == 0x09) languages[count++] = user;
    }

    PathJoin(muiRoot, g_sysDir, L"MUI");
    rootCreated = !DirExists(muiRoot) && CreateDirectoryW(muiRoot, 0);
    if (rootCreated && record) {
        WCHAR name[32]; ULONG p = 0;
        WAppendAscii(name, &p, "MsiMuiFolder"); WAppendUInt(name, &p, (unsigned)folderIndex++);
        RegSetSz(record, name, muiRoot);
    }
    for (i = 0; i < count; i++) {
        BOOL ok;
        MsiMuiLanguageFolder(folder, languages[i]);
        if (!DirExists(folder) && CreateDirectoryW(folder, 0) && record) {
            WCHAR name[32]; ULONG p = 0;
            WAppendAscii(name, &p, "MsiMuiFolder"); WAppendUInt(name, &p, (unsigned)folderIndex++);
            RegSetSz(record, name, folder);
        }
        MsiMuiSource(source, msiFolder, languages[i]);
        PathJoin(target, folder, MSI_MUI_FILE_NAME);
        ok = CopyOne(source, target);
        if (record) {
            WCHAR name[32]; ULONG p = 0;
            WAppendAscii(name, &p, "MsiMuiFile"); WAppendUInt(name, &p, (unsigned)i);
            RegSetSz(record, name, target);
        }
        {
            ULONG p = 0;
            WAppendAscii(g_line, &p, "   ");
            WAppend(g_line, &p, target);
            WAppendAscii(g_line, &p, " ... ");
            WAppend(g_line, &p, ExLangGet(ok ? EX_STR_DONE : EX_STR_FAILED));
            LogAppend(g_line);
        }
        if (!ok) g_problems++;
    }
    if (record) {
        RegSetDword(record, L"MsiMuiFileCount", count);
        RegSetDword(record, L"MsiMuiFolderCount", folderIndex);
    }
}

/* The uninstall: the language files, then the folders the install created
   (deepest first; a folder that holds anything else -- Windows 2000's own MUI
   files -- stays). */
static void RemoveMsiLanguageResources(void)
{
    static WCHAR path[520];
    int i, count = (int)RegGetExWrapperDword(L"MsiMuiFileCount");
    for (i = 0; i < count && i < MSI_MUI_MAX_LANGUAGES; i++) {
        WCHAR name[32]; ULONG p = 0;
        WAppendAscii(name, &p, "MsiMuiFile"); WAppendUInt(name, &p, (unsigned)i);
        if (RegGetExWrapperSz(name, path, 520) && path[0] && !DeleteFileW(path)) ScheduleDelete(path);
    }
    count = (int)RegGetExWrapperDword(L"MsiMuiFolderCount");
    for (i = count - 1; i >= 0; i--) {
        WCHAR name[32]; ULONG p = 0;
        WAppendAscii(name, &p, "MsiMuiFolder"); WAppendUInt(name, &p, (unsigned)i);
        if (RegGetExWrapperSz(name, path, 520) && path[0]) RemoveDirectoryW(path);
    }
}

/*===========================================================================
  Section 10m -- prerequisite: enough free disk space.

  An install that runs out of disk space part-way is the one that hurts. A
  user's machine had 4.4 MB free when Setup started: copies failed one after
  another, the files written last before Windows stopped were never flushed
  (system32's winspool.drv and the Windows Media DRM client came back as
  zeros), and a restart-time swap worked through twice deleted rpcrt4.dll --
  a Windows that no longer started (DEFERRED_LOWLEVEL.md B42). Setup now
  measures before it changes anything (the entry point, before the first
  step, with the other prerequisites; uninstall is exempt -- it frees space,
  and its one step that needs any fails with nothing changed), shows what it
  needs and what is free on its first page, and does not start when a drive is
  short.

  What an install can need, at most, on each drive that receives files -- the
  drive of the Windows directory and, where the machine keeps them elsewhere,
  those of Program Files and Common Files:
    * the Windows directory's drive: every file of the package, once -- the
      modules, Windows XP's files and assemblies, MSConfig and the games and
      Windows Installer 4.5 go to system32, to WinSxS and to other folders
      there -- plus a second copy of each system file Setup replaces (system32
      keeps Windows' own copy, renamed aside, until the restart deletes it),
      plus EXWRAP_SYSTEM_VOLUME_RESERVE for Windows itself: the paging file,
      the registry hives, the event logs and the restart's own work need room
      too;
    * the install directory's drive: two copies of each system file Setup
      replaces -- Windows' original, backed up for the uninstaller, and the
      augmented copy staged in <install dir>\sysaug;
    * a drive other than Windows' own that holds the install directory, the
      Internet games' folder (Program Files) or the ink platform's (Common
      Files): the package's files that go there.
  What falls on the same drive is added up. Every file is counted in whole
  clusters of EXWRAP_CLUSTER_BYTES (NTFS's usual cluster, and FAT32's on
  volumes Windows 2000 formats up to 8 GB). The system files counted are all
  the installer may replace: the DLLs the package's recipe names, the
  Windows Installer 4.5 binaries and the Windows Media DRM client. An
  upgrade reuses much of that space, so for an upgrade the figure is an
  upper bound -- deliberately: a few megabytes asked for too many cost far
  less than one too few. The package itself is measured each time, so whatever
  is added to it later is counted without a change here; only a file for yet
  another drive needs a line in MeasureDiskSpace.
===========================================================================*/
#define EXWRAP_CLUSTER_BYTES          4096ull
#define EXWRAP_SYSTEM_VOLUME_RESERVE  (64ull << 20)   /* left to Windows itself       */
#define EXWRAP_AUGMENTATION_GROWTH    (64ull << 10)   /* an augmented DLL's appended
                                                         section: about 20 KB at most
                                                         today (kernel32, msvcrt)    */
#define EXWRAP_FOLDER_DEPTH_LIMIT     8u              /* the package nests 3 deep     */
#define EXWRAP_BYTES_PER_MEGABYTE     (1ull << 20)

/* A drive that receives files, and what the install can need there. */
typedef struct _DRIVE_SPACE {
    WCHAR     Root[520];                 /* "C:\", or the folder a volume is mounted on */
    ULONGLONG NeededBytes;
    ULONGLONG FreeBytes;                 /* what this user may still write (quotas count) */
    BOOL      FreeIsKnown;
} DRIVE_SPACE;
#define EXWRAP_MAX_DRIVES 3u             /* Windows', Program Files', Common Files'      */

static DRIVE_SPACE g_driveSpace[EXWRAP_MAX_DRIVES];   /* [0]: the Windows directory's    */
static unsigned    g_driveSpaceCount;                 /* 0 until MeasureDiskSpace        */

/* `bytes` in whole clusters. */
static ULONGLONG BytesInClusters(ULONGLONG bytes)
{
    return (bytes + EXWRAP_CLUSTER_BYTES - 1) / EXWRAP_CLUSTER_BYTES * EXWRAP_CLUSTER_BYTES;
}

/* Every file under `folder`, each in whole clusters. */
static ULONGLONG FolderBytes(const WCHAR *folder, unsigned depth)
{
    WCHAR pattern[520], child[520];
    WIN32_FIND_DATAW found;
    HANDLE find;
    ULONGLONG total = 0;
    if (depth > EXWRAP_FOLDER_DEPTH_LIMIT) return 0;
    PathJoin(pattern, folder, L"*");
    find = FindFirstFileW(pattern, &found);
    if (find == INVALID_HANDLE_VALUE) return 0;
    do {
        if (found.cFileName[0] == '.' &&
            (found.cFileName[1] == 0 || (found.cFileName[1] == '.' && found.cFileName[2] == 0)))
            continue;
        if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            PathJoin(child, folder, found.cFileName);
            total += FolderBytes(child, depth + 1);
        } else {
            total += BytesInClusters(((ULONGLONG)found.nFileSizeHigh << 32) | found.nFileSizeLow);
        }
    } while (FindNextFileW(find, &found));
    FindClose(find);
    return total;
}

/* The package's folder `name`, each file in whole clusters. */
static ULONGLONG PackageFolderBytes(const WCHAR *name)
{
    static WCHAR folder[520];
    PathJoin(folder, g_mediaDir, name);
    return FolderBytes(folder, 0);
}

/* The file at `path`, in whole clusters (0 when there is none). */
static ULONGLONG FileBytes(const WCHAR *path)
{
    WIN32_FIND_DATAW found;
    HANDLE find = FindFirstFileW(path, &found);
    if (find == INVALID_HANDLE_VALUE) return 0;
    FindClose(find);
    return BytesInClusters(((ULONGLONG)found.nFileSizeHigh << 32) | found.nFileSizeLow);
}

/* system32's `fileName`, in whole clusters (0 when Windows has none). */
static ULONGLONG SystemFileBytes(const WCHAR *fileName)
{
    static WCHAR path[520];
    PathJoin(path, g_sysDir, fileName);
    return FileBytes(path);
}

/* The system files the install may replace (one copy of each, as system32
   holds them now): the recipe's DLLs (Section 10d), the Windows Installer
   4.5 binaries (Step 6) and the Windows Media DRM client (Section 10c). The
   augmented copies are larger by their appended section;
   EXWRAP_AUGMENTATION_GROWTH per DLL covers that. */
static ULONGLONG ReplacedSystemFileBytes(void)
{
    static WCHAR recipePath[520];
    static char recipeName[64];
    WCHAR dllName[64];
    BYTE *recipe = 0;
    DWORD recipeSize = 0;
    ULONGLONG total = 0;
    unsigned int index, i;
    PathJoin(recipePath, g_mediaDir, L"sysaug");
    PathJoin(recipePath, recipePath, L"sysdlls.recipe");
    if (ReadFileData(recipePath, &recipe, &recipeSize)) {
        for (index = 0; index < SYSAUG_MAX_DLLS &&
                        ExAugmentRecipeDll((const char *)recipe, recipeSize, index, recipeName, sizeof(recipeName));
             index++) {
            for (i = 0; recipeName[i] && i < 63; i++) dllName[i] = (WCHAR)(BYTE)recipeName[i];
            dllName[i] = 0;
            total += SystemFileBytes(dllName) + EXWRAP_AUGMENTATION_GROWTH;
        }
        FreeFileData(recipe);
    }
    for (i = 0; i < MSI45_BINARY_COUNT; i++) total += SystemFileBytes(kMsiBins[i]);
    for (i = 0; i < XP_PROTECTED_REPLACEMENT_COUNT; i++) total += SystemFileBytes(kXpProtectedReplacementFiles[i]);
    return total;
}

/* The root of the volume holding `path` ("C:\", or a mounted folder), found
   from the nearest folder of the path that exists -- the install directory
   does not exist before the first install. */
static BOOL VolumeRootOf(const WCHAR *path, WCHAR *root)
{
    WCHAR existing[520];
    ULONG length;
    WCopy(existing, path);
    while (!DirExists(existing)) {
        length = WLen(existing);
        while (length > 0 && existing[length - 1] != '\\') length--;
        if (length <= 3) break;                   /* "X:\" -- or a path with no folder left */
        existing[length - 1] = 0;
    }
    return GetVolumePathNameW(existing, root, 520) && root[0];
}

/* The entry of g_driveSpace for the drive holding `folder`, added when it is a
   new one. A drive that cannot be named counts as the Windows directory's. */
static DRIVE_SPACE *DriveSpaceOf(const WCHAR *folder)
{
    static WCHAR root[520];
    ULONGLONG totalBytes, totalFree;
    DRIVE_SPACE *drive;
    unsigned index;
    if (!VolumeRootOf(folder, root)) return &g_driveSpace[0];
    for (index = 0; index < g_driveSpaceCount; index++)
        if (WSameFileName(g_driveSpace[index].Root, root)) return &g_driveSpace[index];
    if (g_driveSpaceCount >= EXWRAP_MAX_DRIVES) return &g_driveSpace[0];
    drive = &g_driveSpace[g_driveSpaceCount++];
    WCopy(drive->Root, root);
    drive->NeededBytes = 0;
    drive->FreeIsKnown = GetDiskFreeSpaceExW(root, &drive->FreeBytes, &totalBytes, &totalFree);
    return drive;
}

/* `bytes` of the package go to `folder`: they count when it is on another
   drive than the Windows directory, whose need holds the whole package. */
static void NeedPackageBytesAt(const WCHAR *folder, ULONGLONG bytes)
{
    DRIVE_SPACE *drive = DriveSpaceOf(folder);
    if (drive != &g_driveSpace[0]) drive->NeededBytes += bytes;
}

/* What the install can need on each drive, and what is free there now. */
static void MeasureDiskSpace(void)
{
    ULONGLONG replacedBytes = ReplacedSystemFileBytes();
    g_driveSpaceCount = 0;
    if (!VolumeRootOf(g_sysDir, g_driveSpace[0].Root)) return;    /* nothing can be said (see below) */
    DriveSpaceOf(g_sysDir)->NeededBytes = FolderBytes(g_mediaDir, 0) + replacedBytes + EXWRAP_SYSTEM_VOLUME_RESERVE;
    DriveSpaceOf(g_installDir)->NeededBytes += 2 * replacedBytes;
    NeedPackageBytesAt(g_installDir, PackageFolderBytes(L"tools") + FileBytes(g_selfPath));
    DiscoverProgramFolders();
    NeedPackageBytesAt(g_programFilesDir, PackageFolderBytes(kXpProgramSet.MediaFolder));
    NeedPackageBytesAt(g_commonFilesDir, PackageFolderBytes(kTabletPcSet.MediaFolder));
}

/* The first drive without room for the install, or 0. A drive whose free
   space cannot be read is not refused on a guess -- the install's own steps
   still fail safe (Section 5). */
static const DRIVE_SPACE *FirstShortDrive(void)
{
    unsigned index;
    for (index = 0; index < g_driveSpaceCount; index++)
        if (g_driveSpace[index].FreeIsKnown && g_driveSpace[index].FreeBytes < g_driveSpace[index].NeededBytes)
            return &g_driveSpace[index];
    return 0;
}

/* A localized message with its "%1".."%9" placeholders replaced by
   `values`. */
static void ExpandPlaceholders(WCHAR *out, ULONG capacity, const WCHAR *pattern,
                               const WCHAR *const *values, unsigned valueCount)
{
    ULONG at = 0, i;
    const WCHAR *value;
    for (i = 0; pattern[i] && at + 1 < capacity; i++) {
        if (pattern[i] == '%' && pattern[i + 1] >= '1' && pattern[i + 1] <= '9' &&
            (unsigned)(pattern[i + 1] - '1') < valueCount) {
            for (value = values[pattern[i + 1] - '1']; *value && at + 1 < capacity; value++) out[at++] = *value;
            i++;
            continue;
        }
        out[at++] = pattern[i];
    }
    out[at] = 0;
}

/* A message about one drive (EX_STR_NEED_DISK_SPACE, EX_STR_DISK_SPACE): "%1"
   the drive, "%2" the megabytes needed -- rounded up --, "%3" the megabytes
   free -- rounded down. */
static void DriveSpaceMessage(WCHAR *message, ULONG capacity, EX_STR_ID stringId, const DRIVE_SPACE *drive)
{
    static WCHAR neededText[24], freeText[24];
    const WCHAR *values[3];
    ULONG p = 0;
    WAppendUInt(neededText, &p, (unsigned)((drive->NeededBytes + EXWRAP_BYTES_PER_MEGABYTE - 1) /
                                           EXWRAP_BYTES_PER_MEGABYTE));
    p = 0;
    WAppendUInt(freeText, &p, (unsigned)(drive->FreeBytes / EXWRAP_BYTES_PER_MEGABYTE));
    values[0] = drive->Root; values[1] = neededText; values[2] = freeText;
    ExpandPlaceholders(message, capacity, ExLangGet(stringId), values, 3);
}

/* The prerequisite as the entry point applies it: the message when space is
   short (into `message`), nothing when there is enough. */
static BOOL DiskSpaceIsShort(WCHAR *message, ULONG capacity)
{
    const DRIVE_SPACE *shortDrive;
    MeasureDiskSpace();
    shortDrive = FirstShortDrive();
    if (shortDrive == 0) return FALSE;
    DriveSpaceMessage(message, capacity, EX_STR_NEED_DISK_SPACE, shortDrive);
    return TRUE;
}

/* "Disk space: Setup needs 214 MB on C:\; 3012 MB is free." for each drive, on
   the first page and in the transcript. */
static void LogDiskSpace(void)
{
    static WCHAR line[512];
    unsigned index;
    for (index = 0; index < g_driveSpaceCount; index++) {
        if (!g_driveSpace[index].FreeIsKnown) continue;
        DriveSpaceMessage(line, sizeof(line) / sizeof(line[0]), EX_STR_DISK_SPACE, &g_driveSpace[index]);
        LogAppend(line);
    }
}

/*===========================================================================
  Section 10r -- Windows puts system DLLs of its own in the place of the
                 augmented ones, and ExWrapper follows.

  WHEN WINDOWS DOES THAT
    * Another type of computer. Device Manager changes "ACPI Uniprocessor PC" to
      "ACPI Multiprocessor PC" for a second processor, or any other pair of
      hal.inf's: MP.CopyFiles in there puts Windows' multiprocessor builds of
      ntdll.dll, kernel32.dll, winsrv.dll and win32k.sys into system32.
    * A hotfix with a newer version of one of the files.
  Windows goes on working, but what the augmentation gave to that file is gone.
  Until 2026-12-31 Setup had to be run again by hand.

  WHAT HAPPENS NOW
    "ExWrapperSetup.exe /follow" -- the copy of this program in ExWrapper's own
    folder, without a window -- does what the installation does with system DLLs
    (Section 10d), by the recipe the installation has left there: Windows' new
    file becomes the backup, its augmentation goes into system32 and into
    Windows File Protection's cache, and Windows File Protection learns of it.
    What is augmented already stays as it is. It is started
      - by a co-installer of the device class Computer: ExSetup.dll
        (modules/exsetup/exsetup_computertype.c), registered below. Windows
        calls it when the new type of computer has been installed: the files are
        copied then, and the restart Windows asks for has not come. So already
        the first start as the new type of computer has everything;
      - by ExWrapper's service, some time after each start of Windows, when a
        file in system32 is not the one ExWrapper has put there
        (modules/exsvchost/exsvchost_systemdlls.c). That is for everything
        else that replaces files; it takes one more restart, and "/tell" has
        the user told so.

  NOT AGAIN AND AGAIN
    The recipe may not fit a file, or something may put Windows' own back each
    time. So each file of Windows' is tried FOLLOW_ATTEMPTS times: the install
    record keeps its fingerprint and a count ("Followed.<file name>"). Another
    version of the file is another fingerprint, and begins at none; so does an
    installation of ExWrapper.

  The exit code: 0, there was nothing to do; ERROR_SUCCESS_REBOOT_REQUIRED, the
  files are augmented and Windows uses them after its next start; 1, there is
  one that could not be.
===========================================================================*/
#define FOLLOW_ATTEMPTS                 3u
#define FOLLOW_NOTHING_TO_DO            0u
#define FOLLOW_FAILED                   1u
#define FOLLOW_NEEDS_RESTART            3010u         /* ERROR_SUCCESS_REBOOT_REQUIRED */

/* Where Windows keeps the co-installers of the device classes: a value for
   each class, a list of "DLL,entry". Computer is {4D36E966-...}. */
#define CO_INSTALLERS_KEY               L"SYSTEM\\CurrentControlSet\\Control\\CoDeviceInstallers"
#define COMPUTER_DEVICE_CLASS           L"{4D36E966-E325-11CE-BFC1-08002BE10318}"
#define COMPUTER_TYPE_CO_INSTALLER      COMPUTER_TYPE_CO_INSTALLER_FILE L",ExSetupComputerTypeCoInstaller"

/* A file of Windows' that was found in the place of an augmented one. */
typedef struct {
    BYTE  Fingerprint[EXCAT_SHA1_BYTES];
    DWORD Attempts;
} FOLLOWED_FILE;

static void InstallComputerTypeFollower(void)
{
    TEXT_LIST list;
    DWORD position;
    HKEY  key;
    BOOL  isListed = FALSE;

    if (OpenHklmWrite(CO_INSTALLERS_KEY, &key)) RegCloseKey(key);           /* every Windows has it */
    if (OpenTextList(&list, CO_INSTALLERS_KEY, COMPUTER_DEVICE_CLASS)) {
        isListed = FindInTextList(&list, COMPUTER_TYPE_CO_INSTALLER, &position);
        if (!isListed) {
            InsertIntoTextList(&list, list.characters, COMPUTER_TYPE_CO_INSTALLER);
            isListed = WriteTextList(&list);
        }
        CloseTextList(&list);
    }
    TrustLog(isListed ? "computer type: ExSetup.dll is a co-installer of the class Computer"
                      : "computer type: the co-installer could not be registered");
    if (!isListed) g_problems++;
}

static void RemoveComputerTypeFollower(void)
{
    TEXT_LIST list;
    DWORD position;
    if (!OpenTextList(&list, CO_INSTALLERS_KEY, COMPUTER_DEVICE_CLASS)) return;
    if (FindInTextList(&list, COMPUTER_TYPE_CO_INSTALLER, &position)) {
        RemoveFromTextList(&list, position);
        WriteTextList(&list);
    }
    CloseTextList(&list);
}

static void FollowedValueName(WCHAR *valueName, const WCHAR *fileName)
{
    ULONG p = 0;
    WAppendAscii(valueName, &p, "Followed.");
    WAppend(valueName, &p, fileName);
}

/* An installation has just taken care of every file: nothing was tried yet. */
static void ForgetFollowedFiles(HKEY record)
{
    static WCHAR valueName[80];
    unsigned int i;
    for (i = 0; record != 0 && i < g_sysAugDllCount; i++) {
        FollowedValueName(valueName, g_sysAugDlls[i].name);
        RegDeleteValueW(record, valueName);
    }
}

/* Is the file in system32 Windows' own, and is it to be tried (once more)?
   Then this attempt is counted. */
static BOOL IsToBeFollowed(HKEY record, const WCHAR *fileName)
{
    static WCHAR path[520], valueName[80];
    FOLLOWED_FILE found, noted;
    BYTE *image = 0;
    DWORD size = 0, type = 0, bytes = sizeof(noted), i;
    BOOL isWindowsOwn;

    PathJoin(path, g_sysDir, fileName);
    if (!ReadFileData(path, &image, &size)) return FALSE;
    isWindowsOwn = ExAugmentIsAugmented(image, size) == 0 && ExCatAuthenticodeSha1(image, size, found.Fingerprint);
    FreeFileData(image);
    if (!isWindowsOwn) return FALSE;

    found.Attempts = 1;
    FollowedValueName(valueName, fileName);
    if (RegQueryValueExW(record, valueName, 0, &type, (BYTE *)&noted, &bytes) == ERROR_SUCCESS &&
        type == REG_BINARY && bytes == sizeof(noted)) {
        for (i = 0; i < EXCAT_SHA1_BYTES && noted.Fingerprint[i] == found.Fingerprint[i]; i++) { }
        if (i == EXCAT_SHA1_BYTES) {
            if (noted.Attempts >= FOLLOW_ATTEMPTS) return FALSE;
            found.Attempts = noted.Attempts + 1;
        }
    }
    RegSetValueExW(record, valueName, 0, REG_BINARY, (const BYTE *)&found, sizeof(found));
    return TRUE;
}

/* The files to be followed now, by their numbers in the recipe. */
static unsigned int CollectFollowedFiles(HKEY record, BOOL *isFollowed)
{
    static char  recipeName[64];
    static WCHAR fileName[64];
    BYTE *recipe = 0;
    DWORD recipeSize = 0;
    unsigned int index, i, count = 0;

    if (!ReadRecipe(&recipe, &recipeSize)) return 0;
    for (index = 0; index < SYSAUG_MAX_DLLS &&
                    ExAugmentRecipeDll((const char *)recipe, recipeSize, index, recipeName, sizeof(recipeName)); index++) {
        for (i = 0; recipeName[i] && i < 63; i++) fileName[i] = (WCHAR)(BYTE)recipeName[i];
        fileName[i] = 0;
        isFollowed[index] = IsToBeFollowed(record, fileName);
        if (isFollowed[index]) count++;
    }
    FreeFileData(recipe);
    return count;
}

/* The user is told on the desktop that is shown, whoever this program runs as. */
static void TellWhatFollowed(BOOL allFollowed, const WCHAR *failedNames)
{
    static WCHAR message[2048];
    ExpandPlaceholders(message, sizeof(message) / sizeof(message[0]),
                       ExLangGet(allFollowed ? EX_STR_FOLLOWED_WINDOWS : EX_STR_NOT_FOLLOWED), &failedNames, 1);
    MessageBoxW(0, message, ExLangGet(EX_STR_SETUP_TITLE),
                MB_OK | (allFollowed ? MB_ICONINFORMATION : MB_ICONWARNING) | MB_SERVICE_NOTIFICATION | MB_TOPMOST);
}

static DWORD FollowWindows(BOOL tell)
{
    static BOOL  isFollowed[SYSAUG_MAX_DLLS];
    static WCHAR failedNames[1024];
    HKEY  record;
    ULONG p = 0;
    unsigned int i;
    BOOL  allFollowed = TRUE;

    if (RegGetExWrapperDword(L"ReplacedCount") == 0 || !OpenHklmWrite(kExWrapperKey, &record))
        return FOLLOW_NOTHING_TO_DO;                       /* not installed */
    if (CollectFollowedFiles(record, isFollowed) == 0) {
        RegCloseKey(record);
        return FOLLOW_NOTHING_TO_DO;
    }
    OpenSetupLog();
    LogStr(EX_STR_STEP_SYSDLL);
    AugmentSystemDlls(record);
    RegCloseKey(record);

    failedNames[0] = 0;
    for (i = 0; i < SYSAUG_MAX_DLLS; i++) {
        if (!isFollowed[i] || (i < g_sysAugDllCount && g_sysAugDlls[i].isAugmented)) continue;
        if (!allFollowed) WAppendAscii(failedNames, &p, ", ");
        if (i < g_sysAugDllCount) WAppend(failedNames, &p, g_sysAugDlls[i].name);
        allFollowed = FALSE;
    }
    LogStr(allFollowed ? EX_STR_FINISH_REBOOT : EX_STR_FINISH_PROBLEMS);
    CloseSetupLog();
    if (tell) TellWhatFollowed(allFollowed, failedNames);
    return allFollowed ? FOLLOW_NEEDS_RESTART : FOLLOW_FAILED;
}

/*===========================================================================
  Section 10s -- "Run as newer NT" in the menu of Windows Explorer.

  A right click on a program, a Windows Installer package or a patch shows the
  entry. It starts the file by ExSpoofGui /newer, which finds out which Windows
  the program needs (modules/exspoofgui/exspoofgui_newer.c): the user need not
  know whether that is Windows XP, Vista or a still newer one, and need not open
  ExSpoof first.

  Windows Explorer takes the entries of the menu from the registry: subkeys of
  "shell" in the key of the file's type. Which type that is the key of the
  extension says ("exefile", "Msi.Package", "Msi.Patch" -- asked, for another
  program may have changed it).
      HKEY_LOCAL_MACHINE\SOFTWARE\Classes\<type>\shell\ExWrapperNewerNT
          (default)         = the entry's text, in the language of Windows
          command (default) = "<ExWrapper>\ExSpoofGui.exe" /newer "%1" %*
  "%1" is the file's path and "%*" the arguments a shortcut has: a shortcut to a
  program has the program's menu, in the Start Menu, too. What a double click
  does is not changed: that is the type's "open".

  (The text is written here and not named as a resource, "@file,-number":
  Windows 2000's shell32 has no MUIVerb. An installation over an earlier one
  writes it again.)

  The record says for which types the entries were made (NewerNtTypeCount,
  NewerNtType<i>); the uninstall takes them away, and with them what the users
  that are logged on have agreed to for their programs
      HKEY_CURRENT_USER\Software\ExWrapper\NewerNT.
===========================================================================*/
static const char *const kNewerNtExtensions[] = { ".exe", ".msi", ".msp" };
#define NEWER_NT_TYPE_COUNT  ((int)(sizeof(kNewerNtExtensions) / sizeof(kNewerNtExtensions[0])))
static const WCHAR kClassesKey[]       = L"SOFTWARE\\Classes\\";
static const WCHAR kNewerNtMenuEntry[] = L"\\shell\\ExWrapperNewerNT";
static const WCHAR kUserSettingsKey[]  = L"\\Software\\ExWrapper";

/* The type of the files with an extension; FALSE when Windows has none. */
static BOOL FileTypeOf(const char *extension, WCHAR type[128])
{
    WCHAR keyPath[64];
    ULONG p = 0;
    HKEY  key;
    DWORD valueType = 0, bytes = 127 * sizeof(WCHAR);
    LONG  status;

    type[0] = 0;
    WAppend(keyPath, &p, kClassesKey);
    WAppendAscii(keyPath, &p, extension);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, KEY_READ, &key) != ERROR_SUCCESS) return FALSE;
    status = RegQueryValueExW(key, 0, 0, &valueType, (BYTE *)type, &bytes);
    RegCloseKey(key);
    type[status == ERROR_SUCCESS && valueType == REG_SZ ? bytes / sizeof(WCHAR) : 0] = 0;
    return type[0] != 0;
}

/* The path of the entry's key for a type, below HKEY_LOCAL_MACHINE. */
static ULONG NewerNtEntryPath(const WCHAR *type, WCHAR keyPath[260])
{
    ULONG p = 0;
    WAppend(keyPath, &p, kClassesKey);
    WAppend(keyPath, &p, type);
    WAppend(keyPath, &p, kNewerNtMenuEntry);
    return p;
}

static BOOL AddNewerNtEntry(const WCHAR *type)
{
    static WCHAR command[600], program[520];
    WCHAR keyPath[260];
    ULONG p = 0, length = NewerNtEntryPath(type, keyPath);
    HKEY  key;

    if (!OpenHklmWrite(keyPath, &key)) return FALSE;
    RegSetSz(key, 0, ExLangGet(EX_STR_MENU_NEWER_NT));
    RegCloseKey(key);

    PathJoin(program, g_installDir, L"ExSpoofGui.exe");
    command[p++] = L'"'; WAppend(command, &p, program); command[p++] = L'"';
    WAppendAscii(command, &p, " /newer \"%1\" %*");
    WAppendAscii(keyPath, &length, "\\command");
    if (!OpenHklmWrite(keyPath, &key)) return FALSE;
    RegSetSz(key, 0, command);
    RegCloseKey(key);
    return TRUE;
}

/* Take the entries away again that the record names. */
static void RemoveNewerNtEntries(void)
{
    int count = (int)RegGetExWrapperDword(L"NewerNtTypeCount"), i;

    for (i = 0; i < count; i++) {
        WCHAR name[32], type[128], keyPath[260];
        ULONG p = 0;
        WAppendAscii(name, &p, "NewerNtType"); WAppendUInt(name, &p, (unsigned)i);
        if (!RegGetExWrapperSz(name, type, 128) || type[0] == 0) continue;
        NewerNtEntryPath(type, keyPath);
        RegDeleteKeyTree(HKEY_LOCAL_MACHINE, keyPath);
    }
}

static void InstallNewerNtEntries(HKEY record)
{
    WCHAR type[128];
    int   count = 0, i;
    BOOL  ok = TRUE;

    RemoveNewerNtEntries();                                /* of an earlier installation, wherever they were */
    for (i = 0; i < NEWER_NT_TYPE_COUNT; i++) {
        if (!FileTypeOf(kNewerNtExtensions[i], type) || !AddNewerNtEntry(type)) { ok = FALSE; continue; }
        if (record) RegRecordItem(record, "NewerNtType", count, type);
        count++;
    }
    if (record) RegSetDword(record, L"NewerNtTypeCount", (DWORD)count);
    LogResult(EX_STR_MENU_NEWER_NT, ok);
}

/* Uninstall: the entries, and what the users that are logged on have agreed to. */
static void RemoveNewerNt(void)
{
    WCHAR user[200];
    DWORD index, length;
    ULONG p;

    RemoveNewerNtEntries();
    for (index = 0; ; index++) {
        length = 150;
        if (RegEnumKeyExW(HKEY_USERS, index, user, &length, 0, 0, 0, 0) != ERROR_SUCCESS) break;
        p = length;
        WAppend(user, &p, kUserSettingsKey);
        RegDeleteKeyTree(HKEY_USERS, user);
    }
}

/*===========================================================================
  Section 11 -- the install sequence.
===========================================================================*/
/* The progress bar's steps: one ProgressStep() each in DoInstall. */
#define INSTALL_STEP_COUNT 9

/* Deploy the modules + system DLLs + tools, register everything, run MSI 4.5,
   create shortcuts and verify. Problems are counted in g_problems, never faked. */
static void DoInstall(void)
{
    HKEY rec = 0;
    int moduleCount, wbemCount, toolCount;
    unsigned vmaj = 0, vmin = 0, vbld = 0;
    BOOL serviceHostInstalled;

    ProgressInit(INSTALL_STEP_COUNT);

    /* Prepare the install + backup directories and the registry record key. */
    CreateDirectoryW(g_installDir, 0);
    CreateDirectoryW(g_backupDir, 0);
    OpenHklmWrite(kExWrapperKey, &rec);
    if (rec) RegSetSz(rec, L"InstallDir", g_installDir);

    /* ---- Step 1: ExWrapper API modules -> system32 ---- */
    LogStr(EX_STR_STEP_FILES);
    RetireDiagnosticModulesFromEarlierInstall();   /* upgrade: before the record is rewritten */
    moduleCount = EnumerateAndAct(L"modules", L"*.dll", ACT_COPY_MODULE, rec, "Module");
    if (rec) RegSetDword(rec, L"ModuleCount", (DWORD)moduleCount);
    /* ... and the COM servers that belong in WMI's folder (wmiutils.dll). The
       folder is part of every Windows 2000 installation; it is created only
       should it be missing. */
    CreateDirectoryW(g_wbemDir, 0);
    wbemCount = EnumerateAndAct(L"wbem", L"*.dll", ACT_COPY_WBEM, rec, "WbemModule");
    if (rec) RegSetDword(rec, L"WbemModuleCount", (DWORD)wbemCount);
    RegisterSaferEventSource();                            /* Section 10t */
    ProgressStep();

    /* ---- Step 1b: Windows XP side-by-side assemblies -> %SystemRoot%\WinSxS
       (GDI+ and the system default assembly, when the media carries them) ---- */
    {
        static WCHAR mediaWinSxS[520];
        PathJoin(mediaWinSxS, g_mediaDir, L"winsxs");
        if (DirExists(mediaWinSxS)) LogStr(EX_STR_STEP_WINSXS);
        InstallSideBySideAssemblies(rec);
    }
    /* ---- Step 1c: Windows XP system32 files Windows 2000 lacks (msvcp60.dll),
       when the media carries them; another program's copy is kept ---- */
    {
        static WCHAR mediaXpSys[520];
        PathJoin(mediaXpSys, g_mediaDir, L"xpsys");
        if (DirExists(mediaXpSys)) LogStr(EX_STR_STEP_XPSYS);
        InstallXpSystemFiles(rec);
    }
    /* ---- Step 1d: InkBall from Windows XP Tablet PC Edition 2005 and the
       Tablet PC ink platform, when the media carries them; a machine's own
       ink platform is kept (Section 10l) ---- */
    if (TabletPcPayloadOnMedia()) LogStr(EX_STR_STEP_TABLETPC);
    InstallTabletPcFiles(rec);
    /* ---- Step 1e: MSConfig and the games of Windows XP Windows 2000 does not
       have, when the media carries them (Section 10n) ---- */
    if (XpProgramsOnMedia()) LogStr(EX_STR_STEP_XPPROGRAMS);
    InstallXpPrograms(rec);
    /* ---- Step 1f: Windows XP's WMI classes and their providers, when the
       media carries them (Section 10p) ---- */
    if (XpWmiOnMedia()) LogStr(EX_STR_STEP_XPWMI);
    InstallXpWmi(rec);
    ProgressStep();

    /* ---- Step 2: the machine's own system DLLs, augmented -> system32 ---- */
    LogStr(EX_STR_STEP_SYSDLL);
    /* Windows File Protection must KNOW every protected file before it is
       replaced, or it restores the stock copy: the catalog made here (Sections
       6b and 10d) lists the augmented DLLs, the payload's protected files and
       the Windows Installer 4.5 binaries of Step 6. */
    AugmentSystemDlls(rec);
    /* ... and Windows XP SP3's SHA-2 algorithms for crypt32, verified through
       the augmented advapi32's PROV_RSA_AES provider (Section 10e). */
    InstallXpAlgorithmEntries(rec);
    /* ... and Windows XP's Network Location Awareness: the NS_NLA name space
       provider (ExWsock) in the Winsock catalog (Section 10f). */
    InstallNetworkLocationAwareness(rec);
    /* ... and the kernel-mode part, ExNtos.sys (Section 10g). */
    InstallKernelDriver(rec);
    /* ... and the HTTP Server API's driver service, "HTTP", for the http.sys
       of Step 1c (Section 10j). */
    InstallHttpService(rec);
    /* ... and Windows XP's print environment for x64 machines, "Windows x64",
       in the spooler's environment list (Section 10k). */
    InstallPrintEnvironmentX64(rec);
    /* ... and Windows XP's session-change notifications: ExWinlogon.dll as a
       winlogon notification package (Section 10h). */
    InstallSessionNotifications(rec);
    /* ... and Windows XP's start order for the services every logon and the
       desktop wait for (Section 10o). */
    InstallLogonServiceOrder(rec);
    /* ... and the counters of the logical disks (Section 10q). */
    InstallVolumeCounters(rec);
    /* ... and what has these DLLs follow when Windows replaces one, for another
       type of computer for example (Section 10r). */
    ForgetFollowedFiles(rec);
    InstallComputerTypeFollower();
    ProgressStep();

    /* ---- Step 3: tools -> %ProgramFiles%\ExWrapper + a copy of ourselves ---- */
    LogStr(EX_STR_STEP_TOOLS);
    toolCount = EnumerateAndAct(L"tools", L"*.exe", ACT_COPY_TOOL, 0, 0);
    (void)toolCount;
    {   /* Copy this installer in so the uninstaller survives the media removal. */
        static WCHAR dstSelf[520];
        PathJoin(dstSelf, g_installDir, L"ExWrapperSetup.exe");
        CopyOne(g_selfPath, dstSelf);
    }
    /* ... and the crash handler among them made the AeDebug debugger: Windows
       Vista's application recovery and restart (Section 10i). */
    InstallCrashHandler(rec);
    ProgressStep();

    /* ---- Step 4: register the compatibility resident (ExCompat/AppInit) ---- */
    LogStr(EX_STR_STEP_REGISTER);
    {
        DWORD rc = RunTool(L"ExCompatCfg.exe", L"/enable", 30000);
        LogResult(EX_STR_V_SPOOF, rc == 0);

        /* Relax the service controller's OWN subsystem-version loader gate so it
           can launch XP-era (subsystem 5.1) services. The Service Control Manager
           (services.exe) starts every service with CreateProcessAsUserW, and that
           path runs kernel32!BasepIsImageVersionOk in services.exe's address space;
           with the gate un-relaxed there, a 5.1 service image is refused with
           ERROR_BAD_EXE_FORMAT and the SCM reports it as "failed to start"
           (Windows Installer error 1920). services.exe already carries ExCompat
           through AppInit_DLLs (it loads user32), so merely opting it into
           LoaderRelax makes ExCompat relax that gate in-memory at every boot --
           no binary is patched. This is what lets Office 2010's licensing service,
           osppsvc.exe (NT AUTHORITY\NetworkService, subsystem 5.1), start at all.
           Confirmed by a live RAM dump of a 1920 failure: services.exe's gate was
           the stock prologue while a spoofed setup.exe had the relaxed patch. */
        RunTool(L"ExCompatCfg.exe", L"/relax services.exe", 20000);

        /* Pre-arm osppsvc.exe itself: once the SCM can launch it, osppsvc loads
           USER32 and so receives ExCompat via AppInit_DLLs. Present it as Windows
           XP SP3 (it reads the OS version through GetVersionEx, which the PEB spoof
           answers) and relax its own gate for any XP-era child it may start. These
           registry opt-ins are harmless before Office is installed and take effect
           the first time osppsvc.exe runs, so the licensing service works per-boot
           with no install-time helper. */
        RunTool(L"ExCompatCfg.exe", L"/set osppsvc.exe xpsp3", 20000);
        RunTool(L"ExCompatCfg.exe", L"/relax osppsvc.exe", 20000);

        /* Pre-arm the Office 2010 programs. Their shared library MSO.DLL checks
           the Windows version in its DllMain (GetVersionExW must report at least
           5.1) and fails to load on Windows 2000, so without an entry every
           Office 2010 application stops at once with "The operating system is
           not presently configured to run this application". The preset saves
           an XP SP3 entry restricted to product version 14 for each of them, so
           the same names from older Office releases keep seeing Windows 2000,
           and it keeps any entry the administrator already saved. Harmless
           before Office is installed, like the osppsvc entries above. */
        RunTool(L"ExCompatCfg.exe", L"/preset office2010", 20000);

        /* Pre-arm Google Chrome 49, the last Chrome for Windows XP. Its
           installer refuses anything older than Windows XP SP2, and the browser
           takes its Windows XP paths by the version it reads. The preset adds
           product 49 to the module entry "*": Chrome's own modules -- the
           installer's setup.exe, chrome.exe, chrome.dll, ... -- see Windows XP
           SP3, while the system DLLs loaded with them keep seeing Windows 2000.
           Harmless before Chrome is installed. */
        RunTool(L"ExCompatCfg.exe", L"/preset chrome49", 20000);

        /* Pre-arm the XPS Essentials Pack that the .NET Framework 3.0
           installs (product version 6.0.5824). Its "Microsoft XPS Document
           Writer" driver, mxdwdrv.dll, refuses in its DllMain to load below
           Windows XP SP2; the spooler then takes it for a kernel-mode driver
           and every CreateDC of the printer fails with ERROR_BAD_DRIVER_LEVEL.
           The preset adds the pack's product to the module entry "*", so its
           modules see Windows XP SP3 in the spooler and in every program
           that prints to the printer, while Internet Explorer 6 (product 6,
           a different build) and everything else keep seeing Windows 2000.
           Harmless before the .NET Framework 3.0 is installed. */
        RunTool(L"ExCompatCfg.exe", L"/preset xpsep", 20000);

        /* Pre-arm the Adobe Creative Suite 4 programs built on Adobe's OWL
           user interface library -- Photoshop CS4, Bridge CS4, Extension
           Manager CS4, the ExtendScript Toolkit, Illustrator, InDesign,
           Flash, Dreamweaver and Fireworks CS4, Adobe Drive CS4, After
           Effects CS4 and Adobe Media Encoder CS4. AdobeOwl.dll
           refuses in OWLInitialize any Windows older than XP, and the program
           then fails as its main window opens (Photoshop CS4: an access
           violation in OWLThemeGetBrush after the splash screen). The preset
           saves an XP SP3 entry for each, restricted to the program's own CS4
           product version (Photoshop.exe 11, Bridge.exe 3, ...), and keeps
           any entry the administrator already saved. Harmless before Creative
           Suite 4 is installed. */
        RunTool(L"ExCompatCfg.exe", L"/preset adobecs4", 20000);

        /* Microsoft's User-Mode Driver Framework and WinUSB for Windows XP. A
           driver brings them as a co-installer, which refuses anything older
           than Windows XP SP2, and so do the framework's package, its service
           and its driver hosts. The preset lets them, and nothing else, see
           Windows XP SP3 (excompatcfg.c says how each is told). Harmless before
           a driver that uses them is installed. */
        RunTool(L"ExCompatCfg.exe", L"/preset umdf", 20000);

        /* Windows Media Player 10 for Windows XP, which its own setup installs
           when it is started with "Run as newer NT": its library draws without
           colours and with black squares for what is transparent when it sees
           Windows 2000. Harmless before the player is installed. */
        RunTool(L"ExCompatCfg.exe", L"/preset wmp10", 20000);
    }
    ProgressStep();

    /* ---- Step 5: Local Service / Network Service account host service ---- */
    LogStr(EX_STR_STEP_SVCACCT);
    {
        serviceHostInstalled = RunTool(L"ExSvcHost.exe", L"/install", 30000) == 0;
        LogResult(EX_STR_V_SVCACCT, serviceHostInstalled);
    }
    /* ... which also compiles the class files of Step 1f after the restart. */
    ScheduleXpWmiClasses(rec, serviceHostInstalled);
    ProgressStep();

    /* ---- Step 6: Windows Installer 4.5 -- deploy the 4.5 binaries into system32
       (the proven direct-binary path: the 1603 that broke /i installs was fixed in
       ExRpcrt4's I_RpcBindingInqLocalClientPID, shipped above). They replace the
       in-box Windows Installer and become active with the same restart that
       activates the augmented system DLLs they depend on. ---- */
    LogStr(EX_STR_STEP_MSI45);
    {
        static WCHAR msiFolder[520], src[520], dstMui[520], msiPath[520];
        int  bi;
        BOOL anyMsi = FALSE;

        /* The loader takes the 4.5 engine's custom action servers, which are
           marked for a later Windows, after the restart. Which Windows a package
           is told is ExMsi's matter. */
        RunTool(L"ExCompatCfg.exe", L"/relax msiexec.exe", 20000);
        WithdrawInstallerVersion();

        PathJoin(msiFolder, g_mediaDir, L"msi45");

        /* The 4.5 binaries replace the in-box Windows Installer as ONE set:
           a msi.dll of one version with a msiexec.exe of another is a Windows
           Installer that installs nothing (a full disk once left exactly that
           in the lab, B42). So every binary is prepared first -- the in-box
           file backed up once, the 4.5 copy staged beside it, both on the
           disk (PrepareSystemFile) -- and only when all are prepared is any
           committed: WFP's cache copy (these are protected files; otherwise
           WFP puts the in-box binary back after the restart), then the live
           rename-aside (CommitSystemFile, Section 5). They are not in use
           during setup (the Windows Installer service is stopped); the 4.5
           engine runs after the restart that activates the augmented system
           DLLs it imports. Like those, they go in only with WFP's trust
           (Step 2): without it system32 keeps Windows' own system DLLs, and
           the 4.5 engine would not even load. */
        {
            BOOL present[MSI45_BINARY_COUNT];
            BOOL prepared[MSI45_BINARY_COUNT];
            BOOL allPrepared = g_catalogTrusted;
            for (bi = 0; bi < MSI45_BINARY_COUNT; bi++) {
                WindowsInstallerBinaryOnMedia(src, bi);
                present[bi] = FileExists(src);
                prepared[bi] = present[bi] && allPrepared && PrepareSystemFile(src, kMsiBins[bi]);
                if (present[bi] && !prepared[bi]) allPrepared = FALSE;
            }
            if (!allPrepared) {
                for (bi = 0; bi < MSI45_BINARY_COUNT; bi++)
                    if (prepared[bi]) DiscardSystemFile(kMsiBins[bi]);
                TrustLog(g_catalogTrusted
                         ? "msi45: a binary cannot be prepared (backup and staged copy); the in-box Windows Installer stays"
                         : "msi45: Windows File Protection does not know the binaries; the in-box Windows Installer stays");
            }
            for (bi = 0; bi < MSI45_BINARY_COUNT; bi++) {
                BOOL ok;
                if (!present[bi]) continue;
                WindowsInstallerBinaryOnMedia(src, bi);
                ok = allPrepared && CommitSystemFile(src, kMsiBins[bi]);
                if (ok) RecordInstalledFingerprint(rec, kMsiBins[bi], src);
                {
                    ULONG p = 0;
                    WAppendAscii(g_line, &p, "   ");
                    WAppend(g_line, &p, kMsiBins[bi]);
                    WAppendAscii(g_line, &p, " ... ");
                    WAppend(g_line, &p, ExLangGet(ok ? EX_STR_DONE : EX_STR_FAILED));
                    LogAppend(g_line);
                }
                if (ok) anyMsi = TRUE; else g_problems++;
            }
        }

        if (anyMsi) {
            /* Deploy the message resource for the running Windows' language as
               system32\MSIMSG.DLL.MUI (English if the matched one is absent):
               the neutral language's, beside msimsg.dll ... */
            PathJoin(src, msiFolder, MsiMuiFor(g_exLang));
            if (!FileExists(src)) PathJoin(src, msiFolder, L"msimsg.dll.en-us.mui");
            if (FileExists(src)) {
                PathJoin(dstMui, g_sysDir, L"MSIMSG.DLL.MUI");
                CopyOne(src, dstMui);
            }
            /* ... and where msi.dll's MUI loader looks for each language
               (Section 10b): system32\MUI\<language id>\msimsg.dll.mui. */
            InstallMsiLanguageResources(rec, msiFolder);
            /* Register the 4.5 MSIServer after the restart that makes the engine
               (and the system DLLs it needs) active.
               ExWrapper's service does it, beside the desktop
               (exsvchost_installer.c says why); where that could not be
               installed, Explorer, which waits for it. */
            if (serviceHostInstalled && rec != 0) {
                RegSetDword(rec, L"RegisterWindowsInstaller", 1);
                WithdrawRunOnceCommand(kMsiRegistration);                /* an earlier ExWrapper's */
            } else {
                ScheduleWindowsInstallerRegistration();
            }
        } else {
            /* The 4.5 binaries were not on the media, or could not all be
               prepared (the in-box Windows Installer stays whole): say so. */
            LogResult(EX_STR_V_MSI45, FALSE);
        }

        /* Read msi.dll's version for the verify summary. It shows the current
           (pre-restart) version; it becomes 4.5 once the scheduled swap applies. */
        PathJoin(msiPath, g_sysDir, L"msi.dll");
        GetFileVersion(msiPath, &vmaj, &vmin, &vbld);
    }
    ProgressStep();

    /* ---- Step 7: Start Menu shortcuts (the spoofer + uninstall) ---- */
    LogStr(EX_STR_STEP_SHORTCUTS);
    {
        static WCHAR group[520], lnk[520], target[520], selfInstalled[520];
        BOOL ok1 = FALSE, ok2 = FALSE;
        if (CoInitialize(0) >= 0) {
            if (StartMenuGroup(group)) {
                /* Shortcut 1: the spoofer GUI (the one the user navigates to). */
                PathJoin(target, g_installDir, L"ExSpoofGui.exe");
                PathJoin(lnk, group, L"ExSpoof.lnk");
                ok1 = CreateShortcut(lnk, target, L"", ExLangGet(EX_STR_GUI_TITLE),
                                     g_installDir, target);
                /* Shortcut 2: uninstall (this program, installed copy, /uninstall). */
                PathJoin(selfInstalled, g_installDir, L"ExWrapperSetup.exe");
                PathJoin(lnk, group, L"Uninstall ExWrapper.lnk");
                ok2 = CreateShortcut(lnk, selfInstalled, L"/uninstall",
                                     ExLangGet(EX_STR_UNINST_TITLE), g_installDir, selfInstalled);
            }
            CoUninitialize();
        }
        LogResult(EX_STR_V_SHORTCUT, ok1 && ok2);
    }
    InstallNewerNtEntries(rec);                            /* Section 10s */
    ProgressStep();

    /* ---- Step 8: Add/Remove Programs registration + verify summary ---- */
    LogStr(EX_STR_STEP_VERIFY);
    {
        HKEY arp;
        if (OpenHklmWrite(kArpKey, &arp)) {
            static WCHAR uninstallCmd[600], selfInstalled[520];
            ULONG p = 0;
            PathJoin(selfInstalled, g_installDir, L"ExWrapperSetup.exe");
            uninstallCmd[p++] = L'"'; WAppend(uninstallCmd, &p, selfInstalled); uninstallCmd[p++] = L'"';
            WAppendAscii(uninstallCmd, &p, " /uninstall");
            RegSetSz(arp, L"DisplayName", L"ExWrapper for Windows 2000");
            RegSetSz(arp, L"DisplayVersion", L"1.0");
            RegSetSz(arp, L"Publisher", L"ExWrapper");
            RegSetSz(arp, L"UninstallString", uninstallCmd);
            RegSetSz(arp, L"InstallLocation", g_installDir);
            RegSetDword(arp, L"NoModify", 1);
            RegSetDword(arp, L"NoRepair", 1);
            RegCloseKey(arp);
        }
        /* Verify report: modules present, system DLLs scheduled, resident set,
           services installed, MSI version, shortcut present. */
        {
            static WCHAR probe[520];
            PathJoin(probe, g_sysDir, L"ExCore.dll");
            LogResult(EX_STR_V_MODULES, FileExists(probe));
        }
        LogResult(EX_STR_V_SYSDLL, g_sysAugComplete);
        if (TabletPcPayloadOnMedia()) LogResult(EX_STR_V_INKBALL, TabletPcFilesInPlace());
        if (XpProgramsOnMedia()) LogResult(EX_STR_V_XPPROGRAMS, XpProgramsInPlace());
        if (XpWmiOnMedia()) LogResult(EX_STR_V_XPWMI, XpWmiInPlace());
        {
            /* Report Windows Installer honestly: confirmed only when msi.dll is
               actually 4.5 or newer on disk. Otherwise show the real version and
               that it is pending the restart -- never a bare "Done". */
            BOOL msiOk = (vmaj > 4) || (vmaj == 4 && vmin >= 5);
            if (msiOk) {
                LogResult(EX_STR_V_MSI45, TRUE);
            } else {
                ULONG p = 0;
                WAppendAscii(g_line, &p, "   ");
                WAppend(g_line, &p, ExLangGet(EX_STR_V_MSI45));
                WAppendAscii(g_line, &p, " ... ");
                WAppendUInt(g_line, &p, vmaj); g_line[p++] = L'.';
                WAppendUInt(g_line, &p, vmin); g_line[p++] = L'.';
                WAppendUInt(g_line, &p, vbld);
                WAppendAscii(g_line, &p, "  (");
                WAppend(g_line, &p, ExLangGet(EX_STR_PENDING));
                WAppendAscii(g_line, &p, ")"); g_line[p] = 0;
                LogAppend(g_line);
            }
        }
    }
    ProgressStep();

    if (rec) RegCloseKey(rec);
}

/*===========================================================================
  Section 12 -- the uninstall sequence (reverses the install from the record).

  Order matters, because every augmented system DLL forwards into the
  ExWrapper modules: a Windows whose kernel32.dll still forwards into an
  ExKernel.dll that is gone does not start. So Windows' own files go back
  FIRST, and ExWrapper's own files go only once that has succeeded:

    0. refuse, changing nothing, while the install's restart is still due
       (InstallRestartPending): the swaps it queued would undo the uninstall;
    1. stage Windows' own copy of every file the install replaced beside its
       target (StageWindowsFiles) -- of every file system32 still holds
       ExWrapper's version of (BackupStillApplies): a file Windows put there
       since stays -- shlwapi.dll or urlmon.dll from an Internet Explorer
       update, or the multiprocessor ntdll.dll, kernel32.dll and winsrv.dll a
       change to "ACPI Multiprocessor PC" in Device Manager copies in. This is
       the only step that needs disk space; when it fails, the uninstall stops
       having changed nothing;
    2. remove the Start Menu shortcuts, the resident and the services (with
       the ExW2kSvc LSA package registration, see ExUninstallServiceAccountHost);
    3. put Windows' files in place -- WFP's cache first, then system32 itself,
       LIVE (CommitWindowsFiles; see StageReplacement / CommitReplacement);
    4. only then remove ExWrapper's own files and settings: the modules, the
       WMI COM server, the side-by-side assemblies and Windows XP system files,
       the WFP trust, the staged augmented copies, the install record and the
       install folder -- each now, or at the restart when it is in use.

  Why step 3 is live and not queued for the restart: Windows 2000's Session
  Manager refuses a restart-time move onto a WFP-protected file unless that
  boot is explicitly allowed protected renames -- it DELETES the queued file
  instead (see AllowProtectedBootRenames). A live restore leaves the restart
  nothing to do but delete ExWrapper's own, unprotected files.
===========================================================================*/

#define UNINST_MAX_FILES 64u   /* the backups hold 31 system DLLs and some ten of
                                  Windows Installer's, Windows Media's and MSXML's today */

/* The files the backups folder holds -- Windows' own copy of each file the
   install replaced -- as StageWindowsFiles staged them; and the backups that
   no longer apply (BackupStillApplies), deleted once nothing can fail. */
static WCHAR        g_windowsFileNames[UNINST_MAX_FILES][MAX_PATH];
static unsigned int g_windowsFileCount;
static WCHAR        g_staleBackupNames[UNINST_MAX_FILES][MAX_PATH];
static unsigned int g_staleBackupCount;
static BOOL         g_uninstallKept;   /* TRUE when the uninstall stopped early */

/* Log "   <file> ... Done / Failed", the per-file line the install writes too. */
static void LogFileResult(const WCHAR *fileName, BOOL ok)
{
    ULONG p = 0;
    WAppendAscii(g_line, &p, "   ");
    WAppend(g_line, &p, fileName);
    WAppendAscii(g_line, &p, " ... ");
    WAppend(g_line, &p, ExLangGet(ok ? EX_STR_DONE : EX_STR_FAILED));
    LogAppend(g_line);
}

/* Should the backup of `fileName` go back into system32? Only while system32
   still holds what ExWrapper put there in its place:
     * an augmentation: a system DLL ExWrapper extends -- its backup goes back;
     * a Windows Installer binary: the very file the install copied in, by the
       fingerprint the install recorded (an install by an older ExWrapper,
       which recorded none, put Windows Installer 4.5 there: back it goes);
     * Windows XP's copy of a protected file the payload replaces (the
       Windows Media DRM client, MSXML 3.0): likewise the very file, by its
       recorded fingerprint;
     * any other file is Windows' own, put there after the install -- or there
       all along, when an augmentation failed and system32 kept the original
       the backup copies. It stays, whatever its version: Windows put it there
       for this machine as it is now, and the backup may no longer suit it.
       Two cases this protects:
         - an update installed after ExWrapper: shlwapi.dll or urlmon.dll from
           an Internet Explorer update, newer than the backup;
         - a change of the computer type in Device Manager -- from "ACPI
           Uniprocessor PC" to "ACPI Multiprocessor PC", say: hal.inf's
           MP.CopyFiles puts the multiprocessor builds of ntdll.dll,
           kernel32.dll and winsrv.dll (and win32k.sys) in system32, the SAME
           version as the uniprocessor builds the install backed up, whose
           LOCK prefixes are NOPs (the "uniproc" builds Setup and the updates
           install on one processor). Windows 2000 refuses those on several
           processors: ntdll's loader reads every image's LockPrefixTable
           (LdrpValidateImageForMp; ntdll 5.0.2195.7006 at 77F8B46E) and,
           finding a NOP where a LOCK belongs, raises
           STATUS_IMAGE_MP_UP_MISMATCH -- for ntdll.dll itself in smss.exe,
           the first process, that is "STOP: c0000249 {UP/MP Image Mismatch}"
           at every start. Putting the backups back there leaves a Windows
           that no longer starts (seen in the test lab with the uninstaller
           that compared versions).
   A stale backup is discarded, and WFP's cache copy of the file is made
   Windows' file in system32 when it is still ExWrapper's augmentation
   (CommitWindowsFiles). */
static BOOL BackupStillApplies(const WCHAR *fileName)
{
    static WCHAR systemPath[520];
    BYTE recorded[EXCAT_SHA1_BYTES], current[EXCAT_SHA1_BYTES];
    BYTE *image = 0;
    DWORD size = 0;
    BOOL applies;

    PathJoin(systemPath, g_sysDir, fileName);
    if (!ReadFileData(systemPath, &image, &size)) return TRUE;  /* nothing readable there: Windows' copy back */
    if (ExAugmentIsAugmented(image, size) == 1) {
        applies = TRUE;
    } else if (IsWindowsInstallerBinary(fileName)) {
        applies = !RecordedFingerprint(fileName, recorded) ||
                  (ExCatAuthenticodeSha1(image, size, current) && SameBytes(current, recorded, EXCAT_SHA1_BYTES));
    } else if (IsXpProtectedReplacementFile(fileName)) {
        /* Windows XP's copy the payload replaced Windows' own with (Section
           10c): back goes Windows' copy only while system32 holds that very
           file -- Windows Media Player 9 Series installed since brings its
           own, which stays. */
        applies = RecordedFingerprint(fileName, recorded) &&
                  ExCatAuthenticodeSha1(image, size, current) && SameBytes(current, recorded, EXCAT_SHA1_BYTES);
    } else {
        applies = FALSE;                                        /* Windows' own file: it stays */
    }
    FreeFileData(image);
    return applies;
}

/* WFP's cache copy of a file whose backup is stale (BackupStillApplies):
   Windows replaced the file in system32 since the install, but not always
   its cache copy -- hal.inf's copy queue, for one, replaces system32's
   ntdll.dll, kernel32.dll and winsrv.dll and leaves dllcache as it was. A
   cache copy that is still ExWrapper's augmentation becomes a copy of
   Windows' file in system32, so WFP can never "restore" an augmentation
   forwarding into modules this uninstall removes (now, or -- for the two
   cache copies WFP holds open -- at the restart). Any other cache copy is
   Windows' own business and stays. */
static void ReplaceAugmentedCacheCopy(const WCHAR *fileName)
{
    static WCHAR cachePath[520], systemPath[520];
    BYTE *image = 0;
    DWORD size = 0;
    BOOL augmented;

    WfpCachePath(cachePath, fileName);
    PathJoin(systemPath, g_sysDir, fileName);
    if (!ReadFileData(cachePath, &image, &size)) return;       /* not cached (or unreadable): nothing to do */
    augmented = ExAugmentIsAugmented(image, size) == 1;
    FreeFileData(image);
    if (augmented) UpdateDllCache(systemPath, fileName, CACHE_STAGE_UNINSTALL);
}

/* A backup that is not an executable image -- an install that crashed
   before its copy reached the disk left backups of zeros (B42) -- is never
   put back. Windows' original may still be WFP's cache copy: when that copy
   is a valid image and not ExWrapper's, the backup is made again from it. */
static BOOL RepairBackupFromCache(const WCHAR *fileName, const WCHAR *backupPath)
{
    static WCHAR cachePath[520];
    WfpCachePath(cachePath, fileName);
    if (!FileIsExecutableImage(cachePath) || FileIsExWrappers(cachePath, fileName)) return FALSE;
    if (!RefreshBackupDurably(cachePath, backupPath)) return FALSE;
    TrustLog("backup: a damaged backup was made again from WFP's cache copy");
    return TRUE;
}

/* Step 1: stage Windows' own copy of every replaced file beside its system32
   target ("<file>.exnew", StageReplacement) -- every backup that still applies
   (BackupStillApplies); a stale one is only noted. A damaged backup (not an
   executable image) is never staged: it is made again from WFP's cache copy
   when that is Windows' own; failing that, system32's file stays where it is
   (noted as stale) -- unless system32 holds ExWrapper's file, which cannot
   go without Windows' copy, and then the step fails. Returns TRUE when every
   backup is staged (or there are none); on failure every copy staged so far
   is taken back, so nothing has changed. */
static BOOL StageWindowsFiles(void)
{
    static WCHAR search[520], backup[520], target[520];
    static WIN32_FIND_DATAW found;
    HANDLE find;
    unsigned int i;
    BOOL ok = TRUE;

    g_windowsFileCount = 0;
    g_staleBackupCount = 0;
    PathJoin(search, g_backupDir, L"*.*");
    find = FindFirstFileW(search, &found);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (g_windowsFileCount >= UNINST_MAX_FILES || g_staleBackupCount >= UNINST_MAX_FILES) {
                LogFileResult(found.cFileName, FALSE);       /* never restore a part */
                ok = FALSE;
                break;
            }
            if (!BackupStillApplies(found.cFileName)) {
                WCopy(g_staleBackupNames[g_staleBackupCount++], found.cFileName);
                continue;
            }
            PathJoin(backup, g_backupDir, found.cFileName);
            PathJoin(target, g_sysDir, found.cFileName);
            if (!FileIsExecutableImage(backup) && !RepairBackupFromCache(found.cFileName, backup)) {
                if (FileIsExWrappers(target, found.cFileName)) {
                    TrustLog("backup: damaged, and system32 holds ExWrapper's file: Windows' copy is lost");
                    LogFileResult(found.cFileName, FALSE);
                    ok = FALSE;
                    break;
                }
                WCopy(g_staleBackupNames[g_staleBackupCount++], found.cFileName);   /* the damaged backup goes */
                continue;
            }
            if (!StageReplacement(backup, target)) {
                LogFileResult(found.cFileName, FALSE);
                ok = FALSE;
                break;
            }
            WCopy(g_windowsFileNames[g_windowsFileCount++], found.cFileName);
        } while (FindNextFileW(find, &found));
        FindClose(find);
    }
    if (!ok) {
        for (i = 0; i < g_windowsFileCount; i++) {
            PathJoin(target, g_sysDir, g_windowsFileNames[i]);
            DiscardReplacement(target);
        }
        g_windowsFileCount = 0;
        g_staleBackupCount = 0;
    }
    return ok;
}

/* Step 3: put every staged file in place -- Windows File Protection's own
   cache (dllcache) first, so WFP's restore source is Windows' file again
   before system32 changes, then the system32 file itself (CommitReplacement:
   live; only a file not even renamable is swapped at the restart, with the
   permission the Session Manager needs). Each backup is deleted once its file
   is back. Returns the number of files that could not be put back (their
   backups are kept). */
static unsigned int CommitWindowsFiles(void)
{
    static WCHAR backup[520], target[520];
    unsigned int i, failures = 0;

    for (i = 0; i < g_windowsFileCount; i++) {
        BOOL ok;
        PathJoin(backup, g_backupDir, g_windowsFileNames[i]);
        PathJoin(target, g_sysDir, g_windowsFileNames[i]);
        UpdateDllCache(backup, g_windowsFileNames[i], CACHE_STAGE_UNINSTALL);
        ok = CommitReplacement(target);
        if (ok) {
            SetFileAttributesW(backup, FILE_ATTRIBUTE_NORMAL);
            if (!DeleteFileW(backup)) ScheduleDelete(backup);
        } else {
            failures++;
        }
        LogFileResult(g_windowsFileNames[i], ok);
    }

    /* The stale backups go: the file Windows put in system32 since stays
       where it is, and becomes WFP's cache copy too where that copy is still
       ExWrapper's augmentation. */
    for (i = 0; i < g_staleBackupCount; i++) {
        ULONG p = 0;
        ReplaceAugmentedCacheCopy(g_staleBackupNames[i]);
        PathJoin(backup, g_backupDir, g_staleBackupNames[i]);
        SetFileAttributesW(backup, FILE_ATTRIBUTE_NORMAL);
        if (!DeleteFileW(backup)) ScheduleDelete(backup);
        WAppendAscii(g_line, &p, "   ");
        WAppend(g_line, &p, g_staleBackupNames[i]);
        WAppendAscii(g_line, &p, " ... ");
        WAppend(g_line, &p, ExLangGet(EX_STR_KEPT_NEWER));
        LogAppend(g_line);
    }

    /* The folder goes once empty: now, or at the restart. One still holding a
       backup that could not be put back is kept. */
    if (failures == 0 && !RemoveDirectoryW(g_backupDir))
        MoveFileExW(g_backupDir, 0, MOVEFILE_DELAY_UNTIL_REBOOT);

    /* Running programs keep the copies they mapped -- every KnownDLL above
       all -- until Windows restarts. */
    g_rebootNeeded = TRUE;
    return failures;
}

/* Step 4, Windows File Protection's settings: undo the switch earlier
   ExWrapper versions wrote at every install. They set Winlogon\SFCDisable to
   0xFFFFFF9D (and SFCScan to 0, which is already Windows' default). Windows
   itself never writes that value; on Windows 2000 SP4 its only effect is to
   switch WFP off whenever a kernel debugger is attached (sfc.dll maps it to
   1), so the uninstall gives it back Windows' default of 0. Any other value
   -- one the administrator chose -- is left as it is. */
static void RestoreWfpSettings(void)
{
    static const WCHAR kWinlogonKey[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    HKEY key;
    DWORD value = 0, type = 0, size = sizeof(value);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kWinlogonKey, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &key) != ERROR_SUCCESS)
        return;
    if (RegQueryValueExW(key, L"SFCDisable", 0, &type, (BYTE *)&value, &size) == ERROR_SUCCESS &&
        type == REG_DWORD && value == 0xFFFFFF9Du) {
        value = 0;
        RegSetValueExW(key, L"SFCDisable", 0, REG_DWORD, (const BYTE *)&value, sizeof(value));
    }
    RegCloseKey(key);
}

/* Uninstall, before Windows' own files go back: Windows XP's copy of each
   protected file the payload replaced and step 3 gives back to Windows
   (StageWindowsFiles staged it) is unregistered -- its own DllUnregisterServer
   -- while it is still in place. */
static void UnregisterReplacedXpFiles(void)
{
    static WCHAR path[520], valueName[MAX_PATH];
    unsigned int i;
    for (i = 0; i < g_windowsFileCount; i++) {
        if (!IsXpProtectedReplacementFile(g_windowsFileNames[i])) continue;
        ProtectedRegistrationRunOnceName(valueName, g_windowsFileNames[i]);
        WithdrawRunOnceCommand(valueName);                   /* a registration still waiting */
        PathJoin(path, g_sysDir, g_windowsFileNames[i]);
        if (WSameFileName(g_windowsFileNames[i], kMsxml3)) KeepXmlFileTypes();   /* RegisterProtectedFile restores them */
        CallComServerRegistration(path, FALSE);
    }
}

/* Uninstall, once Windows' own files are back (or queued for the restart):
   each of them that Windows 2000's setup registers (syssetup.inf's
   RegisterDlls: drmstor.dll, drmclien.dll, msxml3.dll; Windows Installer) is
   registered again, at once or after the restart, as Windows 2000 had it.
   What only Windows XP's MSXML 3.0 and Windows Installer 4.5 register goes --
   the latter's interfaces Product and Patch, a version of the class Installer.

   The class {8D8763AB-E93B-4812-964E-F04E0008FD50} stays, although nothing in
   Windows 2000 has it: it is no registration. Windows XP's DRM client writes
   it, on Windows XP as here, in the moment it makes the store of the licences
   (All Users\DRM: drmv2.lic, drmv2.sst), and lets nobody delete it. Licences
   belong to the user and stay; the class says that there is a store. */
static void RegisterRestoredWindowsFiles(void)
{
    static const WCHAR *const kInstaller45Keys[] = {
        L"SOFTWARE\\Classes\\Interface\\{000C10A0-0000-0000-C000-000000000046}",
        L"SOFTWARE\\Classes\\Interface\\{000C10A1-0000-0000-C000-000000000046}",
        L"SOFTWARE\\Classes\\CLSID\\{000C1090-0000-0000-C000-000000000046}\\Version",
    };
    unsigned int i, keyIndex;
    for (i = 0; i < g_windowsFileCount; i++) {
        if (IsXpProtectedReplacementFile(g_windowsFileNames[i])) RegisterProtectedFile(g_windowsFileNames[i]);
        if (WSameFileName(g_windowsFileNames[i], kMsxml3)) RemoveXpMsxml3Interfaces();
        if (!WSameFileName(g_windowsFileNames[i], L"msiexec.exe")) continue;
        for (keyIndex = 0; keyIndex < sizeof(kInstaller45Keys) / sizeof(kInstaller45Keys[0]); keyIndex++)
            RegDeleteKeyTree(HKEY_LOCAL_MACHINE, kInstaller45Keys[keyIndex]);
        ScheduleWindowsInstallerRegistration();
    }
}

static void DoUninstall(void)
{
    int i, n;
    unsigned int failures;
    static WCHAR name[520], dst[520], group[520], lnk[520];

    ProgressInit(6);
    LogStr(EX_STR_UNINSTALLING);

    /* ---- 0. Not before the install's restart (InstallRestartPending): its
       queued swaps would undo this uninstall at that restart. Nothing has been
       changed; the finish page offers the restart. ---- */
    if (InstallRestartPending()) {
        LogStr(EX_STR_UNINST_RESTART_FIRST);
        g_problems++;
        g_uninstallKept = TRUE;
        g_rebootNeeded = TRUE;
        return;
    }

    /* ---- 1. Stage Windows' own files (the one step that can fail for want of
       disk space -- and then nothing has changed) ---- */
    LogStr(EX_STR_UNINST_STEP_RESTORE);
    if (!StageWindowsFiles()) {
        LogStr(EX_STR_UNINST_KEPT);
        g_problems++;
        g_uninstallKept = TRUE;
        return;
    }
    ProgressStep();

    /* ---- 2. Remove the Start Menu shortcuts, then unregister the resident and
       the services (and the LSA package) while everything they run on is still
       in place ---- */
    if (StartMenuGroup(group)) {
        PathJoin(lnk, group, L"ExSpoof.lnk");             DeleteFileW(lnk);
        PathJoin(lnk, group, L"Uninstall ExWrapper.lnk"); DeleteFileW(lnk);
    }
    RemoveNewerNt();                                       /* Section 10s */
    RunTool(L"ExCompatCfg.exe", L"/disable", 30000);
    RunTool(L"ExSvcHost.exe", L"/uninstall", 30000);
    RemoveXpWmiClasses();                                  /* Section 10p */
    RemoveHttpService();                                   /* Section 10j */
    RemovePrintEnvironmentX64();                           /* Section 10k */
    RemoveKernelDriver();                                  /* Section 10g */
    RemoveSessionNotifications();                          /* Section 10h */
    RemoveLogonServiceOrder();                             /* Section 10o */
    RemoveVolumeCounters();                                /* Section 10q */
    RemoveComputerTypeFollower();                          /* Section 10r */
    RemoveCrashHandler();                                  /* Section 10i */
    /* The COM servers of Windows XP's files that go -- the Windows Media
       Format runtime -- and Windows XP's copies of the Windows Media DRM
       client step 3 gives back to Windows are unregistered while everything
       they run on is still in place (Section 10c). */
    UnregisterDepartingXpComServers();
    UnregisterReplacedXpFiles();
    /* ... and so are the Tablet PC ink platform, where it is ExWrapper's and
       goes (Section 10l), and the Internet games' client (Section 10n). */
    UnregisterDepartingTabletPcServers();
    PrepareDepartingXpPrograms();
    ProgressStep();

    /* ---- 3. Put Windows' own files back: the augmented system DLLs, the
       Windows Installer binaries and the Windows Media DRM client --
       whatever the install backed up ---- */
    failures = CommitWindowsFiles();
    RegisterRestoredWindowsFiles();
    if (failures != 0) {
        /* A file still augmented forwards into the ExWrapper modules, so they
           and the install record stay -- the uninstall can be run again. */
        LogStr(EX_STR_UNINST_KEPT);
        g_problems += (int)failures;
        g_uninstallKept = TRUE;
        return;
    }
    ProgressStep();

    /* ---- 4. Nothing augmented is left: remove ExWrapper's own files. First
       the modules in system32 (at the restart when in use) ... ---- */
    n = (int)RegGetExWrapperDword(L"ModuleCount");
    for (i = 0; i < n; i++) {
        WCHAR vname[32]; ULONG p = 0;
        WAppendAscii(vname, &p, "Module"); WAppendUInt(vname, &p, (unsigned)i);
        if (RegGetExWrapperSz(vname, name, 520) && name[0]) {
            PathJoin(dst, g_sysDir, name);
            if (!DeleteFileW(dst)) ScheduleDelete(dst);
        }
    }
    /* ... the COM servers in WMI's folder: unregistered first (their classes
       then no longer point at a file about to go), then removed ... */
    n = (int)RegGetExWrapperDword(L"WbemModuleCount");
    for (i = 0; i < n; i++) {
        WCHAR vname[32]; ULONG p = 0;
        WAppendAscii(vname, &p, "WbemModule"); WAppendUInt(vname, &p, (unsigned)i);
        if (RegGetExWrapperSz(vname, name, 520) && name[0]) {
            PathJoin(dst, g_wbemDir, name);
            CallServerEntry(dst, "DllUnregisterServer");
            if (!DeleteFileW(dst)) ScheduleDelete(dst);
        }
    }
    /* ... the Windows Installer message resource the install added (not an
       in-box file) ... */
    PathJoin(dst, g_sysDir, L"MSIMSG.DLL.MUI");
    if (!DeleteFileW(dst)) ScheduleDelete(dst);
    RemoveMsiLanguageResources();                          /* Section 10b */
    ProgressStep();

    /* ... the Windows XP side-by-side assemblies and system files, the
       event sources registered for faultrep.dll, Windows XP SP3's
       algorithm entries for crypt32 (Section 10e) and the Network Location
       Awareness name space provider and key (Section 10f) ... */
    RemoveSideBySideAssemblies();
    RemoveXpSystemFiles();
    RemoveTabletPcFiles();                                 /* Section 10l */
    RemoveXpPrograms();                                    /* Section 10n */
    RemoveXpWmi();                                         /* Section 10p */
    RemoveFaultrepEventSources(0);
    UnregisterSaferEventSource();                          /* Section 10t */
    RemoveXpAlgorithmEntries();
    RemoveNetworkLocationAwareness();

    /* ... the WFP trust (the catalog and its root) and the switch earlier
       versions set, the augmented copies made on this machine (<install
       dir>\sysaug, Section 10d) and the registry footprint (install record +
       Add/Remove Programs) ... */
    RemoveWfpTrust();
    RestoreWfpSettings();
    {
        static WCHAR stageDir[520], search[520], path[520];
        static WIN32_FIND_DATAW fd;
        HANDLE h;
        PathJoin(stageDir, g_installDir, L"sysaug");
        PathJoin(search, stageDir, L"*.*");
        h = FindFirstFileW(search, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                PathJoin(path, stageDir, fd.cFileName);
                if (!DeleteFileW(path)) ScheduleDelete(path);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        if (!RemoveDirectoryW(stageDir)) MoveFileExW(stageDir, 0, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, kArpKey);
    RegDeleteKeyTree(HKEY_LOCAL_MACHINE, kExWrapperKey);   /* with the resident's settings */
    ProgressStep();

    /* ... and last the install folder: the installed tools and this program
       sit there and may be in use as this runs, so what cannot go now goes at
       the restart -- the folder itself last in the queue, once empty. */
    {
        static WCHAR search[520]; static WIN32_FIND_DATAW fd; HANDLE h;
        PathJoin(search, g_installDir, L"*.*");
        h = FindFirstFileW(search, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                PathJoin(dst, g_installDir, fd.cFileName);
                if (!DeleteFileW(dst)) ScheduleDelete(dst);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        if (!RemoveDirectoryW(g_installDir)) MoveFileExW(g_installDir, 0, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    ProgressStep();
    LogStr(EX_STR_UNINST_DONE);
}

/*===========================================================================
  Section 13 -- the reboot, and who may do all this.
===========================================================================*/
/* One Setup at a time: an installation, an uninstallation and what Section 10r
   does in the background work on the same files. The name is for everybody on
   the machine -- the service creates it as the system, an administrator opens
   it -- so it has no access list. FALSE: another one is still at work after
   `milliseconds`. The end of the program gives it back. */
static BOOL IsTheOnlySetup(DWORD milliseconds)
{
    BYTE descriptor[64];                                   /* SECURITY_DESCRIPTOR: 20 bytes */
    SECURITY_ATTRIBUTES forEverybody;
    HANDLE mutex;
    DWORD  result;

    forEverybody.nLength = sizeof(forEverybody);
    forEverybody.lpSecurityDescriptor = descriptor;
    forEverybody.bInheritHandle = FALSE;
    if (!InitializeSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(descriptor, TRUE, NULL, FALSE)) return TRUE;
    mutex = CreateMutexW(&forEverybody, FALSE, L"Global\\ExWrapperSetup");
    if (mutex == NULL) return TRUE;
    result = WaitForSingleObject(mutex, milliseconds);
    return result == WAIT_OBJECT_0 || result == WAIT_ABANDONED;
}
#define OTHER_SETUP_LIMIT_MS            600000u

static void DoReboot(void)
{
    CloseSetupLog();                    /* the record is complete before Windows restarts */
    EnablePrivilege(L"SeShutdownPrivilege");
    ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG, 0);
}

/* Lightweight admin check: can we create our HKLM key? */
static BOOL HaveAdmin(void)
{
    HKEY k;
    if (!OpenHklmWrite(kExWrapperKey, &k)) return FALSE;
    RegCloseKey(k);
    return TRUE;
}

/*===========================================================================
  Section 14 -- the dialog: welcome -> working -> finish pages, localized.
===========================================================================*/
typedef enum { PAGE_WELCOME, PAGE_WORKING, PAGE_FINISH } PAGE;
static PAGE g_page;

/* Apply the bold heading font and (for Arabic) right-to-left reading to the
   text controls, so the dialog reads correctly in every language. */
static void StyleDialog(HWND dlg)
{
    HFONT dlgFont = (HFONT)SendMessageW(dlg, WM_GETFONT, 0, 0);
    LOGFONTW lf; int i;
    BYTE *z = (BYTE *)&lf;
    for (i = 0; i < (int)sizeof(lf); i++) z[i] = 0;
    if (dlgFont && GetObjectW(dlgFont, sizeof(lf), &lf)) {
        lf.lfWeight = FW_BOLD;
        g_boldFont = CreateFontIndirectW(&lf);
        if (g_boldFont)
            SendMessageW(GetDlgItem(dlg, IDC_HEAD), WM_SETFONT, (WPARAM)g_boldFont, 1);
    }
    if (g_exLang == EX_LANG_AR) {
        /* Right-align and right-to-left reading for the Arabic UI. */
        int ids[3]; int k;
        ids[0] = IDC_HEAD; ids[1] = IDC_BODY; ids[2] = IDC_LOG;
        for (k = 0; k < 3; k++) {
            HWND c = GetDlgItem(dlg, ids[k]);
            LONG ex = GetWindowLongW(c, GWL_EXSTYLE);
            SetWindowLongW(c, GWL_EXSTYLE, ex | WS_EX_RIGHT | WS_EX_RTLREADING);
        }
    }
}

/* "    -  <text>": a line of the welcome page's list. */
static void LogListItem(EX_STR_ID stringId)
{
    ULONG p = 0;
    WAppendAscii(g_line, &p, "    -  ");
    WAppend(g_line, &p, ExLangGet(stringId));
    LogAppend(g_line);
}

/* Put the welcome/includes text and the two button captions on screen. */
static void ShowWelcome(HWND dlg)
{
    g_page = PAGE_WELCOME;
    if (g_uninstall) {
        SetWindowTextW(dlg, ExLangGet(EX_STR_UNINST_TITLE));
        SetDlgItemTextW(dlg, IDC_HEAD, ExLangGet(EX_STR_UNINST_TITLE));
        SetDlgItemTextW(dlg, IDC_BODY, ExLangGet(EX_STR_UNINST_BODY));
        SetDlgItemTextW(dlg, IDC_ACTION, ExLangGet(EX_STR_BTN_UNINSTALL));
    } else {
        SetWindowTextW(dlg, ExLangGet(EX_STR_SETUP_TITLE));
        SetDlgItemTextW(dlg, IDC_HEAD, ExLangGet(EX_STR_WELCOME_HEAD));
        SetDlgItemTextW(dlg, IDC_BODY, ExLangGet(EX_STR_WELCOME_BODY));
        SetDlgItemTextW(dlg, IDC_ACTION, ExLangGet(EX_STR_BTN_INSTALL));
        /* Pre-fill the log with the "this package installs:" list. */
        LogStr(EX_STR_WELCOME_INCLUDES);
        LogStr(EX_STR_INC_MODULES);
        LogStr(EX_STR_INC_SPOOF);
        LogStr(EX_STR_INC_SVCACCT);
        LogStr(EX_STR_INC_MSI45);
        /* ... with the programs this media carries, and the room Setup needs. */
        if (XpProgramsOnMedia())      LogListItem(EX_STR_V_XPPROGRAMS);
        if (XpWmiOnMedia())           LogListItem(EX_STR_V_XPWMI);
        if (TabletPcPayloadOnMedia()) LogListItem(EX_STR_V_INKBALL);
        LogAppend(L"");
        LogDiskSpace();
    }
    SetDlgItemTextW(dlg, IDC_ACTION2, ExLangGet(EX_STR_CANCEL));
}

/* Switch to the finish page and set the button captions for the reboot choice. */
static void ShowFinish(HWND dlg)
{
    g_page = PAGE_FINISH;
    /* An uninstall that stopped early (g_uninstallKept) has NOT removed
       ExWrapper: its heading stays the uninstall's title, and the log above
       says what to do. */
    SetDlgItemTextW(dlg, IDC_HEAD,
                    ExLangGet(!g_uninstall     ? EX_STR_FINISH_HEAD :
                              g_uninstallKept ? EX_STR_UNINST_TITLE : EX_STR_UNINST_DONE));
    if (g_problems == 0)
        SetDlgItemTextW(dlg, IDC_BODY,
                        ExLangGet(g_rebootNeeded ? EX_STR_FINISH_REBOOT : EX_STR_FINISH_OK));
    else
        SetDlgItemTextW(dlg, IDC_BODY, ExLangGet(EX_STR_FINISH_PROBLEMS));

    if (g_rebootNeeded) {
        SetDlgItemTextW(dlg, IDC_ACTION,  ExLangGet(EX_STR_REBOOT_NOW));
        SetDlgItemTextW(dlg, IDC_ACTION2, ExLangGet(EX_STR_REBOOT_LATER));
        EnableWindow(GetDlgItem(dlg, IDC_ACTION2), TRUE);
    } else {
        SetDlgItemTextW(dlg, IDC_ACTION,  ExLangGet(EX_STR_CLOSE));
        EnableWindow(GetDlgItem(dlg, IDC_ACTION2), FALSE);
    }
    EnableWindow(GetDlgItem(dlg, IDC_ACTION), TRUE);
}

/* Run the work (install or uninstall) with the buttons disabled. */
static void RunWork(HWND dlg)
{
    g_page = PAGE_WORKING;
    EnableWindow(GetDlgItem(dlg, IDC_ACTION), FALSE);
    EnableWindow(GetDlgItem(dlg, IDC_ACTION2), FALSE);
    LogAppend(L"");
    LogStr(g_uninstall ? EX_STR_UNINSTALLING : EX_STR_INSTALLING);
    UpdateWindow(dlg);

    IsTheOnlySetup(OTHER_SETUP_LIMIT_MS);                  /* what is at work in the background takes a minute */
    if (g_uninstall) DoUninstall(); else DoInstall();

    LogAppend(L"");
    ShowFinish(dlg);
}

static INT_PTR CALLBACK DlgProc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case WM_INITDIALOG:
        g_dlg = dlg;
        StyleDialog(dlg);
        ShowWelcome(dlg);
        if (!HaveAdmin()) {
            /* Without administrator rights nothing can be installed; say so. */
            MessageBoxW(dlg, ExLangGet(EX_STR_NEED_ADMIN), ExLangGet(EX_STR_SETUP_TITLE),
                        MB_OK | MB_ICONWARNING);
            EnableWindow(GetDlgItem(dlg, IDC_ACTION), FALSE);
        }
        /* The focus goes to the button, not to the dialog's first control: that
           is the list, and Windows selects the whole text of an edit control
           the dialog gives the focus to. (0: the focus is set here.) */
        SetFocus(GetDlgItem(dlg, HaveAdmin() ? IDC_ACTION : IDC_ACTION2));
        return 0;

    case WM_COMMAND:
        switch ((int)(wp & 0xFFFF)) {
        case IDC_ACTION:
            if (g_page == PAGE_WELCOME)      RunWork(dlg);
            else if (g_page == PAGE_FINISH) {
                if (g_rebootNeeded) DoReboot();
                EndDialog(dlg, 0);
            }
            return 1;
        case IDC_ACTION2:
            if (g_page == PAGE_WELCOME)      EndDialog(dlg, 1);   /* Cancel        */
            else if (g_page == PAGE_FINISH)  EndDialog(dlg, 0);   /* Restart later */
            return 1;
        }
        return 0;

    case WM_CLOSE:
        /* Allow closing only when not actively working. */
        if (g_page != PAGE_WORKING) EndDialog(dlg, 1);
        return 1;
    }
    return 0;
}

/*===========================================================================
  Section 15 -- entry point.
===========================================================================*/
/* SetErrorMode flags (winbase.h). */
#define SEM_FAILCRITICALERRORS      0x0001u
#define SEM_NOOPENFILEERRORBOX      0x8000u

void start(void)
{
    const WCHAR *cmd = GetCommandLineW();

    /* Never wait on a system error box raised by a component the installer does
       not own. Creating the Start-menu shortcut runs the shell, which loads the
       shell extensions installed applications registered; on a machine being
       upgraded from an older ExWrapper (whose loader has no Side-by-Side yet), an
       XP-built extension -- Office 2010's, for one -- cannot find its WinSxS
       runtime, and Windows would stop the (possibly unattended) installer with an
       "Unable To Locate DLL" box until someone answered it. With critical-error
       boxes off, such a load simply fails and the shell carries on without the
       extension; every failure of the installer's own work is still reported by
       its return codes. */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);

    ExLangInit();                       /* pick the running Windows' language   */
    InitCommonControls();               /* register the progress-bar class      */

    g_uninstall = HasOption(cmd, "/uninstall") || HasOption(cmd, "-uninstall");
    g_silent    = HasOption(cmd, "/silent")    || HasOption(cmd, "-silent");
    g_serialTranscript = HasOption(cmd, "/serial") || HasOption(cmd, "-serial");
    g_follow    = HasOption(cmd, "/follow")    || HasOption(cmd, "-follow");
    g_inst = GetModuleHandleW(0);

    DiscoverSelf();                     /* where we are running from (the media) */
    DiscoverTargets();                  /* system32 + Program Files (locale-safe)*/

    /* Windows has replaced system DLLs (Section 10r): no window, no questions,
       and nothing at all while an installation or an uninstallation runs. */
    if (g_follow) {
        g_silent = TRUE;
        OpenSerialTranscript();
        ExitProcess(IsTheOnlySetup(0) ? FollowWindows(HasOption(cmd, "/tell") || HasOption(cmd, "-tell"))
                                      : FOLLOW_NOTHING_TO_DO);
    }
    OpenSetupLog();                     /* ExWrapperSetup.log, every mode        */
    WatchForHangingPrograms();          /* Section 2b: before Setup uses the shell */

    /* ---- Prerequisite gate: Windows 2000 SP4 Update Rollup 1 (KB891861). ----
       ExWrapper's system DLLs are built on Rollup 1 (see Rollup1IsInstalled), so
       refuse to install onto a system without it -- in both silent and GUI modes --
       rather than regressing the system DLLs. This runs before anything is touched
       and before any /reboot, so a rejected install changes nothing. Uninstall is
       exempt: it only restores the originals saved by a previous (valid) install. */
    if (!g_uninstall && !Rollup1IsInstalled()) {
        if (g_silent) {
            OpenSerialTranscript();
            LogStr(EX_STR_NEED_ROLLUP1);
            if (g_com && g_com != INVALID_HANDLE_VALUE) CloseHandle(g_com);
        } else {
            MessageBoxW(0, ExLangGet(EX_STR_NEED_ROLLUP1),
                        ExLangGet(EX_STR_SETUP_TITLE), MB_OK | MB_ICONERROR);
        }
        ExitProcess(6);   /* distinct "Rollup 1 missing" code; nothing installed, no reboot */
    }

    /* ---- Prerequisite gate: Internet Explorer 6 SP1 (Section 8b). Same rules:
       before anything is touched, silent and GUI alike, uninstall exempt. ---- */
    if (!g_uninstall && !InternetExplorer6Sp1IsInstalled()) {
        if (g_silent) {
            OpenSerialTranscript();
            LogStr(EX_STR_NEED_IE6SP1);
            if (g_com && g_com != INVALID_HANDLE_VALUE) CloseHandle(g_com);
        } else {
            MessageBoxW(0, ExLangGet(EX_STR_NEED_IE6SP1),
                        ExLangGet(EX_STR_SETUP_TITLE), MB_OK | MB_ICONERROR);
        }
        ExitProcess(7);   /* distinct "Internet Explorer 6 SP1 missing" code; nothing installed */
    }

    /* ---- Prerequisite gate: enough free disk space (Section 10m). Same rules:
       measured before anything is touched, silent and GUI alike, uninstall
       exempt. ---- */
    if (!g_uninstall) {
        static WCHAR spaceMessage[1024];
        if (DiskSpaceIsShort(spaceMessage, sizeof(spaceMessage) / sizeof(spaceMessage[0]))) {
            if (g_silent) {
                OpenSerialTranscript();
                LogAppend(spaceMessage);
                if (g_com && g_com != INVALID_HANDLE_VALUE) CloseHandle(g_com);
            } else {
                MessageBoxW(0, spaceMessage, ExLangGet(EX_STR_SETUP_TITLE), MB_OK | MB_ICONERROR);
            }
            CloseSetupLog();
            ExitProcess(8);   /* distinct "not enough disk space" code; nothing installed */
        }
    }

    if (g_silent) {
        /* Unattended install/uninstall: no window; the transcript goes to
           ExWrapperSetup.log (and to COM1 with /serial); the exit code is the
           problem count (0 = clean). Useful for IT deployment and for
           automated testing. */
        OpenSerialTranscript();
        if (!HaveAdmin()) { LogStr(EX_STR_NEED_ADMIN); CloseSetupLog(); ExitProcess(5); }
        if (!g_uninstall) LogDiskSpace();                 /* measured by the gate above */
        IsTheOnlySetup(OTHER_SETUP_LIMIT_MS);
        if (g_uninstall) DoUninstall(); else DoInstall();
        if (g_com && g_com != INVALID_HANDLE_VALUE) CloseHandle(g_com);
        CloseSetupLog();
        /* "/silent /reboot": finish with a clean restart (the proper way to make
           smss apply the scheduled KnownDLL swaps), for unattended deployment. */
        if (HasOption(cmd, "/reboot") || HasOption(cmd, "-reboot")) DoReboot();
        ExitProcess((UINT)g_problems);
    }

    /* MAKEINTRESOURCE(IDD_MAIN): a resource id is passed as an integer atom. */
    DialogBoxParamW(g_inst, (LPCWSTR)(ULONG_PTR)IDD_MAIN, 0, DlgProc, 0);

    ExitProcess((UINT)g_problems);      /* exit code = problem count (0 = clean) */
}
