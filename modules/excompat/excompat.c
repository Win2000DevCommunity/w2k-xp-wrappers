/*============================================================================
 * excompat.c -- ExCompat.dll: a registry-driven, per-application OS-version
 *               compatibility shim for the ExWrapper extended kernel.
 *
 * PURPOSE
 *   Some Windows XP-era programs (Office 2010's setup.exe, and later the
 *   installed Office applications such as EXCEL.EXE) refuse to run, or take a
 *   broken code path, when the reported OS is older than Windows XP. They test
 *   the version with GetVersion / GetVersionEx and, more strictly, with
 *   VerifyVersionInfo. On a genuine Windows 2000 (5.0) such a program stops
 *   with "requires a newer version of Windows".
 *
 *   ExCompat raises the OS version THOSE SPECIFIC PROGRAMS see to a value the
 *   administrator has saved for them in the registry -- Windows XP SP3, say --
 *   while the real Windows 2000 keeps reporting 5.0 to everything else. The
 *   choice is made per program, by the program's own name, from a saved
 *   registry entry: exactly the "save compatibility for this application" model
 *   of the community tool fcwin2k, but honoured by a resident on this image.
 *
 * WHY A REGISTRY ENTRY, AND WHY PER APPLICATION
 *   A system-wide version lie forces winlogon, the service controller, xcopy
 *   and every other process to believe they run on XP; those that then take an
 *   XP-only path call an API Windows 2000 lacks and crash (xcopy faults with
 *   0xC0000005; the box can fail to boot). ExCompat never does that. It is
 *   loaded into every process by the AppInit_DLLs mechanism, but the very first
 *   thing it does is ask the registry whether THIS process's image has a saved
 *   compatibility entry. For the overwhelming majority of processes there is
 *   none, and ExCompat returns immediately having changed nothing -- so the
 *   genuine Windows 2000 version is what they continue to see. Only the handful
 *   of images the administrator deliberately saved are ever touched, and each
 *   is touched only inside its own process.
 *
 * MECHANISM
 *   Windows reports its version from per-process fields in the Process
 *   Environment Block (PEB). kernel32!GetVersion, kernel32!GetVersionEx and
 *   ntdll!RtlGetVersion (which kernel32!VerifyVersionInfo uses) all read those
 *   fields; disassembling kernel32 on Windows 2000 SP4 confirms the layout the
 *   PEB_OFF_* constants below hard-code (GetVersion loads [PEB+0xA4..0xB0];
 *   GetVersionExW additionally copies the service-pack string whose pointer
 *   lives at [PEB+0x1E0]). ExCompat overwrites those fields in its OWN process
 *   during DLL load -- before the program's entry point runs -- so from the C
 *   runtime startup onward the program sees the saved version and nothing else.
 *   Because the fields written are the single source every version API reads,
 *   one PEB edit covers GetVersion, GetVersionEx and VerifyVersionInfo at once.
 *
 *   The version a program OBSERVES is separate from whether an XP-built
 *   program may be STARTED at all. That second question is decided in the
 *   launching process by kernel32's subsystem-version gate, and ExCompat gives
 *   every process (but the session-critical ones) Windows XP's answer to it --
 *   see "The subsystem-version launch gate" below. Programs that are merely
 *   started that way see the genuine Windows 2000 version unless they are
 *   listed for a spoof.
 *
 * SAFETY
 *   ExCompat loads into winlogon, services.exe and every other process, so it
 *   is written to be incapable of destabilising a host:
 *     - It depends only on kernel32 (always present) and resolves the three
 *       ntdll registry routines it needs at run time from the already-loaded
 *       ntdll, so it adds no new load-time dependency to any process.
 *     - Every path is bounded and null-checked; a failed registry read, a
 *       missing entry or a malformed value all resolve to "do nothing".
 *     - It patches only its own PEB, which is ordinary writable process memory,
 *       at fixed valid offsets, so the writes cannot fault.
 *     - DllEntry always returns TRUE, so ExCompat can never fail a host's load.
 *     - The one thing it does in every process is start ExKernel's Side-by-Side
 *       layer (see "Side-by-Side for every process" below), loaded on demand by
 *       name: an absent ExKernel leaves the process exactly as it was, and the
 *       session/security processes (winlogon, lsass, smss, csrss) are skipped.
 *       In winlogon and in the service controller it starts ExWrapper's own
 *       part of that program (ExcStartProcessPart), loaded by name in the same
 *       way.
 *
 * REGISTRY SCHEMA (both are read; the first that matches wins)
 *   1. ExWrapper's own, explicit, numeric store -- what ExCompatCfg writes:
 *        HKLM\SOFTWARE\ExWrapper\AppCompat
 *          value: <image base name, e.g. "setup.exe">  (REG_SZ)
 *          data : "major.minor.build.servicepack"  e.g. "5.1.2600.3",
 *                 optionally followed by " product=N": the entry then applies
 *                 only to an image whose version resource gives product
 *                 version N.x (see "The qualifiers" below), e.g.
 *                 "5.1.2600.3 product=14" for the Office 2010 programs, or by
 *                 " with=FILE": only to an image that lies with that file.
 *        value: svchost.exe -k <group>: the service host for that group of
 *               services alone.
 *   2. The fcwin2k / Microsoft application-compatibility "Layers" store, so a
 *      compatibility saved with fcwin2k itself is honoured too:
 *        HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers
 *          value: <full image path, e.g. "E:\OFF\setup.exe">  (REG_SZ)
 *          data : a layer string, e.g. "WINXPSP3", read as Windows XP reads
 *                 one: whole layer names separated by blanks, any case;
 *                 names that present no Windows version (e.g. "256COLOR")
 *                 are ignored (include/exlayers.h).
 *   Besides these, a process inherits the layers its environment names in
 *   __COMPAT_LAYER and passes them on to the programs it starts, by Windows
 *   XP's rules -- see "Windows XP's compatibility layers" below. That is how
 *   a program ExSpoof starts once with Windows XP SP3 hands the same version
 *   to the installer copy it launches.
 *   Neither store counts for the program ExSpoof itself has started: the version
 *   that run was given does (include/exgiven.h). And a program of a run "as
 *   newer NT" sees at least what the run was given, when an older Windows is
 *   remembered for its name -- many programs are called setup.exe.
 *
 * LANGUAGE INDEPENDENCE
 *   The only text ExCompat writes is the service-pack string, and Windows
 *   itself stores that untranslated ("Service Pack 3") in szCSDVersion on every
 *   localized build, so the result is correct on all Windows 2000 languages.
 *   Everything else is numeric. Image names are matched case-insensitively by
 *   the registry, as Windows file names require.
 *============================================================================*/
#include "excore.h"
#include "exgiven.h"
#include "exlayers.h"           /* Windows XP's version layers and __COMPAT_LAYER rules */
#include "exc_imageversion.h"   /* product version of a mapped image (AppCompat qualifier) */
#include "exc_systemfiles.h"    /* the versions of Windows' files, as the presented Windows has them */
#include "exc_registryversion.h" /* the kernel's service pack record, as the presented Windows keeps it */
#include "../exversion/exversion_verify.h"   /* Windows XP's VerifyVersionInfo rules (shared with ExVersion) */

/*---------------------------------------------------------------------------
  kernel32 primitives. kernel32 is loaded in every process before the
  AppInit_DLLs are, so importing from it is always satisfiable.
---------------------------------------------------------------------------*/
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR filename, DWORD size);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procName);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID addr, SIZE_T size, DWORD newProtect, DWORD *oldProtect);
__declspec(dllimport) BOOL    WINAPI FlushInstructionCache(HANDLE process, PVOID base, SIZE_T size);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI GetVersionExW(void *lpVersionInformation);
__declspec(dllimport) void    WINAPI SetLastError(DWORD err);
/* Windows XP's layers travel in the environment variable __COMPAT_LAYER. */
__declspec(dllimport) DWORD   WINAPI GetEnvironmentVariableW(LPCWSTR name, LPWSTR buffer, DWORD size);
/* What an entry asks for besides the image's name: files beside it, and the group
   of services Windows' service host was started for. */
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR path);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) BOOL    WINAPI SetEnvironmentVariableW(LPCWSTR name, LPCWSTR value);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR buffer, UINT size);
/* The Layers store is keyed by a program's long path (as Windows XP looks it up). */
__declspec(dllimport) DWORD   WINAPI GetLongPathNameW(LPCWSTR shortPath, LPWSTR longPath, DWORD size);
/* The sign ExSpoof leaves for the program it has started (include/exgiven.h). */
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI OpenEventW(DWORD access, BOOL inherit, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
/* A child's environment block is edited in a buffer from the process heap
   (repeating a prototype declared again further down is harmless). */
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

/*===========================================================================
  Optional diagnostic trace (compiled in only with -DEXCOMPAT_TRACE; a complete
  no-op otherwise, so the production resident is byte-for-byte unaffected).

  ExCompat drives the entire Office install chain -- setup.exe launches ose.exe,
  which caches the source, after which msiexec and mofcomp run -- by loading into
  each of those processes and relaxing or spoofing it. When the chain stalls, the
  decisive question is WHICH link ExCompat actually reached and what it decided
  there. A debugger cannot answer it cheaply: ExCompat's DllEntry runs on every
  thread attach in every process, so a breakpoint on it throttles the emulated
  guest so hard the batch never reaches setup. A self-written trace instead runs
  at full speed, survives the stall, and records the decisions and error codes.

  Each line is  "<tick> <pid> <image>: <message> [hexarg]"  written to the
  serial port COM1 of the test machine (see the sink in ExcTrace for why a
  serial port and not a file). A lab facility only: on a real machine COM1 may
  drive a UPS, so no shipped build may carry it. Like the rest of ExCompat it
  depends on kernel32 alone.
===========================================================================*/
#ifdef EXCOMPAT_TRACE
__declspec(dllimport) HANDLE WINAPI CreateFileA(LPCSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, LPCVOID, DWORD, DWORD *, PVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD  WINAPI GetTickCount(void);
/* GetModuleFileNameW is already imported above (the production resident uses it);
   the trace reuses it and narrows the base name to ASCII itself, because the
   project's kernel32 import library intentionally omits the ...A variant. */

#define EXC_FILE_APPEND_DATA   0x0004
#define EXC_FILE_SHARE_RW      0x0003
#define EXC_OPEN_ALWAYS        4
#define EXC_FILE_WRITE_THROUGH 0x80000000  /* each line hits the disk at once, so the
                                              trace survives a hung VM being killed */
#define EXC_INVALID_HANDLE     ((HANDLE)(LONG_PTR)-1)

/* A tiny bounded ASCII line builder (ExCompat links no C runtime). */
typedef struct _EXC_TRACEBUF { char text[256]; ULONG len; } EXC_TRACEBUF;
static void ExcTbStr(EXC_TRACEBUF *t, const char *s)
{ while (*s && t->len < sizeof(t->text) - 2) t->text[t->len++] = *s++; }
static void ExcTbWide(EXC_TRACEBUF *t, const WCHAR *s)
{ while (*s && t->len < sizeof(t->text) - 2) { WCHAR c = *s++; t->text[t->len++] = (char)(c < 128 ? c : '?'); } }
static void ExcTbHex(EXC_TRACEBUF *t, ULONG v)
{ static const char h[] = "0123456789abcdef"; int i; ExcTbStr(t, "0x");
  for (i = 28; i >= 0; i -= 4) if (t->len < sizeof(t->text) - 2) t->text[t->len++] = h[(v >> i) & 0xF]; }
static void ExcTbDec(EXC_TRACEBUF *t, ULONG v)
{ char d[12]; int i = (int)sizeof(d); d[--i] = 0; do { d[--i] = (char)('0' + v % 10); v /= 10; } while (v); ExcTbStr(t, &d[i]); }

/* Base name (after the last path separator) of this process's own image, ASCII. */
static const char *ExcTraceImageName(char *buf, DWORD size)
{
    WCHAR wpath[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, wpath, MAX_PATH), i, base = 0, out = 0;
    if (n == 0 || n >= MAX_PATH) { buf[0] = '?'; buf[1] = 0; return buf; }
    for (i = 0; wpath[i] != 0; i++) if (wpath[i] == '\\' || wpath[i] == '/') base = i + 1;
    for (i = base; wpath[i] != 0 && out < size - 1; i++)
        buf[out++] = (char)(wpath[i] < 128 ? wpath[i] : '?');
    buf[out] = 0;
    return buf;
}

/* Append one diagnostic line. `w` and the number are optional (NULL / hasNum==0). */
static void ExcTrace(const char *message, const WCHAR *w, ULONG num, int hasNum)
{
    static const char com1[] = "\\\\.\\COM1";
    EXC_TRACEBUF t;
    char   imgPath[MAX_PATH];
    HANDLE h;
    DWORD  written = 0;

    t.len = 0;
    ExcTbDec(&t, GetTickCount());        ExcTbStr(&t, " ");
    ExcTbDec(&t, GetCurrentProcessId()); ExcTbStr(&t, " ");
    ExcTbStr(&t, ExcTraceImageName(imgPath, sizeof(imgPath))); ExcTbStr(&t, ": ");
    ExcTbStr(&t, message);
    if (w)      { ExcTbStr(&t, " "); ExcTbWide(&t, w); }
    if (hasNum) { ExcTbStr(&t, " "); ExcTbHex(&t, num); }
    ExcTbStr(&t, "\r\n");

    /* Sink: serial port COM1. qemu mirrors it to the host serial log in real time
       with no guest disk cache or flush in the path, so the trace survives even a
       hung VM and can be read while the VM still runs -- unlike a file on the
       install volume, whose directory update may never reach the image when the VM
       is killed mid-hang. The chain's processes trace at different moments (setup at
       load, then it blocks waiting on ose; ose at its own load), so a per-line
       open/write/close rarely contends; a dropped line under contention is
       acceptable for a diagnostic. */
    h = CreateFileA(com1, 0x40000000 /* GENERIC_WRITE */, 0, NULL,
                    3 /* OPEN_EXISTING */, 0, NULL);
    if (h == EXC_INVALID_HANDLE || h == NULL) return;
    WriteFile(h, t.text, t.len, &written, NULL);
    CloseHandle(h);
}
#define EXC_TRACE(msg, w, num, hasNum) ExcTrace((msg), (w), (num), (hasNum))
#else
#define EXC_TRACE(msg, w, num, hasNum) ((void)0)
#endif

/*---------------------------------------------------------------------------
  DLL reason codes (winnt.h).
---------------------------------------------------------------------------*/
#define DLL_PROCESS_ATTACH   1
#define DLL_THREAD_ATTACH    2
#define DLL_THREAD_DETACH    3
#define DLL_PROCESS_DETACH   0

/*---------------------------------------------------------------------------
  PEB OS-version field offsets on Windows 2000 (x86). Verified by disassembling
  kernel32!GetVersion and kernel32!GetVersionExW on this image; fixed across all
  Windows 2000 service packs (the PEB layout did not change within the 5.0
  line). See exspoof.c for the full disassembly note.
---------------------------------------------------------------------------*/
#define PEB_OFF_OSMAJORVERSION   0x0A4   /* ULONG                              */
#define PEB_OFF_OSMINORVERSION   0x0A8   /* ULONG                              */
#define PEB_OFF_OSBUILDNUMBER    0x0AC   /* USHORT                             */
#define PEB_OFF_OSCSDVERSION     0x0AE   /* USHORT: (ServicePackMajor<<8)|Minor */
#define PEB_OFF_OSPLATFORMID     0x0B0   /* ULONG                              */
#define PEB_OFF_CSDVERSION_PTR   0x1E0   /* PVOID -> wide "Service Pack N"      */

/*---------------------------------------------------------------------------
  Native (Nt*) registry interface. These three routines live in ntdll, which is
  always loaded, so ExCompat resolves them at run time and needs no import from
  advapi32 -- keeping its dependency set to kernel32 alone.
---------------------------------------------------------------------------*/
typedef struct _EXC_UNICODE_STRING {
    USHORT Length;          /* length of Buffer in bytes, excluding any NUL    */
    USHORT MaximumLength;   /* capacity of Buffer in bytes                     */
    PWSTR  Buffer;
} EXC_UNICODE_STRING;

typedef struct _EXC_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    EXC_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} EXC_OBJECT_ATTRIBUTES;

#define EXC_OBJ_CASE_INSENSITIVE        0x00000040
#define EXC_KEY_READ                    0x00020019  /* enough to query a value */
#define EXC_KeyValuePartialInformation  2

/* The fixed-header form NtQueryValueKey returns for KeyValuePartialInformation;
   Data holds the value's raw bytes (for a REG_SZ, the wide characters). */
typedef struct _EXC_KEY_VALUE_PARTIAL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} EXC_KEY_VALUE_PARTIAL_INFORMATION;

#define EXC_REG_SZ        1
#define EXC_REG_EXPAND_SZ 2

typedef NTSTATUS (WINAPI *PFN_NtOpenKey)(HANDLE *keyHandle, ULONG desiredAccess,
                                         EXC_OBJECT_ATTRIBUTES *objectAttributes);
typedef NTSTATUS (WINAPI *PFN_NtQueryValueKey)(HANDLE keyHandle, EXC_UNICODE_STRING *valueName,
                                         ULONG keyValueInformationClass, PVOID keyValueInformation,
                                         ULONG length, ULONG *resultLength);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);

/* The version to impersonate, once decided, is an EXC_VERSION
   (exc_imageversion.h, shared with ExVersion.dll). */

/*===========================================================================
  Small, CRT-free string helpers (ExCompat links no C runtime).
===========================================================================*/

/* Wide string length in characters. */
static ULONG ExcWideLen(const WCHAR *s)
{
    ULONG n = 0;
    while (s[n] != 0) n++;
    return n;
}

/* Lowercase a single ASCII wide character; non-ASCII is left untouched. */
static WCHAR ExcLowerW(WCHAR c)
{
    return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c;
}

/*===========================================================================
  Current process PEB and its OS-version fields.
===========================================================================*/

/* The PEB base of the current process. On x86 Windows the thread's TEB is at
   segment fs, and the PEB pointer sits at TEB+0x30 (fs:[0x30]). */
static BYTE *ExcCurrentPeb(void)
{
    BYTE *peb;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}

/*
 * Overwrite the current process's PEB OS-version fields with ver. The service-
 * pack string is pointed at a static, language-neutral "Service Pack N" buffer
 * that lives for the life of the (never-unloaded) DLL, so GetVersionEx copies a
 * valid string into the caller's szCSDVersion. The platform id is left genuine
 * (Windows 2000 and Windows XP are both VER_PLATFORM_WIN32_NT == 2).
 */
static void ExcApplyVersionToPeb(const EXC_VERSION *ver)
{
    /* Static so its address stays valid after DllEntry returns. "Service Pack"
       is the untranslated form Windows stores on every localized build. */
    static WCHAR csdText[24];
    static const WCHAR kPrefix[] = { 'S','e','r','v','i','c','e',' ',
                                     'P','a','c','k',' ', 0 };
    BYTE  *peb = ExcCurrentPeb();
    ULONG  i = 0;

    if (peb == NULL) return;

    if (ver->servicePack != 0) {
        while (kPrefix[i] != 0) { csdText[i] = kPrefix[i]; i++; }
        csdText[i++] = (WCHAR)('0' + (ver->servicePack % 10));
    }
    csdText[i] = 0;    /* empty string when there is no service pack            */

    *(ULONG  *)(peb + PEB_OFF_OSMAJORVERSION) = ver->major;
    *(ULONG  *)(peb + PEB_OFF_OSMINORVERSION) = ver->minor;
    *(USHORT *)(peb + PEB_OFF_OSBUILDNUMBER)  = ver->build;
    *(USHORT *)(peb + PEB_OFF_OSCSDVERSION)   = (USHORT)((ver->servicePack & 0xFF) << 8);
    *(void  **)(peb + PEB_OFF_CSDVERSION_PTR) = (void *)csdText;
}

/*===========================================================================
  Reading the saved compatibility entry from the registry (native API).
===========================================================================*/

/* Resolve the three ntdll routines once. Returns FALSE if ntdll somehow lacks
   them (it never does on Windows 2000), in which case ExCompat does nothing. */
static BOOL ExcResolveNt(PFN_NtOpenKey *open, PFN_NtQueryValueKey *query, PFN_NtClose *close)
{
    static const WCHAR kNtdll[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE ntdll = GetModuleHandleW(kNtdll);
    if (ntdll == NULL) return FALSE;
    *open  = (PFN_NtOpenKey)      GetProcAddress(ntdll, "NtOpenKey");
    *query = (PFN_NtQueryValueKey)GetProcAddress(ntdll, "NtQueryValueKey");
    *close = (PFN_NtClose)        GetProcAddress(ntdll, "NtClose");
    return (*open != NULL && *query != NULL && *close != NULL);
}

/* Fill a UNICODE_STRING describing a NUL-terminated wide literal. */
static void ExcInitUnicodeString(EXC_UNICODE_STRING *us, const WCHAR *s)
{
    ULONG chars = ExcWideLen(s);
    us->Length        = (USHORT)(chars * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));
    us->Buffer        = (PWSTR)s;
}

/*
 * Open keyPath (a native "\Registry\Machine\..." path) and read the REG_SZ
 * value named valueName into outValue (a wide buffer of outChars characters).
 * Returns TRUE and NUL-terminates outValue on success; FALSE on any failure.
 */
static BOOL ExcReadStringValue(PFN_NtOpenKey ntOpenKey, PFN_NtQueryValueKey ntQueryValueKey,
                               PFN_NtClose ntClose, const WCHAR *keyPath,
                               const WCHAR *valueName, WCHAR *outValue, ULONG outChars)
{
    EXC_UNICODE_STRING    keyName, valName;
    EXC_OBJECT_ATTRIBUTES oa;
    HANDLE                key = NULL;
    NTSTATUS              status;
    /* One fixed buffer holds the partial-information header plus the string. */
    BYTE                  info[sizeof(EXC_KEY_VALUE_PARTIAL_INFORMATION) + 512];
    EXC_KEY_VALUE_PARTIAL_INFORMATION *pi = (EXC_KEY_VALUE_PARTIAL_INFORMATION *)info;
    ULONG                 resultLength = 0, dataChars, i;
    const WCHAR          *data;

    ExcInitUnicodeString(&keyName, keyPath);
    ExcInitUnicodeString(&valName, valueName);

    oa.Length                   = sizeof(oa);
    oa.RootDirectory            = NULL;
    oa.ObjectName               = &keyName;
    oa.Attributes               = EXC_OBJ_CASE_INSENSITIVE;
    oa.SecurityDescriptor       = NULL;
    oa.SecurityQualityOfService = NULL;

    status = ntOpenKey(&key, EXC_KEY_READ, &oa);
    if (status < 0 || key == NULL) return FALSE;

    status = ntQueryValueKey(key, &valName, EXC_KeyValuePartialInformation,
                             info, sizeof(info), &resultLength);
    ntClose(key);
    if (status < 0) return FALSE;
    if (pi->Type != EXC_REG_SZ && pi->Type != EXC_REG_EXPAND_SZ) return FALSE;

    /* Copy the wide string out, bounded by both the stored length and the
       caller's buffer, and guarantee termination. */
    data      = (const WCHAR *)pi->Data;
    dataChars = pi->DataLength / sizeof(WCHAR);
    if (dataChars >= outChars) dataChars = outChars - 1;
    for (i = 0; i < dataChars && data[i] != 0; i++) outValue[i] = data[i];
    outValue[i] = 0;
    return (i > 0);
}

/* An explicit "major.minor.build.servicepack" string (ExWrapper's own store)
   is decoded by ExcEntryVersion (exc_imageversion.c), which ExVersion.dll
   shares, so both read an entry identically. */

/*
 * The version a Windows XP version layer presents, as ExCompat writes it
 * (the layers and Windows XP's reading of a layer string: include/exlayers.h).
 */
static void ExcLayerToVersion(const EX_VERSION_LAYER *layer, EXC_VERSION *ver)
{
    ver->major       = layer->major;
    ver->minor       = layer->minor;
    ver->build       = (USHORT)layer->build;
    ver->servicePack = (USHORT)layer->servicePack;
}

/*===========================================================================
  Per-process decisions, taken from one gathering of this process's identity.

  ExCompat loads into every process, so the NT-registry resolution and the
  image-name work are done once, into EXC_IMAGE_CONTEXT, and both the version
  decision and the loader-gate decision draw on it.
===========================================================================*/
typedef struct _EXC_IMAGE_CONTEXT {
    BOOL                valid;
    PFN_NtOpenKey       ntOpenKey;
    PFN_NtQueryValueKey ntQueryValueKey;
    PFN_NtClose         ntClose;
    WCHAR               imagePath[MAX_PATH];  /* full path of this process's image */
    const WCHAR        *baseName;             /* the file name within imagePath    */
} EXC_IMAGE_CONTEXT;

/* Native registry key paths this module reads (all under HKLM). */
static const WCHAR kExcAppCompatKey[] =
    { '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\',
      'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\',
      'A','p','p','C','o','m','p','a','t', 0 };
static const WCHAR kExcLoaderRelaxKey[] =
    { '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\',
      'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\',
      'L','o','a','d','e','r','R','e','l','a','x', 0 };
static const WCHAR kExcLayersKey[] =
    { '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\',
      'S','O','F','T','W','A','R','E','\\','M','i','c','r','o','s','o','f','t','\\',
      'W','i','n','d','o','w','s',' ','N','T','\\','C','u','r','r','e','n','t',
      'V','e','r','s','i','o','n','\\','A','p','p','C','o','m','p','a','t',
      'F','l','a','g','s','\\','L','a','y','e','r','s', 0 };

/* Resolve the NT registry routines and capture this process's image path and
   base name. On any failure ctx->valid stays FALSE and every later lookup is a
   safe no-op. */
static void ExcGatherImageContext(EXC_IMAGE_CONTEXT *ctx)
{
    DWORD pathLen;
    ULONG i, baseStart = 0;

    ctx->valid = FALSE;
    if (!ExcResolveNt(&ctx->ntOpenKey, &ctx->ntQueryValueKey, &ctx->ntClose))
        return;
    pathLen = GetModuleFileNameW(NULL, ctx->imagePath, MAX_PATH);
    if (pathLen == 0 || pathLen >= MAX_PATH) return;
    for (i = 0; ctx->imagePath[i] != 0; i++)
        if (ctx->imagePath[i] == '\\' || ctx->imagePath[i] == '/') baseStart = i + 1;
    ctx->baseName = &ctx->imagePath[baseStart];
    if (ctx->baseName[0] == 0) return;
    ctx->valid = TRUE;
}

/* TRUE when this process runs the program of that file name (lower case). */
static BOOL ExcImageIsNamed(const EXC_IMAGE_CONTEXT *ctx, const char *name)
{
    const WCHAR *base = ctx->baseName;
    if (!ctx->valid) return FALSE;
    while (*name != 0 && ExcLowerW(*base) == (WCHAR)(unsigned char)*name) { name++; base++; }
    return *name == 0 && *base == 0;
}

/*
 * For an image base name of the form "<stem><digits>.exe", produce "<stem>.exe"
 * in stemOut and return TRUE; otherwise return FALSE. This recognises the
 * numbered self-copies a program launches of itself -- notably the Office Source
 * Engine, which copies ose.exe to ose00000.exe, ose00001.exe, ... and runs those
 * worker copies. Such a worker must receive the SAME compatibility as the program
 * it is a copy of (the XP version spoof and loader-gate relaxation), but the
 * copies cannot each be named in the registry (the suffix increments per run). By
 * mapping "oseNNNNN.exe" back to its stem "ose.exe", a single saved entry for the
 * stem covers every numbered copy. Case-insensitive on the ".exe" suffix; the
 * stem must be non-empty (a name that is all digits has no stem). The registry
 * lookups that consume the result are themselves case-insensitive.
 */
static BOOL ExcDeriveStemName(const WCHAR *name, WCHAR *stemOut, ULONG stemChars)
{
    ULONG len = 0, extPos, digitsStart, i;
    const WCHAR *e;

    while (name[len] != 0) len++;
    if (len < 5) return FALSE;                     /* shortest stem is "X.exe"     */

    e = &name[len - 4];                            /* require a ".exe" suffix      */
    if (!(e[0] == '.' &&
          (e[1] == 'e' || e[1] == 'E') &&
          (e[2] == 'x' || e[2] == 'X') &&
          (e[3] == 'e' || e[3] == 'E')))
        return FALSE;

    extPos      = len - 4;                          /* index of the '.' of ".exe"   */
    digitsStart = extPos;
    while (digitsStart > 0 &&
           name[digitsStart - 1] >= '0' && name[digitsStart - 1] <= '9')
        digitsStart--;

    if (digitsStart == extPos) return FALSE;        /* no trailing digits: no stem */
    if (digitsStart == 0)      return FALSE;        /* all digits: no real stem    */
    if (digitsStart + 4 >= stemChars) return FALSE; /* stem + ".exe" would overflow */

    for (i = 0; i < digitsStart; i++) stemOut[i] = name[i];
    stemOut[i++] = '.'; stemOut[i++] = 'e'; stemOut[i++] = 'x'; stemOut[i++] = 'e';
    stemOut[i] = 0;
    return TRUE;
}

/* Whether an entry is a choice of the user's for a program -- "remember this
   program", in ExSpoofGui -- and not one of ExWrapper's own for a product:
   those name the product, or the files it comes with (ExCompatCfg's presets). */
static BOOL ExcEntryIsUsersChoice(const WCHAR *entry)
{
    EXC_PRODUCT_LIST products;
    WCHAR            companion[MAX_PATH];

    ExcEntryProducts(entry, &products);
    return products.count == 0 && !ExcEntryCompanion(entry, 0, companion, MAX_PATH);
}

/*===========================================================================
  The qualifiers of an AppCompat entry.

  An entry may name, after its version, the product -- or the products -- it
  is meant for ("5.1.2600.3 product=14", "5.1.2600.3 product=14,49,6.0.5824");
  it then applies only to an image whose version resource carries one of
  those product versions (a product names the leading numbers of a product
  version: 14 is every 14.x, 6.0.5824 only 6.0.5824.x). It may also name files
  that come with the program it means ("5.1.2600.3 with=..\wudfcustom.dll"),
  and then applies only when one of them lies there, seen from the image's own
  folder. The parsers live in exc_imageversion.c (pure computation,
  host-tested); this module asks them about its own process image here, and
  about the product of a freshly created child's image in the CreateProcessW
  hook below (ExcChildImageIsProduct).
===========================================================================*/

/* Whether one of the files an entry names lies with this process's image (always,
   for an entry that names none). */
static BOOL ExcCompanionLiesWithThisImage(const EXC_IMAGE_CONTEXT *ctx, const WCHAR *entry)
{
    WCHAR companion[MAX_PATH], path[2 * MAX_PATH];
    ULONG folderLength = (ULONG)(ctx->baseName - ctx->imagePath), index, i;

    for (index = 0; ExcEntryCompanion(entry, index, companion, MAX_PATH); index++) {
        for (i = 0; i < folderLength; i++) path[i] = ctx->imagePath[i];      /* with its backslash */
        for (i = 0; companion[i] != 0; i++) path[folderLength + i] = companion[i];
        path[folderLength + i] = 0;
        if (GetFileAttributesW(path) != 0xFFFFFFFFUL /* INVALID_FILE_ATTRIBUTES */) return TRUE;
    }
    return index == 0;
}

/*
 * Whether this process's own image satisfies an entry's qualifiers (always, for
 * an entry without one). The image's product version is read once.
 */
static BOOL ExcEntryAppliesToThisImage(const EXC_IMAGE_CONTEXT *ctx, const WCHAR *entry)
{
    static BOOL              productKnown = FALSE, productReadable = FALSE;
    static EXC_FIXED_VERSION imageVersion;
    EXC_PRODUCT_LIST         required;

    if (!ExcCompanionLiesWithThisImage(ctx, entry)) return FALSE;
    ExcEntryProducts(entry, &required);
    if (required.count == 0) return TRUE;
    if (!productKnown) {
        /* GetModuleHandleW(NULL) is the process's own image. DllEntry runs under
           the loader lock, so this one-time initialisation is not raced. */
        productReadable = ExcImageFixedVersion(ExcReadMappedImage, NULL,
                                               (const BYTE *)GetModuleHandleW(NULL), &imageVersion);
        productKnown = TRUE;
    }
    return productReadable &&
           ExcProductListAdmits(&required, imageVersion.productVersionMS, imageVersion.productVersionLS);
}

/*
 * Windows' service host is the same program for every group of services; the store
 * can name one group, "svchost.exe -k WudfServiceGroup", so that the services of
 * that group see another Windows and all others the running one. Builds that name
 * for this process; FALSE when it is no service host.
 */
#define EXC_SERVICE_HOST_IMAGE  "svchost.exe"
static BOOL ExcServiceHostEntryName(const EXC_IMAGE_CONTEXT *ctx, WCHAR *name, ULONG capacity)
{
    static const char kNameStart[] = EXC_SERVICE_HOST_IMAGE " -k ";
    ULONG length;

    if (!ExcImageIsNamed(ctx, EXC_SERVICE_HOST_IMAGE) || capacity <= sizeof(kNameStart)) return FALSE;
    for (length = 0; kNameStart[length] != 0; length++) name[length] = (WCHAR)(unsigned char)kNameStart[length];
    return ExcServiceHostGroup(GetCommandLineW(), name + length, capacity - length);
}

/*
 * Decide the version ExWrapper's explicit per-program store names for the
 * current process, if any: the store keyed by image base name (or by the
 * stem of a numbered self-copy). Returns TRUE when an entry that applies to
 * this image was found and decoded into *ver; *isUsersChoice then says
 * whether the programs this one starts get the version, too (ExcDecideLayers).
 * The layers -- the Layers store keyed by full image path, and the inherited
 * __COMPAT_LAYER -- are decided separately, by Windows XP's rules; this
 * store's version, the more specific choice, is the one presented when both
 * name one.
 */
static BOOL ExcDecideVersion(const EXC_IMAGE_CONTEXT *ctx, EXC_VERSION *ver, BOOL *isUsersChoice)
{
    WCHAR value[128];
    WCHAR stem[MAX_PATH];
    *isUsersChoice = FALSE;
    if (!ctx->valid) return FALSE;

    /* (0) The service host for one group of services. */
    if (ExcServiceHostEntryName(ctx, stem, MAX_PATH) &&
        ExcReadStringValue(ctx->ntOpenKey, ctx->ntQueryValueKey, ctx->ntClose,
                           kExcAppCompatKey, stem, value, 128) &&
        ExcEntryVersion(value, ver) && ExcEntryAppliesToThisImage(ctx, value)) {
        *isUsersChoice = ExcEntryIsUsersChoice(value);
        return TRUE;
    }

    /* (1) ExWrapper's explicit store, keyed by base name (e.g. "setup.exe").
       An entry restricted to a product or to what comes with certain files (see
       "The qualifiers") applies only when this image is that; otherwise the
       search goes on. */
    if (ExcReadStringValue(ctx->ntOpenKey, ctx->ntQueryValueKey, ctx->ntClose,
                           kExcAppCompatKey, ctx->baseName, value, 128) &&
        ExcEntryVersion(value, ver) && ExcEntryAppliesToThisImage(ctx, value)) {
        *isUsersChoice = ExcEntryIsUsersChoice(value);
        return TRUE;
    }

    /* (1b) The same store keyed by the stem of a numbered self-copy, so an
       Office Source Engine worker "oseNNNNN.exe" inherits "ose.exe"'s saved
       version without each copy needing its own entry. */
    if (ExcDeriveStemName(ctx->baseName, stem, MAX_PATH) &&
        ExcReadStringValue(ctx->ntOpenKey, ctx->ntQueryValueKey, ctx->ntClose,
                           kExcAppCompatKey, stem, value, 128) &&
        ExcEntryVersion(value, ver) && ExcEntryAppliesToThisImage(ctx, value)) {
        *isUsersChoice = ExcEntryIsUsersChoice(value);
        return TRUE;
    }

    return FALSE;
}

/*
 * Whether this process is explicitly listed for loader-gate relaxation under
 * HKLM\SOFTWARE\ExWrapper\LoaderRelax (keyed by image base name). Such an image
 * is one that must LAUNCH an XP-era child -- e.g. the cmd.exe that runs the
 * Office install batch and starts setup.exe -- without itself being version
 * spoofed. The value's data is irrelevant; its presence is the opt-in.
 */
static BOOL ExcHasLoaderRelax(const EXC_IMAGE_CONTEXT *ctx)
{
    WCHAR value[16];
    WCHAR stem[MAX_PATH];
    if (!ctx->valid) return FALSE;
    if (ExcReadStringValue(ctx->ntOpenKey, ctx->ntQueryValueKey, ctx->ntClose,
                           kExcLoaderRelaxKey, ctx->baseName, value, 16))
        return TRUE;
    /* A numbered self-copy inherits its stem's loader-relax opt-in (see
       ExcDeriveStemName): ose.exe's worker copies must relax the gate too. */
    if (ExcDeriveStemName(ctx->baseName, stem, MAX_PATH) &&
        ExcReadStringValue(ctx->ntOpenKey, ctx->ntQueryValueKey, ctx->ntClose,
                           kExcLoaderRelaxKey, stem, value, 16))
        return TRUE;
    return FALSE;
}

/*===========================================================================
  Windows XP's compatibility layers, and how they pass down a process tree.

  WHY THIS IS NEEDED
    A program started once with another Windows version -- ExSpoof's "Running
    it now" -- often starts a second program that checks the version again.
    Adobe Creative Suite 4's disc Setup.exe copies the installer into Common
    Files and starts the copy, which refuses anything older than Windows XP
    SP2 ("Unsupported Configuration"); only the first program had been given
    Windows XP. On Windows XP the same choice, made in a program's
    Compatibility tab, reaches such a copy through the environment variable
    __COMPAT_LAYER. ExSpoof names the layer of the version it gives a program
    there (modules/exspoof), and ExCompat follows Windows XP's rules in every
    process it loads into -- include/exlayers.h has the reverse engineering
    (Windows XP SP3's kernel32, apphelp and shimeng) and the measurements:
      * a process's layers are the ones saved for its full path in the
        Layers store and the ones its environment names;
      * a process that got a layer writes it into its own __COMPAT_LAYER,
        so every program it starts inherits it -- unless the inherited value
        starts with '!', which is passed on exactly as given;
      * a program in the system directory, or directly in the Windows
        directory, gets no layer when its environment holds the variable
        without the '#' flag, and removes the variable so its own children do
        not inherit it -- except the system directory's cmd.exe, which keeps
        it for the programs a batch file starts;
      * a program in the system directory never sees a layer's version (the
        shim engine hooks no module there), though it passes a layer it got
        on to its children.
    A program that imports no user32 receives no AppInit DLL: for such a child
    of a process that carries the CreateProcessW hook, the hook applies the
    same rules from the parent (ExcCreateProcessW).

  THE PROGRAMS THE USER REMEMBERED
    The explicit per-program store (HKLM\SOFTWARE\ExWrapper\AppCompat) holds
    two kinds of entries:
      * the user's choice for a program ("setup.exe", ExSpoofGui's "Remembering
        it for next time") -- what the Compatibility tab is on Windows XP. The
        programs it starts get the version as well, as a layer: a setup is
        seldom one program (the part it unpacks, msiexec.exe for its packages);
      * ExWrapper's own fixes for the programs of a product (they name it,
        "5.1.2600.3 product=14") -- its counterpart of Windows XP's database
        of fixes: not passed on, as on Windows XP.
    A program of Windows itself hands nothing on because of its entry: what
    somebody starts from Explorer is not part of Explorer. When a program has
    both an entry and a layer, the entry's version is the one it sees, and the
    layer the one it passes on.

  WHERE IT DIFFERS
    * "Run as newer NT" (ExSpoof /newer) hands the choice down, too: a program
      that inherits NEWERNT beside a layer and was made for a newer Windows
      sees that one (include/exlayers.h).
    * Only HKLM's Layers store is read (Windows XP reads HKCU's as well).
    * An inherited value longer than Windows XP's 260 characters is treated as
      no variable at all.
===========================================================================*/

/* The environment variable the layers travel in. */
static const WCHAR kExcLayerVariable[] = EX_LAYER_VARIABLE_INITIALIZER;

/* SharedUserData's NtSystemRoot -- the Windows directory as the kernel knows
   it ("C:\WINNT", "D:\WINDOWS", ...), from which Windows XP's shim engine
   derives the directories its rules name (shimeng!SeiInitGlobals). It sits at
   KUSER_SHARED_DATA + 0x30, WCHAR[260], at the same address in every process
   on Windows NT 4.0, 2000 and XP. */
#define EXC_SHARED_NT_SYSTEM_ROOT        ((const WCHAR *)0x7FFE0030u)
#define EXC_SHARED_NT_SYSTEM_ROOT_CHARS  260

/* And the running Windows' own version (NtMajorVersion, NtMinorVersion), which
   the kernel fills in and no process can change. */
#define EXC_SHARED_NT_MAJOR_VERSION      (*(const volatile ULONG *)0x7FFE026Cu)
#define EXC_SHARED_NT_MINOR_VERSION      (*(const volatile ULONG *)0x7FFE0270u)

/* The system and Windows directories, learned once from Windows. */
static WCHAR g_systemDirectory[MAX_PATH];
static WCHAR g_windowsDirectory[MAX_PATH];

/* This process's layers, decided at attach (Windows XP's rules). */
typedef struct _EXC_LAYER_DECISION {
    BOOL             inherited;                                /* the variable is in the environment */
    WCHAR            inheritedValue[EX_LAYER_STRING_CAPACITY]; /* its value                          */
    EX_LAYER_OUTCOME outcome;                                  /* what Windows XP does about them    */
} EXC_LAYER_DECISION;

static EXC_LAYER_DECISION g_layers;

/*
 * Learn the system directory (GetSystemDirectoryW) and the Windows directory
 * (SharedUserData's NtSystemRoot) -- whatever the drive and the folder's name
 * on this installation and language. Either stays empty if unknown; an empty
 * directory contains no program, so the rules that name it then never apply.
 */
static void ExcLearnSystemDirectories(void)
{
    UINT  length;
    ULONG i;

    if (g_systemDirectory[0] == 0) {
        length = GetSystemDirectoryW(g_systemDirectory, MAX_PATH);
        if (length == 0 || length >= MAX_PATH) g_systemDirectory[0] = 0;
    }
    if (g_windowsDirectory[0] == 0) {
        for (i = 0; i < EXC_SHARED_NT_SYSTEM_ROOT_CHARS && i + 1 < MAX_PATH &&
                    EXC_SHARED_NT_SYSTEM_ROOT[i] != 0; i++)
            g_windowsDirectory[i] = EXC_SHARED_NT_SYSTEM_ROOT[i];
        g_windowsDirectory[i] = 0;
    }
}

/*
 * Read the layer string the Layers store saves for a program's full path
 * into `value` (EX_LAYER_STRING_CAPACITY characters). FALSE when none.
 *
 * Windows XP looks the path up in its long form (apphelp!SdbGetPermLayerKeys
 * -> SdbpGetLongPathName): a program started by a short name such as
 * "C:\DOCUME~1\ADMINI~1\LOCALS~1\Temp\SETUP.EXE" finds the layer the
 * Compatibility tab saved under its long path. Only a path holding a '~' can
 * name a generated short component, so only such a path is converted -- the
 * long form costs a directory lookup per component, and this runs at the
 * start of every process. (Windows XP keys a program on a CD-ROM by a
 * signature of the medium instead; ExWrapper keys every program by path.)
 */
static BOOL ExcReadSavedLayer(const EXC_IMAGE_CONTEXT *ctx, const WCHAR *imagePath, WCHAR *value)
{
    WCHAR        longPath[MAX_PATH];
    const WCHAR *lookupPath = imagePath;
    ULONG        i;
    DWORD        length;

    if (!ctx->valid) return FALSE;
    for (i = 0; imagePath[i] != 0; i++) {
        if (imagePath[i] == '~') {
            length = GetLongPathNameW(imagePath, longPath, MAX_PATH);
            if (length != 0 && length < MAX_PATH) lookupPath = longPath;
            break;
        }
    }
    return ExcReadStringValue(ctx->ntOpenKey, ctx->ntQueryValueKey, ctx->ntClose,
                              kExcLayersKey, lookupPath, value, EX_LAYER_STRING_CAPACITY);
}

/* Whether a program's image is one of Windows' own: in the system directory,
   or directly in the Windows directory (Windows XP's shim engine asks the
   same). Windows Installer's is not counted: what it does is done for the
   program that started it. */
static BOOL ExcImageIsWindowsOwn(const WCHAR *imagePath)
{
    ExcLearnSystemDirectories();
    return !ExLayerPathIsWindowsInstaller(imagePath, g_systemDirectory) &&
           (ExLayerPathIsInDirectory(imagePath, g_systemDirectory, 0) ||
            ExLayerPathIsInDirectory(imagePath, g_windowsDirectory, 1));
}

/* Where the choice of a Windows is left to ExWrapper (NEWERNT), a program made
   for a newer Windows than the inherited layer's gets that one: its header, in
   the image mapped at `imageBase`, says for which it was made. */
static void ExcChooseNewerLayer(EX_LAYER_OUTCOME *outcome, EXC_IMAGE_READER read, void *readerContext,
                                const BYTE *imageBase)
{
    ULONG major, minor;
    if (outcome->mayBeNewer && ExcImageSubsystemVersion(read, readerContext, imageBase, &major, &minor))
        outcome->layer = ExLayerForProgram(outcome->layer, major, minor);
}

/*
 * Decide this process's layers by Windows XP's rules: the __COMPAT_LAYER it
 * inherited, the layer saved for its full path, and where its image lies.
 * `rememberedVersion` is the version the user remembered for this program, or
 * NULL: it counts as a saved layer when the Layers store has none. savedCounts:
 * whether that store is asked at all.
 */
static void ExcDecideLayers(const EXC_IMAGE_CONTEXT *ctx, const EXC_VERSION *rememberedVersion, BOOL savedCounts,
                            EXC_LAYER_DECISION *decision)
{
    const EX_VERSION_LAYER *rememberedLayer;
    WCHAR savedValue[EX_LAYER_STRING_CAPACITY];
    BOOL  saved;
    DWORD length;

    decision->inherited = FALSE;
    decision->inheritedValue[0] = 0;
    ExLayerDecide(NULL, NULL, NULL, NULL, NULL, &decision->outcome);    /* nothing applies */
    if (!ctx->valid) return;

    length = GetEnvironmentVariableW(kExcLayerVariable, decision->inheritedValue, EX_LAYER_STRING_CAPACITY);
    if (length != 0 && length < EX_LAYER_STRING_CAPACITY) decision->inherited = TRUE;
    else decision->inheritedValue[0] = 0;

    saved = savedCounts && ExcReadSavedLayer(ctx, ctx->imagePath, savedValue);
    if (!saved && rememberedVersion != NULL && !ExcImageIsWindowsOwn(ctx->imagePath)) {
        rememberedLayer = ExLayerForVersion(rememberedVersion->major, rememberedVersion->minor,
                                            rememberedVersion->build, rememberedVersion->servicePack);
        saved = rememberedLayer != NULL &&
                ExLayerBuildPropagatedValue(NULL, rememberedLayer, savedValue, EX_LAYER_STRING_CAPACITY) != 0;
    }
    if (!decision->inherited && !saved) return;          /* the common case: no layers */

    ExcLearnSystemDirectories();
    ExLayerDecide(ctx->imagePath, g_systemDirectory, g_windowsDirectory,
                  decision->inherited ? decision->inheritedValue : NULL,
                  saved ? savedValue : NULL, &decision->outcome);
    ExcChooseNewerLayer(&decision->outcome, ExcReadMappedImage, NULL, (const BYTE *)GetModuleHandleW(NULL));
}

/* Whether ExSpoof has given this process its version, for this run
   (include/exgiven.h). */
static BOOL ExcVersionWasGiven(void)
{
    WCHAR  name[EX_GIVEN_EVENT_NAME_CAPACITY];
    HANDLE event;

    ExGivenEventName(GetCurrentProcessId(), name);
    event = OpenEventW(0x00100000u /* SYNCHRONIZE */, FALSE, name);
    if (event == NULL) return FALSE;
    CloseHandle(event);
    return TRUE;
}

/* The version that is in this process's environment block already. FALSE when it
   is the running Windows' own: then there is nothing to present. */
static BOOL ExcReadGivenVersion(EXC_VERSION *version)
{
    const BYTE *peb = ExcCurrentPeb();

    if (peb == NULL) return FALSE;
    version->major       = *(const ULONG *)(peb + PEB_OFF_OSMAJORVERSION);
    version->minor       = *(const ULONG *)(peb + PEB_OFF_OSMINORVERSION);
    version->build       = *(const USHORT *)(peb + PEB_OFF_OSBUILDNUMBER);
    version->servicePack = (USHORT)(*(const USHORT *)(peb + PEB_OFF_OSCSDVERSION) >> 8);
    return version->major != EXC_SHARED_NT_MAJOR_VERSION || version->minor != EXC_SHARED_NT_MINOR_VERSION;
}

/* Whether this process belongs to a run "as newer NT" that was given a newer
   Windows than `version`. */
static BOOL ExcInheritsNewerVersion(const EXC_LAYER_DECISION *decision, const EXC_VERSION *version)
{
    const EX_VERSION_LAYER *layer = decision->outcome.inherited.versionLayer;

    if (!decision->inherited || !decision->outcome.inherited.newerNt || layer == NULL) return FALSE;
    if (layer->major != version->major) return layer->major > version->major;
    if (layer->minor != version->minor) return layer->minor > version->minor;
    return layer->servicePack > version->servicePack;
}

/*
 * Pass this process's layers on to the programs it will start, as Windows
 * XP's shim engine does at a process's start: write the applied layer into
 * this process's own __COMPAT_LAYER (shimeng!SeiSetLayerEnvVar), or remove
 * the variable from a system program (shimeng!SeiClearLayerEnvVar). Nothing
 * else in the environment changes. Called from DllEntry, before the program's
 * own code has run, so every program it starts sees the result.
 */
static void ExcPassLayersToChildren(const EXC_LAYER_DECISION *decision)
{
    WCHAR value[EX_LAYER_STRING_CAPACITY];

    if (decision->outcome.removeVariable) {
        SetEnvironmentVariableW(kExcLayerVariable, NULL);
        EXC_TRACE("layers: system program -> __COMPAT_LAYER removed", NULL, 0, 0);
    } else if (decision->outcome.writeVariable) {
        ExLayerBuildPropagatedValue(&decision->outcome.inherited, decision->outcome.layer,
                                    value, EX_LAYER_STRING_CAPACITY);
        SetEnvironmentVariableW(kExcLayerVariable, value);
        EXC_TRACE("layers: __COMPAT_LAYER passed on", value, 0, 0);
    }
}

/*===========================================================================
  VerifyVersionInfo support.

  Windows 2000's kernel32!VerifyVersionInfoW judges a request against
  ntdll!RtlGetVersion, which reads the version fields of this process's PEB --
  the fields ExCompat has just given the impersonated version -- but it judges
  with Windows 2000's rules, which answer some requests differently from
  Windows XP's (it compares an uninitialised suite mask the type mask does not
  ask about, and reads two conditions of an unmarked condition mask otherwise;
  ../exversion/exversion_verify.h has the details). A program given Windows
  XP's version was written against Windows XP's answers, so ExCompat points
  kernel32!VerifyVersionInfoW, in the compatible process only, at
  ExcVerifyVersionInfoW below: Windows XP's own rules
  (../exversion/exversion_verify.c, the code ExVersion.dll answers with)
  against the version GetVersionExW reports in this process. kernel32's
  VerifyVersionInfoA asks VerifyVersionInfoW, so it follows.

  An augmented kernel32 forwards VerifyVersionInfoW to ExVersion.dll, which
  answers every module of a program given another version with Windows XP's
  rules itself; GetProcAddress then returns ExVersion's routine rather than
  code inside kernel32, and ExCompat leaves it alone. Nothing on disk is
  changed and no other process is affected: writing kernel32's code page is
  copy-on-write, so the redirect is private to this process.
===========================================================================*/

/*
 * The redirect target for kernel32!VerifyVersionInfoW in a compatible process:
 * Windows XP's VerifyVersionInfoW against the version GetVersionExW reports
 * here (the impersonated numbers from the PEB, the machine's suite mask and
 * product type), with Windows XP's RtlGetVersion rule for the suite applied.
 */
BOOL WINAPI ExcVerifyVersionInfoW(void *requested, DWORD typeMask, ULONGLONG conditionMask)
{
    EXV_OSVERSIONINFOEXW current;
    NTSTATUS             status;
    DWORD                errorToSet;
    BOOL                 result;
    ULONG                i;

    /* RtlVerifyVersionInfo refuses an empty type mask before it reads the
       version. */
    if (typeMask == 0) {
        status = EXV_STATUS_INVALID_PARAMETER;
    } else {
        for (i = 0; i < sizeof(current); i++) ((BYTE *)&current)[i] = 0;
        current.dwOSVersionInfoSize = EXV_OSVERSIONINFOEXW_SIZE;
        if (!GetVersionExW(&current)) return FALSE;
        ExvHideTerminalSuiteOnWorkstation(&current);
        status = ExvVerifyVersionInfo((const EXV_OSVERSIONINFOEXW *)requested, typeMask,
                                      conditionMask, &current);
    }
    result = ExvVerifyResult(status, &errorToSet);
    if (errorToSet != 0) SetLastError(errorToSet);
    return result;
}

/* TRUE when address lies inside the image mapped at moduleBase (its
   SizeOfImage: base + e_lfanew -> PE header; the optional header at +0x18;
   SizeOfImage at its offset 0x38). */
static BOOL ExcAddressInsideImage(const void *address, const BYTE *moduleBase)
{
    DWORD sizeOfImage = *(const DWORD *)(moduleBase + *(const DWORD *)(moduleBase + 0x3C) + 0x18 + 0x38);
    return (const BYTE *)address >= moduleBase && (const BYTE *)address < moduleBase + sizeOfImage;
}

/*
 * Install the in-memory redirect: overwrite the first five bytes of the real
 * kernel32!VerifyVersionInfoW with a near jump to ExcVerifyVersionInfoW. Called
 * only in a compatible process and only after the PEB has been spoofed, so the
 * handler observes the impersonated version. The page's protection is restored
 * afterwards; the copy-on-write fault keeps the edit private to this process.
 * Nothing is written when kernel32 forwards the function (to ExVersion.dll).
 */
static void ExcInstallVerifyVersionInfoHook(void)
{
    static const WCHAR kKernel32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HMODULE k32 = GetModuleHandleW(kKernel32);
    BYTE   *target;
    DWORD   oldProtect = 0;
    LONG    rel;

    if (k32 == NULL) return;
    target = (BYTE *)GetProcAddress(k32, "VerifyVersionInfoW");
    if (target == NULL) return;
    if (!ExcAddressInsideImage(target, (const BYTE *)k32)) return;   /* served by ExVersion */
    if (target[0] == 0xE9) return;          /* already redirected                 */

    if (!VirtualProtect(target, 5, 0x40 /* PAGE_EXECUTE_READWRITE */, &oldProtect))
        return;
    rel = (LONG)((BYTE *)&ExcVerifyVersionInfoW - (target + 5));
    target[0] = 0xE9;                        /* jmp rel32                          */
    target[1] = (BYTE)(rel & 0xFF);
    target[2] = (BYTE)((rel >> 8) & 0xFF);
    target[3] = (BYTE)((rel >> 16) & 0xFF);
    target[4] = (BYTE)((rel >> 24) & 0xFF);
    VirtualProtect(target, 5, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), target, 5);
}

/*===========================================================================
  The subsystem-version launch gate (in memory, no file modified).

  Every Windows decides, in the LAUNCHING process, whether a new program's PE
  subsystem version is one it can run: kernel32's internal
  BasepIsImageVersionOk(MajorSubsystemVersion, MinorSubsystemVersion) accepts
  3.10 up to the running system's own version, read from KUSER_SHARED_DATA
  (NtMajorVersion / NtMinorVersion), and CreateProcess fails with
  ERROR_BAD_EXE_FORMAT (193, "is not a valid Win32 application") otherwise --
  ShellExecute, WinExec and the Service Control Manager all reach it through
  CreateProcess. On Windows XP the ceiling is 5.1, so every program built for
  XP starts; on Windows 2000 it is 5.0, so none of them does: WINWORD.EXE,
  POWERPNT.EXE, OUTLOOK.EXE, ONENOTE.EXE, Office's setup.exe and its helpers
  all declare 5.1, however completely the XP API surface beneath them is
  provided. (Loading a 5.1 DLL is not gated on Windows 2000.)

  ExCompat gives every process it is loaded into -- all but the session-critical
  ones, see ExcIsSessionCriticalProcess -- Windows XP's gate: the entry of
  BasepIsImageVersionOk is redirected to ExcIsImageVersionOk below, which applies
  XP's rule with XP's ceiling, 5.1. A process the administrator explicitly opted
  in (a spoofed program, or a launcher listed under LoaderRelax) accepts any
  subsystem version from 3.10 up, as ExSpoof does for the program it launches:
  that is a deliberate per-program choice, not the XP default.

  The redirection is a five-byte jump written over the function's entry in this
  process's copy-on-write view of kernel32: Windows hands the process a private
  copy of that page, so the on-disk kernel32.dll and every other process stay
  untouched. It is written while ExCompat's DllEntry runs, during the process's
  loader initialisation -- before the program's own code can call CreateProcess.

  Disassembly (confirmed with the ExWrapper RE tooling) gives the function's
  entry bytes, and the KUSER_SHARED_DATA read that uniquely identifies it, as
  the patterns below. Nothing is written unless both match, so a kernel32 whose
  layout we have not analysed keeps its own gate.
===========================================================================*/

/* BasepIsImageVersionOk's prologue on Windows 2000 SP4 kernel32:
     mov ecx,[esp+4] ; cmp ecx,3                  (8b 4c 24 04 83 f9 03)
   followed by a conditional jump whose encoding differs by service pack -- a
   near jump (0f 82) on Windows 2000 SP4, a short jump (72) on Update Rollup 1 --
   so we match only the version-independent prefix above and confirm with the
   NtMajorVersion read that follows shortly after:
     mov eax,ds:0x7ffe026c                         (a1 6c 02 fe 7f)
   The prologue is seven bytes long, so the five-byte jump replaces whole
   instructions only. */
static const BYTE kBivoSignature[] = { 0x8b,0x4c,0x24,0x04, 0x83,0xf9,0x03 };
static const BYTE kBivoAnchor[]    = { 0xa1,0x6c,0x02,0xfe,0x7f };
#define EXC_JMP_REL32_OPCODE  0xE9
#define EXC_JMP_REL32_LENGTH  5

/* The subsystem versions the gate weighs (IMAGE_OPTIONAL_HEADER
   Major/MinorSubsystemVersion): the oldest Win32 subsystem every NT accepts, and
   the newest Windows XP accepts -- its own. */
#define EXC_OLDEST_SUBSYSTEM_MAJOR  3
#define EXC_OLDEST_SUBSYSTEM_MINOR  10
#define EXC_XP_SUBSYSTEM_MAJOR      5
#define EXC_XP_SUBSYSTEM_MINOR      1

/* Set before the gate is redirected and never changed afterwards: an opted-in
   process accepts any subsystem version (see above). */
static BOOL g_acceptAnySubsystemVersion;

/*
 * The launch gate this process uses in place of kernel32's: TRUE when a program
 * whose PE declares subsystem version majorVersion.minorVersion may be started.
 * Same contract and calling convention as BasepIsImageVersionOk (stdcall, two
 * 32-bit arguments), so kernel32's CreateProcess calls it unchanged.
 */
static BOOL WINAPI ExcIsImageVersionOk(ULONG majorVersion, ULONG minorVersion)
{
    if (majorVersion < EXC_OLDEST_SUBSYSTEM_MAJOR ||
        (majorVersion == EXC_OLDEST_SUBSYSTEM_MAJOR && minorVersion < EXC_OLDEST_SUBSYSTEM_MINOR))
        return FALSE;                               /* older than any Win32 subsystem */
    if (g_acceptAnySubsystemVersion)
        return TRUE;
    return majorVersion < EXC_XP_SUBSYSTEM_MAJOR ||
           (majorVersion == EXC_XP_SUBSYSTEM_MAJOR && minorVersion <= EXC_XP_SUBSYSTEM_MINOR);
}

/* Does memory at `at` equal the `length`-byte `pattern`? */
static BOOL ExcBytesMatch(const BYTE *at, const BYTE *pattern, ULONG length)
{
    ULONG i;
    for (i = 0; i < length; i++)
        if (at[i] != pattern[i]) return FALSE;
    return TRUE;
}

/*
 * Locate BasepIsImageVersionOk in the loaded kernel32 by its prologue signature
 * (confirmed by the nearby NtMajorVersion read) and redirect its entry to
 * ExcIsImageVersionOk, in a private copy-on-write page. acceptAnyVersion selects
 * the opted-in rule. A no-op if the function cannot be positively identified, so
 * a layout we do not recognise is never blindly written; calling it again in the
 * same process changes nothing (the signature no longer matches).
 */
static void ExcInstallLaunchGate(BOOL acceptAnyVersion)
{
    static const WCHAR kKernel32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HMODULE k32 = GetModuleHandleW(kKernel32);
    BYTE   *base, *scan, *limit;
    DWORD   sizeOfImage, oldProtect;

    if (k32 == NULL) return;
    base = (BYTE *)k32;
    g_acceptAnySubsystemVersion = acceptAnyVersion;

    /* SizeOfImage from the in-memory PE optional header: base+e_lfanew -> PE
       header; optional header at PE+0x18; SizeOfImage at its offset 0x38. */
    sizeOfImage = *(DWORD *)(base + *(DWORD *)(base + 0x3C) + 0x18 + 0x38);
    if (sizeOfImage == 0 || sizeOfImage > 0x04000000) return;   /* sanity bound  */
    limit = base + sizeOfImage - sizeof(kBivoSignature);

    for (scan = base; scan < limit; scan++) {
        BYTE *a, *anchorLimit;
        BOOL  anchored = FALSE;
        LONG  displacement;
        if (!ExcBytesMatch(scan, kBivoSignature, sizeof(kBivoSignature)))
            continue;
        anchorLimit = scan + 0x30;
        if (anchorLimit > limit) anchorLimit = limit;
        for (a = scan; a + sizeof(kBivoAnchor) <= anchorLimit; a++)
            if (ExcBytesMatch(a, kBivoAnchor, sizeof(kBivoAnchor))) { anchored = TRUE; break; }
        if (!anchored) continue;

        /* Written during loader initialisation (ExCompat's DllEntry, loader lock
           held), before the program can run a CreateProcess of its own. */
        displacement = (LONG)((BYTE *)&ExcIsImageVersionOk - (scan + EXC_JMP_REL32_LENGTH));
        if (VirtualProtect(scan, EXC_JMP_REL32_LENGTH, 0x40 /* EXECUTE_READWRITE */, &oldProtect)) {
            scan[0] = EXC_JMP_REL32_OPCODE;
            scan[1] = (BYTE)(displacement & 0xFF);
            scan[2] = (BYTE)((displacement >> 8) & 0xFF);
            scan[3] = (BYTE)((displacement >> 16) & 0xFF);
            scan[4] = (BYTE)((displacement >> 24) & 0xFF);
            VirtualProtect(scan, EXC_JMP_REL32_LENGTH, oldProtect, &oldProtect);
            FlushInstructionCache(GetCurrentProcess(), scan, EXC_JMP_REL32_LENGTH);
            EXC_TRACE("gate: BasepIsImageVersionOk redirected at rva (bit0=any version)",
                      NULL, (ULONG)(scan - base) | (acceptAnyVersion ? 0x80000000u : 0u), 1);
        }
        return;
    }
    EXC_TRACE("gate: BasepIsImageVersionOk signature NOT found", NULL, sizeOfImage, 1);
}

/*===========================================================================
  Shim propagation into child processes (CreateProcessW hook).

  WHY THIS IS NEEDED
    ExCompat reaches a process only through AppInit_DLLs, which Windows honours
    exclusively for processes that load user32.dll. Most of the Office install
    chain does load it (cmd.exe, setup.exe), but a few key helpers do NOT --
    notably the Office Source Engine, ose.exe, which has no user32 import. Such a
    helper never receives ExCompat, so its own subsystem-version loader gate is
    never relaxed. That matters because ose.exe, run by setup to cache the
    installation source, copies itself to a temp file and launches that copy with
    CreateProcessW("<temp>" -standalone) -- and the copy is an XP-subsystem (5.1)
    image. With ose.exe's gate unrelaxed the launch fails with ERROR_BAD_EXE_
    FORMAT, ose.exe never signals the "Global\OfficeSourceEngineRunning" event
    setup waits on, and setup aborts the whole install (error 30088, "Unable to
    select Source Engine process to start"). The image-wide disk patch avoided
    this only because it relaxed every process; doing it without patching any file
    means ExCompat must get INTO ose.exe by another route.

  THE ROUTE
    The process that launches ose.exe (setup.exe, via OSETUP.DLL) does have
    ExCompat. So ExCompat, in each opted-in launcher, hooks kernel32!CreateProcessW
    and -- only for a child whose image is itself on the AppCompat or LoaderRelax
    list -- creates that child suspended, injects ExCompat into it, and resumes it.
    The injected ExCompat relaxes the child's gate (and, if the child is spoofed,
    its version) exactly as an AppInit load would, and because it too carries this
    hook the shim propagates down the whole launch tree. ose.exe is added to
    LoaderRelax, so setup's launch of it triggers the injection; ose.exe can then
    launch its own 5.1 worker copy, OSE starts, and caching proceeds.

  SAFETY / BLAST RADIUS
    - The hook is installed only in processes that are themselves opted in (a
      spoofed app or a LoaderRelax launcher) -- the same, small set that already
      has its loader gate relaxed. winlogon, explorer and the like never hook.
    - Within a hooked process, a child that is NOT on either list is launched by
      an EXACT pass-through to the real CreateProcessW: same arguments, no added
      CREATE_SUSPENDED, no injection. Ordinary process creation is byte-for-byte
      unchanged, so the hook cannot alter unrelated launches.
    - Injection is best-effort: if any step fails, the child is simply resumed and
      runs without ExCompat, i.e. exactly as it would today. A failed injection
      never fails the CreateProcess call.
    - The real CreateProcessW is reached through a trampoline built from its own
      verified prologue bytes; if the prologue is not the expected one the hook is
      not installed at all (the version spoof still works, only propagation is
      skipped).
    All writes are to copy-on-write kernel32 code and to ExCompat's own memory;
    no file is modified.

  The early-bird APC technique (QueueUserAPC(LoadLibraryW) on the suspended
  initial thread) runs the load during the child's loader initialisation, before
  its entry point, so the gate is relaxed well before the child reaches its own
  CreateProcessW. On Windows 2000 kernel32 is loaded at the same address in every
  process (no ASLR), so this process's LoadLibraryW address is valid in the child.
===========================================================================*/

/* Creation flags / memory constants (winbase.h, winnt.h). */
#define EXC_CREATE_SUSPENDED      0x00000004
#define EXC_CREATE_UNICODE_ENVIRONMENT 0x00000400
#define EXC_MEM_COMMIT            0x00001000
#define EXC_MEM_RESERVE           0x00002000
#define EXC_PAGE_READWRITE        0x00000004
#define EXC_PAGE_EXECUTE_READWRITE 0x00000040

/* PROCESS_INFORMATION, as much of it as the hook reads. */
typedef struct _EXC_PROCESS_INFORMATION {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD  dwProcessId;
    DWORD  dwThreadId;
} EXC_PROCESS_INFORMATION;

/* Signatures of CreateProcessW and the injection primitives. The opaque pointer
   arguments are typed void* because the hook neither reads nor forwards their
   contents -- it passes them straight through. */
typedef BOOL (WINAPI *PFN_CreateProcessW)(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL,
                                          DWORD, PVOID, LPCWSTR, PVOID,
                                          EXC_PROCESS_INFORMATION *);
typedef PVOID   (WINAPI *PFN_VirtualAllocEx)(HANDLE, PVOID, SIZE_T, DWORD, DWORD);
typedef BOOL    (WINAPI *PFN_WriteProcessMemory)(HANDLE, PVOID, LPCVOID, SIZE_T, SIZE_T *);
typedef BOOL    (WINAPI *PFN_ReadProcessMemory)(HANDLE, LPCVOID, PVOID, SIZE_T, SIZE_T *);
typedef BOOL    (WINAPI *PFN_VirtualProtectEx)(HANDLE, PVOID, SIZE_T, DWORD, DWORD *);
typedef DWORD   (WINAPI *PFN_QueueUserAPC)(PVOID apcRoutine, HANDLE thread, ULONG_PTR arg);
typedef DWORD   (WINAPI *PFN_ResumeThread)(HANDLE thread);
typedef HMODULE (WINAPI *PFN_LoadLibraryW)(LPCWSTR);
typedef SIZE_T  (WINAPI *PFN_VirtualQueryEx)(HANDLE, LPCVOID, PVOID, SIZE_T);
/* PFN_NtQueryInformationProcess comes from excore.h (one shared signature). It
   is used here to find a freshly created child's PEB so the spoofed version can
   be written in synchronously, before the child's first instruction runs. */

/* PROCESS_BASIC_INFORMATION (x86 layout). Only the second field, PebBaseAddress,
   is read; the remaining fields are present solely to place it at offset 4. */
typedef struct {
    LONG   ExitStatus;
    PVOID  PebBaseAddress;
    ULONG  AffinityMask;
    LONG   BasePriority;
    ULONG  UniqueProcessId;
    ULONG  InheritedFromUniqueProcessId;
} EXC_PROCESS_BASIC_INFORMATION;
#define EXC_ProcessBasicInformation 0

/* Process-wide state the hook needs, captured once at DLL load. */
static EXC_IMAGE_CONTEXT      g_ctx;                    /* this process's identity   */
static WCHAR                  g_excompatPath[MAX_PATH]; /* full path of this DLL     */
static BOOL                   g_canInject;              /* path + primitives ready   */
static PFN_CreateProcessW     g_realCreateProcessW;     /* -> trampoline             */
static PFN_VirtualAllocEx     g_pVirtualAllocEx;
static PFN_WriteProcessMemory g_pWriteProcessMemory;
static PFN_QueueUserAPC       g_pQueueUserAPC;
static PFN_ResumeThread       g_pResumeThread;
static PFN_LoadLibraryW       g_pLoadLibraryW;
static PFN_ReadProcessMemory  g_pReadProcessMemory;
static PFN_VirtualProtectEx   g_pVirtualProtectEx;
static PFN_VirtualQueryEx     g_pVirtualQueryEx;        /* a child's environment block */
static PFN_NtQueryInformationProcess g_pNtQueryInformationProcess;
/* Trampoline storage: the stolen prologue bytes plus a jump back. Executable
   because it is run as code; it lives for the life of the never-unloaded DLL. */
static BYTE                   g_createProcessTrampoline[16];

/*
 * Extract the child image's base file name from a CreateProcess call. The exe is
 * lpApplicationName when given, otherwise the first token of lpCommandLine (the
 * quoted span when it starts with a quote, else up to the first whitespace). The
 * result is the name after the last path separator -- e.g. "ose.exe". Returns
 * FALSE when no name can be determined.
 */
static BOOL ExcExtractChildBaseName(LPCWSTR appName, LPCWSTR cmdLine,
                                    WCHAR *out, ULONG outChars)
{
    WCHAR full[MAX_PATH];
    ULONG i = 0, baseStart = 0, j;

    if (appName != NULL && appName[0] != 0) {
        while (appName[i] != 0 && i < MAX_PATH - 1) { full[i] = appName[i]; i++; }
    } else if (cmdLine != NULL && cmdLine[0] != 0) {
        const WCHAR *p = cmdLine;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '"') {
            p++;
            while (*p != 0 && *p != '"' && i < MAX_PATH - 1) full[i++] = *p++;
        } else {
            while (*p != 0 && *p != ' ' && *p != '\t' && i < MAX_PATH - 1) full[i++] = *p++;
        }
    } else {
        return FALSE;
    }
    full[i] = 0;

    for (j = 0; full[j] != 0; j++)
        if (full[j] == '\\' || full[j] == '/') baseStart = j + 1;

    for (j = 0; full[baseStart + j] != 0 && j < outChars - 1; j++)
        out[j] = full[baseStart + j];
    out[j] = 0;
    return (j > 0);
}

/*
 * Whether a child about to be launched is one ExCompat should inject itself into:
 * its base name has a saved entry under either the explicit AppCompat store (it
 * is version-spoofed) or the LoaderRelax store (it must launch an XP-era child of
 * its own, as ose.exe does). Any uncertainty resolves to FALSE, leaving the
 * launch an untouched pass-through.
 */
static BOOL ExcChildNeedsShim(LPCWSTR appName, LPCWSTR cmdLine)
{
    WCHAR name[MAX_PATH];
    WCHAR stem[MAX_PATH];
    WCHAR scratch[128];

    if (!g_ctx.valid) return FALSE;
    if (!ExcExtractChildBaseName(appName, cmdLine, name, MAX_PATH)) return FALSE;

    if (ExcReadStringValue(g_ctx.ntOpenKey, g_ctx.ntQueryValueKey, g_ctx.ntClose,
                           kExcAppCompatKey, name, scratch, 128))
        return TRUE;
    if (ExcReadStringValue(g_ctx.ntOpenKey, g_ctx.ntQueryValueKey, g_ctx.ntClose,
                           kExcLoaderRelaxKey, name, scratch, 16))
        return TRUE;

    /* A numbered self-copy (e.g. the Office Source Engine's "oseNNNNN.exe") is
       injected on the strength of its stem's saved entry ("ose.exe"), so the
       worker copies ose.exe spawns of itself receive the shim without each
       incrementing name being registered. */
    if (ExcDeriveStemName(name, stem, MAX_PATH)) {
        if (ExcReadStringValue(g_ctx.ntOpenKey, g_ctx.ntQueryValueKey, g_ctx.ntClose,
                               kExcAppCompatKey, stem, scratch, 128))
            return TRUE;
        if (ExcReadStringValue(g_ctx.ntOpenKey, g_ctx.ntQueryValueKey, g_ctx.ntClose,
                               kExcLoaderRelaxKey, stem, scratch, 16))
            return TRUE;
    }
    return FALSE;
}

/*
 * Determine the Windows version a child about to be launched should impersonate,
 * if any -- the same AppCompat lookups ExcDecideVersion performs for the current
 * process (the child's base name, then its numbered-self-copy stem), but keyed
 * from a CreateProcess call. Returns TRUE and fills *ver when an explicit version
 * is saved for the child, and *requiredProducts with the products the entry is
 * restricted to (none when it names none): the child does not exist
 * yet, so that qualifier is checked against its image once it is created
 * (ExcChildImageIsProduct). Used to spoof the child's PEB synchronously, below.
 * An entry that names files is left to the child's own ExCompat: the programs it
 * is for have windows, and so get it.
 */
static BOOL ExcChildSpoofVersion(LPCWSTR appName, LPCWSTR cmdLine, EXC_VERSION *ver,
                                 EXC_PRODUCT_LIST *requiredProducts)
{
    WCHAR name[MAX_PATH];
    WCHAR stem[MAX_PATH];
    WCHAR value[128];
    WCHAR scratch[MAX_PATH];

    requiredProducts->count = 0;
    if (!g_ctx.valid) return FALSE;
    if (!ExcExtractChildBaseName(appName, cmdLine, name, MAX_PATH)) return FALSE;

    if (ExcReadStringValue(g_ctx.ntOpenKey, g_ctx.ntQueryValueKey, g_ctx.ntClose,
                           kExcAppCompatKey, name, value, 128) &&
        ExcEntryVersion(value, ver) && !ExcEntryCompanion(value, 0, scratch, MAX_PATH)) {
        ExcEntryProducts(value, requiredProducts);
        return TRUE;
    }

    if (ExcDeriveStemName(name, stem, MAX_PATH) &&
        ExcReadStringValue(g_ctx.ntOpenKey, g_ctx.ntQueryValueKey, g_ctx.ntClose,
                           kExcAppCompatKey, stem, value, 128) &&
        ExcEntryVersion(value, ver) && !ExcEntryCompanion(value, 0, scratch, MAX_PATH)) {
        ExcEntryProducts(value, requiredProducts);
        return TRUE;
    }

    return FALSE;
}

/*
 * Write the spoofed OS-version fields directly into a freshly created, still-
 * suspended child's PEB, so GetVersion / GetVersionEx in the child report the
 * impersonated version from its very first instruction -- independent of when,
 * or whether, the APC-delivered resident loads. This is what makes a numbered
 * Office Source Engine worker (which imports no user32 and so never receives the
 * AppInit resident) reliably see Windows XP: the APC-only path raced the worker's
 * own version check and lost on fast, non-instrumented builds, so standalone OSE
 * timed out (setup error 30088 / 0x80070102). The numeric fields are what version
 * gates test; the service-pack string is placed in a block allocated inside the
 * child so nothing adjacent is disturbed. Best-effort throughout: any failure
 * simply leaves the APC-injected resident as the fallback.
 */
static void ExcPatchRemoteChildPeb(HANDLE hProcess, const EXC_VERSION *ver)
{
    EXC_PROCESS_BASIC_INFORMATION pbi;
    ULONG  returnLen = 0;
    BYTE  *peb;
    ULONG  majorValue = ver->major;
    ULONG  minorValue = ver->minor;
    USHORT buildValue = ver->build;
    USHORT csdPacked  = (USHORT)((ver->servicePack & 0xFF) << 8);

    if (g_pNtQueryInformationProcess == NULL || g_pWriteProcessMemory == NULL) return;
    if (hProcess == NULL) return;

    if (g_pNtQueryInformationProcess(hProcess, EXC_ProcessBasicInformation,
                                     &pbi, sizeof(pbi), &returnLen) != 0)
        return;
    if (pbi.PebBaseAddress == NULL) return;
    peb = (BYTE *)pbi.PebBaseAddress;

    g_pWriteProcessMemory(hProcess, peb + PEB_OFF_OSMAJORVERSION, &majorValue, sizeof(majorValue), NULL);
    g_pWriteProcessMemory(hProcess, peb + PEB_OFF_OSMINORVERSION, &minorValue, sizeof(minorValue), NULL);
    g_pWriteProcessMemory(hProcess, peb + PEB_OFF_OSBUILDNUMBER,  &buildValue, sizeof(buildValue), NULL);
    g_pWriteProcessMemory(hProcess, peb + PEB_OFF_OSCSDVERSION,   &csdPacked,  sizeof(csdPacked),  NULL);

    /* Repoint the CSD-string pointer at a "Service Pack N" string allocated in the
       child, so GetVersionExW reports a matching szCSDVersion. Optional -- the
       numeric fields already satisfy a version gate on their own. */
    if (g_pVirtualAllocEx != NULL && ver->servicePack != 0) {
        static const WCHAR kPrefix[] = { 'S','e','r','v','i','c','e',' ',
                                         'P','a','c','k',' ', 0 };
        WCHAR  spText[16];
        ULONG  n = 0;
        PVOID  remote;
        while (kPrefix[n] != 0) { spText[n] = kPrefix[n]; n++; }
        spText[n++] = (WCHAR)('0' + (ver->servicePack % 10));
        spText[n]   = 0;
        remote = g_pVirtualAllocEx(hProcess, NULL, (n + 1) * sizeof(WCHAR),
                                   EXC_MEM_COMMIT | EXC_MEM_RESERVE, EXC_PAGE_READWRITE);
        if (remote != NULL) {
            g_pWriteProcessMemory(hProcess, remote, spText, (n + 1) * sizeof(WCHAR), NULL);
            g_pWriteProcessMemory(hProcess, peb + PEB_OFF_CSDVERSION_PTR,
                                  &remote, sizeof(remote), NULL);
        }
    }
    EXC_TRACE("cpw: child PEB spoofed synchronously, build", NULL, (ULONG)ver->build, 1);
}

/*
 * Reliably load ExCompat into a freshly created, still-suspended child BEFORE its
 * entry point runs, by hooking the entry point itself -- not by racing an APC.
 *
 * Why this exists: the Office Source Engine's ose.exe (and its numbered worker
 * copies) import no user32, so AppInit_DLLs never loads the resident into them;
 * the only way in is injection from the launching process. The APC path
 * (ExcInjectExCompat) delivers during the child's loader initialisation, but on
 * a fast build that can land AFTER ose.exe has already spawned its worker or run
 * its own version/gate checks -- so the shim arrives too late, the worker is
 * never spoofed, and standalone OSE times out (setup 30088 / 0x80070102). A debug
 * build only "worked" because its tracing slowed the child enough to lose the race.
 *
 * The fix writes a tiny position-independent stub into the child and redirects the
 * child's PE entry point to it. The stub runs as the child's very first user code
 * -- after the loader has mapped kernel32, so LoadLibraryW is callable, but before
 * any of the image's own code -- loads this DLL (whose DllMain then applies the
 * PEB spoof, the VerifyVersionInfo hook, the loader-gate relax and the
 * CreateProcessW hook), restores the five bytes it borrowed from the entry, and
 * jumps to the real entry. No timing assumption anywhere. Returns FALSE (so the
 * caller falls back to the APC path) if any primitive is missing or any step
 * fails; it never resumes or alters the child on failure.
 */
/*
 * Whether the child's PE import table names user32.dll. Such an image loads the
 * AppInit_DLLs resident (ExCompat) during its own loader initialisation, before
 * its entry point -- so it needs no entry-point hook, and must not get one: the
 * MSI custom-action host (MsiExec.exe -Embedding) is exactly such an image, and a
 * hook that delays the RPC endpoint it races to register makes the installer
 * report "the Windows Installer Service could not be accessed" (1719). Reads the
 * import directory from the child's mapped headers; any uncertainty answers FALSE
 * (treat as not-importing) so the reliable hook still protects a no-user32 image.
 */
static BOOL ExcImageImportsUser32(HANDLE hProcess, BYTE *imageBase)
{
    ULONG  e_lfanew = 0, importRva = 0, i, k;
    SIZE_T got = 0;
    BYTE   descriptor[20];
    ULONG  nameRva;
    char   name[20];

    if (!g_pReadProcessMemory(hProcess, imageBase + 0x3C, &e_lfanew, 4, &got) || got != 4)
        return FALSE;
    /* Data directory entry 1 (import) RVA: optional header (e_lfanew+24) + 104. */
    if (!g_pReadProcessMemory(hProcess, imageBase + e_lfanew + 128, &importRva, 4, &got) ||
        got != 4 || importRva == 0)
        return FALSE;

    for (i = 0; i < 96; i++) {                      /* bounded scan of descriptors */
        if (!g_pReadProcessMemory(hProcess, imageBase + importRva + i * 20,
                                  descriptor, 20, &got) || got != 20)
            break;
        nameRva = *(ULONG *)&descriptor[12];
        if (nameRva == 0 && *(ULONG *)&descriptor[0] == 0) break;  /* null terminator  */
        if (nameRva == 0) continue;
        if (!g_pReadProcessMemory(hProcess, imageBase + nameRva, name, sizeof(name) - 1, &got))
            continue;                               /* unreadable name: skip, not fatal */
        name[sizeof(name) - 1] = 0;
        for (k = 0; k + 6 <= sizeof(name) && name[k] != 0; k++) {
            if ((name[k]     | 0x20) == 'u' && (name[k + 1] | 0x20) == 's' &&
                (name[k + 2] | 0x20) == 'e' && (name[k + 3] | 0x20) == 'r' &&
                 name[k + 4]         == '3' &&  name[k + 5]         == '2')
                return TRUE;
        }
    }
    return FALSE;
}

/*
 * The load base of a freshly created (suspended) child's image: the
 * ImageBaseAddress field of its PEB (PEB + 8). NULL when it cannot be read.
 */
static BYTE *ExcChildImageBase(HANDLE hProcess)
{
    EXC_PROCESS_BASIC_INFORMATION pbi;
    ULONG  returnLen = 0;
    SIZE_T got = 0;
    BYTE  *imageBase = NULL;

    if (hProcess == NULL || g_pNtQueryInformationProcess == NULL || g_pReadProcessMemory == NULL)
        return NULL;
    if (g_pNtQueryInformationProcess(hProcess, EXC_ProcessBasicInformation,
                                     &pbi, sizeof(pbi), &returnLen) != 0 ||
        pbi.PebBaseAddress == NULL)
        return NULL;
    if (!g_pReadProcessMemory(hProcess, (BYTE *)pbi.PebBaseAddress + 8,
                              &imageBase, sizeof(imageBase), &got) || got != sizeof(imageBase))
        return NULL;
    return imageBase;
}

/*
 * Whether a freshly created (suspended) child imports user32 -- i.e. whether the
 * AppInit_DLLs resident will load into it before its entry. Resolves the child's
 * image base from its PEB, then inspects its import table. On any uncertainty it
 * answers FALSE, so an image that might need help still gets injected.
 */
static BOOL ExcProcessImportsUser32(HANDLE hProcess)
{
    BYTE *imageBase = ExcChildImageBase(hProcess);
    return imageBase != NULL && ExcImageImportsUser32(hProcess, imageBase);
}

/* Reader for an image mapped in a freshly created (suspended) child, for the
   version-resource parser (ExcImageFixedVersion). */
static BOOL ExcReadChildImage(void *readerContext, const BYTE *address, void *buffer, ULONG size)
{
    SIZE_T got = 0;
    return g_pReadProcessMemory != NULL &&
           g_pReadProcessMemory((HANDLE)readerContext, address, buffer, size, &got) && got == size;
}

/*
 * Whether a freshly created child's image is of a product an AppCompat entry
 * is restricted to (always, when the entry names no product). This is the
 * child-side counterpart of ExcEntryAppliesToThisImage, used before the
 * child's PEB is spoofed synchronously.
 */
static BOOL ExcChildImageIsProduct(HANDLE hProcess, const EXC_PRODUCT_LIST *requiredProducts)
{
    BYTE             *imageBase;
    EXC_FIXED_VERSION childVersion;

    if (requiredProducts->count == 0) return TRUE;
    imageBase = ExcChildImageBase(hProcess);
    return imageBase != NULL &&
           ExcImageFixedVersion(ExcReadChildImage, (void *)hProcess, imageBase, &childVersion) &&
           ExcProductListAdmits(requiredProducts, childVersion.productVersionMS, childVersion.productVersionLS);
}

static BOOL ExcInjectExCompatReliable(HANDLE hProcess)
{
    ULONG   e_lfanew = 0, entryRva = 0;
    BYTE   *imageBase = NULL, *entry;
    BYTE    orig[5];
    SIZE_T  got = 0, pathBytes;
    PVOID   pathRemote, stubRemote;
    DWORD   oldProtect = 0;
    BYTE    stub[48];
    BYTE    patch[5];
    ULONG   p = 0;
    LONG    rel;

    if (!g_canInject) return FALSE;
    if (g_pNtQueryInformationProcess == NULL || g_pReadProcessMemory == NULL ||
        g_pWriteProcessMemory == NULL || g_pVirtualAllocEx == NULL ||
        g_pVirtualProtectEx == NULL || g_pLoadLibraryW == NULL) return FALSE;
    if (hProcess == NULL) return FALSE;

    /* 1. The child's actual load base, from its PEB. */
    imageBase = ExcChildImageBase(hProcess);
    if (imageBase == NULL) return FALSE;

    /* A child that imports user32 receives the resident through AppInit_DLLs
       before its entry already, so decline the entry hook for it -- it is
       unnecessary and, for the MSI custom-action host, actively harmful. The APC
       fallback then covers it (and is in any case superseded by AppInit). */
    if (ExcImageImportsUser32(hProcess, imageBase))
        return FALSE;

    /* 2. Read the entry-point RVA from the mapped PE headers (e_lfanew at 0x3C;
          AddressOfEntryPoint at optional-header+16 == e_lfanew + 0x28). */
    if (!g_pReadProcessMemory(hProcess, imageBase + 0x3C, &e_lfanew, 4, &got) || got != 4)
        return FALSE;
    if (!g_pReadProcessMemory(hProcess, imageBase + e_lfanew + 0x28, &entryRva, 4, &got) ||
        got != 4 || entryRva == 0)
        return FALSE;
    entry = imageBase + entryRva;

    /* 3. Borrow (save) the entry's first five bytes -- the span a near jump needs. */
    if (!g_pReadProcessMemory(hProcess, entry, orig, 5, &got) || got != 5) return FALSE;

    /* 4. Place this DLL's path in the child for the stub's LoadLibraryW argument. */
    pathBytes  = (ExcWideLen(g_excompatPath) + 1) * sizeof(WCHAR);
    pathRemote = g_pVirtualAllocEx(hProcess, NULL, pathBytes,
                                   EXC_MEM_COMMIT | EXC_MEM_RESERVE, EXC_PAGE_READWRITE);
    if (pathRemote == NULL) return FALSE;
    if (!g_pWriteProcessMemory(hProcess, pathRemote, g_excompatPath, pathBytes, NULL))
        return FALSE;

    /* 5. Assemble the stub (position independent; all addresses are absolute):
            pushad ; pushfd
            push <path> ; mov eax,<LoadLibraryW> ; call eax
            mov dword[entry],<orig0..3> ; mov byte[entry+4],<orig4>   (restore)
            popfd ; popad ; push <entry> ; ret                        (jump to entry) */
    stub[p++] = 0x60;                                                    /* pushad    */
    stub[p++] = 0x9C;                                                    /* pushfd    */
    stub[p++] = 0x68; *(ULONG *)&stub[p] = (ULONG)pathRemote;      p += 4;  /* push path */
    stub[p++] = 0xB8; *(ULONG *)&stub[p] = (ULONG)g_pLoadLibraryW; p += 4;  /* mov eax,LLW */
    stub[p++] = 0xFF; stub[p++] = 0xD0;                                 /* call eax  */
    stub[p++] = 0xC7; stub[p++] = 0x05;                                 /* mov [imm32],imm32 */
        *(ULONG *)&stub[p] = (ULONG)entry;                        p += 4;
        stub[p] = orig[0]; stub[p + 1] = orig[1];
        stub[p + 2] = orig[2]; stub[p + 3] = orig[3];             p += 4;
    stub[p++] = 0xC6; stub[p++] = 0x05;                                 /* mov byte[imm32],imm8 */
        *(ULONG *)&stub[p] = (ULONG)(entry + 4);                  p += 4;
        stub[p++] = orig[4];
    stub[p++] = 0x9D;                                                   /* popfd     */
    stub[p++] = 0x61;                                                   /* popad     */
    stub[p++] = 0x68; *(ULONG *)&stub[p] = (ULONG)entry;          p += 4;  /* push entry */
    stub[p++] = 0xC3;                                                   /* ret       */

    stubRemote = g_pVirtualAllocEx(hProcess, NULL, p,
                                   EXC_MEM_COMMIT | EXC_MEM_RESERVE, EXC_PAGE_EXECUTE_READWRITE);
    if (stubRemote == NULL) return FALSE;
    if (!g_pWriteProcessMemory(hProcess, stubRemote, stub, p, NULL)) return FALSE;

    /* 6. Make the entry writable and redirect it with a five-byte near jump to the
          stub. The stub restores these bytes before handing control back. */
    if (!g_pVirtualProtectEx(hProcess, entry, 5, EXC_PAGE_EXECUTE_READWRITE, &oldProtect))
        return FALSE;
    rel = (LONG)((BYTE *)stubRemote - (entry + 5));
    patch[0] = 0xE9; *(LONG *)&patch[1] = rel;
    if (!g_pWriteProcessMemory(hProcess, entry, patch, 5, NULL)) return FALSE;

    EXC_TRACE("cpw: child entry hooked for reliable load", NULL, (ULONG)entry, 1);
    return TRUE;
}

/*
 * Inject ExCompat into a freshly created, still-suspended child: write this DLL's
 * path into the child and queue a user-mode APC that calls LoadLibraryW on it.
 * The APC is delivered during the child's loader initialisation, before its entry
 * point runs. Best-effort: on any failure the child is left to run unmodified.
 * This is the fallback for when the reliable entry-point hook cannot be applied.
 */
static void ExcInjectExCompat(HANDLE hProcess, HANDLE hThread)
{
    SIZE_T bytes, written = 0;
    PVOID  remote;
    DWORD  apcResult;

    if (!g_canInject || hProcess == NULL || hThread == NULL) return;
    EXC_TRACE("inject: begin", NULL, 0, 0);

    bytes  = (ExcWideLen(g_excompatPath) + 1) * sizeof(WCHAR);
    remote = g_pVirtualAllocEx(hProcess, NULL, bytes,
                               EXC_MEM_COMMIT | EXC_MEM_RESERVE, EXC_PAGE_READWRITE);
    if (remote == NULL) { EXC_TRACE("inject: VirtualAllocEx FAILED", NULL, 0, 0); return; }
    EXC_TRACE("inject: VirtualAllocEx at", NULL, (ULONG)remote, 1);
    if (!g_pWriteProcessMemory(hProcess, remote, g_excompatPath, bytes, &written)) {
        EXC_TRACE("inject: WriteProcessMemory FAILED", NULL, 0, 0); return;
    }
    if (written != bytes) { EXC_TRACE("inject: short write", NULL, (ULONG)written, 1); return; }

    /* LoadLibraryW has the one-argument __stdcall shape QueueUserAPC expects, and
       on Windows 2000 its address is identical in the child (kernel32 is not
       relocated), so this process's pointer is valid there. */
    apcResult = g_pQueueUserAPC((PVOID)g_pLoadLibraryW, hThread, (ULONG_PTR)remote);
    EXC_TRACE("inject: QueueUserAPC(LoadLibraryW) ret", NULL, apcResult, 1);
    (void)apcResult;
}

/*---------------------------------------------------------------------------
  Windows XP's layers for a child no AppInit DLL reaches (a program that
  imports no user32): the rules of "Windows XP's compatibility layers" above,
  applied from the parent while the child is still suspended.

  The child's process parameters are read from its address space. A child
  just created by kernel32 (Windows 2000's BasePushProcessParameters, RE'd)
  holds them as RtlCreateProcessParameters made them: denormalized -- each
  string's Buffer an offset from the parameters themselves -- until the
  child's own loader normalizes them; the Flags field tells which. The
  environment is a separate allocation the parameters point at directly.
---------------------------------------------------------------------------*/
#define EXC_PEB_PROCESS_PARAMETERS      0x10   /* PEB: RTL_USER_PROCESS_PARAMETERS * */
#define EXC_PARAMETERS_FLAGS            0x08   /* ULONG                                */
#define EXC_PARAMETERS_IMAGE_PATH_NAME  0x38   /* UNICODE_STRING                       */
#define EXC_PARAMETERS_ENVIRONMENT      0x48   /* PVOID: the Unicode environment block */
#define EXC_PARAMETERS_NORMALIZED       0x01   /* RTL_USER_PROC_PARAMS_NORMALIZED      */
#define EXC_ENVIRONMENT_SCAN_LIMIT      0x00100000UL /* characters: far beyond any real block */
#define EXC_ENVIRONMENT_EDIT_LIMIT      0x00100000UL /* bytes of a child's block edited     */

/* MEMORY_BASIC_INFORMATION (x86), as VirtualQueryEx fills it. */
typedef struct {
    PVOID  BaseAddress;
    PVOID  AllocationBase;
    DWORD  AllocationProtect;
    SIZE_T RegionSize;
    DWORD  State;
    DWORD  Protect;
    DWORD  Type;
} EXC_MEMORY_BASIC_INFORMATION;

/* The address of a freshly created child's process parameters. NULL when
   they cannot be read. */
static BYTE *ExcChildProcessParameters(HANDLE hProcess)
{
    EXC_PROCESS_BASIC_INFORMATION pbi;
    ULONG  returnLen = 0;
    SIZE_T got = 0;
    BYTE  *parameters = NULL;

    if (hProcess == NULL || g_pNtQueryInformationProcess == NULL || g_pReadProcessMemory == NULL)
        return NULL;
    if (g_pNtQueryInformationProcess(hProcess, EXC_ProcessBasicInformation,
                                     &pbi, sizeof(pbi), &returnLen) != 0 ||
        pbi.PebBaseAddress == NULL)
        return NULL;
    if (!g_pReadProcessMemory(hProcess, (BYTE *)pbi.PebBaseAddress + EXC_PEB_PROCESS_PARAMETERS,
                              &parameters, sizeof(parameters), &got) || got != sizeof(parameters))
        return NULL;
    return parameters;
}

/*
 * The full path of a freshly created child's image (its parameters'
 * ImagePathName), NUL-terminated in `path` (`capacity` characters). FALSE when
 * it cannot be read.
 */
static BOOL ExcReadChildImagePath(HANDLE hProcess, WCHAR *path, ULONG capacity)
{
    BYTE              *parameters = ExcChildProcessParameters(hProcess);
    ULONG              flags = 0;
    EXC_UNICODE_STRING imagePath;
    BYTE              *buffer;
    SIZE_T             got = 0;
    ULONG              characters;

    if (parameters == NULL) return FALSE;
    if (!g_pReadProcessMemory(hProcess, parameters + EXC_PARAMETERS_FLAGS, &flags, sizeof(flags), &got) ||
        got != sizeof(flags))
        return FALSE;
    if (!g_pReadProcessMemory(hProcess, parameters + EXC_PARAMETERS_IMAGE_PATH_NAME,
                              &imagePath, sizeof(imagePath), &got) || got != sizeof(imagePath))
        return FALSE;
    characters = imagePath.Length / sizeof(WCHAR);
    if (characters == 0 || characters >= capacity) return FALSE;
    buffer = (BYTE *)imagePath.Buffer;
    if ((flags & EXC_PARAMETERS_NORMALIZED) == 0)
        buffer = parameters + (ULONG_PTR)imagePath.Buffer;      /* an offset until normalized */
    if (!g_pReadProcessMemory(hProcess, buffer, path, characters * sizeof(WCHAR), &got) ||
        got != characters * sizeof(WCHAR))
        return FALSE;
    path[characters] = 0;
    return TRUE;
}

/*
 * Remove __COMPAT_LAYER from a freshly created, still-suspended child's
 * environment -- shimeng!SeiClearLayerEnvVar, which on Windows XP the system
 * program runs itself at its start. The block, edited in a copy, keeps its
 * size (ExLayerRemoveFromUnicodeBlock). Best-effort: on any failure the
 * variable stays, as if the child had no shim engine.
 */
static void ExcRemoveChildLayerVariable(HANDLE hProcess)
{
    BYTE   *parameters = ExcChildProcessParameters(hProcess);
    BYTE   *environment = NULL;
    SIZE_T  got = 0, blockBytes;
    EXC_MEMORY_BASIC_INFORMATION region;
    WCHAR  *copy;

    if (parameters == NULL || g_pVirtualQueryEx == NULL || g_pWriteProcessMemory == NULL) return;
    if (!g_pReadProcessMemory(hProcess, parameters + EXC_PARAMETERS_ENVIRONMENT,
                              &environment, sizeof(environment), &got) ||
        got != sizeof(environment) || environment == NULL)
        return;
    if (g_pVirtualQueryEx(hProcess, environment, &region, sizeof(region)) != sizeof(region))
        return;
    /* From the block's start to its region's end (whole pages, page-aligned). */
    blockBytes = (SIZE_T)((BYTE *)region.BaseAddress + region.RegionSize - environment);
    if (blockBytes < 2 * sizeof(WCHAR) || blockBytes > EXC_ENVIRONMENT_EDIT_LIMIT) return;

    copy = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, blockBytes);
    if (copy == NULL) return;
    if (g_pReadProcessMemory(hProcess, environment, copy, blockBytes, &got) && got == blockBytes &&
        ExLayerRemoveFromUnicodeBlock(copy, (unsigned long)(blockBytes / sizeof(WCHAR)))) {
        g_pWriteProcessMemory(hProcess, environment, copy, blockBytes, NULL);
        EXC_TRACE("cpw: system program child -> __COMPAT_LAYER removed", NULL, 0, 0);
    }
    HeapFree(GetProcessHeap(), 0, copy);
}

/*
 * The __COMPAT_LAYER a child about to be started will inherit -- what Windows
 * XP's kernel32 hands apphelp: the caller's block (Unicode with
 * CREATE_UNICODE_ENVIRONMENT, the ANSI code page otherwise), or, when the
 * caller passes none, this process's own environment. Copies the value into
 * `value` (EX_LAYER_STRING_CAPACITY characters); FALSE when the child will
 * have no such variable.
 */
static BOOL ExcChildInheritedLayer(PVOID environment, DWORD flags, WCHAR *value)
{
    DWORD length;
    if (environment == NULL) {
        length = GetEnvironmentVariableW(kExcLayerVariable, value, EX_LAYER_STRING_CAPACITY);
        if (length != 0 && length < EX_LAYER_STRING_CAPACITY) return TRUE;
        value[0] = 0;
        return FALSE;
    }
    return ExLayerFindInEnvironmentBlock(environment, (flags & EXC_CREATE_UNICODE_ENVIRONMENT) != 0,
                                         EXC_ENVIRONMENT_SCAN_LIMIT, value, EX_LAYER_STRING_CAPACITY) ? TRUE
                                                                                                     : FALSE;
}

/*
 * Apply Windows XP's layer rules to a freshly created, still-suspended child
 * that imports no user32, given the value it inherits (`inheritedValue`,
 * NULL: none). Returns TRUE, with the version in *layerVersion, when the
 * child is to see a layer's version (the caller presents it and loads
 * ExCompat into the child, which then passes the layer on itself); removes
 * the variable from a system program's environment; and otherwise leaves the
 * child alone. A child whose image path cannot be read is left alone too.
 */
static BOOL ExcApplyChildLayers(HANDLE hProcess, const WCHAR *inheritedValue, EXC_VERSION *layerVersion)
{
    WCHAR            imagePath[MAX_PATH];
    WCHAR            savedValue[EX_LAYER_STRING_CAPACITY];
    BOOL             saved;
    EX_LAYER_OUTCOME outcome;

    if (!ExcReadChildImagePath(hProcess, imagePath, MAX_PATH)) {
        EXC_TRACE("cpw: child image path unreadable -> layers left alone", NULL, 0, 0);
        return FALSE;
    }
    saved = ExcReadSavedLayer(&g_ctx, imagePath, savedValue);
    if (inheritedValue == NULL && !saved) return FALSE;
    ExcLearnSystemDirectories();
    ExLayerDecide(imagePath, g_systemDirectory, g_windowsDirectory, inheritedValue,
                  saved ? savedValue : NULL, &outcome);
    ExcChooseNewerLayer(&outcome, ExcReadChildImage, (void *)hProcess, ExcChildImageBase(hProcess));
    if (outcome.removeVariable) ExcRemoveChildLayerVariable(hProcess);
    if (outcome.applyVersion && outcome.layer != NULL) {
        ExcLayerToVersion(outcome.layer, layerVersion);
        return TRUE;
    }
    return FALSE;
}

/*
 * The CreateProcessW replacement. A child that needs nothing is launched by an
 * exact pass-through. A child that is listed (AppCompat / LoaderRelax), or that
 * will inherit a __COMPAT_LAYER, is created suspended, given what it needs, and
 * then resumed (unless the caller itself asked for a suspended start).
 */
BOOL WINAPI ExcCreateProcessW(LPCWSTR appName, LPWSTR cmdLine, PVOID procAttrs,
                              PVOID threadAttrs, BOOL inheritHandles, DWORD flags,
                              PVOID environment, LPCWSTR currentDir, PVOID startupInfo,
                              EXC_PROCESS_INFORMATION *processInfo)
{
    BOOL        callerWantsResume, created, childSpoofed, childListed, childInheritsLayer;
    EXC_VERSION childVer;
    EXC_PRODUCT_LIST childRequiredProducts;
    WCHAR       childLayerValue[EX_LAYER_STRING_CAPACITY];

    if (g_realCreateProcessW == NULL)                    /* cannot happen; be safe  */
        return FALSE;

    childListed = ExcChildNeedsShim(appName, cmdLine);
    childInheritsLayer = ExcChildInheritedLayer(environment, flags, childLayerValue);

#ifdef EXCOMPAT_TRACE
    {
        WCHAR childName[MAX_PATH];
        if (ExcExtractChildBaseName(appName, cmdLine, childName, MAX_PATH))
            ExcTrace("cpw: launching child (bit0=listed bit1=layer)", childName,
                     (ULONG)((childListed ? 1u : 0u) | (childInheritsLayer ? 2u : 0u)), 1);
    }
#endif

    if (!childListed && !childInheritsLayer)
        return g_realCreateProcessW(appName, cmdLine, procAttrs, threadAttrs,
                                    inheritHandles, flags, environment, currentDir,
                                    startupInfo, processInfo);

    /* Whether this child has a saved version to impersonate, decided before the
       launch so its PEB can be spoofed synchronously the instant it exists. */
    childRequiredProducts.count = 0;
    childSpoofed = childListed &&
                   ExcChildSpoofVersion(appName, cmdLine, &childVer, &childRequiredProducts);

    callerWantsResume = ((flags & EXC_CREATE_SUSPENDED) == 0);
    created = g_realCreateProcessW(appName, cmdLine, procAttrs, threadAttrs,
                                   inheritHandles, flags | EXC_CREATE_SUSPENDED,
                                   environment, currentDir, startupInfo, processInfo);
    if (created && processInfo != NULL) {
        EXC_TRACE("cpw: child created SUSPENDED, pid", NULL, processInfo->dwProcessId, 1);
        /* A child that imports user32 receives the resident through AppInit_DLLs
           before its entry already, so it is left entirely untouched here -- no
           PEB write, no injection; its own ExCompat applies its layers. Touching
           such a child is unnecessary and, for a time-sensitive RPC/COM server
           like MSI 4.5's custom-action host (MsiExec.exe -Embedding), harmful:
           disturbing its startup makes the engine report "the Windows Installer
           Service could not be accessed" (1719). Only a child WITHOUT user32 --
           notably the Office Source Engine worker, which AppInit cannot reach --
           is spoofed and injected, and then by the reliable entry-point hook
           (APC only as a last resort). */
        if (!ExcProcessImportsUser32(processInfo->hProcess)) {
            EXC_VERSION layerVer;
            BOOL        layerApplies = FALSE;

            /* Windows XP's layers for this child (or the removal of its
               inherited variable, if it is a system program). */
            if (childInheritsLayer || childListed)
                layerApplies = ExcApplyChildLayers(processInfo->hProcess,
                                                   childInheritsLayer ? childLayerValue : NULL,
                                                   &layerVer);
            /* An entry restricted to a product spoofs only a child whose image
               is of that product (checked now that the image is mapped); the
               explicit entry's version wins over a layer's. */
            if (childSpoofed &&
                ExcChildImageIsProduct(processInfo->hProcess, &childRequiredProducts))
                ExcPatchRemoteChildPeb(processInfo->hProcess, &childVer);
            else if (layerApplies)
                ExcPatchRemoteChildPeb(processInfo->hProcess, &layerVer);
            if (childListed || layerApplies) {
                if (!ExcInjectExCompatReliable(processInfo->hProcess))
                    ExcInjectExCompat(processInfo->hProcess, processInfo->hThread);
            }
        }
        if (callerWantsResume && g_pResumeThread != NULL)
            g_pResumeThread(processInfo->hThread);
        EXC_TRACE("cpw: child resumed (callerWantsResume)", NULL, (ULONG)callerWantsResume, 1);
    } else {
        EXC_TRACE("cpw: suspended create FAILED", NULL, (ULONG)created, 1);
    }
    return created;
}

/*
 * Install the CreateProcessW hook in this process: resolve the injection
 * primitives, build a trampoline from the real function's prologue, and redirect
 * the function to ExcCreateProcessW. Declines cleanly (changing nothing) if a
 * primitive is missing, this DLL's path is unknown, or the prologue is not the
 * exact sequence the trampoline is built to preserve.
 */
static void ExcInstallCreateProcessHook(void)
{
    static const WCHAR kKernel32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    /* The verified Windows 2000 SP4 kernel32!CreateProcessW prologue -- three
       whole, position-independent instructions spanning six bytes:
         push ebp ; mov ebp,esp ; push [ebp+0x2c]   (55 8b ec ff 75 2c) */
    static const BYTE kPrologue[] = { 0x55, 0x8b, 0xec, 0xff, 0x75, 0x2c };
    HMODULE k32 = GetModuleHandleW(kKernel32);
    BYTE   *target;
    DWORD   oldProtect = 0;
    LONG    rel;
    ULONG   i;

    if (k32 == NULL) return;

    g_pVirtualAllocEx     = (PFN_VirtualAllocEx)    GetProcAddress(k32, "VirtualAllocEx");
    g_pWriteProcessMemory = (PFN_WriteProcessMemory)GetProcAddress(k32, "WriteProcessMemory");
    g_pQueueUserAPC       = (PFN_QueueUserAPC)      GetProcAddress(k32, "QueueUserAPC");
    g_pResumeThread       = (PFN_ResumeThread)      GetProcAddress(k32, "ResumeThread");
    g_pLoadLibraryW       = (PFN_LoadLibraryW)      GetProcAddress(k32, "LoadLibraryW");
    /* ReadProcessMemory and VirtualProtectEx are needed only by the reliable
       entry-point-hook injection; if either is missing it declines and the APC
       path takes over, so they are not part of the fatal check below. */
    g_pReadProcessMemory  = (PFN_ReadProcessMemory) GetProcAddress(k32, "ReadProcessMemory");
    g_pVirtualProtectEx   = (PFN_VirtualProtectEx)  GetProcAddress(k32, "VirtualProtectEx");
    /* VirtualQueryEx sizes a child's environment block when a system program's
       inherited __COMPAT_LAYER is removed from it; without it the variable is
       simply left in place. */
    g_pVirtualQueryEx     = (PFN_VirtualQueryEx)    GetProcAddress(k32, "VirtualQueryEx");
    /* NtQueryInformationProcess lives in ntdll (already loaded in every process).
       It is best-effort: if it cannot be resolved the synchronous PEB spoof is
       skipped and the APC-delivered resident remains as the fallback. */
    {
        static const WCHAR kNtdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
        HMODULE ntdll = GetModuleHandleW(kNtdllName);
        g_pNtQueryInformationProcess = (ntdll != NULL)
            ? (PFN_NtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess")
            : NULL;
    }
    if (g_pVirtualAllocEx == NULL || g_pWriteProcessMemory == NULL ||
        g_pQueueUserAPC == NULL || g_pResumeThread == NULL || g_pLoadLibraryW == NULL)
        return;
    if (g_excompatPath[0] == 0) return;           /* no DLL path -> nothing to inject */
    g_canInject = TRUE;
    EXC_TRACE("cpw-hook: inject primitives ready", NULL, 0, 0);

    target = (BYTE *)GetProcAddress(k32, "CreateProcessW");
    if (target == NULL) return;
    if (target[0] == 0xE9) return;                /* already hooked                   */
    if (!ExcBytesMatch(target, kPrologue, sizeof(kPrologue))) {
        EXC_TRACE("cpw-hook: unexpected prologue, declining", NULL, target[0], 1);
        return;                                   /* unrecognised build: do not touch */
    }

    /* Trampoline = the six stolen bytes, then a jump to the real body at +6. */
    for (i = 0; i < sizeof(kPrologue); i++) g_createProcessTrampoline[i] = target[i];
    g_createProcessTrampoline[6] = 0xE9;
    rel = (LONG)((target + 6) - (g_createProcessTrampoline + 6 + 5));
    g_createProcessTrampoline[7]  = (BYTE)(rel & 0xFF);
    g_createProcessTrampoline[8]  = (BYTE)((rel >> 8) & 0xFF);
    g_createProcessTrampoline[9]  = (BYTE)((rel >> 16) & 0xFF);
    g_createProcessTrampoline[10] = (BYTE)((rel >> 24) & 0xFF);
    if (!VirtualProtect(g_createProcessTrampoline, sizeof(g_createProcessTrampoline),
                        EXC_PAGE_EXECUTE_READWRITE, &oldProtect))
        return;
    FlushInstructionCache(GetCurrentProcess(), g_createProcessTrampoline,
                          sizeof(g_createProcessTrampoline));
    g_realCreateProcessW = (PFN_CreateProcessW)g_createProcessTrampoline;

    /* Redirect the real function: jmp ExcCreateProcessW, padded to six bytes. */
    if (VirtualProtect(target, sizeof(kPrologue), EXC_PAGE_EXECUTE_READWRITE, &oldProtect)) {
        rel = (LONG)((BYTE *)&ExcCreateProcessW - (target + 5));
        target[0] = 0xE9;
        target[1] = (BYTE)(rel & 0xFF);
        target[2] = (BYTE)((rel >> 8) & 0xFF);
        target[3] = (BYTE)((rel >> 16) & 0xFF);
        target[4] = (BYTE)((rel >> 24) & 0xFF);
        target[5] = 0x90;                          /* nop: tidy the sixth stolen byte */
        VirtualProtect(target, sizeof(kPrologue), oldProtect, &oldProtect);
        FlushInstructionCache(GetCurrentProcess(), target, sizeof(kPrologue));
        EXC_TRACE("cpw-hook: armed (CreateProcessW redirected)", NULL, 0, 0);
    } else {
        g_realCreateProcessW = NULL;               /* could not arm: disable the hook */
        EXC_TRACE("cpw-hook: VirtualProtect failed, hook disabled", NULL, 0, 0);
    }
}

/*===========================================================================
  Windows XP provider registrations on Windows 2000 WMI -- the mofcomp
  HostingModel rendering.

  Windows XP added the HostingModel property to the __Win32Provider WMI system
  class when it introduced decoupled (out-of-process) provider hosting. A
  provider registration that sets it, e.g.
      instance of __Win32Provider as $P { ...; HostingModel = "NetworkServiceHost"; };
  asks WMI to load that provider in a separate host process under the named
  account. Windows 2000's __Win32Provider predates the feature and has no such
  property, and a Windows 2000 WMI system class cannot be extended at run time
  (adding the property through the API fails with WBEM_E_INVALID_OPERATION,
  0x80041016; a mofcomp class redefinition silently no-ops). So mofcomp's store
  of such an instance fails with WBEM_E_NOT_FOUND (0x80041002) and mofcomp
  returns failure. Office 2010's "InstallOSppMof" commit custom action does
  exactly that (mofcomp ...\Wbem\OSPPWMI.MOF, which registers the Software
  Protection Platform provider OSppProvider), and its failure rolls the whole
  Office install back with Windows Installer error 1603.

  Windows 2000 hosts every WMI provider in-process inside the WMI service, so on
  this platform the correct registration is the same one without the host
  selector: the provider then loads exactly the way every native Windows 2000
  provider does. (Verified on Windows 2000: OSPPWMI.MOF without its HostingModel
  assignment compiles with mofcomp returning 0 and "Storing data ... Done!".)
  What else there is to a registration of Windows XP's, and what it becomes:
  exc_mofrender.h.

  ExCompat therefore gives the MOF compiler -- and only it -- a Windows 2000
  rendering of any MOF it reads that has such a registration. The compiler runs
  in two programs: in mofcomp.exe, and in the WMI service, winmgmt.exe, which
  compiles the MOFs on its list ("Autorecover MOFs") itself when it has to build
  its database anew. In both an in-memory hook on ntdll!NtCreateFile (the
  kernel entry every file open bottoms out at: the compiler opens its input
  through wbemcomn.dll -> kernel32!CreateFileA, so an import-table hook would
  not see it) lets every open proceed normally; for a read-only, synchronous
  open of a *.MOF file it then reads the file through the handle it got and,
  only when the text has something to render, hands the compiler a handle to a
  delete-on-close temporary file holding the rendering. Every other open --
  other files, other MOFs, anything that could write -- is untouched (a MOF that
  is read but left as is gets its file position rewound to the start).

  Nothing on disk is modified (the temporary file disappears when the compiler
  closes it), nothing has to be staged in advance, and no path or file name is
  hard-coded: the rendering is derived at run time from whichever MOF is being
  compiled, in its own encoding (UTF-16LE with a byte-order mark, as Office
  ships it, or 8-bit text), so it is right for every Office build and every
  Windows 2000 language edition. Every line keeps its number, so what the
  compiler says about one still matches the original file.

  (This replaces an earlier redirect to a pre-rendered OSPPW2K.MOF, which had to
  be copied next to OSPPWMI.MOF by hand: nothing deployed it, so in a real
  install mofcomp read a missing file and failed with "error SYNTAX 0X0089: This
  is not a valid MOF file" at line 1.)
===========================================================================*/

#include "exc_mofrender.h"   /* the MOF scanner/renderer (host-testable, no Win32) */

/* File-system entry points and constants the rendering uses (kernel32 only).
   Repeating a prototype the optional trace block also declares is harmless. */
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, PVOID security,
                                                DWORD disposition, DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI ReadFile(HANDLE file, PVOID buffer, DWORD bytes, DWORD *done, PVOID overlapped);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE file, LPCVOID buffer, DWORD bytes, DWORD *done, PVOID overlapped);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE file, LONG distance, LONG *distanceHigh, DWORD method);
__declspec(dllimport) DWORD  WINAPI GetFileSize(HANDLE file, DWORD *sizeHigh);
__declspec(dllimport) DWORD  WINAPI GetTempPathW(DWORD capacity, LPWSTR buffer);
__declspec(dllimport) UINT   WINAPI GetTempFileNameW(LPCWSTR directory, LPCWSTR prefix, UINT unique, LPWSTR name);
__declspec(dllimport) BOOL   WINAPI DeleteFileW(LPCWSTR name);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

#define EXC_GENERIC_READ             0x80000000UL
#define EXC_GENERIC_WRITE            0x40000000UL
#define EXC_FILE_READ_DATA           0x00000001UL
/* Any access that could change the file or its metadata: such opens are never
   given a rendering. GENERIC_WRITE, GENERIC_ALL, FILE_WRITE_DATA,
   FILE_APPEND_DATA, FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC,
   WRITE_OWNER. */
#define EXC_ANY_WRITE_ACCESS         (0x40000000UL | 0x10000000UL | 0x00000002UL | 0x00000004UL | \
                                      0x00000010UL | 0x00000100UL | 0x00010000UL | 0x00040000UL | \
                                      0x00080000UL)
#define EXC_FILE_OPEN                1           /* NtCreateFile disposition: open existing */
#define EXC_FILE_SYNCHRONOUS_IO_MASK 0x00000030UL /* FILE_SYNCHRONOUS_IO_(NON)ALERT */
#define EXC_FILE_SHARE_READ          0x00000001UL
#define EXC_FILE_SHARE_DELETE        0x00000004UL
#define EXC_CREATE_ALWAYS            2
#define EXC_FILE_ATTRIBUTE_TEMPORARY 0x00000100UL
#define EXC_FILE_FLAG_DELETE_ON_CLOSE 0x04000000UL
#define EXC_FILE_BEGIN               0
#define EXC_INVALID_FILE_SIZE        0xFFFFFFFFUL
#define EXC_MOF_MAX_BYTES            (16UL * 1024UL * 1024UL) /* far above any real MOF */

/* File-name suffix of the files the hook inspects. */
static const WCHAR kExcMofSuffix[] = { '.','M','O','F', 0 };

/* ntdll!NtCreateFile -- the eleven-argument native file-open system service. */
typedef NTSTATUS (WINAPI *PFN_NtCreateFile)(
    HANDLE *FileHandle, ULONG DesiredAccess, EXC_OBJECT_ATTRIBUTES *ObjectAttributes,
    PVOID IoStatusBlock, PVOID AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);

/* State for the hook, armed once in the compiler's process. The trampoline holds
   the stolen prologue plus a jump back and is executed as code, so it lives for
   the life of the never-unloaded DLL. */
static PFN_NtCreateFile g_realNtCreateFile;           /* -> trampoline            */
static BYTE             g_ntCreateFileTrampoline[16];

/*
 * Whether this process compiles MOFs. Matched on the image base name,
 * case-insensitively and in full, so only the two programs themselves qualify.
 */
static BOOL ExcProcessCompilesMofs(const EXC_IMAGE_CONTEXT *ctx)
{
    return ExcImageIsNamed(ctx, "mofcomp.exe") || ExcImageIsNamed(ctx, "winmgmt.exe");
}

/*
 * Whether a counted path (as passed to NtCreateFile) ends with the given
 * NUL-terminated wide suffix, compared case-insensitively over ASCII.
 */
static BOOL ExcUnicodeEndsWithI(const EXC_UNICODE_STRING *us, const WCHAR *suffix)
{
    ULONG sufChars = ExcWideLen(suffix);
    ULONG usChars, i;
    const WCHAR *tail;

    if (us == NULL || us->Buffer == NULL) return FALSE;
    usChars = us->Length / sizeof(WCHAR);
    if (usChars < sufChars) return FALSE;
    tail = us->Buffer + (usChars - sufChars);
    for (i = 0; i < sufChars; i++)
        if (ExcLowerW(tail[i]) != ExcLowerW(suffix[i])) return FALSE;
    return TRUE;
}

/*
 * After a successful read-only open of a MOF file by the compiler: if the file
 * sets one of Windows XP's properties in a provider's registration, replace
 * *fileHandle with a handle to a delete-on-close temporary file holding the
 * Windows 2000 rendering. On every other outcome -- nothing to change, or any
 * step failing -- the caller keeps its own handle, rewound to the start, exactly
 * as the open returned it.
 */
static void ExcSubstituteWindows2000Mof(HANDLE *fileHandle)
{
    static const WCHAR kTempPrefix[] = { 'e','x','m', 0 };
    HANDLE heap = GetProcessHeap(), original = *fileHandle, rendered;
    DWORD  sizeHigh = 0, size = GetFileSize(original, &sizeHigh), got = 0, written = 0;
    BYTE  *content = NULL, *output = NULL;
    EXC_MOF_EDIT *edits;
    EXC_MOF_TEXT text;
    ULONG  editCount, outputBytes;
    WCHAR  tempDirectory[MAX_PATH], tempFile[MAX_PATH];
    DWORD  tempLength;

    if (size == EXC_INVALID_FILE_SIZE || sizeHigh != 0 || size < 2 || size > EXC_MOF_MAX_BYTES) return;
    content = (BYTE *)HeapAlloc(heap, 0, size);
    edits   = (EXC_MOF_EDIT *)HeapAlloc(heap, 0, EXC_MOF_MAX_EDITS * sizeof(*edits));
    if (content == NULL || edits == NULL) goto release;
    if (!ReadFile(original, content, size, &got, NULL) || got != size) goto rewind;

    ExcMofDescribe(&text, content, size);
    editCount = ExcMofFindEdits(&text, edits);
    if (editCount == 0) goto rewind;                            /* nothing to change */
    output = (BYTE *)HeapAlloc(heap, 0, ExcMofRenderingBytes(&text, edits, editCount));
    if (output == NULL) goto rewind;
    outputBytes = ExcMofRender(&text, edits, editCount, output);

    tempLength = GetTempPathW(MAX_PATH, tempDirectory);
    if (tempLength == 0 || tempLength >= MAX_PATH - 14) goto rewind;
    if (GetTempFileNameW(tempDirectory, kTempPrefix, 0, tempFile) == 0) goto rewind;
    rendered = CreateFileW(tempFile, EXC_GENERIC_READ | EXC_GENERIC_WRITE,
                           EXC_FILE_SHARE_READ | EXC_FILE_SHARE_DELETE, NULL, EXC_CREATE_ALWAYS,
                           EXC_FILE_ATTRIBUTE_TEMPORARY | EXC_FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (rendered == INVALID_HANDLE_VALUE) { DeleteFileW(tempFile); goto rewind; }
    if (!WriteFile(rendered, output, outputBytes, &written, NULL) || written != outputBytes ||
        SetFilePointer(rendered, 0, NULL, EXC_FILE_BEGIN) != 0) {
        CloseHandle(rendered);                                  /* deletes the file */
        goto rewind;
    }
    CloseHandle(original);
    *fileHandle = rendered;
    EXC_TRACE("MOF: compiling the Windows 2000 rendering of the providers' registrations",
              NULL, editCount, 1);
    goto release;

rewind:
    SetFilePointer(original, 0, NULL, EXC_FILE_BEGIN);
release:
    if (content != NULL) HeapFree(heap, 0, content);
    if (edits != NULL)   HeapFree(heap, 0, edits);
    if (output != NULL)  HeapFree(heap, 0, output);
}

/*
 * The NtCreateFile replacement. Every open is performed exactly as requested;
 * a successful read-only, synchronous open of a *.MOF file is then offered to
 * ExcSubstituteWindows2000Mof. The status the caller sees is always the real
 * open's status.
 */
NTSTATUS WINAPI ExcNtCreateFile(
    HANDLE *FileHandle, ULONG DesiredAccess, EXC_OBJECT_ATTRIBUTES *ObjectAttributes,
    PVOID IoStatusBlock, PVOID AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength)
{
    NTSTATUS status;
    if (g_realNtCreateFile == NULL)                 /* armed before use; defensive  */
        return (NTSTATUS)0xC0000002L;               /* STATUS_NOT_IMPLEMENTED        */

    status = g_realNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                                AllocationSize, FileAttributes, ShareAccess,
                                CreateDisposition, CreateOptions, EaBuffer, EaLength);
    if (status >= 0 && FileHandle != NULL &&
        CreateDisposition == EXC_FILE_OPEN &&
        (DesiredAccess & (EXC_GENERIC_READ | EXC_FILE_READ_DATA)) != 0 &&
        (DesiredAccess & EXC_ANY_WRITE_ACCESS) == 0 &&
        (CreateOptions & EXC_FILE_SYNCHRONOUS_IO_MASK) != 0 &&
        ObjectAttributes != NULL &&
        ExcUnicodeEndsWithI(ObjectAttributes->ObjectName, kExcMofSuffix))
        ExcSubstituteWindows2000Mof(FileHandle);
    return status;
}

/*
 * Install the NtCreateFile hook in this (the compiler's) process. Builds a trampoline
 * from the real stub's prologue and points the stub at ExcNtCreateFile.
 * Declines cleanly -- changing nothing -- unless the stub is exactly the verified
 * Windows 2000 shape, so an unexpected build is never mispatched.
 */
static void ExcInstallMofRenderingHook(void)
{
    static const WCHAR kNtdll[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    /* Verified Windows 2000 ntdll!NtCreateFile stub (int-2Eh system call, eleven
       arguments). The first instruction, 'mov eax, <service number>', is five
       bytes whose immediate differs between builds, so only its B8 opcode is
       checked; the nine bytes that follow are build-independent and matched in
       full to confirm this is the NtCreateFile stub before anything is written:
           lea edx,[esp+4] ; int 2Eh ; ret 2Ch
           (8d 54 24 04      cd 2e     c2 2c 00) */
    static const BYTE kStubTail[] = { 0x8d,0x54,0x24,0x04, 0xcd,0x2e, 0xc2,0x2c,0x00 };
    HMODULE ntdll = GetModuleHandleW(kNtdll);
    BYTE   *target;
    DWORD   oldProtect = 0;
    LONG    rel;
    ULONG   i;

    if (ntdll == NULL) return;
    target = (BYTE *)GetProcAddress(ntdll, "NtCreateFile");
    if (target == NULL) return;
    if (target[0] == 0xE9) return;                  /* already hooked                */
    if (target[0] != 0xB8) return;                  /* not mov eax,imm32: decline    */
    if (!ExcBytesMatch(target + 5, kStubTail, sizeof(kStubTail)))
        return;                                     /* not the W2K stub: do not touch */

    /* Trampoline = the stolen five-byte 'mov eax,imm32', then a jump to the stub's
       body at +5 (lea/int-2Eh/ret). Running the trampoline is therefore identical
       to calling the real stub -- the body's 'lea edx,[esp+4]' is relative to esp,
       which the jump leaves untouched, so it still points at the pushed arguments. */
    for (i = 0; i < 5; i++) g_ntCreateFileTrampoline[i] = target[i];
    g_ntCreateFileTrampoline[5] = 0xE9;
    rel = (LONG)((target + 5) - (g_ntCreateFileTrampoline + 5 + 5));
    g_ntCreateFileTrampoline[6] = (BYTE)(rel & 0xFF);
    g_ntCreateFileTrampoline[7] = (BYTE)((rel >> 8) & 0xFF);
    g_ntCreateFileTrampoline[8] = (BYTE)((rel >> 16) & 0xFF);
    g_ntCreateFileTrampoline[9] = (BYTE)((rel >> 24) & 0xFF);
    if (!VirtualProtect(g_ntCreateFileTrampoline, sizeof(g_ntCreateFileTrampoline),
                        EXC_PAGE_EXECUTE_READWRITE, &oldProtect))
        return;
    FlushInstructionCache(GetCurrentProcess(), g_ntCreateFileTrampoline,
                          sizeof(g_ntCreateFileTrampoline));
    g_realNtCreateFile = (PFN_NtCreateFile)g_ntCreateFileTrampoline;

    /* Redirect the real stub: jmp ExcNtCreateFile. The stolen region is exactly
       five bytes and the jump is exactly five bytes, so nothing is left over. */
    if (VirtualProtect(target, 5, EXC_PAGE_EXECUTE_READWRITE, &oldProtect)) {
        rel = (LONG)((BYTE *)&ExcNtCreateFile - (target + 5));
        target[0] = 0xE9;
        target[1] = (BYTE)(rel & 0xFF);
        target[2] = (BYTE)((rel >> 8) & 0xFF);
        target[3] = (BYTE)((rel >> 16) & 0xFF);
        target[4] = (BYTE)((rel >> 24) & 0xFF);
        VirtualProtect(target, 5, oldProtect, &oldProtect);
        FlushInstructionCache(GetCurrentProcess(), target, 5);
    } else {
        g_realNtCreateFile = NULL;                  /* could not arm: disable        */
    }
}

/*===========================================================================
  Side-by-Side for every process.

  Windows XP resolves a program's DLLs through activation contexts (its
  manifest, its DLLs' manifests, the WinSxS store) in every process; the layer
  that brings this to Windows 2000 lives in ExKernel (exsxs_loader.c). ExCompat,
  being loaded into every user32 process before the program's entry point runs,
  is what starts it: ExKernelSxsInitializeProcess creates the process default
  activation context from the executable's manifest and interposes on kernel32's
  process-creation and LoadLibrary calls into the loader, so this process both
  loads its own side-by-side DLLs and starts its children with theirs.

  Windows 2000's session and security processes are left untouched: they carry
  no manifests and never start a side-by-side program, and anything that
  disturbed them would take the whole session down. ExKernel being absent (a
  partial installation) simply leaves Windows 2000's own behaviour.
===========================================================================*/
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);

static const char kExcWinlogonImage[] = "winlogon.exe";

static BOOL ExcIsSessionCriticalProcess(const EXC_IMAGE_CONTEXT *ctx)
{
    static const char *const kSessionProcesses[] = { kExcWinlogonImage, "lsass.exe", "smss.exe", "csrss.exe" };
    ULONG i;
    if (!ctx->valid) return TRUE;                   /* unknown image: stay out of it */
    for (i = 0; i < sizeof(kSessionProcesses) / sizeof(kSessionProcesses[0]); i++)
        if (ExcImageIsNamed(ctx, kSessionProcesses[i])) return TRUE;
    return FALSE;
}

/* Two of Windows' own programs have a part of ExWrapper that must be in place
   before their own code runs. ExCompat, in every process from the start, loads
   its DLL and calls its start routine; the DLL stays loaded. Without it the
   program is Windows 2000's own.
     winlogon.exe   what the first logon waits for, by Windows XP's rules
                    (modules/exwinlogon/exwinlogon_startup.c). ExWinlogon.dll is
                    also a notification package, but winlogon loads those only
                    for its first event, after the wait.
     services.exe   the service controller, which goes on serving programs while
                    it starts the automatic services
                    (modules/exadvapi/exadvapi_servicestart.c). */
static void ExcStartProcessPart(const EXC_IMAGE_CONTEXT *ctx)
{
    static const struct { const char *imageName; LPCWSTR moduleName; const char *startRoutineName; } parts[] = {
        { kExcWinlogonImage, L"ExWinlogon.dll", "ExWinlogonStartup" },
        { "services.exe",    L"ExAdvapi.dll",   "ExAdvapiServiceControllerStartup" }
    };
    typedef void (WINAPI *PFN_StartRoutine)(void);
    ULONG index;

    for (index = 0; index < sizeof(parts) / sizeof(parts[0]); index++) {
        PFN_StartRoutine startRoutine;
        HMODULE module;
        if (!ExcImageIsNamed(ctx, parts[index].imageName)) continue;
        module = LoadLibraryW(parts[index].moduleName);
        if (module == NULL) return;
        startRoutine = (PFN_StartRoutine)GetProcAddress(module, parts[index].startRoutineName);
        if (startRoutine != NULL) startRoutine();
        return;
    }
}

static void ExcInitializeSideBySide(const EXC_IMAGE_CONTEXT *ctx)
{
    static const WCHAR kExKernel[] = { 'E','x','K','e','r','n','e','l','.','d','l','l', 0 };
    typedef BOOL (WINAPI *PFN_ExKernelSxsInitializeProcess)(void);
    PFN_ExKernelSxsInitializeProcess initialize;
    HMODULE exKernel;

    if (ExcIsSessionCriticalProcess(ctx)) return;
    exKernel = LoadLibraryW(kExKernel);
    if (exKernel == NULL) return;
    initialize = (PFN_ExKernelSxsInitializeProcess)GetProcAddress(exKernel, "ExKernelSxsInitializeProcess");
    if (initialize != NULL) {
        BOOL started = initialize();
        EXC_TRACE("attach: side-by-side layer started", NULL, (ULONG)started, 1);
        (void)started;
    }
}

/*===========================================================================
  The versions of Windows' own files, as the presented Windows has them
  (exc_systemfiles.c, which explains who asks for them).

  A process is presented when its PEB reports a newer Windows than the running
  system -- KUSER_SHARED_DATA's NtMajorVersion / NtMinorVersion, which the
  kernel fills and no process can change -- whoever wrote the PEB: ExCompat
  itself from its store (above), ExSpoof when it launched the program, or a
  presented parent through the CreateProcess hook, which writes a listed
  child's PEB before the child runs. By the end of DllEntry the PEB holds its
  final numbers in every one of these cases.
===========================================================================*/
/* TRUE, with the presented numbers, when this process is shown a newer Windows
   than the one running. */
static BOOL ExcProcessIsPresented(EXC_PRESENTED_WINDOWS *presented)
{
    BYTE  *peb = ExcCurrentPeb();
    ULONG  runningMajor = EXC_SHARED_NT_MAJOR_VERSION;
    ULONG  runningMinor = EXC_SHARED_NT_MINOR_VERSION;

    if (peb == NULL) return FALSE;
    presented->major       = *(const ULONG  *)(peb + PEB_OFF_OSMAJORVERSION);
    presented->minor       = *(const ULONG  *)(peb + PEB_OFF_OSMINORVERSION);
    presented->build       = *(const USHORT *)(peb + PEB_OFF_OSBUILDNUMBER);
    presented->servicePack = (USHORT)(*(const USHORT *)(peb + PEB_OFF_OSCSDVERSION) >> 8);
    return presented->major > runningMajor ||
           (presented->major == runningMajor && presented->minor > runningMinor);
}

/*===========================================================================
  Module entry point. Loaded into every process by AppInit_DLLs; acts only when
  THIS image is listed, and otherwise leaves the genuine Windows 2000 behaviour
  (both the reported version and the loader gate) completely untouched -- apart
  from starting the Side-by-Side layer above, which every XP program needs.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        EXC_VERSION ver;
        BOOL        spoof, relax, passesLayers, passesNewerNt, isUsersChoice;

        ExcGatherImageContext(&g_ctx);

        /* Record this DLL's own path so a hooked launcher can inject it by name. */
        if (GetModuleFileNameW((HMODULE)instance, g_excompatPath, MAX_PATH) == 0)
            g_excompatPath[0] = 0;

        /* One line per process that loads ExCompat at all -- so the trace shows
           unambiguously whether setup.exe / ose.exe ever receive the resident. */
        EXC_TRACE("DLL_PROCESS_ATTACH", NULL, 0, 0);

        /* The version this program is to see: ExWrapper's explicit
           per-program entry, else a Windows XP layer -- its own saved one or
           the one it inherited in __COMPAT_LAYER -- by Windows XP's rules,
           which also say what this process passes on to the programs it
           starts (the variable is written or removed right here, before the
           program's own code runs). */
        if (!ExcIsSessionCriticalProcess(&g_ctx) && ExcVersionWasGiven()) {
            /* ... unless ExSpoof has given it one for this run: nothing that is
               remembered counts then (include/exgiven.h). */
            spoof = ExcReadGivenVersion(&ver);
            ExcDecideLayers(&g_ctx, NULL, FALSE, &g_layers);
        } else {
            spoof = ExcDecideVersion(&g_ctx, &ver, &isUsersChoice);
            ExcDecideLayers(&g_ctx, spoof && isUsersChoice ? &ver : NULL, TRUE, &g_layers);
            if (spoof && ExcInheritsNewerVersion(&g_layers, &ver)) {
                /* One of the programs of "Run as newer NT": it sees at least what
                   that run has been given, also when an older Windows is
                   remembered for a program of its name. */
                ExcDecideLayers(&g_ctx, NULL, TRUE, &g_layers);
                if (g_layers.outcome.applyVersion) spoof = FALSE;
                else ExcDecideLayers(&g_ctx, isUsersChoice ? &ver : NULL, TRUE, &g_layers);
            }
        }
        if (!spoof && g_layers.outcome.applyVersion && g_layers.outcome.layer != NULL) {
            ExcLayerToVersion(g_layers.outcome.layer, &ver);
            spoof = TRUE;
            EXC_TRACE("attach: layer applied, build", NULL, (ULONG)ver.build, 1);
        }
        ExcPassLayersToChildren(&g_layers);
        passesLayers = g_layers.outcome.writeVariable ||
                       (g_layers.inherited && !g_layers.outcome.removeVariable);
        passesNewerNt = passesLayers && g_layers.outcome.inherited.newerNt;
        if (spoof) {
            ExcApplyVersionToPeb(&ver);             /* GetVersion / GetVersionEx   */
            ExcInstallVerifyVersionInfoHook();      /* VerifyVersionInfo           */
        }
        /* Windows XP's subsystem-version launch gate, so this process can start
           the XP-built programs (subsystem 5.1) every Windows XP starts: in every
           process but the session-critical ones. A spoofed app or a
           LoaderRelax-listed launcher is opted in: it accepts any subsystem
           version, and gets the CreateProcessW hook as well, so the shim reaches
           any listed child (such as ose.exe) that user32-based AppInit_DLLs
           cannot. So does whoever hands "every program the Windows it needs" on
           (cmd.exe with a batch file, which is not spoofed itself). All of it
           acts only in this process's own copy-on-write memory. */
        relax = ExcHasLoaderRelax(&g_ctx);
        if (spoof || relax) {
            EXC_TRACE("attach: opted in (bit0=spoof bit1=relax)", NULL,
                      (ULONG)((spoof ? 1u : 0u) | (relax ? 2u : 0u)), 1);
            if (spoof)
                EXC_TRACE("attach: spoofed build number", NULL, (ULONG)ver.build, 1);
        }
        if (spoof || relax || !ExcIsSessionCriticalProcess(&g_ctx))
            ExcInstallLaunchGate(spoof || relax || passesNewerNt);
        /* The CreateProcessW hook also goes into a process that passes a layer
           on -- one layered itself, or cmd.exe keeping an inherited one -- so a
           child of it that no AppInit DLL reaches gets the layer too. */
        if (spoof || relax || passesLayers)
            ExcInstallCreateProcessHook();

        /* A presented process also reads the versions of kernel32.dll and of
           the kernel image as the presented Windows' files have them (an
           IExpress package's condition; update.exe's W2K / XP payload
           choice), and what the registry says of the version (update.exe
           6.3's service pack check; Windows Media Player 10's setup) as the
           presented Windows has it, in this process only. */
        {
            EXC_PRESENTED_WINDOWS presented;
            if (ExcProcessIsPresented(&presented)) {
                BYTE *peb = ExcCurrentPeb();
                BOOL armed = ExcPresentSystemFileVersions(&presented);
                EXC_TRACE(armed ? "attach: system file versions presented"
                                : "attach: system file versions NOT presented", NULL,
                          (ULONG)presented.build, 1);
                armed = ExcPresentRegistryVersion(&presented, *(const USHORT *)(peb + PEB_OFF_OSCSDVERSION));
                EXC_TRACE(armed ? "attach: the registry's version presented"
                                : "attach: the registry's version NOT presented", NULL,
                          (ULONG)presented.servicePack, 1);
                (void)armed;
            }
        }

        /* Office 2010's OSPP provider registration MOF sets the Windows XP-only
           HostingModel property, which Windows 2000's immutable WMI schema
           rejects -- failing setup's InstallOSppMof action and rolling the whole
           install back. When THIS process compiles MOFs (mofcomp, the WMI
           service), give it the Windows 2000 rendering of any such MOF, so the
           provider registers in-process, as every Windows 2000 provider does.
           Independent of version spoofing: neither is spoofed. */
        if (ExcProcessCompilesMofs(&g_ctx)) {
            EXC_TRACE("attach: a MOF compiler -> installing the MOF rendering hook", NULL, 0, 0);
            ExcInstallMofRenderingHook();
        }

        /* Side-by-Side (the XP activation-context loader behaviour) for this
           process and the children it starts. */
        ExcInitializeSideBySide(&g_ctx);

        /* winlogon.exe and services.exe: ExWrapper's part of them. */
        ExcStartProcessPart(&g_ctx);
    }
    /* Always succeed: ExCompat must never prevent a host process from loading. */
    return TRUE;
}
