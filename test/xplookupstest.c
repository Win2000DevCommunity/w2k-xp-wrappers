/*===========================================================================
  xplookupstest.c -- on-target test of the Windows XP functions the last
                     Windows XP Steam client and its web helper look up at
                     run time (GetProcAddress), through the installed system
                     DLLs (Windows 2000 + ExWrapper; Windows XP SP3: its own).

  Found by tools/xp_program_import_audit.py --xp-system32 over Steam's
  folder: names of Windows XP functions the images hold as text beyond their
  import tables. A failed lookup usually sends a program down another path;
  SDL2's HID support gives up entirely when one of its HidD_ functions is
  missing (it unloaded hid.dll on Windows 2000 and tried again every few
  seconds), and Chromium's sandbox needs the token and DEP functions. The
  expectations are Windows XP's rules, with the machine's own facts (its DEP
  policy, its process list) taken from the machine. One
  "XPLOOKUP: PASS|FAIL <check> ..." line per check on the console and COM1,
  "XPLOOKUP: RESULT pass=<n> fail=<m>" at the end (the exit code is the number
  of failures):

    exports            every name below exported by its system DLL;
    token-process-*    NtOpenProcessTokenEx: HandleAttributes 0 and
                       OBJ_KERNEL_HANDLE open the token (a handle that is not
                       inherited); OBJ_INHERIT or any other attribute:
                       STATUS_INVALID_PARAMETER, checked before the output
                       pointer; a bad output pointer: STATUS_ACCESS_VIOLATION;
                       Zw name the same function's answers;
    token-thread-*     NtOpenThreadTokenEx: no impersonation token:
                       STATUS_NO_TOKEN; impersonating: the token, as self and
                       not; OBJ_INHERIT refused;
    intercept-*        NtOpenProcessTokenEx / NtOpenThreadTokenEx intercepted
                       in place the way Chromium's sandbox does when it runs
                       on Windows XP (Google Chrome 49, Chromium Embedded):
                       found with a PE reader that refuses forwarders (as
                       base::win::PEImage::GetProcAddress does), code inside
                       ntdll's image; the 16 bytes at the entry copied into an
                       executable thunk (a leading jmp rel32 relocated, as the
                       sandbox's relaxed service resolver does; Windows XP's
                       system-service stub copied as it is), a jump to an
                       interceptor written over the first 5 bytes; called
                       through the export, the interceptor runs and the
                       original, through the thunk, answers as before
                       (the token, STATUS_INVALID_PARAMETER for OBJ_INHERIT);
                       the 5 bytes restored afterwards;
    iptext             a few of ntdll's IPv4 / IPv6 text routines through
                       ntdll (the host suite exntdll_iptext_hosttest.py holds
                       them to Windows XP's ntdll byte for byte);
    dep-*              GetSystemDEPPolicy is SharedUserData's NXSupportPolicy
                       byte; GetProcessDEPPolicy answers for the calling
                       process even with another handle (Windows XP's
                       kernel does); SetProcessDEPPolicy refuses flags it does
                       not know (ERROR_INVALID_PARAMETER), the ATL flag alone
                       (ERROR_INVALID_PARAMETER), and -- under AlwaysOff and
                       AlwaysOn -- any change (ERROR_ACCESS_DENIED);
    hid-*              hid.dll's three Windows XP report functions on the
                       machine's HID devices: the answer DeviceIoControl gives
                       for the same request;
    perfinfo-*         psapi's GetPerformanceInfo: a short size refused
                       (ERROR_BAD_LENGTH), the counters as Windows XP computes
                       them from the machine's system information;
    cancel-notify      iphlpapi's CancelIPChangeNotify on a pending
                       NotifyAddrChange request answers what the IP driver
                       answers to the same request sent directly
                       (IOCTL_IP_CANCEL_CHANGE_NOTIFY) for a second one, and
                       the two requests end alike: Windows XP's driver
                       cancels them (ERROR_OPERATION_ABORTED), and so does
                       ExNtos.sys in front of Windows 2000's; without it that
                       driver does not know the request
                       (ERROR_INVALID_FUNCTION). More of it: XPCODES /network.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL    WINAPI GetHandleInformation(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE, DWORD, PVOID, DWORD, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ImpersonateSelf(int);
__declspec(dllimport) BOOL    WINAPI RevertToSelf(void);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE, PVOID, PDWORD, BOOL);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT, SIZE_T);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualFree(PVOID, SIZE_T, DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID, SIZE_T, DWORD, PDWORD);
__declspec(dllimport) BOOL    WINAPI FlushInstructionCache(HANDLE, LPCVOID, SIZE_T);

#define STATUS_ACCESS_VIOLATION_   ((NTSTATUS)0xC0000005)
#define STATUS_INVALID_PARAMETER_  ((NTSTATUS)0xC000000D)
#define STATUS_NO_TOKEN_           ((NTSTATUS)0xC000007C)
#define STATUS_INFO_LENGTH_MISMATCH_ ((NTSTATUS)0xC0000004)
#define TOKEN_QUERY_               0x0008
#define OBJ_INHERIT_               0x00000002
#define OBJ_CASE_INSENSITIVE_      0x00000040
#define OBJ_KERNEL_HANDLE_         0x00000200
#define HANDLE_FLAG_INHERIT_       0x00000001
#define SECURITY_IMPERSONATION_    2
#define ERROR_INVALID_PARAMETER_   87
#define ERROR_ACCESS_DENIED_       5
#define ERROR_BAD_LENGTH_          24
#define DEP_POLICY_ALWAYS_OFF      0
#define DEP_POLICY_ALWAYS_ON       1
#define NX_SUPPORT_POLICY_ADDRESS  ((const volatile BYTE *)0x7FFE02D5)  /* SharedUserData->NXSupportPolicy */

typedef NTSTATUS (WINAPI *PFN_NtOpenProcessTokenEx)(HANDLE, ULONG, ULONG, HANDLE *);
typedef NTSTATUS (WINAPI *PFN_NtOpenThreadTokenEx)(HANDLE, ULONG, BOOLEAN, ULONG, HANDLE *);
typedef NTSTATUS (WINAPI *PFN_RtlIpv4StringToAddressW)(PCWSTR, BOOLEAN, PCWSTR *, PVOID);
typedef PSTR     (WINAPI *PFN_RtlIpv6AddressToStringA)(const VOID *, PSTR);
typedef NTSTATUS (WINAPI *PFN_RtlIpv4AddressToStringExA)(const VOID *, USHORT, PSTR, PULONG);
typedef DWORD    (WINAPI *PFN_GetSystemDEPPolicy)(void);
typedef BOOL     (WINAPI *PFN_GetProcessDEPPolicy)(HANDLE, PDWORD, PBOOL);
typedef BOOL     (WINAPI *PFN_SetProcessDEPPolicy)(DWORD);
typedef BOOLEAN  (WINAPI *PFN_HidReport)(HANDLE, PVOID, ULONG);
typedef VOID     (WINAPI *PFN_HidD_GetHidGuid)(VOID *);
typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitNamed(const char *name, DWORD value)
{
    Emit(" "); Emit(name); Emit("="); EmitDecimal(value);
}

static void EmitNamedHex(const char *name, DWORD value)
{
    Emit(" "); Emit(name); Emit("="); EmitHex(value);
}

static void EmitQuoted(const char *text)
{
    char safe[2];
    safe[1] = 0;
    Emit("\"");
    if (text == NULL) { Emit("(null)\""); return; }
    for (; *text != 0; text++) {
        safe[0] = (*text >= 0x20 && *text < 0x7F) ? *text : '?';
        Emit(safe);
    }
    Emit("\"");
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "XPLOOKUP: PASS " : "XPLOOKUP: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static BOOL AnsiEqual(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return a == b;
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

static void Fill(void *memory, BYTE value, DWORD bytes)
{
    BYTE *at = (BYTE *)memory;
    while (bytes-- != 0) *at++ = value;
}

/*---------------------------------------------------------------------------
  exports: every function is looked up the way the programs look it up.
---------------------------------------------------------------------------*/
typedef struct { const char *dll; const char *name; } LOOKUP;

static const LOOKUP g_lookups[] = {
    { "ntdll.dll", "NtOpenProcessTokenEx" }, { "ntdll.dll", "ZwOpenProcessTokenEx" },
    { "ntdll.dll", "NtOpenThreadTokenEx" }, { "ntdll.dll", "ZwOpenThreadTokenEx" },
    { "ntdll.dll", "RtlIpv4StringToAddressA" }, { "ntdll.dll", "RtlIpv4StringToAddressW" },
    { "ntdll.dll", "RtlIpv4StringToAddressExA" }, { "ntdll.dll", "RtlIpv4StringToAddressExW" },
    { "ntdll.dll", "RtlIpv6StringToAddressA" }, { "ntdll.dll", "RtlIpv6StringToAddressW" },
    { "ntdll.dll", "RtlIpv6StringToAddressExA" }, { "ntdll.dll", "RtlIpv6StringToAddressExW" },
    { "ntdll.dll", "RtlIpv4AddressToStringA" }, { "ntdll.dll", "RtlIpv4AddressToStringW" },
    { "ntdll.dll", "RtlIpv4AddressToStringExA" }, { "ntdll.dll", "RtlIpv4AddressToStringExW" },
    { "ntdll.dll", "RtlIpv6AddressToStringA" }, { "ntdll.dll", "RtlIpv6AddressToStringW" },
    { "ntdll.dll", "RtlIpv6AddressToStringExA" }, { "ntdll.dll", "RtlIpv6AddressToStringExW" },
    { "kernel32.dll", "GetSystemDEPPolicy" }, { "kernel32.dll", "GetProcessDEPPolicy" },
    { "kernel32.dll", "SetProcessDEPPolicy" },
    { "hid.dll", "HidD_GetInputReport" }, { "hid.dll", "HidD_SetOutputReport" },
    { "hid.dll", "HidD_GetMsGenreDescriptor" },
    { "psapi.dll", "GetPerformanceInfo" },
    { "iphlpapi.dll", "CancelIPChangeNotify" },
};

static FARPROC Lookup(const char *dll, const char *name)
{
    HMODULE module = LoadLibraryA(dll);
    return module != NULL ? GetProcAddress(module, name) : NULL;
}

static void CheckExports(void)
{
    DWORD index, missing = 0;
    for (index = 0; index < sizeof(g_lookups) / sizeof(g_lookups[0]); index++) {
        if (Lookup(g_lookups[index].dll, g_lookups[index].name) == NULL) {
            if (missing == 0) Emit("XPLOOKUP: INFO missing:");
            Emit(" "); Emit(g_lookups[index].dll); Emit("!"); Emit(g_lookups[index].name);
            missing++;
        }
    }
    if (missing != 0) Emit("\r\n");
    Verdict(missing == 0, "exports");
    EmitNamed("names", sizeof(g_lookups) / sizeof(g_lookups[0])); EmitNamed("missing", missing); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  token-*: NtOpenProcessTokenEx / NtOpenThreadTokenEx.
---------------------------------------------------------------------------*/
static void CheckProcessToken(const char *name, const char *check)
{
    PFN_NtOpenProcessTokenEx open = (PFN_NtOpenProcessTokenEx)Lookup("ntdll.dll", name);
    HANDLE token = NULL, kernelToken = NULL, unused = (HANDLE)0x1234;
    NTSTATUS plain, kernelHandle, inherit, other, badPointer, badBoth;
    DWORD flags = 0xFFFFFFFF;
    BOOL ok;
    if (open == NULL) { Verdict(FALSE, check); Emit(" not exported\r\n"); return; }
    plain = open(GetCurrentProcess(), TOKEN_QUERY_, 0, &token);
    kernelHandle = open(GetCurrentProcess(), TOKEN_QUERY_, OBJ_KERNEL_HANDLE_, &kernelToken);
    if (kernelHandle >= 0) GetHandleInformation(kernelToken, &flags);
    inherit = open(GetCurrentProcess(), TOKEN_QUERY_, OBJ_INHERIT_, &unused);
    other = open(GetCurrentProcess(), TOKEN_QUERY_, OBJ_CASE_INSENSITIVE_, &unused);
    badPointer = open(GetCurrentProcess(), TOKEN_QUERY_, 0, (HANDLE *)0x10);
    badBoth = open(GetCurrentProcess(), TOKEN_QUERY_, OBJ_INHERIT_, (HANDLE *)0x10);
    ok = plain == 0 && token != NULL && kernelHandle == 0 && kernelToken != NULL &&
         (flags & HANDLE_FLAG_INHERIT_) == 0 && inherit == STATUS_INVALID_PARAMETER_ &&
         other == STATUS_INVALID_PARAMETER_ && unused == (HANDLE)0x1234 &&
         badPointer == STATUS_ACCESS_VIOLATION_ && badBoth == STATUS_INVALID_PARAMETER_;
    Verdict(ok, check);
    EmitNamedHex("plain", (DWORD)plain); EmitNamedHex("kernel-handle", (DWORD)kernelHandle);
    EmitNamed("inherited", flags & HANDLE_FLAG_INHERIT_); EmitNamedHex("inherit", (DWORD)inherit);
    EmitNamedHex("case-insensitive", (DWORD)other); EmitNamedHex("bad-pointer", (DWORD)badPointer);
    EmitNamedHex("bad-both", (DWORD)badBoth); Emit("\r\n");
    if (token != NULL) CloseHandle(token);
    if (kernelToken != NULL) CloseHandle(kernelToken);
}

static void CheckThreadToken(const char *name, const char *check)
{
    PFN_NtOpenThreadTokenEx open = (PFN_NtOpenThreadTokenEx)Lookup("ntdll.dll", name);
    HANDLE token = NULL, selfToken = NULL, threadToken = NULL, unused = (HANDLE)0x1234;
    NTSTATUS noToken, asSelf, asThread, inherit;
    BOOL ok, impersonating;
    if (open == NULL) { Verdict(FALSE, check); Emit(" not exported\r\n"); return; }
    noToken = open(GetCurrentThread(), TOKEN_QUERY_, FALSE, 0, &token);
    impersonating = ImpersonateSelf(SECURITY_IMPERSONATION_);
    asSelf = open(GetCurrentThread(), TOKEN_QUERY_, TRUE, 0, &selfToken);
    asThread = open(GetCurrentThread(), TOKEN_QUERY_, FALSE, OBJ_KERNEL_HANDLE_, &threadToken);
    inherit = open(GetCurrentThread(), TOKEN_QUERY_, FALSE, OBJ_INHERIT_, &unused);
    if (impersonating) RevertToSelf();
    ok = noToken == STATUS_NO_TOKEN_ && impersonating && asSelf == 0 && selfToken != NULL && asThread == 0 &&
         threadToken != NULL && inherit == STATUS_INVALID_PARAMETER_ && unused == (HANDLE)0x1234;
    Verdict(ok, check);
    EmitNamedHex("no-token", (DWORD)noToken); EmitNamed("impersonating", impersonating);
    EmitNamedHex("as-self", (DWORD)asSelf); EmitNamedHex("as-thread", (DWORD)asThread);
    EmitNamedHex("inherit", (DWORD)inherit); Emit("\r\n");
    if (selfToken != NULL) CloseHandle(selfToken);
    if (threadToken != NULL) CloseHandle(threadToken);
}

/*---------------------------------------------------------------------------
  intercept-*: the token services intercepted in place, as Chromium's sandbox
  intercepts them in each sandboxed process when it runs on Windows XP
  (sandbox/win/src/interception.cc PatchClientFunctions, service_resolver.cc
  ResolveTarget, service_resolver_32.cc SaveOriginalFunction/PerformPatch).
---------------------------------------------------------------------------*/
#define INTERCEPT_COPY_BYTES      16          /* what the sandbox reads and keeps */
#define INTERCEPT_PATCH_BYTES      5          /* the jmp rel32 it writes */
#define JMP_REL32_OPCODE        0xE9
#define MEM_COMMIT_RESERVE_     0x3000
#define MEM_RELEASE_            0x8000
#define PAGE_EXECUTE_READWRITE_ 0x40

/* The export's address as base::win::PEImage::GetProcAddress finds it in the
   loaded module: NULL when not exported, (FARPROC)-1 for a forwarder (an
   address inside the export directory) -- which the sandbox cannot patch. */
static FARPROC PeImageProcAddress(HMODULE module, const char *name, DWORD *imageSize)
{
    const BYTE *base = (const BYTE *)module;
    const BYTE *nt = base + *(const DWORD *)(base + 0x3C);
    DWORD exportRva = *(const DWORD *)(nt + 0x78), exportSize = *(const DWORD *)(nt + 0x7C);
    const DWORD *functions, *names;
    const WORD *ordinals;
    DWORD count, index, rva;
    *imageSize = *(const DWORD *)(nt + 0x50);                  /* OptionalHeader.SizeOfImage */
    if (exportRva == 0) return NULL;
    count = *(const DWORD *)(base + exportRva + 24);
    functions = (const DWORD *)(base + *(const DWORD *)(base + exportRva + 28));
    names = (const DWORD *)(base + *(const DWORD *)(base + exportRva + 32));
    ordinals = (const WORD *)(base + *(const DWORD *)(base + exportRva + 36));
    for (index = 0; index < count; index++) {
        if (!AnsiEqual((const char *)(base + names[index]), name)) continue;
        rva = functions[ordinals[index]];
        if (rva >= exportRva && rva < exportRva + exportSize) return (FARPROC)-1;
        return (FARPROC)(base + rva);
    }
    return NULL;
}

/* The interception in place: the entry's first bytes kept (relocated) in an
   executable thunk, the entry turned into a jump to `interceptor`. */
typedef struct {
    BYTE *entry;
    BYTE *thunk;                                   /* the original, as the sandbox keeps it */
    BYTE  saved[INTERCEPT_PATCH_BYTES];
} INTERCEPTION;

static BOOL InterceptInPlace(INTERCEPTION *interception, BYTE *entry, const void *interceptor)
{
    DWORD i, oldProtection;
    LONG relative;
    interception->entry = entry;
    interception->thunk = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT_RESERVE_, PAGE_EXECUTE_READWRITE_);
    if (interception->thunk == NULL) return FALSE;
    for (i = 0; i < INTERCEPT_COPY_BYTES; i++) interception->thunk[i] = entry[i];
    if (entry[0] == JMP_REL32_OPCODE) {
        /* "Plain old entry point patch": keep the jump, aimed where it went. */
        relative = *(const LONG *)(entry + 1) + (LONG)(entry - interception->thunk);
        *(LONG *)(interception->thunk + 1) = relative;
    }
    /* (Otherwise the 16 bytes are kept as they are: a system-service stub --
       Windows XP's mov eax / mov edx / call [edx] / ret, Windows 2000's
       mov eax / lea edx / int 2Eh / ret -- runs anywhere.) */
    if (!VirtualProtect(entry, INTERCEPT_PATCH_BYTES, PAGE_EXECUTE_READWRITE_, &oldProtection)) return FALSE;
    for (i = 0; i < INTERCEPT_PATCH_BYTES; i++) interception->saved[i] = entry[i];
    entry[0] = JMP_REL32_OPCODE;
    *(LONG *)(entry + 1) = (LONG)((const BYTE *)interceptor - (entry + INTERCEPT_PATCH_BYTES));
    VirtualProtect(entry, INTERCEPT_PATCH_BYTES, oldProtection, &oldProtection);
    FlushInstructionCache(GetCurrentProcess(), entry, INTERCEPT_PATCH_BYTES);
    return TRUE;
}

static void RemoveInterception(INTERCEPTION *interception)
{
    DWORD i, oldProtection;
    if (VirtualProtect(interception->entry, INTERCEPT_PATCH_BYTES, PAGE_EXECUTE_READWRITE_, &oldProtection)) {
        for (i = 0; i < INTERCEPT_PATCH_BYTES; i++) interception->entry[i] = interception->saved[i];
        VirtualProtect(interception->entry, INTERCEPT_PATCH_BYTES, oldProtection, &oldProtection);
        FlushInstructionCache(GetCurrentProcess(), interception->entry, INTERCEPT_PATCH_BYTES);
    }
    VirtualFree(interception->thunk, 0, MEM_RELEASE_);
}

static PFN_NtOpenProcessTokenEx g_originalOpenProcessTokenEx;   /* the thunks */
static PFN_NtOpenThreadTokenEx  g_originalOpenThreadTokenEx;
static DWORD g_interceptorCalls;

static NTSTATUS WINAPI InterceptedOpenProcessTokenEx(HANDLE process, ULONG access, ULONG attributes, HANDLE *token)
{
    g_interceptorCalls++;
    return g_originalOpenProcessTokenEx(process, access, attributes, token);
}

static NTSTATUS WINAPI InterceptedOpenThreadTokenEx(HANDLE thread, ULONG access, BOOLEAN openAsSelf,
                                                    ULONG attributes, HANDLE *token)
{
    g_interceptorCalls++;
    return g_originalOpenThreadTokenEx(thread, access, openAsSelf, attributes, token);
}

static void CheckInterception(const char *name, BOOL threadToken, const char *check)
{
    HMODULE ntdll = LoadLibraryA("ntdll.dll");
    DWORD imageSize = 0;
    FARPROC found = ntdll != NULL ? PeImageProcAddress(ntdll, name, &imageSize) : NULL;
    INTERCEPTION interception;
    HANDLE token = NULL, unused = (HANDLE)0x1234;
    NTSTATUS opened = -1, refused = -1;
    BOOL impersonating = FALSE, inImage, intercepted = FALSE;
    BYTE firstByte = 0;
    inImage = found != NULL && found != (FARPROC)-1 && (const BYTE *)found >= (const BYTE *)ntdll &&
              (const BYTE *)found < (const BYTE *)ntdll + imageSize;
    if (inImage) {
        firstByte = *(const BYTE *)found;
        g_interceptorCalls = 0;
        intercepted = InterceptInPlace(&interception, (BYTE *)found,
                                       threadToken ? (const void *)InterceptedOpenThreadTokenEx
                                                   : (const void *)InterceptedOpenProcessTokenEx);
        if (intercepted) {
            if (threadToken) {
                PFN_NtOpenThreadTokenEx open = (PFN_NtOpenThreadTokenEx)found;
                g_originalOpenThreadTokenEx = (PFN_NtOpenThreadTokenEx)interception.thunk;
                impersonating = ImpersonateSelf(SECURITY_IMPERSONATION_);
                opened = open(GetCurrentThread(), TOKEN_QUERY_, FALSE, 0, &token);
                refused = open(GetCurrentThread(), TOKEN_QUERY_, FALSE, OBJ_INHERIT_, &unused);
                if (impersonating) RevertToSelf();
            } else {
                PFN_NtOpenProcessTokenEx open = (PFN_NtOpenProcessTokenEx)found;
                g_originalOpenProcessTokenEx = (PFN_NtOpenProcessTokenEx)interception.thunk;
                impersonating = TRUE;
                opened = open(GetCurrentProcess(), TOKEN_QUERY_, 0, &token);
                refused = open(GetCurrentProcess(), TOKEN_QUERY_, OBJ_INHERIT_, &unused);
            }
            RemoveInterception(&interception);
        }
    }
    Verdict(inImage && intercepted && impersonating && g_interceptorCalls == 2 && opened == 0 && token != NULL &&
            refused == STATUS_INVALID_PARAMETER_ && unused == (HANDLE)0x1234, check);
    EmitNamed("code-in-ntdll", inImage); EmitNamed("forwarder", found == (FARPROC)-1);
    EmitNamedHex("first-byte", firstByte); EmitNamed("intercepted", intercepted);
    EmitNamed("interceptor-calls", g_interceptorCalls); EmitNamedHex("opened", (DWORD)opened);
    EmitNamedHex("inherit", (DWORD)refused); Emit("\r\n");
    if (token != NULL) CloseHandle(token);
}

/*---------------------------------------------------------------------------
  iptext: through ntdll, a few of the forms the host suite compares in full.
---------------------------------------------------------------------------*/
static void CheckIpText(void)
{
    static const WCHAR dotted[] = { '1','0','.','0','x','1','0','.','0','1','0','.','1', 0 };
    static const BYTE translated[16] = { 0,0, 0,0, 0,0, 0,0, 0xFF,0xFF, 0,0, 1,2, 3,4 };
    PFN_RtlIpv4StringToAddressW parse = (PFN_RtlIpv4StringToAddressW)Lookup("ntdll.dll", "RtlIpv4StringToAddressW");
    PFN_RtlIpv6AddressToStringA format = (PFN_RtlIpv6AddressToStringA)Lookup("ntdll.dll", "RtlIpv6AddressToStringA");
    PFN_RtlIpv4AddressToStringExA formatEx =
        (PFN_RtlIpv4AddressToStringExA)Lookup("ntdll.dll", "RtlIpv4AddressToStringExA");
    BYTE address[4] = { 0, 0, 0, 0 };
    PCWSTR stop = NULL;
    char text[64], textEx[32];
    ULONG size = sizeof(textEx);
    NTSTATUS parsed = -1, formattedEx = -1;
    BOOL ok;
    text[0] = textEx[0] = 0;
    if (parse != NULL) parsed = parse(dotted, FALSE, &stop, address);
    if (format != NULL) format(translated, text);
    if (formatEx != NULL) formattedEx = formatEx(address, 0, textEx, &size);
    ok = parsed == 0 && stop == dotted + 13 && address[0] == 10 && address[1] == 16 && address[2] == 8 &&
         address[3] == 1 && AnsiEqual(text, "::ffff:0:1.2.3.4") && formattedEx == 0 &&
         AnsiEqual(textEx, "10.16.8.1") && size == 10;
    Verdict(ok, "iptext");
    EmitNamedHex("parse", (DWORD)parsed); Emit(" format="); EmitQuoted(text);
    Emit(" format-ex-port-0="); EmitQuoted(textEx); EmitNamed("size", size); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  dep-*: the DEP policy functions, judged against the machine's own policy.
---------------------------------------------------------------------------*/
static void CheckDep(void)
{
    PFN_GetSystemDEPPolicy systemPolicy = (PFN_GetSystemDEPPolicy)Lookup("kernel32.dll", "GetSystemDEPPolicy");
    PFN_GetProcessDEPPolicy processPolicy = (PFN_GetProcessDEPPolicy)Lookup("kernel32.dll", "GetProcessDEPPolicy");
    PFN_SetProcessDEPPolicy setPolicy = (PFN_SetProcessDEPPolicy)Lookup("kernel32.dll", "SetProcessDEPPolicy");
    DWORD policy, flags = 0xFFFFFFFF, otherFlags = 0xFFFFFFFF, errorUnknown, errorAtlAlone, errorChange;
    BOOL permanent = 2, otherPermanent = 2, answered, answeredOther, unknown, atlAlone, change;
    BOOL fixedPolicy;
    if (systemPolicy == NULL || processPolicy == NULL || setPolicy == NULL) {
        Verdict(FALSE, "dep"); Emit(" not exported\r\n");
        return;
    }
    policy = systemPolicy();
    Verdict(policy == *NX_SUPPORT_POLICY_ADDRESS, "dep-system");
    EmitNamed("policy", policy); EmitNamed("shared-user-data", *NX_SUPPORT_POLICY_ADDRESS); Emit("\r\n");

    answered = processPolicy(GetCurrentProcess(), &flags, &permanent);
    answeredOther = processPolicy((HANDLE)0x12340, &otherFlags, &otherPermanent);   /* not a handle */
    fixedPolicy = policy == DEP_POLICY_ALWAYS_OFF || policy == DEP_POLICY_ALWAYS_ON;
    Verdict(answered && answeredOther && flags == otherFlags && permanent == otherPermanent &&
            (policy != DEP_POLICY_ALWAYS_OFF || (flags == 0 && permanent == TRUE)), "dep-process");
    EmitNamed("flags", flags); EmitNamed("permanent", (DWORD)permanent); EmitNamed("other-handle", answeredOther);
    Emit("\r\n");

    SetLastError(0);
    unknown = setPolicy(4);
    errorUnknown = GetLastError();
    SetLastError(0);
    atlAlone = setPolicy(2);
    errorAtlAlone = GetLastError();
    Verdict(!unknown && errorUnknown == ERROR_INVALID_PARAMETER_ && !atlAlone &&
            errorAtlAlone == ERROR_INVALID_PARAMETER_, "dep-set-refused");
    EmitNamed("flag-4-error", errorUnknown); EmitNamed("atl-alone-error", errorAtlAlone); Emit("\r\n");

    if (fixedPolicy) {
        /* under AlwaysOff / AlwaysOn no process may change its DEP setting */
        SetLastError(0);
        change = setPolicy(1);
        errorChange = GetLastError();
        Verdict(!change && errorChange == ERROR_ACCESS_DENIED_, "dep-set-fixed-policy");
        EmitNamed("result", change); EmitNamed("error", errorChange); Emit("\r\n");
    } else {
        Emit("XPLOOKUP: INFO dep-set-fixed-policy not run: the policy lets processes choose\r\n");
    }
}

/*---------------------------------------------------------------------------
  hid-*: the three report functions answer what the HID class driver answers
  for the same request on each of the machine's HID devices.
---------------------------------------------------------------------------*/
typedef struct { ULONG Data1; USHORT Data2, Data3; BYTE Data4[8]; } TEST_GUID;
typedef struct { DWORD cbSize; TEST_GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } TEST_DEVIFDATA;
typedef struct { DWORD cbSize; char DevicePath[1]; } TEST_DEVIFDETAILA;
typedef HANDLE (WINAPI *PFN_SetupDiGetClassDevsA)(const TEST_GUID *, LPCSTR, HANDLE, DWORD);
typedef BOOL (WINAPI *PFN_SetupDiEnumDeviceInterfaces)(HANDLE, PVOID, const TEST_GUID *, DWORD, TEST_DEVIFDATA *);
typedef BOOL (WINAPI *PFN_SetupDiGetDeviceInterfaceDetailA)(HANDLE, TEST_DEVIFDATA *, TEST_DEVIFDETAILA *, DWORD,
                                                            PDWORD, PVOID);
typedef BOOL (WINAPI *PFN_SetupDiDestroyDeviceInfoList)(HANDLE);

static void CheckHid(void)
{
    static const char *names[3] = { "HidD_GetInputReport", "HidD_SetOutputReport", "HidD_GetMsGenreDescriptor" };
    static const DWORD codes[3] = { 0x000B01A2, 0x000B0195, 0x000B01E6 };
    static const BOOL sendsReport[3] = { FALSE, TRUE, FALSE };
    PFN_HidD_GetHidGuid getHidGuid = (PFN_HidD_GetHidGuid)Lookup("hid.dll", "HidD_GetHidGuid");
    PFN_SetupDiGetClassDevsA getClassDevs = (PFN_SetupDiGetClassDevsA)Lookup("setupapi.dll", "SetupDiGetClassDevsA");
    PFN_SetupDiEnumDeviceInterfaces enumInterfaces =
        (PFN_SetupDiEnumDeviceInterfaces)Lookup("setupapi.dll", "SetupDiEnumDeviceInterfaces");
    PFN_SetupDiGetDeviceInterfaceDetailA getDetail =
        (PFN_SetupDiGetDeviceInterfaceDetailA)Lookup("setupapi.dll", "SetupDiGetDeviceInterfaceDetailA");
    PFN_SetupDiDestroyDeviceInfoList destroyList =
        (PFN_SetupDiDestroyDeviceInfoList)Lookup("setupapi.dll", "SetupDiDestroyDeviceInfoList");
    PFN_HidReport functions[3];
    TEST_GUID hidGuid;
    HANDLE list;
    DWORD index, function, devices = 0, mismatches = 0;

    for (function = 0; function < 3; function++) functions[function] = (PFN_HidReport)Lookup("hid.dll", names[function]);
    if (getHidGuid == NULL || getClassDevs == NULL || enumInterfaces == NULL || getDetail == NULL ||
        functions[0] == NULL || functions[1] == NULL || functions[2] == NULL) {
        Verdict(FALSE, "hid"); Emit(" functions missing\r\n");
        return;
    }
    getHidGuid(&hidGuid);
    list = getClassDevs(&hidGuid, NULL, NULL, 0x12 /* DIGCF_PRESENT | DIGCF_DEVICEINTERFACE */);
    for (index = 0; list != INVALID_HANDLE_VALUE && index < 16; index++) {
        TEST_DEVIFDATA data;
        BYTE detailBuffer[600];
        TEST_DEVIFDETAILA *detail = (TEST_DEVIFDETAILA *)detailBuffer;
        DWORD needed;
        HANDLE device;
        data.cbSize = sizeof(data);
        if (!enumInterfaces(list, NULL, &hidGuid, index, &data)) break;
        detail->cbSize = 5;
        if (!getDetail(list, &data, detail, sizeof(detailBuffer), &needed, NULL)) continue;
        device = CreateFileA(detail->DevicePath, 0, 3 /* FILE_SHARE_READ | FILE_SHARE_WRITE */, NULL,
                             OPEN_EXISTING_, 0, NULL);
        if (device == INVALID_HANDLE_VALUE) continue;
        devices++;
        for (function = 0; function < 3; function++) {
            BYTE report[64], direct[64];
            DWORD bytes, functionError, directError;
            BOOL functionResult, directResult;
            Fill(report, 0, sizeof(report));
            Fill(direct, 0, sizeof(direct));
            SetLastError(0);
            functionResult = functions[function](device, report, 8) ? TRUE : FALSE;
            functionError = GetLastError();
            SetLastError(0);
            directResult = sendsReport[function]
                ? DeviceIoControl(device, codes[function], direct, 8, NULL, 0, &bytes, NULL)
                : DeviceIoControl(device, codes[function], NULL, 0, direct, 8, &bytes, NULL);
            directError = GetLastError();
            Emit("XPLOOKUP: INFO hid-device"); EmitNamed("index", index); Emit(" "); Emit(names[function]);
            EmitNamed("result", functionResult); EmitNamed("error", functionError);
            EmitNamed("request-result", directResult != FALSE); EmitNamed("request-error", directError);
            Emit("\r\n");
            if (functionResult != (directResult != FALSE) || functionError != directError) mismatches++;
        }
        CloseHandle(device);
    }
    if (list != INVALID_HANDLE_VALUE && destroyList != NULL) destroyList(list);
    Verdict(mismatches == 0, "hid-reports");
    EmitNamed("devices", devices); EmitNamed("mismatches", mismatches); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  perfinfo-*: GetPerformanceInfo, computed again from the system information
  classes Windows XP's psapi reads (basic: the page size at 8, the physical
  pages at 0x0C; performance: the commit limit at 0x34; the process list),
  which a second call reads a moment later: the totals must match, the moving
  counters be close.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD cb;
    SIZE_T CommitTotal, CommitLimit, CommitPeak, PhysicalTotal, PhysicalAvailable, SystemCache,
           KernelTotal, KernelPaged, KernelNonpaged, PageSize;
    DWORD HandleCount, ProcessCount, ThreadCount;
} TEST_PERFORMANCE_INFORMATION;

static BOOL Near(SIZE_T a, SIZE_T b, SIZE_T tolerance)
{
    return (a > b ? a - b : b - a) <= tolerance;
}

static void CheckPerformanceInfo(void)
{
    typedef BOOL (WINAPI *PFN_GetPerformanceInfo)(TEST_PERFORMANCE_INFORMATION *, DWORD);
    PFN_GetPerformanceInfo getPerformanceInfo = (PFN_GetPerformanceInfo)Lookup("psapi.dll", "GetPerformanceInfo");
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)Lookup("ntdll.dll", "NtQuerySystemInformation");
    TEST_PERFORMANCE_INFORMATION info;
    BYTE basic[0x2C], performance[0x138];
    ULONG listBytes = 0x10000, returned = 0, offset = 0, processes = 0, threads = 0;
    BYTE *list;
    DWORD shortError;
    BOOL shortResult, result, ok;

    if (getPerformanceInfo == NULL || query == NULL) { Verdict(FALSE, "perfinfo"); Emit(" not exported\r\n"); return; }
    SetLastError(0);
    shortResult = getPerformanceInfo(&info, sizeof(info) - 1);
    shortError = GetLastError();
    Verdict(!shortResult && shortError == ERROR_BAD_LENGTH_, "perfinfo-short");
    EmitNamed("result", shortResult); EmitNamed("error", shortError); Emit("\r\n");

    Fill(&info, 0xCC, sizeof(info));
    result = getPerformanceInfo(&info, sizeof(info));
    query(0 /* SystemBasicInformation */, basic, sizeof(basic), NULL);
    query(2 /* SystemPerformanceInformation */, performance, sizeof(performance), NULL);
    list = (BYTE *)LocalAlloc(0, listBytes);
    if (list != NULL && query(5 /* SystemProcessInformation */, list, listBytes, &returned) >= 0) {
        for (;;) {
            processes++;
            threads += *(ULONG *)(list + offset + 4);
            if (*(ULONG *)(list + offset) == 0) break;
            offset += *(ULONG *)(list + offset);
        }
    }
    if (list != NULL) LocalFree(list);
    ok = result && info.cb == sizeof(info) && info.PageSize == *(ULONG *)(basic + 8) &&
         info.PhysicalTotal == *(ULONG *)(basic + 0x0C) && info.CommitLimit == *(ULONG *)(performance + 0x34) &&
         Near(info.ProcessCount, processes, 3) && Near(info.ThreadCount, threads, 30) &&
         info.HandleCount > 0 && info.KernelTotal == info.KernelPaged + info.KernelNonpaged;
    Verdict(ok, "perfinfo");
    EmitNamed("cb", info.cb); EmitNamed("page-size", (DWORD)info.PageSize);
    EmitNamed("physical-total", (DWORD)info.PhysicalTotal); EmitNamed("commit-limit", (DWORD)info.CommitLimit);
    EmitNamed("processes", info.ProcessCount); EmitNamed("listed", processes);
    EmitNamed("threads", info.ThreadCount); EmitNamed("listed-threads", threads);
    EmitNamed("handles", info.HandleCount); Emit("\r\n");

    /* the file cache class as each system serves it (recorded) */
    {
        BYTE cache[0x40];
        ULONG sizes[3] = { 0x24, 0x20, 0x1C }, index, cacheReturned;
        NTSTATUS cacheStatus;
        for (index = 0; index < 3; index++) {
            Fill(cache, 0xCC, sizeof(cache));
            cacheReturned = 0xFFFF;
            cacheStatus = query(21 /* SystemFileCacheInformation */, cache, sizes[index], &cacheReturned);
            Emit("XPLOOKUP: INFO file-cache"); EmitNamed("size", sizes[index]);
            EmitNamedHex("status", (DWORD)cacheStatus); EmitNamed("returned", cacheReturned);
            EmitNamedHex("current", *(ULONG *)cache); EmitNamedHex("at-0x14", *(ULONG *)(cache + 0x14));
            EmitNamedHex("at-0x20", *(ULONG *)(cache + 0x20)); EmitNamed("system-cache", (DWORD)info.SystemCache);
            Emit("\r\n");
        }
    }
}

/*---------------------------------------------------------------------------
  cancel-notify: CancelIPChangeNotify against the IP driver's own answer.
  The OVERLAPPED records live as long as the process: a request the driver
  does not cancel stays pending until the next address change.
---------------------------------------------------------------------------*/
typedef struct { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; } TEST_OVERLAPPED;
typedef DWORD (WINAPI *PFN_NotifyAddrChange)(HANDLE *, TEST_OVERLAPPED *);
typedef BOOL  (WINAPI *PFN_CancelIPChangeNotify)(TEST_OVERLAPPED *);

#define ERROR_IO_PENDING_        997
#define WAIT_OBJECT_0_           0
#define CANCEL_WAIT_MS           1500

static TEST_OVERLAPPED g_cancelledByFunction, g_cancelledDirectly;

/* How a pending request ended within the wait: 0 = still pending, else the
   GetOverlappedResult error (0 when it completed successfully). */
static DWORD RequestOutcome(HANDLE handle, TEST_OVERLAPPED *overlapped, DWORD *waitResult)
{
    DWORD bytes;
    *waitResult = WaitForSingleObject(overlapped->hEvent, CANCEL_WAIT_MS);
    if (*waitResult != WAIT_OBJECT_0_) return 0;
    SetLastError(0);
    return GetOverlappedResult(handle, overlapped, &bytes, FALSE) ? 0 : GetLastError();
}

static void CheckCancelNotify(void)
{
    PFN_NotifyAddrChange notify = (PFN_NotifyAddrChange)Lookup("iphlpapi.dll", "NotifyAddrChange");
    PFN_CancelIPChangeNotify cancel = (PFN_CancelIPChangeNotify)Lookup("iphlpapi.dll", "CancelIPChangeNotify");
    HANDLE handleA = NULL, handleB = NULL;
    TEST_OVERLAPPED *pointerB = &g_cancelledDirectly;
    DWORD issuedA, issuedB, functionError, directError, bytes, waitA, waitB, outcomeA, outcomeB;
    BOOL functionResult, directResult;
    if (notify == NULL || cancel == NULL) { Verdict(FALSE, "cancel-notify"); Emit(" not exported\r\n"); return; }

    g_cancelledByFunction.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_cancelledDirectly.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    issuedA = notify(&handleA, &g_cancelledByFunction);
    SetLastError(0);
    functionResult = cancel(&g_cancelledByFunction);
    functionError = GetLastError();
    outcomeA = RequestOutcome(handleA, &g_cancelledByFunction, &waitA);

    issuedB = notify(&handleB, &g_cancelledDirectly);
    SetLastError(0);
    directResult = DeviceIoControl(handleB, 0x001200A4, &pointerB, sizeof(pointerB), NULL, 0, &bytes, NULL);
    directError = GetLastError();
    outcomeB = RequestOutcome(handleB, &g_cancelledDirectly, &waitB);

    Verdict(issuedA == ERROR_IO_PENDING_ && issuedB == ERROR_IO_PENDING_ &&
            (functionResult != FALSE) == (directResult != FALSE) && functionError == directError &&
            (waitA == WAIT_OBJECT_0_) == (waitB == WAIT_OBJECT_0_) && outcomeA == outcomeB, "cancel-notify");
    EmitNamed("issued", issuedA); EmitNamed("result", functionResult != FALSE); EmitNamed("error", functionError);
    EmitNamed("ended", waitA == WAIT_OBJECT_0_); EmitNamed("outcome", outcomeA);
    EmitNamed("driver-result", directResult != FALSE); EmitNamed("driver-error", directError);
    EmitNamed("driver-ended", waitB == WAIT_OBJECT_0_); EmitNamed("driver-outcome", outcomeB); Emit("\r\n");
}

void start(void)
{
    CheckExports();
    CheckProcessToken("NtOpenProcessTokenEx", "token-process");
    CheckProcessToken("ZwOpenProcessTokenEx", "token-process-zw");
    CheckThreadToken("NtOpenThreadTokenEx", "token-thread");
    CheckThreadToken("ZwOpenThreadTokenEx", "token-thread-zw");
    CheckInterception("NtOpenProcessTokenEx", FALSE, "intercept-process");
    CheckInterception("NtOpenThreadTokenEx", TRUE, "intercept-thread");
    CheckIpText();
    CheckDep();
    CheckHid();
    CheckPerformanceInfo();
    CheckCancelNotify();
    Emit("XPLOOKUP: RESULT"); EmitNamed("pass", (DWORD)g_passed); EmitNamed("fail", (DWORD)g_failed); Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
