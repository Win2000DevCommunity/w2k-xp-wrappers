/*===========================================================================
  pintest.c -- PINTEST.EXE: on-target test that ExWrapper's foundation
               modules -- ExCore, ExNtdll, ExKernel -- stay mapped for the
               life of a process (core/excore.c,
               ExCorePinModuleForProcessLifetime).

  They hold process-wide state (ExNtdll: the vectored exception handlers, the
  activation contexts, the keyed events threads are parked on; ExKernel: the
  loader calls kernel32 makes once the Side-by-Side layer has started) and
  other modules keep pointers into them. The program imports user32, so the
  ExCompat resident is loaded into it from user32's start-up and loads
  ExKernel from there -- the way every Windows program on the machine gets
  them, and the way Windows 2000's Synchronization Manager (mobsync.exe) got
  them when it found ExNtdll unmapped at its exit. Checks:
    counts    each of the three is loaded with its loader count pinned
              (0xFFFF, as Windows XP's LdrAddRefDll(LDR_ADDREF_DLL_PIN)
              leaves a module);
    unload    a LoadLibrary / FreeLibrary pair on ExKernel, then on ExNtdll,
              leaves all three mapped, and a Windows XP function served by
              ExNtdll (through kernel32 and ntdll's forwarders) still runs.
  One "PINTEST: PASS|FAIL <check>" line per check, console and COM1;
  "PINTEST: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failures. It uses only functions Windows 2000 has, so it runs before an
  upgrade as well as after one.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(PVOID);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(PVOID);
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);      /* user32: the resident comes with it */

#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define LOAD_COUNT_PINNED      0xFFFFu
#define PEB_LOADER_LOCK        0xA0
#define PEB_LOADER_DATA        0x0C
#define LOADER_DATA_LOAD_ORDER 0x0C
#define ENTRY_DLL_BASE         0x18
#define ENTRY_LOAD_COUNT       0x38

static int g_passed, g_failed;

static void Emit(const char *text)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    DWORD length = 0, written;
    HANDLE port;
    int attempt;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) {
            WriteFile(port, text, length, &written, NULL);
            CloseHandle(port);
            return;
        }
        Sleep(4);
    }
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

static void Verdict(BOOL ok, const char *check)
{
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "PINTEST: PASS " : "PINTEST: FAIL ");
    Emit(check);
    Emit("\n");
}

/* The loader count of a loaded module (0 when it is not loaded), read
   under the loader lock. */
static DWORD LoadCountOf(HMODULE module)
{
    BYTE *peb, *loaderData, *head, *link;
    DWORD count = 0;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    if (module == NULL) return 0;
    EnterCriticalSection(*(PVOID *)(peb + PEB_LOADER_LOCK));
    loaderData = *(BYTE **)(peb + PEB_LOADER_DATA);
    head = loaderData + LOADER_DATA_LOAD_ORDER;
    for (link = *(BYTE **)head; link != head; link = *(BYTE **)link)
        if (*(HMODULE *)(link + ENTRY_DLL_BASE) == module) { count = *(USHORT *)(link + ENTRY_LOAD_COUNT); break; }
    LeaveCriticalSection(*(PVOID *)(peb + PEB_LOADER_LOCK));
    return count;
}

void start(void)
{
    static const WCHAR kExCore[] = { 'E','x','C','o','r','e','.','d','l','l', 0 };
    static const WCHAR kExNtdll[] = { 'E','x','N','t','d','l','l','.','d','l','l', 0 };
    static const WCHAR kExKernel[] = { 'E','x','K','e','r','n','e','l','.','d','l','l', 0 };
    static const WCHAR *const names[3] = { kExCore, kExNtdll, kExKernel };
    static const char *const labels[3] = { "ExCore", "ExNtdll", "ExKernel" };
    typedef PVOID (WINAPI *PFN_RtlGetCurrentPeb)(void);
    BOOL pinned = TRUE, stillMapped = TRUE;
    HMODULE module;
    int index;

    (void)GetSystemMetrics(0);
    for (index = 0; index < 3; index++) {
        DWORD count = LoadCountOf(GetModuleHandleW(names[index]));
        Emit("PINTEST: INFO ");
        Emit(labels[index]);
        Emit(" load count ");
        EmitHex(count);
        Emit("\n");
        if (count != LOAD_COUNT_PINNED) pinned = FALSE;
    }
    Verdict(pinned, "counts (ExCore, ExNtdll and ExKernel pinned: 0xFFFF)");

    /* a LoadLibrary / FreeLibrary pair on each of the two that import the others */
    module = LoadLibraryW(kExKernel);
    if (module != NULL) FreeLibrary(module);
    module = LoadLibraryW(kExNtdll);
    if (module != NULL) FreeLibrary(module);
    for (index = 0; index < 3; index++)
        if (GetModuleHandleW(names[index]) == NULL) {
            stillMapped = FALSE;
            Emit("PINTEST: INFO unmapped after the pair: ");
            Emit(labels[index]);
            Emit("\n");
        }
    if (stillMapped) {
        /* ntdll's RtlGetCurrentPeb, a Windows XP function the augmented ntdll
           forwards to ExNtdll: still answers */
        PFN_RtlGetCurrentPeb getPeb = (PFN_RtlGetCurrentPeb)GetProcAddress(GetModuleHandleW(kExNtdll),
                                                                           "RtlGetCurrentPeb");
        PVOID peb;
        __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
        stillMapped = getPeb != NULL && getPeb() == peb;
    }
    for (index = 0; index < 3; index++) {
        Emit("PINTEST: INFO after the pair, ");
        Emit(labels[index]);
        Emit(" load count ");
        EmitHex(LoadCountOf(GetModuleHandleW(names[index])));
        Emit("\n");
    }
    Verdict(stillMapped, "unload (a LoadLibrary / FreeLibrary pair leaves all three mapped and working)");
    Emit("PINTEST: RESULT pass=");
    { char digit[2] = { (char)('0' + g_passed), 0 }; Emit(digit); }
    Emit(" fail=");
    { char digit[2] = { (char)('0' + g_failed), 0 }; Emit(digit); }
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
