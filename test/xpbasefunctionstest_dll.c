/*===========================================================================
  xpbasefunctionstest_dll.c -- CALLOUT.DLL: what a DLL's entry point sees, for
                               XPBASEFN.EXE (xpbasefunctionstest.c).

  Each time the loader calls the entry point, it asks ntdll's
  RtlIsThreadWithinLoaderCallout and RtlDllShutdownInProgress, and notes the
  answers by the reason of the call.
===========================================================================*/
#include "excore.h"
#include "xpbasefunctionstest.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetEnvironmentVariableW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI OpenEventW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);

typedef BOOLEAN (WINAPI *ASK)(void);

static CALLOUT_ANSWERS  g_ownAnswers;
static CALLOUT_ANSWERS *g_answers = &g_ownAnswers;

/* Where the answers are kept: the DLL's own memory, or memory the program outlives. */
CALLOUT_ANSWERS *WINAPI CalloutAnswers(CALLOUT_ANSWERS *otherPlace)
{
    if (otherPlace != NULL) { *otherPlace = *g_answers; g_answers = otherPlace; }
    return g_answers;
}

BOOL WINAPI DllEntry(HMODULE module, DWORD reason, PVOID reserved)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    ASK isWithinCallout = (ASK)GetProcAddress(ntdll, "RtlIsThreadWithinLoaderCallout");
    ASK isShuttingDown = (ASK)GetProcAddress(ntdll, "RtlDllShutdownInProgress");

    (void)module; (void)reserved;
    if (reason >= CALLOUT_REASONS || isWithinCallout == NULL || isShuttingDown == NULL) return TRUE;
    g_answers->WithinCallout[reason] = isWithinCallout();
    g_answers->ShuttingDown[reason] = isShuttingDown();
    g_answers->Calls[reason]++;

    if (reason == CALLOUT_PROCESS_ATTACH) {
        /* A DLL that loads another one while it starts is still starting afterwards. */
        HMODULE another = LoadLibraryW(L"avifil32.dll");
        HANDLE inside = OpenEventW(EVENT_ALL, FALSE, CALLOUT_INSIDE_EVENT), goOn = OpenEventW(EVENT_ALL, FALSE, CALLOUT_GO_ON_EVENT);
        g_answers->AfterNestedLoad = isWithinCallout();
        if (another != NULL) FreeLibrary(another);
        g_answers->AfterNestedFree = isWithinCallout();
        /* Another thread asks the same question meanwhile. */
        if (inside != NULL && goOn != NULL) { SetEvent(inside); WaitForSingleObject(goOn, 10000); }
        if (inside != NULL) CloseHandle(inside);
        if (goOn != NULL) CloseHandle(goOn);
    }
    return TRUE;
}
