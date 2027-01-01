/*============================================================================
 * exole_initspy.c -- CoRegisterInitializeSpy / CoRevokeInitializeSpy for
 *                    Windows 2000 (ole32 additions of Windows XP).
 *
 * An "initialize spy" (IInitializeSpy) lets a component watch COM being
 * initialized and uninitialized on a thread: Office 2010's MSO.DLL registers
 * one on its threads, which is why it imports both functions by name -- without
 * them no Office 2010 application can load MSO.DLL at all.
 *
 * Windows XP's behaviour, recovered by reverse-engineering ole32 5.1.2600.5512:
 *
 *   CoRegisterInitializeSpy(pSpy, puliCookie)
 *     - E_INVALIDARG when either argument is NULL; *puliCookie is first set to
 *       {0xFFFFFFFF, 0xFFFFFFFF};
 *     - the spy is QueryInterface'd for IID_IInitializeSpy (that reference is
 *       the one kept); a failing QueryInterface's HRESULT is returned;
 *     - spies are per thread: each registration is pushed onto the FRONT of the
 *       calling thread's list, so the most recently registered spy is notified
 *       first;
 *     - the cookie is {LowPart = the thread's registration sequence number
 *       (0, 1, 2 ...), HighPart = the registering thread's id}.
 *   CoRevokeInitializeSpy(uliCookie)
 *     - E_INVALIDARG unless called on the registering thread for a cookie that
 *       is still registered; otherwise releases the spy and returns S_OK. A
 *       revocation from inside a notification is safe: list entries carry a
 *       reference count and are unlinked only when no notification holds them.
 *   CoInitializeEx / CoUninitialize
 *     - after argument validation, CoInitializeEx calls every spy's
 *       PreInitialize(dwCoInit, cComInits); after the initialization it calls
 *       PostInitialize(hr, dwCoInit, cComInits) on every spy, each spy's return
 *       value becoming the HRESULT passed to the next and finally returned to
 *       the caller;
 *     - CoUninitialize calls PreUninitialize(cComInits) before and
 *       PostUninitialize(cComInits) after;
 *     - cComInits is the thread's COM initialization count at the moment of the
 *       call (ole32's per-thread SOleTlsData.cComInits), read afresh for every
 *       notification; each spy is AddRef'd around its call.
 *
 * Windows 2000's ole32 has none of this. This file keeps each thread's spy list
 * itself (a TLS slot of ExOle) and delivers the notifications by hot-patching
 * ole32's CoInitializeEx and CoUninitialize in memory -- the very mechanism
 * Microsoft built those functions for: every Windows 2000 ole32 export is
 * compiled hot-patchable, i.e. it begins with the 2-byte no-op "mov eax,eax"
 * (8B C0) and is preceded by five bytes of padding. The padding receives a
 * near jump to the wrapper, then the 2-byte no-op is replaced -- in one atomic
 * store -- by a short jump to the padding. No instruction anyone may be
 * executing is ever torn, and the genuine function continues unchanged at
 * entry + 2. ole32 also reaches these two entry points from CoInitialize,
 * OleInitialize and OleUninitialize, so every way of initializing COM is seen,
 * as on XP. Nothing on disk changes.
 *
 * The hooks are installed on the first registration in a process, and ExOle
 * pins itself in memory once they are (the patched ole32 calls into it). If the
 * running ole32 does not have the hot-patch layout (a build this was not made
 * for), registration still works exactly as above; only the notifications are
 * then not delivered -- reported once through the debugger output.
 *
 * The thread COM initialization count comes from ole32's own per-thread data,
 * TEB->ReservedForOle (TEB+0xF80) -> SOleTlsData.cComInits (+0x18): the field
 * Windows 2000's CoInitializeEx increments and CoUninitialize decrements (and
 * the same field XP passes to the spies).
 *============================================================================*/
#include "excore.h"

typedef LONG HRESULT;
typedef struct { DWORD data1; USHORT data2, data3; BYTE data4[8]; } EXOLE_GUID;
typedef union { struct { DWORD LowPart; DWORD HighPart; } s; ULONGLONG QuadPart; } EXOLE_ULARGE_INTEGER;

#define EXOLE_S_OK            ((HRESULT)0x00000000)
#define EXOLE_E_INVALIDARG    ((HRESULT)0x80070057)
#define EXOLE_E_OUTOFMEMORY   ((HRESULT)0x8007000E)
#define EXOLE_CO_E_INIT_TLS   ((HRESULT)0x80004006)

#define EXOLE_TLS_OUT_OF_INDEXES     0xFFFFFFFFu
#define EXOLE_PAGE_EXECUTE_READWRITE 0x40u
#define EXOLE_COINIT_VALID_FLAGS     0x0Eu      /* APARTMENTTHREADED|DISABLE_OLE1DDE|SPEED_OVER_MEMORY */
#define EXOLE_TEB_RESERVED_FOR_OLE   0xF80u
#define EXOLE_SOLETLS_COM_INITS      0x18u

__declspec(dllimport) DWORD   WINAPI TlsAlloc(void);
__declspec(dllimport) PVOID   WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL    WINAPI TlsSetValue(DWORD index, PVOID value);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID address, SIZE_T size, DWORD protection,
                                                    DWORD *oldProtection);
__declspec(dllimport) BOOL    WINAPI FlushInstructionCache(HANDLE process, LPCVOID address, SIZE_T size);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) VOID    WINAPI OutputDebugStringA(LPCSTR text);

/* IInitializeSpy (objidl.h): IUnknown, then the four notifications. */
typedef struct EXOLE_INITIALIZE_SPY EXOLE_INITIALIZE_SPY;
typedef struct EXOLE_INITIALIZE_SPY_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXOLE_INITIALIZE_SPY *self, const EXOLE_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EXOLE_INITIALIZE_SPY *self);
    ULONG   (WINAPI *Release)(EXOLE_INITIALIZE_SPY *self);
    HRESULT (WINAPI *PreInitialize)(EXOLE_INITIALIZE_SPY *self, DWORD coInit, DWORD currentApartmentReferences);
    HRESULT (WINAPI *PostInitialize)(EXOLE_INITIALIZE_SPY *self, HRESULT coInitResult, DWORD coInit,
                                     DWORD newApartmentReferences);
    HRESULT (WINAPI *PreUninitialize)(EXOLE_INITIALIZE_SPY *self, DWORD currentApartmentReferences);
    HRESULT (WINAPI *PostUninitialize)(EXOLE_INITIALIZE_SPY *self, DWORD newApartmentReferences);
} EXOLE_INITIALIZE_SPY_VTBL;
struct EXOLE_INITIALIZE_SPY { const EXOLE_INITIALIZE_SPY_VTBL *vtbl; };

/* IID_IInitializeSpy {00000034-0000-0000-C000-000000000046} */
static const EXOLE_GUID kIidInitializeSpy =
    { 0x00000034, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* One registration on a thread. `references` is 1 while registered plus one
   per notification in progress over the entry; the entry is unlinked and freed
   when it drops to zero. */
typedef struct EXOLE_SPY_ENTRY {
    struct EXOLE_SPY_ENTRY *next;
    struct EXOLE_SPY_ENTRY *previous;
    LONG                    references;
    DWORD                   cookie;          /* the cookie's LowPart                    */
    EXOLE_INITIALIZE_SPY   *spy;             /* NULL once revoked                       */
} EXOLE_SPY_ENTRY;

typedef struct EXOLE_THREAD_SPIES {
    EXOLE_SPY_ENTRY *first;                  /* most recently registered first          */
    DWORD            nextCookie;             /* XP: starts at 0, never wraps to reuse   */
} EXOLE_THREAD_SPIES;

typedef HRESULT (WINAPI *EXOLE_PFN_CoInitializeEx)(LPVOID reserved, DWORD coInit);
typedef VOID    (WINAPI *EXOLE_PFN_CoUninitialize)(void);

static DWORD volatile    g_spySlot = EXOLE_TLS_OUT_OF_INDEXES;
static LONG volatile     g_spySlotState;     /* 0 none, 1 allocating, 2 ready, -1 failed */
static LONG volatile     g_hookState;        /* 0 not installed, 1 installing, 2 settled  */
static EXOLE_PFN_CoInitializeEx g_genuineCoInitializeEx;   /* entry + 2 of the patched function */
static EXOLE_PFN_CoUninitialize g_genuineCoUninitialize;

/*---------------------------------------------------------------------------
  Per-thread state.
---------------------------------------------------------------------------*/
static BOOL ExOleEnsureSpySlot(void)
{
    LONG state = g_spySlotState;
    if (state == 2) return TRUE;
    if (state == -1) return FALSE;
    if (InterlockedCompareExchange(&g_spySlotState, 1, 0) == 0) {
        DWORD slot = TlsAlloc();
        g_spySlot = slot;
        InterlockedExchange(&g_spySlotState, slot != EXOLE_TLS_OUT_OF_INDEXES ? 2 : -1);
    } else {
        ULONG rounds = 0;
        while (g_spySlotState == 1 && ExSpinWait(&rounds)) { }
    }
    return g_spySlotState == 2;
}

static EXOLE_THREAD_SPIES *ExOleThreadSpies(BOOL create)
{
    EXOLE_THREAD_SPIES *spies;
    if (g_spySlotState != 2) {
        if (!create || !ExOleEnsureSpySlot()) return NULL;
    }
    spies = (EXOLE_THREAD_SPIES *)TlsGetValue(g_spySlot);
    if (spies == NULL && create) {
        spies = (EXOLE_THREAD_SPIES *)HeapAlloc(GetProcessHeap(), 0x00000008 /* HEAP_ZERO_MEMORY */,
                                                sizeof(EXOLE_THREAD_SPIES));
        if (spies != NULL && !TlsSetValue(g_spySlot, spies)) {
            HeapFree(GetProcessHeap(), 0, spies);
            spies = NULL;
        }
    }
    return spies;
}

/* ole32's COM initialization count for this thread (SOleTlsData.cComInits). */
static DWORD ExOleThreadComInitializations(void)
{
    const BYTE *oleThreadData;
    __asm__ __volatile__("movl %%fs:0xF80, %0" : "=r"(oleThreadData));   /* TEB.ReservedForOle */
    return oleThreadData != NULL ? *(const DWORD *)(oleThreadData + EXOLE_SOLETLS_COM_INITS) : 0;
}

/* Drop one reference on an entry; unlink and free it at zero. */
static void ExOleReleaseEntry(EXOLE_THREAD_SPIES *spies, EXOLE_SPY_ENTRY *entry)
{
    if (--entry->references != 0) return;
    if (entry->next != NULL) entry->next->previous = entry->previous;
    if (entry->previous != NULL) entry->previous->next = entry->next;
    if (spies->first == entry) spies->first = entry->next;
    HeapFree(GetProcessHeap(), 0, entry);
}

/*---------------------------------------------------------------------------
  Notifications (XP's sequence: front to back, the spy AddRef'd around its
  call, cComInits read afresh for each call, PostInitialize results chained).
---------------------------------------------------------------------------*/
typedef enum {
    EXOLE_PRE_INITIALIZE, EXOLE_POST_INITIALIZE, EXOLE_PRE_UNINITIALIZE, EXOLE_POST_UNINITIALIZE
} EXOLE_NOTIFICATION;

static HRESULT ExOleNotifySpies(EXOLE_THREAD_SPIES *spies, EXOLE_NOTIFICATION notification,
                                DWORD coInit, HRESULT result)
{
    EXOLE_SPY_ENTRY *entry = spies->first;
    while (entry != NULL) {
        EXOLE_SPY_ENTRY *next;
        EXOLE_INITIALIZE_SPY *spy = entry->spy;
        entry->references++;                       /* survives a revocation from the callback */
        if (spy != NULL) {
            spy->vtbl->AddRef(spy);
            switch (notification) {
            case EXOLE_PRE_INITIALIZE:
                spy->vtbl->PreInitialize(spy, coInit, ExOleThreadComInitializations());
                break;
            case EXOLE_POST_INITIALIZE:
                result = spy->vtbl->PostInitialize(spy, result, coInit, ExOleThreadComInitializations());
                break;
            case EXOLE_PRE_UNINITIALIZE:
                spy->vtbl->PreUninitialize(spy, ExOleThreadComInitializations());
                break;
            case EXOLE_POST_UNINITIALIZE:
                spy->vtbl->PostUninitialize(spy, ExOleThreadComInitializations());
                break;
            }
            spy->vtbl->Release(spy);
        }
        next = entry->next;                        /* read before the entry may be freed */
        ExOleReleaseEntry(spies, entry);
        entry = next;
    }
    return result;
}

/*---------------------------------------------------------------------------
  The ole32 wrappers the hot patches jump to.
---------------------------------------------------------------------------*/
static HRESULT WINAPI ExOleHookedCoInitializeEx(LPVOID reserved, DWORD coInit)
{
    EXOLE_THREAD_SPIES *spies;
    /* Invalid arguments are refused by ole32 before any spy hears of the call. */
    if (reserved != NULL || (coInit & EXOLE_COINIT_VALID_FLAGS) != coInit ||
        (spies = ExOleThreadSpies(FALSE)) == NULL || spies->first == NULL)
        return g_genuineCoInitializeEx(reserved, coInit);
    ExOleNotifySpies(spies, EXOLE_PRE_INITIALIZE, coInit, EXOLE_S_OK);
    return ExOleNotifySpies(spies, EXOLE_POST_INITIALIZE, coInit, g_genuineCoInitializeEx(reserved, coInit));
}

static VOID WINAPI ExOleHookedCoUninitialize(void)
{
    EXOLE_THREAD_SPIES *spies = ExOleThreadSpies(FALSE);
    if (spies == NULL || spies->first == NULL) {
        g_genuineCoUninitialize();
        return;
    }
    ExOleNotifySpies(spies, EXOLE_PRE_UNINITIALIZE, 0, EXOLE_S_OK);
    g_genuineCoUninitialize();
    ExOleNotifySpies(spies, EXOLE_POST_UNINITIALIZE, 0, EXOLE_S_OK);
}

/*---------------------------------------------------------------------------
  Hot patching.
---------------------------------------------------------------------------*/

/* Does the function at `entry` have the hot-patch layout: a 2-byte no-op
   ("mov eax,eax" -- Windows 2000 -- or "mov edi,edi") preceded by five bytes of
   padding (nop or int3)? */
static BOOL ExOleIsHotPatchable(const BYTE *entry)
{
    int i;
    if (entry == NULL || entry[0] != 0x8B || (entry[1] != 0xC0 && entry[1] != 0xFF)) return FALSE;
    for (i = 1; i <= 5; i++)
        if (entry[-i] != 0x90 && entry[-i] != 0xCC) return FALSE;
    return TRUE;
}

/* Route the hot-patchable function at `entry` (checked by the caller) to
   `wrapper`. The genuine function continues, unchanged, at entry + 2. */
static BOOL ExOleHotPatch(BYTE *entry, PVOID wrapper)
{
    DWORD oldProtection, ignored;
    ULONG_PTR containing;
    LONG displacement;
    int i;

    if (!VirtualProtect(entry - 5, 7, EXOLE_PAGE_EXECUTE_READWRITE, &oldProtection)) return FALSE;

    /* 1. The padding: jmp rel32 to the wrapper (nothing executes these bytes). */
    displacement = (LONG)((ULONG_PTR)wrapper - (ULONG_PTR)entry);   /* from the end of the 5-byte jmp */
    entry[-5] = 0xE9;
    for (i = 0; i < 4; i++) entry[-4 + i] = (BYTE)((ULONG)displacement >> (8 * i));

    /* 2. The entry: "jmp short -7" (EB F9) replaces the 2-byte no-op in a single
          aligned store, so a thread executing it sees either instruction whole. */
    containing = (ULONG_PTR)entry & ~(ULONG_PTR)3;
    if ((ULONG_PTR)entry - containing <= 2) {
        LONG volatile *word = (LONG volatile *)containing;
        unsigned shift = (unsigned)(((ULONG_PTR)entry - containing) * 8);
        LONG before, after;
        do {
            before = *word;
            after = (LONG)(((ULONG)before & ~(0xFFFFu << shift)) | (0xF9EBu << shift));
        } while (InterlockedCompareExchange(word, after, before) != before);
    } else {
        *(volatile USHORT *)entry = 0xF9EB;            /* naturally aligned 16-bit store */
    }
    VirtualProtect(entry - 5, 7, oldProtection, &ignored);
    FlushInstructionCache(GetCurrentProcess(), entry - 5, 7);
    return TRUE;
}

static void ExOleInstallNotificationHooks(void)
{
    static const WCHAR kOle32[] = { 'o','l','e','3','2','.','d','l','l', 0 };
    static const WCHAR kExOle[] = { 'E','x','O','l','e','.','d','l','l', 0 };
    HMODULE ole32;
    BYTE *coInitializeEx, *coUninitialize;

    if (g_hookState == 2) return;
    if (InterlockedCompareExchange(&g_hookState, 1, 0) != 0) {
        ULONG rounds = 0;
        while (g_hookState == 1 && ExSpinWait(&rounds)) { }
        return;
    }
    ole32 = GetModuleHandleW(kOle32);
    coInitializeEx = ole32 ? (BYTE *)GetProcAddress(ole32, "CoInitializeEx") : NULL;
    coUninitialize = ole32 ? (BYTE *)GetProcAddress(ole32, "CoUninitialize") : NULL;
    /* Both entry points must be patchable before either is patched, so the
       notifications always come in matched pairs. */
    if (ExOleIsHotPatchable(coInitializeEx) && ExOleIsHotPatchable(coUninitialize)) {
        LoadLibraryW(kExOle);                          /* pinned: ole32 now calls into us */
        g_genuineCoInitializeEx = (EXOLE_PFN_CoInitializeEx)(coInitializeEx + 2);
        g_genuineCoUninitialize = (EXOLE_PFN_CoUninitialize)(coUninitialize + 2);
        if (ExOleHotPatch(coInitializeEx, (PVOID)ExOleHookedCoInitializeEx))
            ExOleHotPatch(coUninitialize, (PVOID)ExOleHookedCoUninitialize);
    } else {
        OutputDebugStringA("ExOle: ole32 CoInitializeEx/CoUninitialize are not hot-patchable in this "
                           "build; initialize spies are registered but receive no notifications\n");
    }
    InterlockedExchange(&g_hookState, 2);
}

/*---------------------------------------------------------------------------
  The ole32 entry points.
---------------------------------------------------------------------------*/
HRESULT WINAPI ExOleCoRegisterInitializeSpy(EXOLE_INITIALIZE_SPY *pSpy, EXOLE_ULARGE_INTEGER *puliCookie)
{
    EXOLE_THREAD_SPIES *spies;
    EXOLE_INITIALIZE_SPY *spy = NULL;
    EXOLE_SPY_ENTRY *entry;
    HRESULT result;

    if (pSpy == NULL || puliCookie == NULL) return EXOLE_E_INVALIDARG;
    puliCookie->s.LowPart = 0xFFFFFFFFu;
    puliCookie->s.HighPart = 0xFFFFFFFFu;
    spies = ExOleThreadSpies(TRUE);
    if (spies == NULL) return EXOLE_CO_E_INIT_TLS;

    result = pSpy->vtbl->QueryInterface(pSpy, &kIidInitializeSpy, (void **)&spy);
    if (result < 0) return result;
    if (spies->nextCookie == 0xFFFFFFFFu) {            /* the sequence would wrap: XP refuses */
        spy->vtbl->Release(spy);
        return EXOLE_E_OUTOFMEMORY;
    }
    entry = (EXOLE_SPY_ENTRY *)HeapAlloc(GetProcessHeap(), 0x00000008, sizeof(EXOLE_SPY_ENTRY));
    if (entry == NULL) {
        spy->vtbl->Release(spy);
        return EXOLE_E_OUTOFMEMORY;
    }
    ExOleInstallNotificationHooks();

    entry->references = 1;
    entry->cookie = spies->nextCookie++;
    entry->spy = spy;                                  /* the QueryInterface reference */
    entry->next = spies->first;
    if (spies->first != NULL) spies->first->previous = entry;
    spies->first = entry;

    puliCookie->s.LowPart = entry->cookie;
    puliCookie->s.HighPart = GetCurrentThreadId();
    return EXOLE_S_OK;
}

HRESULT WINAPI ExOleCoRevokeInitializeSpy(EXOLE_ULARGE_INTEGER uliCookie)
{
    EXOLE_THREAD_SPIES *spies;
    EXOLE_SPY_ENTRY *entry;

    if (uliCookie.s.HighPart != GetCurrentThreadId()) return EXOLE_E_INVALIDARG;
    spies = ExOleThreadSpies(FALSE);
    if (spies == NULL) return EXOLE_E_INVALIDARG;
    for (entry = spies->first; entry != NULL; entry = entry->next) {
        if (entry->cookie == uliCookie.s.LowPart) {
            EXOLE_INITIALIZE_SPY *spy = entry->spy;
            if (spy == NULL) break;                    /* already revoked */
            entry->spy = NULL;
            spy->vtbl->Release(spy);
            ExOleReleaseEntry(spies, entry);
            return EXOLE_S_OK;
        }
    }
    return EXOLE_E_INVALIDARG;
}

/* DLL_THREAD_DETACH / DLL_PROCESS_DETACH: release a departing thread's spies
   (XP releases them with the rest of the thread's COM state). */
void ExOleReleaseThreadSpies(void)
{
    EXOLE_THREAD_SPIES *spies = ExOleThreadSpies(FALSE);
    if (spies == NULL) return;
    while (spies->first != NULL) {
        EXOLE_SPY_ENTRY *entry = spies->first;
        EXOLE_INITIALIZE_SPY *spy = entry->spy;
        spies->first = entry->next;
        if (spy != NULL) spy->vtbl->Release(spy);
        HeapFree(GetProcessHeap(), 0, entry);
    }
    TlsSetValue(g_spySlot, NULL);
    HeapFree(GetProcessHeap(), 0, spies);
}
