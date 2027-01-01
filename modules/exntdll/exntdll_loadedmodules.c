/*============================================================================
 * exntdll_loadedmodules.c -- LdrEnumerateLoadedModules: every module of the
 * program, one after the other, while none of them can come or go.
 *
 * The loader keeps its modules in a list that changes whenever a thread loads
 * or unloads a DLL; who walks it without the loader lock can end in an entry
 * that is gone. Windows XP's ntdll exports this function for it. Windows
 * 2000's has the same list and the same entries, and no such function.
 *
 *   NTSTATUS LdrEnumerateLoadedModules(ULONG Reserved, Callback, PVOID Context)
 *     Reserved   0.
 *     Callback   VOID Callback(LDR_DATA_TABLE_ENTRY *Entry, PVOID Context,
 *                BOOLEAN *Stop): called with the loader lock held, in the order
 *                the modules were loaded in, the program itself first, until
 *                there is no other module or it has set *Stop.
 *     Returns STATUS_SUCCESS, STATUS_INVALID_PARAMETER (Reserved is not 0, or
 *     there is no callback), or the code of an exception the callback raised:
 *     it ends the walk, and the lock is released all the same.
 *
 * (Windows XP SP3's ntdll.dll 5.1.2600.5512: 0x7c9213e5.) The fields of an
 * entry up to TimeDateStamp lie where Windows XP has them; the two Windows XP
 * has behind it (the activation context and the patch information) do not
 * exist on Windows 2000.
 *============================================================================*/
#include "excore.h"

NTSTATUS WINAPI ExNtdllLdrLockLoaderLock(ULONG flags, ULONG *disposition, ULONG *cookie);       /* exntdll_loaderlock.c */
NTSTATUS WINAPI ExNtdllLdrUnlockLoaderLock(ULONG flags, ULONG cookie);

#define EXNT_STATUS_SUCCESS                0x00000000
#define EXNT_STATUS_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)

#define PEB_LDR_OFFSET                     0x0C          /* PEB_LDR_DATA *                   */
#define LDR_DATA_IN_LOAD_ORDER_LIST        0x0C          /* LIST_ENTRY InLoadOrderModuleList */

typedef struct EXNT_LIST_LINK {
    struct EXNT_LIST_LINK *Next, *Previous;
} EXNT_LIST_LINK;

typedef VOID (WINAPI *EXNT_MODULE_CALLBACK)(PVOID entry, PVOID context, BOOLEAN *stop);

/* One call of the callback, for ExCoreGuardedCall. */
typedef struct EXNT_MODULE_VISIT {
    EXNT_MODULE_CALLBACK Callback;
    PVOID                Entry;
    PVOID                Context;
    BOOLEAN              Stop;
} EXNT_MODULE_VISIT;

static void __cdecl VisitModule(void *argument)
{
    EXNT_MODULE_VISIT *visit = (EXNT_MODULE_VISIT *)argument;
    visit->Callback(visit->Entry, visit->Context, &visit->Stop);
}

static const BYTE *ProcessBlock(void)
{
    const BYTE *peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}

NTSTATUS WINAPI ExNtdllLdrEnumerateLoadedModules(ULONG reserved, EXNT_MODULE_CALLBACK callback, PVOID context)
{
    EXNT_LIST_LINK *list, *link;
    EXNT_MODULE_VISIT visit;
    NTSTATUS status;
    ULONG cookie, exceptionCode = 0;

    if (reserved != 0 || callback == NULL) return EXNT_STATUS_INVALID_PARAMETER;
    status = ExNtdllLdrLockLoaderLock(0, NULL, &cookie);
    if (status < 0) return status;

    visit.Callback = callback;
    visit.Context = context;
    visit.Stop = FALSE;
    list = (EXNT_LIST_LINK *)(*(BYTE *const *)(ProcessBlock() + PEB_LDR_OFFSET) + LDR_DATA_IN_LOAD_ORDER_LIST);
    for (link = list->Next; link != list && !visit.Stop && exceptionCode == 0; link = link->Next) {
        visit.Entry = link;                                     /* InLoadOrderLinks is an entry's first field */
        exceptionCode = ExCoreGuardedCall(VisitModule, &visit);
    }

    status = ExNtdllLdrUnlockLoaderLock(0, cookie);
    return exceptionCode != 0 ? (NTSTATUS)exceptionCode : status < 0 ? status : EXNT_STATUS_SUCCESS;
}
