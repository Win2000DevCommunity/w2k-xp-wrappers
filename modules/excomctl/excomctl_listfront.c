/*===========================================================================
  excomctl_listfront.c -- what Windows XP's common controls look for in front
                          of an image list, for the lists of Windows 2000's
                          (excomctl_imagelists.h says why, and shows it).

  comctl32.dll 5.81 makes every image list in one place: it gets 5F8 bytes from
  LocalAlloc, fills them and writes the mark 'HIML' into the first four; and it
  gives them back to LocalFree when the list ends. Both are imports of
  comctl32.dll, and they come here. A list gets its front with the same
  allocation; any other memory goes its way untouched.

  THE END OF A LIST
  -----------------
  A list of Windows XP's has a count of references. Its owner has one;
  ImageList_Destroy gives it back, and the list ends with the last one. So a
  list of 5.81's can end in two ways:

      the owner calls 5.81's ImageList_Destroy     FreeForControls: the pictures
                                                   are gone; who still has a
                                                   reference keeps the memory, with
                                                   functions that say so
      the last reference is released by 6.0,       ExComctlRelease: has 5.81 end
      whose ImageList_Destroy the owner called     the list
===========================================================================*/
#include "excomctl_imagelists.h"

typedef struct EXCOMCTL_LOCK { DWORD Opaque[6]; } EXCOMCTL_LOCK;        /* CRITICAL_SECTION */

__declspec(dllimport) VOID   WINAPI InitializeCriticalSection(EXCOMCTL_LOCK *lock);
__declspec(dllimport) VOID   WINAPI EnterCriticalSection(EXCOMCTL_LOCK *lock);
__declspec(dllimport) VOID   WINAPI LeaveCriticalSection(EXCOMCTL_LOCK *lock);
__declspec(dllimport) HLOCAL WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) HLOCAL WINAPI LocalFree(HLOCAL memory);
__declspec(dllimport) PVOID  WINAPI VirtualAlloc(PVOID address, SIZE_T bytes, DWORD type, DWORD protection);
__declspec(dllimport) BOOL   WINAPI VirtualFree(PVOID address, SIZE_T bytes, DWORD type);
__declspec(dllimport) BOOL   WINAPI VirtualProtect(PVOID address, SIZE_T bytes, DWORD protection, DWORD *before);
__declspec(dllimport) LONG   WINAPI InterlockedIncrement(LONG volatile *addend);
__declspec(dllimport) LONG   WINAPI InterlockedDecrement(LONG volatile *addend);

#define LMEM_MOVEABLE_         0x0002u
#define MEM_COMMIT_            0x1000u
#define MEM_RESERVE_           0x2000u
#define MEM_RELEASE_           0x8000u
#define PAGE_NOACCESS_         0x01u
#define PAGE_READONLY_         0x02u
#define PAGE_READWRITE_        0x04u
#define PAGE_BYTES             0x1000u
#define REGION_BYTES           0x10000u                 /* addresses are reserved in such pieces */

static EXCOMCTL_LOCK       g_listsLock;                 /* the lists of the program, and the mark they get */
static EXCOMCTL_LIST_FRONT g_lists;                     /* Next, Previous: a ring                          */
static DWORD               g_markOfNewLists = LIST_FRONT_WAITS;

/* The library whose lists get fronts: its code, and its import slot. */
static const BYTE         *g_libraryFrom, *g_libraryTo;
static PVOID              *g_allocationSlot;

void ExComctlPrepareFronts(void)
{
    InitializeCriticalSection(&g_listsLock);
    g_lists.Next = g_lists.Previous = &g_lists;
}

/*---------------------------------------------------------------------------
  The memory of a list.
---------------------------------------------------------------------------*/
#define CODE_AHEAD             0x80                     /* the two builds need 57h and 64h */

/* Does this code, which has just got memory, make an image list of it? Then
   MOV DWORD PTR [register], 'HIML' is not far. */
static BOOL CodeMakesAList(const BYTE *code)
{
    ULONG at;
    if (code < g_libraryFrom || code >= g_libraryTo - CODE_AHEAD - 6) return FALSE;
    for (at = 0; at < CODE_AHEAD; at++)
        if (code[at] == 0xC7 && code[at + 1] < 0x08 && *(const DWORD *)(code + at + 2) == IMAGE_LIST_MARK) return TRUE;
    return FALSE;
}

/* Stands in for LocalAlloc in comctl32.dll 5.81. */
static HLOCAL WINAPI AllocateForControls(UINT flags, SIZE_T bytes)
{
    /* This function's frame: EBP, the return address, the two arguments, and
       what the caller had on its stack before. */
    const BYTE *const *frame = (const BYTE *const *)__builtin_frame_address(0);
    const BYTE *code = frame[1];
    EXCOMCTL_LIST_FRONT *front;
    BOOL isForAList = FALSE;

    if (bytes == sizeof(EXCOMCTL_LIST) && (flags & LMEM_MOVEABLE_) == 0) {
        /* A list with ILC_SHARED comes by the library's own Alloc(bytes), which
           ends with RET 4 right behind this call; its caller is the one. */
        if (code[0] == 0xC2 && code[1] == 0x04 && code[2] == 0x00) code = frame[4];
        isForAList = CodeMakesAList(code);
    }
    if (!isForAList) return LocalAlloc(flags, bytes);

    front = (EXCOMCTL_LIST_FRONT *)LocalAlloc(flags, sizeof(*front) + bytes);
    if (front == NULL) return NULL;
    front->PrivateFunctions  = kPrivateFunctions;
    front->StreamFunctions   = kStreamFunctions;
    front->StreamExFunctions = kStreamExFunctions;
    front->References = 1;
    front->Unused = 0;
    EnterCriticalSection(&g_listsLock);
    front->Mark = g_markOfNewLists;
    front->Next = g_lists.Next;
    front->Previous = &g_lists;
    front->Next->Previous = front;
    g_lists.Next = front;
    LeaveCriticalSection(&g_listsLock);
    return ListBehind(front);
}

/* (Any memory of the heap has a header in front of it, a handle of movable
   memory the rest of its table.) */
static BOOL HasFront(HLOCAL memory)
{
    DWORD before = ((const DWORD *)memory)[-1];
    return before == IMAGE_LIST_MARK || before == LIST_FRONT_WAITS;
}

/* Stands in for LocalFree in comctl32.dll 5.81: for a list, which has just
   ended, its owner's reference. */
static HLOCAL WINAPI FreeForControls(HLOCAL memory)
{
    EXCOMCTL_LIST *list = (EXCOMCTL_LIST *)memory;
    EXCOMCTL_LIST_FRONT *front;

    if (memory == NULL || !HasFront(memory)) return LocalFree(memory);

    front = FrontOf(list);
    EnterCriticalSection(&g_listsLock);
    front->Mark = 0;                                                    /* no image list for anybody from now on */
    front->Next->Previous = front->Previous;
    front->Previous->Next = front->Next;
    LeaveCriticalSection(&g_listsLock);

    if (front->References > 0 && InterlockedDecrement(&front->References) > 0) {
        list->Mark = (DWORD)(ULONG_PTR)kEndedListFunctions;             /* for who still has an interface */
        return NULL;
    }
    return LocalFree(front);
}

void ExComctlGiveListsFronts(HMODULE windows2000s)
{
    const BYTE *image = (const BYTE *)windows2000s;
    PVOID *slot;

    if (image == g_libraryFrom && *g_allocationSlot == (PVOID)AllocateForControls) return;      /* done */
    slot = ExCoreFindImportSlot(windows2000s, "kernel32.dll", "LocalAlloc");
    if (slot == NULL || ExCoreFindImportSlot(windows2000s, "kernel32.dll", "LocalFree") == NULL) return;
    g_libraryFrom = image;
    g_libraryTo = image + *(const DWORD *)(image + *(const DWORD *)(image + 0x3C) + 0x50);      /* SizeOfImage */
    g_allocationSlot = slot;
    ExCoreRedirectImport(windows2000s, "kernel32.dll", "LocalFree", (PVOID)FreeForControls, NULL);
    ExCoreRedirectImport(windows2000s, "kernel32.dll", "LocalAlloc", (PVOID)AllocateForControls, NULL);
}

/*---------------------------------------------------------------------------
  The functions of a list, where its first field says.
---------------------------------------------------------------------------*/
static BOOL PutFunctionsInPlace(void)
{
    const void **place = (const void **)(ULONG_PTR)IMAGE_LIST_MARK;
    BYTE *page   = (BYTE *)(ULONG_PTR)(IMAGE_LIST_MARK & ~(PAGE_BYTES - 1));
    BYTE *region = (BYTE *)(ULONG_PTR)(IMAGE_LIST_MARK & ~(REGION_BYTES - 1));
    DWORD before;
    ULONG index;

    if (VirtualAlloc(region, REGION_BYTES, MEM_RESERVE_, PAGE_NOACCESS_) != region) return FALSE;      /* the program uses it */
    if (VirtualAlloc(page, PAGE_BYTES, MEM_COMMIT_, PAGE_READWRITE_) != page) {
        VirtualFree(region, 0, MEM_RELEASE_);
        return FALSE;
    }
    for (index = 0; index < IMAGE_LIST_FUNCTIONS; index++) place[index] = kImageListFunctions[index];
    VirtualProtect(page, PAGE_BYTES, PAGE_READONLY_, &before);
    return TRUE;
}

BOOL ExComctlMarkLists(void)
{
    EXCOMCTL_LIST_FRONT *front;
    BOOL areMarked;

    EnterCriticalSection(&g_listsLock);
    areMarked = g_markOfNewLists == IMAGE_LIST_MARK;
    if (!areMarked && PutFunctionsInPlace()) {
        for (front = g_lists.Next; front != &g_lists; front = front->Next) front->Mark = IMAGE_LIST_MARK;
        g_markOfNewLists = IMAGE_LIST_MARK;
        areMarked = TRUE;
    }
    LeaveCriticalSection(&g_listsLock);
    return areMarked;
}

BOOL ExComctlIsWindows2000sList(const void *list)
{
    return list != NULL && ((const EXCOMCTL_LIST *)list)->Mark == IMAGE_LIST_MARK;
}

/*---------------------------------------------------------------------------
  References.
---------------------------------------------------------------------------*/
ULONG ExComctlAddReference(EXCOMCTL_LIST *list)
{
    return (ULONG)InterlockedIncrement(&FrontOf(list)->References);
}

ULONG ExComctlRelease(EXCOMCTL_LIST *list)
{
    EXCOMCTL_LIST_FRONT *front = FrontOf(list);
    LONG left = InterlockedDecrement(&front->References);

    if (left == 0) {
        if (list->Mark == IMAGE_LIST_MARK) g_windows2000s.Destroy(list);        /* comes to FreeForControls */
        else LocalFree(front);                                                  /* it had ended before      */
    }
    return (ULONG)left;
}
