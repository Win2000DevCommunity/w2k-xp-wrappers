/*===========================================================================
  exshell_delegatefolders.c -- Windows XP's delegate folders: a shell extension
                               puts its items among those of My Computer.

  WHAT THEY ARE
  -------------
  My Computer shows the drives, and a folder for each class that is named in the
  registry under Explorer\MyComputer\NameSpace. Since Windows XP a class can be
  named one level deeper, under NameSpace\DelegateFolders; then not the folder is
  shown, but its items stand among those of My Computer: one for each media player
  or camera that is plugged in. Windows Media Player 10's extension for portable
  devices (audiodev.dll) is such a folder. Windows 2000 does not know the key: the
  player showed a device, and My Computer did not. The desktop, My Network Places
  and the Control Panel can have such folders, too.

  THEIR ITEMS
  -----------
  The folder an item appears in has to know it again. So an item's identifier is
  made by an allocator that the outer folder gives the delegate
  (IDelegateFolder::SetItemAlloc); it is a DELEGATEITEMID (shlobj.h):

      WORD cb                the whole identifier
      WORD wOuter            the mark of the outer folder's registry items
      WORD cbInner           the delegate's own part ...
      BYTE rgb[cbInner]      ... which the delegate writes
      GUID signature         {5E591A74-DF96-48D3-8D67-1733BCEE28BA}   the outer
      GUID delegateClass     the delegate's class                     folder's part

  HOW WINDOWS XP DOES IT (shell32 6.0.2900.5512, class CRegFolder, read with its
  symbols), and this file
  -----------------------------------------------------------------------------
  One class of shell32 stands for every folder with registry items, and every
  question about an item is a call of one of its methods. Each looks first whether
  the item is a delegate's, and then has the delegate answer:
    * enumerating: the registry's items, those of the delegates, the folder's own;
    * comparing: a delegate's item comes after every other one, two of the same
      delegate are compared by it, two of different ones by their classes;
    * a name, attributes, a menu, an icon, a data object, a column, a new name, the
      folder behind an item: the delegate's answer. For several items together the
      delegate is asked when they all are its own;
    * a delegate that may be used from every thread -- it has the interface
      IPersistFreeThreadedObject -- is kept with the outer folder for the next
      question. Any other one is made, asked and let go: it belongs to the thread
      that made it, and audiodev.dll closes the device when its last object is gone.

  Windows 2000 has the same class with the same methods (IShellFolder2). They are
  called through the class's table, by programs and by shell32's own windows alike;
  so the routines below are put into that table, in this process's memory, as
  exshell_attributes.c does it with GetAttributesOf -- shell32.dll is not changed.
  What is not about a delegate's item goes on to Windows 2000's method.

  Windows 2000's own menu for several items of different kinds does not know a
  delegate's item; it is made for the others alone.
===========================================================================*/
#include "exshell_internal.h"
#include "exshell_native.h"

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *opened);
__declspec(dllimport) LONG    WINAPI RegEnumKeyW(HANDLE key, DWORD index, LPWSTR name, DWORD nameCharacters);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data,
                                                      DWORD *dataBytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) HRESULT WINAPI CLSIDFromString(LPCWSTR text, EX_GUID *classId);
__declspec(dllimport) VOID    WINAPI CoTaskMemFree(PVOID memory);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID address, MEMORY_BASIC_INFORMATION *information, SIZE_T length);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID address, SIZE_T size, DWORD newProtect, DWORD *oldProtect);

#define HKEY_CURRENT_USER_       ((HANDLE)(ULONG_PTR)0x80000001u)
#define HKEY_LOCAL_MACHINE_      ((HANDLE)(ULONG_PTR)0x80000002u)
#define KEY_READ_                0x20019u
#define PAGE_EXECUTE_READWRITE_  0x40u
#define LMEM_ZEROINIT_           0x40u
#define STRRET_WSTR_             0u
#define STRRET_OFFSET_           1u
#define STRRET_CSTR_             2u

/*---------------------------------------------------------------------------
  The interfaces.
---------------------------------------------------------------------------*/
static const EX_GUID kDelegateSignature = { 0x5E591A74, 0xDF96, 0x48D3, { 0x8D,0x67,0x17,0x33,0xBC,0xEE,0x28,0xBA } };
static const EX_GUID kIID_IPersist        = { 0x0000010C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const EX_GUID kIID_IPersistFolder  = { 0x000214EA, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const EX_GUID kIID_IShellFolder2   = { 0x93F2F68C, 0x1D1B, 0x11D3, { 0xA3,0x0E,0x00,0xC0,0x4F,0x79,0xAB,0xD1 } };
static const EX_GUID kIID_IDelegateFolder = { 0xADD8BA80, 0x002B, 0x11D0, { 0x8F,0x0F,0x00,0xC0,0x4F,0xD7,0xD0,0x62 } };
static const EX_GUID kIID_IPersistFreeThreadedObject = { 0xC7264BF0, 0xEDB6, 0x11D1, { 0x85,0x46,0x00,0x60,0x08,0x05,0x93,0x68 } };
static const EX_GUID kIID_IMalloc         = { 0x00000002, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const EX_GUID kIID_IEnumIDList     = { 0x000214F2, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const EX_GUID kIID_IContextMenu    = { 0x000214E4, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* IShellFolder2: IShellFolder and seven methods for columns. */
typedef struct _SHELL_COLUMN { EX_GUID Format; DWORD Property; } SHELL_COLUMN;                   /* SHCOLUMNID */
typedef struct _SHELL_DETAILS { int Alignment; int Characters; EXSH_STRRET Text; } SHELL_DETAILS;  /* SHELLDETAILS */
typedef struct _SHELL_VARIANT {                                                                  /* VARIANT */
    WORD Type, Reserved[3];
    union { LONG Long; ULONG ULong; ULONGLONG Large; LPWSTR Text; BYTE Room[8]; } Value;
} SHELL_VARIANT;
typedef struct _SHELLFOLDER2_METHODS {
    EXSH_SHELLFOLDER_VTBL Folder;
    HRESULT (WINAPI *GetDefaultSearchGUID)(EXSH_SHELLFOLDER *, EX_GUID *);
    HRESULT (WINAPI *EnumSearches)(EXSH_SHELLFOLDER *, void **);
    HRESULT (WINAPI *GetDefaultColumn)(EXSH_SHELLFOLDER *, DWORD, ULONG *, ULONG *);
    HRESULT (WINAPI *GetDefaultColumnState)(EXSH_SHELLFOLDER *, UINT, DWORD *);
    HRESULT (WINAPI *GetDetailsEx)(EXSH_SHELLFOLDER *, LPCITEMIDLIST, const SHELL_COLUMN *, SHELL_VARIANT *);
    HRESULT (WINAPI *GetDetailsOf)(EXSH_SHELLFOLDER *, LPCITEMIDLIST, UINT, SHELL_DETAILS *);
    HRESULT (WINAPI *MapColumnToSCID)(EXSH_SHELLFOLDER *, UINT, SHELL_COLUMN *);
} SHELLFOLDER2_METHODS;
#define METHODS_OF(folder) ((const SHELLFOLDER2_METHODS *)(folder)->lpVtbl)

typedef struct _ITEM_ENUMERATOR ITEM_ENUMERATOR;                                                 /* IEnumIDList */
typedef struct _ITEM_ENUMERATOR_METHODS {
    HRESULT (WINAPI *QueryInterface)(ITEM_ENUMERATOR *, EX_REFGUID, void **);
    ULONG   (WINAPI *AddRef)(ITEM_ENUMERATOR *);
    ULONG   (WINAPI *Release)(ITEM_ENUMERATOR *);
    HRESULT (WINAPI *Next)(ITEM_ENUMERATOR *, ULONG wanted, LPITEMIDLIST *items, ULONG *given);
    HRESULT (WINAPI *Skip)(ITEM_ENUMERATOR *, ULONG count);
    HRESULT (WINAPI *Reset)(ITEM_ENUMERATOR *);
    HRESULT (WINAPI *Clone)(ITEM_ENUMERATOR *, ITEM_ENUMERATOR **copy);
} ITEM_ENUMERATOR_METHODS;
struct _ITEM_ENUMERATOR { const ITEM_ENUMERATOR_METHODS *lpVtbl; };

typedef struct _ITEM_ALLOCATOR ITEM_ALLOCATOR;                                                   /* IMalloc */
typedef struct _ITEM_ALLOCATOR_METHODS {
    HRESULT (WINAPI *QueryInterface)(ITEM_ALLOCATOR *, EX_REFGUID, void **);
    ULONG   (WINAPI *AddRef)(ITEM_ALLOCATOR *);
    ULONG   (WINAPI *Release)(ITEM_ALLOCATOR *);
    PVOID   (WINAPI *Alloc)(ITEM_ALLOCATOR *, ULONG bytes);
    PVOID   (WINAPI *Realloc)(ITEM_ALLOCATOR *, PVOID memory, ULONG bytes);
    VOID    (WINAPI *Free)(ITEM_ALLOCATOR *, PVOID memory);
    ULONG   (WINAPI *GetSize)(ITEM_ALLOCATOR *, PVOID memory);
    int     (WINAPI *DidAlloc)(ITEM_ALLOCATOR *, PVOID memory);
    VOID    (WINAPI *HeapMinimize)(ITEM_ALLOCATOR *);
} ITEM_ALLOCATOR_METHODS;

typedef struct _DELEGATE DELEGATE;                                                               /* IDelegateFolder */
typedef struct _DELEGATE_METHODS {
    HRESULT (WINAPI *QueryInterface)(DELEGATE *, EX_REFGUID, void **);
    ULONG   (WINAPI *AddRef)(DELEGATE *);
    ULONG   (WINAPI *Release)(DELEGATE *);
    HRESULT (WINAPI *SetItemAlloc)(DELEGATE *, ITEM_ALLOCATOR *);
} DELEGATE_METHODS;
struct _DELEGATE { const DELEGATE_METHODS *lpVtbl; };

typedef struct _PERSISTENT_FOLDER PERSISTENT_FOLDER;                                             /* IPersistFolder */
typedef struct _PERSISTENT_FOLDER_METHODS {
    HRESULT (WINAPI *QueryInterface)(PERSISTENT_FOLDER *, EX_REFGUID, void **);
    ULONG   (WINAPI *AddRef)(PERSISTENT_FOLDER *);
    ULONG   (WINAPI *Release)(PERSISTENT_FOLDER *);
    HRESULT (WINAPI *GetClassID)(PERSISTENT_FOLDER *, EX_GUID *classId);
    HRESULT (WINAPI *Initialize)(PERSISTENT_FOLDER *, LPCITEMIDLIST place);
} PERSISTENT_FOLDER_METHODS;
struct _PERSISTENT_FOLDER { const PERSISTENT_FOLDER_METHODS *lpVtbl; };

/* Windows 2000's methods, as they stood in the table. */
static SHELLFOLDER2_METHODS g_own;

/*---------------------------------------------------------------------------
  The folders that have registry items: their class, the key their delegates
  are named under, and the mark of their registry items' identifiers.
---------------------------------------------------------------------------*/
typedef struct _REGISTRY_FOLDER {
    EX_GUID      Class;
    const WCHAR *DelegatesKey;
    BYTE         ItemMark;
} REGISTRY_FOLDER;

#define NAMESPACE_KEY(folder) \
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\" folder L"\\NameSpace\\DelegateFolders"

static const REGISTRY_FOLDER kRegistryFolders[] = {
    { { 0x20D04FE0, 0x3AEA, 0x1069, { 0xA2,0xD8,0x08,0x00,0x2B,0x30,0x30,0x9D } }, NAMESPACE_KEY(L"MyComputer"), 0x2E },
    { { 0x00021400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } }, NAMESPACE_KEY(L"Desktop"), 0x1F },
    { { 0x208D2C60, 0x3AEA, 0x1069, { 0xA2,0xD7,0x08,0x00,0x2B,0x30,0x30,0x9D } }, NAMESPACE_KEY(L"NetworkNeighborhood"), 0x4D },
    { { 0x21EC2020, 0x3AEA, 0x1069, { 0xA2,0xDD,0x08,0x00,0x2B,0x30,0x30,0x9D } }, NAMESPACE_KEY(L"ControlPanel"), 0x71 },
};

/* Which of them a folder is, by its class; NULL for another one. */
static const REGISTRY_FOLDER *RegistryFolderOf(EXSH_SHELLFOLDER *folder)
{
    PERSISTENT_FOLDER *persistent = NULL;
    EX_GUID classId;
    HRESULT result;
    ULONG i;

    if (EX_FAILED(folder->lpVtbl->QueryInterface(folder, &kIID_IPersist, (void **)&persistent))) return NULL;
    result = persistent->lpVtbl->GetClassID(persistent, &classId);
    persistent->lpVtbl->Release(persistent);
    if (EX_SUCCEEDED(result))
        for (i = 0; i < sizeof(kRegistryFolders) / sizeof(kRegistryFolders[0]); i++)
            if (ExShellGuidEqual(&classId, &kRegistryFolders[i].Class)) return &kRegistryFolders[i];
    return NULL;
}

/*---------------------------------------------------------------------------
  The identifiers.
---------------------------------------------------------------------------*/
#pragma pack(push, 1)
typedef struct _DELEGATE_ITEM {                 /* DELEGATEITEMID */
    WORD Bytes;
    WORD OuterMark;
    WORD InnerBytes;
    BYTE Inner[1];
} DELEGATE_ITEM;
typedef struct _DELEGATE_ITEM_TAIL {            /* behind Inner[InnerBytes] */
    EX_GUID Signature;
    EX_GUID DelegateClass;
} DELEGATE_ITEM_TAIL;
#pragma pack(pop)
#define DELEGATE_ITEM_HEAD 6u                   /* up to Inner */

/* The class of the delegate whose item this is; NULL for every other item. */
static EX_REFGUID DelegateClassOf(LPCITEMIDLIST item)
{
    const DELEGATE_ITEM *delegateItem = (const DELEGATE_ITEM *)item;
    const DELEGATE_ITEM_TAIL *tail;

    if (item == NULL || delegateItem->Bytes < DELEGATE_ITEM_HEAD + sizeof(DELEGATE_ITEM_TAIL) ||
        delegateItem->Bytes < DELEGATE_ITEM_HEAD + delegateItem->InnerBytes + sizeof(DELEGATE_ITEM_TAIL))
        return NULL;
    tail = (const DELEGATE_ITEM_TAIL *)(delegateItem->Inner + delegateItem->InnerBytes);
    return ExShellGuidEqual(&tail->Signature, &kDelegateSignature) ? &tail->DelegateClass : NULL;
}

/* What follows an item in its list, and whether that is anything. */
static LPCITEMIDLIST NextOf(LPCITEMIDLIST item) { return (LPCITEMIDLIST)((const BYTE *)item + item->mkid.cb); }
static BOOL          IsLast(LPCITEMIDLIST item) { return NextOf(item)->mkid.cb == 0; }

/*---------------------------------------------------------------------------
  The allocator of a delegate's identifiers (Windows XP's CDelegateMalloc).
---------------------------------------------------------------------------*/
struct _ITEM_ALLOCATOR {
    const ITEM_ALLOCATOR_METHODS *lpVtbl;
    LONG volatile                 References;
    WORD                          OuterMark;
    DELEGATE_ITEM_TAIL            Tail;
};

static HRESULT WINAPI AllocatorQueryInterface(ITEM_ALLOCATOR *allocator, EX_REFGUID iid, void **object)
{
    if (!ExShellGuidEqual(iid, &EXSH_IID_IUnknown) && !ExShellGuidEqual(iid, &kIID_IMalloc)) {
        *object = NULL;
        return EX_E_NOINTERFACE;
    }
    InterlockedIncrement(&allocator->References);
    *object = allocator;
    return EX_S_OK;
}

static ULONG WINAPI AllocatorAddRef(ITEM_ALLOCATOR *allocator) { return (ULONG)InterlockedIncrement(&allocator->References); }

static ULONG WINAPI AllocatorRelease(ITEM_ALLOCATOR *allocator)
{
    LONG left = InterlockedDecrement(&allocator->References);
    if (left == 0) LocalFree(allocator);
    return (ULONG)left;
}

/* An identifier with room for the delegate's part, everything else in place. */
static PVOID WINAPI AllocatorAlloc(ITEM_ALLOCATOR *allocator, ULONG innerBytes)
{
    ULONG bytes = DELEGATE_ITEM_HEAD + innerBytes + sizeof(DELEGATE_ITEM_TAIL), i;
    DELEGATE_ITEM *item;

    if (innerBytes > 0xFFFF || bytes > 0xFFFF) return NULL;
    item = (DELEGATE_ITEM *)ExShellSHAlloc(bytes + sizeof(WORD));             /* and the end of the list */
    if (item == NULL) return NULL;
    for (i = 0; i < bytes + sizeof(WORD); i++) ((BYTE *)item)[i] = 0;
    item->Bytes = (WORD)bytes;
    item->OuterMark = allocator->OuterMark;
    item->InnerBytes = (WORD)innerBytes;
    for (i = 0; i < sizeof(DELEGATE_ITEM_TAIL); i++) item->Inner[innerBytes + i] = ((const BYTE *)&allocator->Tail)[i];
    return item;
}

static PVOID WINAPI AllocatorRealloc(ITEM_ALLOCATOR *allocator, PVOID memory, ULONG bytes)
{
    (void)allocator; (void)memory; (void)bytes;
    return NULL;
}
static VOID  WINAPI AllocatorFree(ITEM_ALLOCATOR *allocator, PVOID memory)     { (void)allocator; ExShellSHFree(memory); }
static ULONG WINAPI AllocatorGetSize(ITEM_ALLOCATOR *allocator, PVOID memory)  { (void)allocator; (void)memory; return (ULONG)-1; }
static int   WINAPI AllocatorDidAlloc(ITEM_ALLOCATOR *allocator, PVOID memory) { (void)allocator; (void)memory; return -1; }
static VOID  WINAPI AllocatorHeapMinimize(ITEM_ALLOCATOR *allocator)           { (void)allocator; }

static const ITEM_ALLOCATOR_METHODS kAllocatorMethods = {
    AllocatorQueryInterface, AllocatorAddRef, AllocatorRelease, AllocatorAlloc, AllocatorRealloc, AllocatorFree,
    AllocatorGetSize, AllocatorDidAlloc, AllocatorHeapMinimize,
};

static ITEM_ALLOCATOR *NewAllocator(WORD outerMark, EX_REFGUID delegateClass)
{
    ITEM_ALLOCATOR *allocator = (ITEM_ALLOCATOR *)LocalAlloc(LMEM_ZEROINIT_, sizeof(*allocator));
    if (allocator == NULL) return NULL;
    allocator->lpVtbl = &kAllocatorMethods;
    allocator->References = 1;
    allocator->OuterMark = outerMark;
    allocator->Tail.Signature = kDelegateSignature;
    allocator->Tail.DelegateClass = *delegateClass;
    return allocator;
}

/*---------------------------------------------------------------------------
  What a delegate is made for: the kind of its outer folder, which decides the mark
  of its items, where that folder is, which it has been told, and its own class.
---------------------------------------------------------------------------*/
typedef struct _PURPOSE {
    const REGISTRY_FOLDER *OuterFolder;
    LPITEMIDLIST           Place;
    EX_GUID                Class;
} PURPOSE;

/* The caller lets go of purpose->Place. */
static HRESULT FindPurpose(EXSH_SHELLFOLDER *outer, EX_REFGUID delegateClass, PURPOSE *purpose)
{
    HRESULT result;

    purpose->Place = NULL;
    purpose->Class = *delegateClass;
    purpose->OuterFolder = RegistryFolderOf(outer);
    if (purpose->OuterFolder == NULL) return EX_E_FAIL;
    result = ExShellIDListFromObject((EXSH_UNKNOWN *)outer, &purpose->Place);
    return EX_SUCCEEDED(result) && purpose->Place == NULL ? EX_E_FAIL : result;
}

static BOOL IsSamePurpose(const PURPOSE *one, const PURPOSE *other)
{
    UINT bytes = ExShellILGetSize(one->Place), i;

    if (one->OuterFolder != other->OuterFolder || !ExShellGuidEqual(&one->Class, &other->Class) ||
        bytes != ExShellILGetSize(other->Place)) return FALSE;
    for (i = 0; i < bytes; i++)
        if (((const BYTE *)one->Place)[i] != ((const BYTE *)other->Place)[i]) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The delegates that are kept: those that may be used from every thread. Windows XP
  keeps the last one with the outer folder's object; Windows 2000's object has no
  room for it, so they are here. They are found by what they are made for, not by the
  object that asked: that can be gone -- shell32 itself lets go of it last, unseen --
  and another folder be at its address. One that is being asked is taken out: two
  threads never let go of the same reference.
---------------------------------------------------------------------------*/
#define KEPT_DELEGATES 8

typedef struct _KEPT_DELEGATE {
    PURPOSE   Purpose;
    DELEGATE *Delegate;                         /* NULL: the place is free */
} KEPT_DELEGATE;

static KEPT_DELEGATE g_kept[KEPT_DELEGATES];
static ULONG         g_nextPlace;
static LONG volatile g_keptLock;

static void LetGo(KEPT_DELEGATE *gone)
{
    if (gone->Delegate != NULL) gone->Delegate->lpVtbl->Release(gone->Delegate);
    if (gone->Purpose.Place != NULL) ExShellILFree(gone->Purpose.Place);
}

static DELEGATE *TakeKept(const PURPOSE *purpose)
{
    KEPT_DELEGATE taken;
    DELEGATE *found;
    ULONG i;

    taken.Delegate = NULL;
    taken.Purpose.Place = NULL;
    ExSpinLockAcquire(&g_keptLock);
    for (i = 0; i < KEPT_DELEGATES && taken.Delegate == NULL; i++) {
        if (g_kept[i].Delegate == NULL || !IsSamePurpose(&g_kept[i].Purpose, purpose)) continue;
        taken = g_kept[i];
        g_kept[i].Delegate = NULL;
    }
    ExSpinLockRelease(&g_keptLock);
    found = taken.Delegate;                     /* the reference is the caller's now */
    taken.Delegate = NULL;
    LetGo(&taken);
    return found;
}

/* A delegate that is kept can outlive the thread that made it, and COM unloads the
   modules of its objects when the last thread has left it. So its module stays. */
static void PinModuleOf(const DELEGATE *delegate)
{
    MEMORY_BASIC_INFORMATION methods;
    if (VirtualQuery(delegate->lpVtbl, &methods, sizeof(methods)) != 0 && methods.AllocationBase != NULL)
        ExCorePinModuleForProcessLifetime((HMODULE)methods.AllocationBase);
}

/* Takes over the caller's reference and the purpose: keeps the delegate, or lets it go. */
static void Keep(const PURPOSE *purpose, DELEGATE *delegate)
{
    KEPT_DELEGATE surplus;
    EXSH_UNKNOWN *freeThreaded = NULL;
    BOOL isKept = FALSE;
    ULONG i, place = KEPT_DELEGATES;

    surplus.Purpose = *purpose;
    surplus.Delegate = delegate;
    if (EX_FAILED(delegate->lpVtbl->QueryInterface(delegate, &kIID_IPersistFreeThreadedObject, (void **)&freeThreaded))) {
        LetGo(&surplus);
        return;
    }
    freeThreaded->lpVtbl->Release(freeThreaded);
    PinModuleOf(delegate);
    ExSpinLockAcquire(&g_keptLock);
    for (i = 0; i < KEPT_DELEGATES; i++) {
        if (g_kept[i].Delegate == NULL) place = i;
        else if (IsSamePurpose(&g_kept[i].Purpose, purpose)) isKept = TRUE;      /* another thread was faster */
    }
    if (!isKept) {
        if (place == KEPT_DELEGATES) {
            place = g_nextPlace;
            g_nextPlace = (g_nextPlace + 1) % KEPT_DELEGATES;
            surplus = g_kept[place];
        } else {
            surplus.Delegate = NULL;
            surplus.Purpose.Place = NULL;
        }
        g_kept[place].Purpose = *purpose;
        g_kept[place].Delegate = delegate;
    }
    ExSpinLockRelease(&g_keptLock);
    LetGo(&surplus);
}

/* A new delegate: it gets the allocator of its items and learns where it is. */
static HRESULT MakeDelegate(const PURPOSE *purpose, DELEGATE **made)
{
    static HRESULT (WINAPI *createInstance)(LPCWSTR classText, EX_REFGUID classId, void *outerUnknown, EX_REFGUID iid,
                                            void **object);                 /* shell32's 102, SHCoCreateInstance */
    DELEGATE *delegate = NULL;
    PERSISTENT_FOLDER *persistent = NULL;
    ITEM_ALLOCATOR *allocator;
    HRESULT result;

    *made = NULL;
    if (createInstance == NULL) *(FARPROC *)&createInstance = GetProcAddress(GetModuleHandleW(L"shell32.dll"), (LPCSTR)(ULONG_PTR)102);
    if (createInstance == NULL) return EX_E_FAIL;
    result = createInstance(NULL, &purpose->Class, NULL, &kIID_IDelegateFolder, (void **)&delegate);
    if (EX_FAILED(result)) return result;

    allocator = NewAllocator(purpose->OuterFolder->ItemMark, &purpose->Class);
    result = allocator == NULL ? EX_E_OUTOFMEMORY : delegate->lpVtbl->SetItemAlloc(delegate, allocator);
    if (allocator != NULL) AllocatorRelease(allocator);
    if (EX_SUCCEEDED(result) &&
        EX_SUCCEEDED(delegate->lpVtbl->QueryInterface(delegate, &kIID_IPersistFolder, (void **)&persistent))) {
        result = persistent->lpVtbl->Initialize(persistent, purpose->Place);
        persistent->lpVtbl->Release(persistent);
    }
    if (EX_FAILED(result)) {
        delegate->lpVtbl->Release(delegate);
        return result;
    }
    *made = delegate;
    return EX_S_OK;
}

/* One of a delegate's interfaces. */
static HRESULT AskDelegate(EXSH_SHELLFOLDER *outer, EX_REFGUID delegateClass, EX_REFGUID iid, void **object)
{
    PURPOSE purpose;
    DELEGATE *delegate;
    HRESULT result = FindPurpose(outer, delegateClass, &purpose);

    *object = NULL;
    if (EX_FAILED(result)) return result;
    delegate = TakeKept(&purpose);
    if (delegate == NULL) result = MakeDelegate(&purpose, &delegate);
    if (EX_FAILED(result)) {
        ExShellILFree(purpose.Place);
        return result;
    }
    result = delegate->lpVtbl->QueryInterface(delegate, iid, object);
    Keep(&purpose, delegate);
    return result;
}

static HRESULT DelegateFolder(EXSH_SHELLFOLDER *outer, EX_REFGUID delegateClass, EXSH_SHELLFOLDER **delegate)
{
    return AskDelegate(outer, delegateClass, &EXSH_IID_IShellFolder, (void **)delegate);
}

/* The folder that the first item of a list is. */
static HRESULT FolderBehind(EXSH_SHELLFOLDER *outer, LPCITEMIDLIST list, EXSH_SHELLFOLDER **behind)
{
    LPITEMIDLIST first = ExShellILCloneFirst(list);
    EXSH_SHELLFOLDER *delegate = NULL;
    HRESULT result;

    *behind = NULL;
    if (first == NULL) return EX_E_OUTOFMEMORY;
    result = DelegateFolder(outer, DelegateClassOf(first), &delegate);
    if (EX_SUCCEEDED(result)) {
        result = delegate->lpVtbl->BindToObject(delegate, first, NULL, &EXSH_IID_IShellFolder, (void **)behind);
        delegate->lpVtbl->Release(delegate);
    }
    ExShellILFree(first);
    return result;
}

/*---------------------------------------------------------------------------
  Enumerating: the registry's items, then the delegates', then the folder's own.
---------------------------------------------------------------------------*/
#define DELEGATES_AT_MOST 16

enum { REGISTRY_ITEMS, DELEGATES_ITEMS, OWN_ITEMS };

typedef struct _MERGED_ENUMERATOR {
    const ITEM_ENUMERATOR_METHODS *lpVtbl;
    LONG volatile     References;
    EXSH_SHELLFOLDER *Outer;
    DWORD             Flags;                    /* SHCONTF_... */
    BYTE              ItemMark;                 /* of the registry's items */
    ITEM_ENUMERATOR  *Own;                      /* Windows 2000's, which has the registry's items first; may be NULL */
    int               Stage;
    LPITEMIDLIST      FirstOwnItem;             /* waits until the delegates are through */
    ULONG             DelegateCount, NextDelegate;
    ITEM_ENUMERATOR  *DelegateItems;            /* of the delegate that is being enumerated */
    EX_GUID           Delegates[DELEGATES_AT_MOST];
} MERGED_ENUMERATOR;

/* The classes named under the folder's key, for the computer and for the user:
   a sub-key's name or its value is the class. A sub-key can name a restriction
   (an administrator's policy) that takes it away. */
static ULONG ReadDelegates(const REGISTRY_FOLDER *registryFolder, EX_GUID classes[DELEGATES_AT_MOST])
{
    static const HANDLE kRoots[] = { HKEY_LOCAL_MACHINE_, HKEY_CURRENT_USER_ };
    static DWORD (WINAPI *isRestricted)(DWORD restriction);                 /* shell32's 100, SHRestricted */
    ULONG count = 0, root, known;

    if (isRestricted == NULL) *(FARPROC *)&isRestricted = GetProcAddress(GetModuleHandleW(L"shell32.dll"), (LPCSTR)(ULONG_PTR)100);
    for (root = 0; root < sizeof(kRoots) / sizeof(kRoots[0]); root++) {
        HANDLE key = NULL, subKey;
        WCHAR name[64], text[64];
        DWORD index, bytes, restriction;
        EX_GUID classId;
        BOOL isClass;

        if (RegOpenKeyExW(kRoots[root], registryFolder->DelegatesKey, 0, KEY_READ_, &key) != 0) continue;
        for (index = 0; count < DELEGATES_AT_MOST && RegEnumKeyW(key, index, name, 64) == 0; index++) {
            if (RegOpenKeyExW(key, name, 0, KEY_READ_, &subKey) != 0) continue;
            bytes = sizeof(restriction);
            if (RegQueryValueExW(subKey, L"SuppressionPolicy", NULL, NULL, (BYTE *)&restriction, &bytes) != 0 ||
                isRestricted == NULL || isRestricted(restriction) == 0) {
                isClass = CLSIDFromString(name, &classId) == EX_S_OK;
                if (!isClass) {
                    bytes = sizeof(text) - sizeof(WCHAR);
                    isClass = RegQueryValueExW(subKey, NULL, NULL, NULL, (BYTE *)text, &bytes) == 0;
                    if (isClass) {
                        text[bytes / sizeof(WCHAR)] = 0;
                        isClass = CLSIDFromString(text, &classId) == EX_S_OK;
                    }
                }
                for (known = 0; isClass && known < count; known++)
                    if (ExShellGuidEqual(&classes[known], &classId)) isClass = FALSE;
                if (isClass) classes[count++] = classId;
            }
            RegCloseKey(subKey);
        }
        RegCloseKey(key);
    }
    return count;
}

static LPITEMIDLIST NextOwnItem(MERGED_ENUMERATOR *all)
{
    LPITEMIDLIST item = NULL;
    ULONG given = 0;

    if (all->Own == NULL || all->Own->lpVtbl->Next(all->Own, 1, &item, &given) != EX_S_OK) return NULL;
    return item;
}

static void CloseDelegate(MERGED_ENUMERATOR *all)
{
    if (all->DelegateItems != NULL) all->DelegateItems->lpVtbl->Release(all->DelegateItems);
    all->DelegateItems = NULL;
}

static LPITEMIDLIST NextDelegatesItem(MERGED_ENUMERATOR *all)
{
    for (;;) {
        EXSH_SHELLFOLDER *delegate = NULL;
        LPITEMIDLIST item = NULL;
        ULONG given = 0;

        if (all->DelegateItems != NULL) {
            if (all->DelegateItems->lpVtbl->Next(all->DelegateItems, 1, &item, &given) == EX_S_OK) return item;
            CloseDelegate(all);
        }
        if (all->NextDelegate == all->DelegateCount) return NULL;
        /* a delegate that cannot be had, or that has nothing to show, is passed by */
        if (EX_SUCCEEDED(DelegateFolder(all->Outer, &all->Delegates[all->NextDelegate++], &delegate))) {
            if (delegate->lpVtbl->EnumObjects(delegate, NULL, all->Flags, (void **)&all->DelegateItems) != EX_S_OK)
                all->DelegateItems = NULL;
            delegate->lpVtbl->Release(delegate);
        }
    }
}

static LPITEMIDLIST NextItem(MERGED_ENUMERATOR *all)
{
    LPITEMIDLIST item;

    if (all->Stage == REGISTRY_ITEMS) {
        item = NextOwnItem(all);
        if (item != NULL && item->mkid.abID[0] == all->ItemMark) return item;
        all->FirstOwnItem = item;
        all->Stage = DELEGATES_ITEMS;
    }
    if (all->Stage == DELEGATES_ITEMS) {
        item = NextDelegatesItem(all);
        if (item != NULL) return item;
        all->Stage = OWN_ITEMS;
    }
    if (all->FirstOwnItem != NULL) {
        item = all->FirstOwnItem;
        all->FirstOwnItem = NULL;
        return item;
    }
    return NextOwnItem(all);
}

static HRESULT WINAPI EnumeratorQueryInterface(ITEM_ENUMERATOR *enumerator, EX_REFGUID iid, void **object)
{
    if (!ExShellGuidEqual(iid, &EXSH_IID_IUnknown) && !ExShellGuidEqual(iid, &kIID_IEnumIDList)) {
        *object = NULL;
        return EX_E_NOINTERFACE;
    }
    InterlockedIncrement(&((MERGED_ENUMERATOR *)enumerator)->References);
    *object = enumerator;
    return EX_S_OK;
}

static ULONG WINAPI EnumeratorAddRef(ITEM_ENUMERATOR *enumerator)
{
    return (ULONG)InterlockedIncrement(&((MERGED_ENUMERATOR *)enumerator)->References);
}

static ULONG WINAPI EnumeratorRelease(ITEM_ENUMERATOR *enumerator)
{
    MERGED_ENUMERATOR *all = (MERGED_ENUMERATOR *)enumerator;
    LONG left = InterlockedDecrement(&all->References);

    if (left == 0) {
        CloseDelegate(all);
        if (all->FirstOwnItem != NULL) ExShellILFree(all->FirstOwnItem);
        if (all->Own != NULL) all->Own->lpVtbl->Release(all->Own);
        all->Outer->lpVtbl->Release(all->Outer);
        LocalFree(all);
    }
    return (ULONG)left;
}

static HRESULT WINAPI EnumeratorNext(ITEM_ENUMERATOR *enumerator, ULONG wanted, LPITEMIDLIST *items, ULONG *given)
{
    ULONG count = 0;

    while (count < wanted && (items[count] = NextItem((MERGED_ENUMERATOR *)enumerator)) != NULL) count++;
    if (given != NULL) *given = count;
    return count == wanted ? EX_S_OK : EX_S_FALSE;
}

static HRESULT WINAPI EnumeratorSkip(ITEM_ENUMERATOR *enumerator, ULONG count)
{
    for (; count != 0; count--) {
        LPITEMIDLIST item = NextItem((MERGED_ENUMERATOR *)enumerator);
        if (item == NULL) return EX_S_FALSE;
        ExShellILFree(item);
    }
    return EX_S_OK;
}

static HRESULT WINAPI EnumeratorReset(ITEM_ENUMERATOR *enumerator)
{
    MERGED_ENUMERATOR *all = (MERGED_ENUMERATOR *)enumerator;

    CloseDelegate(all);
    if (all->FirstOwnItem != NULL) ExShellILFree(all->FirstOwnItem);
    all->FirstOwnItem = NULL;
    all->NextDelegate = 0;
    all->Stage = REGISTRY_ITEMS;
    return all->Own != NULL ? all->Own->lpVtbl->Reset(all->Own) : EX_S_OK;
}

static HRESULT WINAPI EnumeratorClone(ITEM_ENUMERATOR *enumerator, ITEM_ENUMERATOR **copy)
{
    (void)enumerator;
    *copy = NULL;
    return EX_E_NOTIMPL;                        /* as Windows XP's */
}

static const ITEM_ENUMERATOR_METHODS kEnumeratorMethods = {
    EnumeratorQueryInterface, EnumeratorAddRef, EnumeratorRelease, EnumeratorNext, EnumeratorSkip, EnumeratorReset, EnumeratorClone,
};

/* Devices are watched for My Computer as soon as it has delegates; the shell may
   enumerate the desktop long before anybody looks into My Computer. */
static void WatchDevicesOfMyComputer(void)
{
    EX_GUID delegates[DELEGATES_AT_MOST];
    if (ReadDelegates(&kRegistryFolders[0], delegates) != 0) ExShellWatchDevices();
}

static HRESULT WINAPI FolderEnumObjects(EXSH_SHELLFOLDER *folder, HANDLE window, DWORD flags, void **enumerator)
{
    const REGISTRY_FOLDER *registryFolder;
    MERGED_ENUMERATOR *all;
    ITEM_ENUMERATOR *own = NULL;
    HRESULT result = g_own.Folder.EnumObjects(folder, window, flags, (void **)&own);

    WatchDevicesOfMyComputer();

    *enumerator = own;
    if (EX_FAILED(result)) return result;
    registryFolder = RegistryFolderOf(folder);
    if (registryFolder == NULL) return result;
    all = (MERGED_ENUMERATOR *)LocalAlloc(LMEM_ZEROINIT_, sizeof(*all));
    if (all == NULL) return result;
    all->DelegateCount = ReadDelegates(registryFolder, all->Delegates);
    if (all->DelegateCount == 0) {
        LocalFree(all);
        return result;
    }
    all->lpVtbl = &kEnumeratorMethods;
    all->References = 1;
    all->Outer = folder;
    folder->lpVtbl->AddRef(folder);
    all->Flags = flags;
    all->ItemMark = registryFolder->ItemMark;
    all->Own = own;
    *enumerator = all;
    return EX_S_OK;
}

/*---------------------------------------------------------------------------
  The other methods.
---------------------------------------------------------------------------*/
static HRESULT BindDelegatesItem(EXSH_SHELLFOLDER *folder, LPCITEMIDLIST list, void *context, EX_REFGUID iid, void **object)
{
    EXSH_SHELLFOLDER *next = NULL;
    HRESULT result;

    *object = NULL;
    if (IsLast(list)) {
        result = DelegateFolder(folder, DelegateClassOf(list), &next);
        if (EX_SUCCEEDED(result)) result = next->lpVtbl->BindToObject(next, list, context, iid, object);
    } else {
        result = FolderBehind(folder, list, &next);
        if (EX_SUCCEEDED(result)) result = next->lpVtbl->BindToObject(next, NextOf(list), context, iid, object);
    }
    if (next != NULL) next->lpVtbl->Release(next);
    return result;
}

static HRESULT WINAPI FolderBindToObject(EXSH_SHELLFOLDER *folder, LPCITEMIDLIST list, void *context, EX_REFGUID iid, void **object)
{
    if (DelegateClassOf(list) == NULL) return g_own.Folder.BindToObject(folder, list, context, iid, object);
    return BindDelegatesItem(folder, list, context, iid, object);
}

static HRESULT WINAPI FolderBindToStorage(EXSH_SHELLFOLDER *folder, LPCITEMIDLIST list, void *context, EX_REFGUID iid, void **object)
{
    if (DelegateClassOf(list) == NULL) return g_own.Folder.BindToStorage(folder, list, context, iid, object);
    return BindDelegatesItem(folder, list, context, iid, object);
}

/* The order of two items, as CompareIDs gives it. */
#define ORDER(difference) ((HRESULT)(WORD)(SHORT)((difference) < 0 ? -1 : (difference) > 0 ? 1 : 0))

static HRESULT WINAPI FolderCompareIDs(EXSH_SHELLFOLDER *folder, LPARAM how, LPCITEMIDLIST first, LPCITEMIDLIST second)
{
    EX_REFGUID firstClass = DelegateClassOf(first), secondClass = DelegateClassOf(second);
    EXSH_SHELLFOLDER *delegate = NULL;
    HRESULT result;
    ULONG i;

    if (firstClass == NULL && secondClass == NULL) return g_own.Folder.CompareIDs(folder, how, first, second);
    if (firstClass == NULL) return ORDER(-1);
    if (secondClass == NULL) return ORDER(1);
    for (i = 0; i < sizeof(EX_GUID); i++) {
        int difference = (int)((const BYTE *)firstClass)[i] - (int)((const BYTE *)secondClass)[i];
        if (difference != 0) return ORDER(difference);
    }
    result = DelegateFolder(folder, firstClass, &delegate);
    if (EX_FAILED(result)) return result;
    result = delegate->lpVtbl->CompareIDs(delegate, how, first, second);
    delegate->lpVtbl->Release(delegate);
    if (result != ORDER(0) || (IsLast(first) && IsLast(second))) return result;

    /* the same item: what follows it decides */
    if (IsLast(first) || IsLast(second)) return ORDER(IsLast(first) ? -1 : 1);
    result = FolderBehind(folder, first, &delegate);
    if (EX_FAILED(result)) return result;
    result = delegate->lpVtbl->CompareIDs(delegate, how, NextOf(first), NextOf(second));
    delegate->lpVtbl->Release(delegate);
    return result;
}

/* Several items have the attributes that all of them have. */
static HRESULT WINAPI FolderGetAttributesOf(EXSH_SHELLFOLDER *folder, UINT count, LPCITEMIDLIST *items, ULONG *attributes)
{
    LPCITEMIDLIST *others;
    ULONG asked, common, answer;
    UINT i, otherCount = 0;
    HRESULT result = EX_S_OK;

    for (i = 0; i < count && DelegateClassOf(items[i]) == NULL; i++) { }
    if (i == count) return g_own.Folder.GetAttributesOf(folder, count, items, attributes);
    others = (LPCITEMIDLIST *)LocalAlloc(0, count * sizeof(*others));
    if (others == NULL) return EX_E_OUTOFMEMORY;
    asked = common = *attributes;
    for (i = 0; i < count && EX_SUCCEEDED(result); i++) {
        EX_REFGUID delegateClass = DelegateClassOf(items[i]);
        EXSH_SHELLFOLDER *delegate = NULL;
        if (delegateClass == NULL) {
            others[otherCount++] = items[i];
            continue;
        }
        result = DelegateFolder(folder, delegateClass, &delegate);
        if (EX_FAILED(result)) break;
        answer = asked;
        if (EX_SUCCEEDED(delegate->lpVtbl->GetAttributesOf(delegate, 1, &items[i], &answer))) common &= answer;
        else common = 0;
        delegate->lpVtbl->Release(delegate);
    }
    if (EX_SUCCEEDED(result) && otherCount != 0) {
        answer = asked;
        result = g_own.Folder.GetAttributesOf(folder, otherCount, others, &answer);
        common &= answer;
    }
    LocalFree(others);
    if (EX_SUCCEEDED(result)) *attributes = common;
    return result;
}

static HRESULT WINAPI FolderGetUIObjectOf(EXSH_SHELLFOLDER *folder, HANDLE window, UINT count, LPCITEMIDLIST *items, EX_REFGUID iid,
                                          UINT *reserved, void **object)
{
    EX_REFGUID delegateClass = count != 0 ? DelegateClassOf(items[0]) : NULL, other;
    BOOL isOneDelegates = delegateClass != NULL, hasDelegates = delegateClass != NULL;
    EXSH_SHELLFOLDER *delegate = NULL;
    LPCITEMIDLIST *others;
    UINT i, otherCount = 0;
    HRESULT result;

    for (i = 1; i < count; i++) {
        other = DelegateClassOf(items[i]);
        if (other != NULL) hasDelegates = TRUE;
        if (other == NULL || delegateClass == NULL || !ExShellGuidEqual(other, delegateClass)) isOneDelegates = FALSE;
    }
    if (isOneDelegates) {
        *object = NULL;
        result = DelegateFolder(folder, delegateClass, &delegate);
        if (EX_FAILED(result)) return result;
        result = delegate->lpVtbl->GetUIObjectOf(delegate, window, count, items, iid, reserved, object);
        delegate->lpVtbl->Release(delegate);
        return result;
    }
    /* A data object of different items holds their identifiers, whatever they are; a menu is made by their classes. */
    if (!hasDelegates || !ExShellGuidEqual(iid, &kIID_IContextMenu))
        return g_own.Folder.GetUIObjectOf(folder, window, count, items, iid, reserved, object);
    *object = NULL;
    others = (LPCITEMIDLIST *)LocalAlloc(0, count * sizeof(*others));
    if (others == NULL) return EX_E_OUTOFMEMORY;
    for (i = 0; i < count; i++)
        if (DelegateClassOf(items[i]) == NULL) others[otherCount++] = items[i];
    result = otherCount != 0 ? g_own.Folder.GetUIObjectOf(folder, window, otherCount, others, iid, reserved, object) : EX_E_NOINTERFACE;
    LocalFree(others);
    return result;
}

static HRESULT WINAPI FolderGetDisplayNameOf(EXSH_SHELLFOLDER *folder, LPCITEMIDLIST list, DWORD flags, EXSH_STRRET *name)
{
    EX_REFGUID delegateClass = DelegateClassOf(list);
    LPCITEMIDLIST item = list;
    EXSH_SHELLFOLDER *next = NULL;
    HRESULT result;

    if (delegateClass == NULL) return g_own.Folder.GetDisplayNameOf(folder, list, flags, name);
    if (IsLast(list)) {
        result = DelegateFolder(folder, delegateClass, &next);
    } else {
        result = FolderBehind(folder, list, &next);
        item = NextOf(list);
    }
    if (EX_FAILED(result)) return result;
    result = next->lpVtbl->GetDisplayNameOf(next, item, flags, name);
    next->lpVtbl->Release(next);
    if (EX_SUCCEEDED(result) && name->uType == STRRET_OFFSET_) name->u.uOffset += (UINT)((const BYTE *)item - (const BYTE *)list);
    return result;
}

static HRESULT WINAPI FolderSetNameOf(EXSH_SHELLFOLDER *folder, HANDLE window, LPCITEMIDLIST item, LPCWSTR name, DWORD flags,
                                      LPITEMIDLIST *renamed)
{
    EX_REFGUID delegateClass = DelegateClassOf(item);
    EXSH_SHELLFOLDER *delegate = NULL;
    HRESULT result;

    if (delegateClass == NULL) return g_own.Folder.SetNameOf(folder, window, item, name, flags, renamed);
    if (renamed != NULL) *renamed = NULL;
    result = DelegateFolder(folder, delegateClass, &delegate);
    if (EX_FAILED(result)) return result;
    result = delegate->lpVtbl->SetNameOf(delegate, window, item, name, flags, renamed);
    delegate->lpVtbl->Release(delegate);
    return result;
}

/*---------------------------------------------------------------------------
  Columns.
---------------------------------------------------------------------------*/
#define VT_BSTR_  8u
#define VT_UI4_   19u
#define VT_I8_    20u
#define VT_UI8_   21u

static HRESULT WINAPI FolderGetDetailsEx(EXSH_SHELLFOLDER *folder, LPCITEMIDLIST item, const SHELL_COLUMN *column, SHELL_VARIANT *value)
{
    EX_REFGUID delegateClass = DelegateClassOf(item);
    EXSH_SHELLFOLDER *delegate = NULL;
    HRESULT result;

    if (delegateClass == NULL) return g_own.GetDetailsEx(folder, item, column, value);
    result = AskDelegate(folder, delegateClass, &kIID_IShellFolder2, (void **)&delegate);
    if (EX_FAILED(result)) return result;
    result = METHODS_OF(delegate)->GetDetailsEx(delegate, item, column, value);
    delegate->lpVtbl->Release(delegate);
    return result;
}

/* Columns with a number of bytes: the size of a file, the size of a volume and the free space on it. */
static const EX_GUID kStorageFormat = { 0xB725F130, 0x47EF, 0x101A, { 0xA5,0xF1,0x02,0x60,0x8C,0x9E,0xEB,0xAC } };
static const EX_GUID kVolumeFormat  = { 0x9B174B35, 0x40FF, 0x11D2, { 0xA2,0x7E,0x00,0xC0,0x4F,0xC3,0x08,0x71 } };
#define STORAGE_SIZE    12u
#define VOLUME_FREE     2u
#define VOLUME_CAPACITY 3u

static BOOL IsFileSizeColumn(const SHELL_COLUMN *column)
{
    return column->Property == STORAGE_SIZE && ExShellGuidEqual(&column->Format, &kStorageFormat);
}

static BOOL IsSizeColumn(const SHELL_COLUMN *column)
{
    return IsFileSizeColumn(column) || ((column->Property == VOLUME_FREE || column->Property == VOLUME_CAPACITY) &&
                                        ExShellGuidEqual(&column->Format, &kVolumeFormat));
}

/* A text into a STRRET, which whoever asked lets go; no text when there is no memory. */
static void SetText(EXSH_STRRET *text, LPCWSTR wide)
{
    ULONG characters = 0, i;
    LPWSTR copy;

    text->uType = STRRET_CSTR_;
    text->u.cStr[0] = 0;
    while (wide[characters] != 0) characters++;
    if (characters == 0) return;
    copy = (LPWSTR)ExShellSHAlloc((characters + 1) * sizeof(WCHAR));
    if (copy == NULL) return;
    for (i = 0; i <= characters; i++) copy[i] = wide[i];
    text->uType = STRRET_WSTR_;
    text->u.pOleStr = copy;
}

/* A value as the text of a column, in the language of the system. */
static void ValueAsText(const SHELL_COLUMN *column, const SHELL_VARIANT *value, EXSH_STRRET *text)
{
    static LPWSTR (WINAPI *formatBytes)(LONGLONG bytes, LPWSTR buffer, UINT characters);   /* shlwapi */
    WCHAR wide[64];

    wide[0] = 0;
    if (value->Type == VT_BSTR_ && value->Value.Text != NULL) {
        SetText(text, value->Value.Text);
        return;
    }
    if (IsSizeColumn(column) && (value->Type == VT_UI8_ || value->Type == VT_I8_ || value->Type == VT_UI4_)) {
        if (formatBytes == NULL) *(FARPROC *)&formatBytes = ExShellShlwapiByName("StrFormatByteSizeW");
        if (formatBytes != NULL)
            formatBytes(value->Type == VT_UI4_ ? (LONGLONG)value->Value.ULong : (LONGLONG)value->Value.Large, wide, 64);
    }
    SetText(text, wide);
}

/* The registry's texts for a folder ("InfoTip") can be indirect since Windows XP,
   "@file,-number": the text of that number in the file. Windows 2000 shows them as they
   are. FALSE for any other text. */
#define INFO_TEXT_CHARACTERS 300

static BOOL LoadIndirectText(LPCWSTR text, WCHAR loaded[INFO_TEXT_CHARACTERS])
{
    static HRESULT (WINAPI *load)(LPCWSTR source, LPWSTR buffer, UINT characters, void **reserved);   /* shlwapi */
    if (text == NULL || text[0] != L'@') return FALSE;
    if (load == NULL) *(FARPROC *)&load = ExShellShlwapiByName("SHLoadIndirectString");
    return load != NULL && EX_SUCCEEDED(load(text, loaded, INFO_TEXT_CHARACTERS, NULL));
}

static void LoadIndirectColumn(EXSH_STRRET *text)
{
    WCHAR wide[INFO_TEXT_CHARACTERS], loaded[INFO_TEXT_CHARACTERS];

    if (text->uType == STRRET_WSTR_) {
        if (!LoadIndirectText(text->u.pOleStr, loaded)) return;
        ExShellSHFree(text->u.pOleStr);
    } else {
        if (text->uType != STRRET_CSTR_ || text->u.cStr[0] != '@' ||
            ExCoreAnsiToWide(text->u.cStr, -1, wide, INFO_TEXT_CHARACTERS) <= 0 || !LoadIndirectText(wide, loaded)) return;
    }
    SetText(text, loaded);
}

static void ClearValue(SHELL_VARIANT *value)
{
    static LONG (WINAPI *clearVariant)(SHELL_VARIANT *value);               /* oleaut32, which the value is from */
    ULONG i;

    if (value->Type == VT_BSTR_) {
        if (clearVariant == NULL) *(FARPROC *)&clearVariant = GetProcAddress(GetModuleHandleW(L"oleaut32.dll"), "VariantClear");
        if (clearVariant != NULL) clearVariant(value);
    }
    for (i = 0; i < sizeof(*value); i++) ((BYTE *)value)[i] = 0;
}

static HRESULT WINAPI FolderGetDetailsOf(EXSH_SHELLFOLDER *folder, LPCITEMIDLIST item, UINT index, SHELL_DETAILS *details)
{
    SHELL_VARIANT value;
    SHELL_COLUMN column;
    HRESULT result;

    if (DelegateClassOf(item) == NULL) {
        result = g_own.GetDetailsOf(folder, item, index, details);
        if (result == EX_S_OK && item != NULL) LoadIndirectColumn(&details->Text);
        return result;
    }
    details->Text.uType = STRRET_CSTR_;
    details->Text.u.cStr[0] = 0;
    result = g_own.MapColumnToSCID(folder, index, &column);
    if (EX_FAILED(result)) return result;
    value.Type = 0;
    ClearValue(&value);
    result = FolderGetDetailsEx(folder, item, &column, &value);
    if (IsFileSizeColumn(&column) && (EX_FAILED(result) || value.Type == 0)) {
        /* My Computer's "Total Size" is the size of a file in Windows 2000, and a volume's capacity in
           Windows XP, which is what a device has. */
        ClearValue(&value);
        column.Format = kVolumeFormat;
        column.Property = VOLUME_CAPACITY;
        result = FolderGetDetailsEx(folder, item, &column, &value);
    }
    if (EX_FAILED(result)) return result;
    ValueAsText(&column, &value, &details->Text);
    ClearValue(&value);
    return EX_S_OK;
}

/*---------------------------------------------------------------------------
  Into the table.
---------------------------------------------------------------------------*/
typedef struct _METHOD_IN_FRONT { SIZE_T Place; FARPROC Method; } METHOD_IN_FRONT;
#define PLACE_OF(method) ((SIZE_T)&((SHELLFOLDER2_METHODS *)0)->method)

static BOOL IsInShell32(const void *address)
{
    MEMORY_BASIC_INFORMATION region;
    return VirtualQuery(address, &region, sizeof(region)) == sizeof(region) &&
           region.AllocationBase == (PVOID)GetModuleHandleW(L"shell32.dll");
}

void ExShellServeDelegateFolders(EXSH_SHELLFOLDER *registryFolder)
{
    static const METHOD_IN_FRONT kInFront[] = {
        { PLACE_OF(Folder.EnumObjects),      (FARPROC)FolderEnumObjects },
        { PLACE_OF(Folder.BindToObject),     (FARPROC)FolderBindToObject },
        { PLACE_OF(Folder.BindToStorage),    (FARPROC)FolderBindToStorage },
        { PLACE_OF(Folder.CompareIDs),       (FARPROC)FolderCompareIDs },
        { PLACE_OF(Folder.GetAttributesOf),  (FARPROC)FolderGetAttributesOf },
        { PLACE_OF(Folder.GetUIObjectOf),    (FARPROC)FolderGetUIObjectOf },
        { PLACE_OF(Folder.GetDisplayNameOf), (FARPROC)FolderGetDisplayNameOf },
        { PLACE_OF(Folder.SetNameOf),        (FARPROC)FolderSetNameOf },
        { PLACE_OF(GetDetailsEx),            (FARPROC)FolderGetDetailsEx },
        { PLACE_OF(GetDetailsOf),            (FARPROC)FolderGetDetailsOf },
    };
    SHELLFOLDER2_METHODS *table = (SHELLFOLDER2_METHODS *)registryFolder->lpVtbl;
    EXSH_SHELLFOLDER *asFolder2 = NULL;
    DWORD oldProtection;
    BOOL isFolder2;
    ULONG i;

    /* The table is IShellFolder2's, and every method in it is shell32's: the class this was written for. */
    if (table->Folder.EnumObjects == FolderEnumObjects) return;             /* done before */
    if (EX_FAILED(registryFolder->lpVtbl->QueryInterface(registryFolder, &kIID_IShellFolder2, (void **)&asFolder2))) return;
    isFolder2 = asFolder2->lpVtbl == registryFolder->lpVtbl;
    asFolder2->lpVtbl->Release(asFolder2);
    if (!isFolder2 || !IsInShell32(table)) return;
    for (i = 0; i < sizeof(*table) / sizeof(FARPROC); i++)
        if (!IsInShell32(((const void **)table)[i])) return;

    ExCorePinModuleForProcessLifetime((HMODULE)g_exShellInstance);
    g_own = *table;                             /* complete before the table can lead any thread here */
    if (!VirtualProtect(table, sizeof(*table), PAGE_EXECUTE_READWRITE_, &oldProtection)) return;
    for (i = 0; i < sizeof(kInFront) / sizeof(kInFront[0]); i++)
        InterlockedExchange((LONG volatile *)((BYTE *)table + kInFront[i].Place), (LONG)(ULONG_PTR)kInFront[i].Method);
    VirtualProtect(table, sizeof(*table), oldProtection, &oldProtection);
}
