/*===========================================================================
  delegatefoldertest.c -- DELGFLD.EXE and DELGFLD.DLL: a shell extension puts its items among
                          those of My Computer, the desktop, My Network Places and
                          the Control Panel, as Windows XP's delegate folders do
                          (modules/exshell/exshell_delegatefolders.c).

  Two small folders of the test's own stand for such extensions. They are in the DLL
  (this source compiled with DELEGATEFOLDER_DLL), which Windows XP first has loaded by
  a program of its own (verclsid.exe) to see whether it can be trusted. For the time of
  the test their classes are in the user's part of the registry: as classes, and named
  below Explorer\<folder>\NameSpace\DelegateFolders:

    "things"   two items, Alpha and Beta; belongs to the thread that made it
    "shared"   one item, Gamma; may be used from every thread (it has the interface
               IPersistFreeThreadedObject); named by the value of its key

  What is checked:

    order-*        the registry's items come first, then the extensions', then the
                   folder's own
    item-*         an item's identifier as the SDK describes it (DELEGATEITEMID),
                   with the mark of each of the four folders
    name-*,        names, attributes and columns are the extension's answers; a size
    attributes-*,  is written as the system writes sizes
    column-*
    compare-*      two items of one extension are compared by it, others by class
    bind-*         the folder behind an item, and a folder further down
    ui-*           a menu for one item and for two of the same extension is asked of
                   the extension; a data object can hold its item beside a drive
    rename         a new name is the extension's matter
    lifetime-*     an extension that belongs to its thread is let go after each
                   question -- one that kept a device open would keep it open for as
                   long as the window lives --, one for every thread is made once

  The same on Windows XP SP3 and on Windows 2000 with ExWrapper. Output:
  "DELGFLD: PASS|FAIL <check>" on the console and COM1, the last line
  "DELGFLD: RESULT pass=... fail=...". Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

typedef LONG      HRESULT_;
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } GUID_;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GlobalAlloc(UINT, SIZE_T);
__declspec(dllimport) HANDLE  WINAPI GlobalFree(HANDLE);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPCWSTR, DWORD, DWORD, PVOID, HANDLE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

#define S_OK_                   0
#define S_FALSE_                1
#define E_NOTIMPL_              ((HRESULT_)0x80004001L)
#define E_NOINTERFACE_          ((HRESULT_)0x80004002L)
#define E_FAIL_                 ((HRESULT_)0x80004005L)
#define E_OUTOFMEMORY_          ((HRESULT_)0x8007000EL)
#define CLASS_E_NOAGGREGATION_  ((HRESULT_)0x80040110L)
#define CLASS_E_CLASSNOTAVAILABLE_ ((HRESULT_)0x80040111L)
#define CURRENT_USER            ((HANDLE)(ULONG_PTR)0x80000001u)
#define KEY_ALL_ACCESS_         0xF003Fu
#define REG_SZ_                 1u

/* Attributes of an item and how a folder is enumerated (shlobj.h). */
#define CAN_COPY                0x00000001u
#define CAN_RENAME              0x00000010u
#define CAN_DELETE              0x00000020u
#define IS_FOLDER               0x20000000u
#define EVERY_KIND              0x000000E0u     /* folders, others and hidden ones */
#define NAME_NORMAL             0x0000u
#define NAME_FOR_PARSING        0x8000u

/* A variant's types (wtypes.h). */
#define VT_TEXT                 8u
#define VT_LARGE                21u

static BOOL IsSameGuid(const GUID_ *left, const GUID_ *right)
{
    const DWORD *a = (const DWORD *)left, *b = (const DWORD *)right;
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

/*---------------------------------------------------------------------------
  Identifiers.
---------------------------------------------------------------------------*/
typedef BYTE ITEM;                                              /* an identifier, or a list of them */
#define SIZE_OF(item) (*(const WORD *)(item))

/* What the two folders put into their part of an identifier. */
typedef struct {
    DWORD Mark;
    DWORD Attributes;
    DWORD Order;
    WCHAR Name[8];
} THING;
#define THING_MARK 0x474E4854u                                  /* 'THNG' */

/* The size, the outer folder's mark and the size of the extension's part stand
   before it; the signature and the extension's class behind it. */
#define PART_OFFSET 6
#define TAIL_BYTES  (2 * sizeof(GUID_))

static const THING *ThingIn(const ITEM *item)
{
    const THING *thing = (const THING *)(item + PART_OFFSET);
    return SIZE_OF(item) >= PART_OFFSET + sizeof(THING) && thing->Mark == THING_MARK ? thing : NULL;
}

/*---------------------------------------------------------------------------
  The interfaces. A method that the test neither answers nor calls has no type.
---------------------------------------------------------------------------*/
static const GUID_ kContextMenu   = { 0x000214E4, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kFolder        = { 0x000214E6, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kExtractIcon   = { 0x000214FA, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kFolder2       = { 0x93F2F68C, 0x1D1B, 0x11D3, { 0xA3, 0x0E, 0x00, 0xC0, 0x4F, 0x79, 0xAB, 0xD1 } };

typedef struct UNKNOWN UNKNOWN;
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(UNKNOWN *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(UNKNOWN *);
    ULONG    (WINAPI *Release)(UNKNOWN *);
} UNKNOWN_METHODS;
struct UNKNOWN { const UNKNOWN_METHODS *Methods; };
#define RELEASE(object) ((UNKNOWN *)(object))->Methods->Release((UNKNOWN *)(object))

typedef struct ALLOCATOR ALLOCATOR;                             /* IMalloc */
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(ALLOCATOR *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(ALLOCATOR *);
    ULONG    (WINAPI *Release)(ALLOCATOR *);
    PVOID    (WINAPI *Alloc)(ALLOCATOR *, ULONG bytes);
} ALLOCATOR_METHODS;
struct ALLOCATOR { const ALLOCATOR_METHODS *Methods; };

typedef struct { GUID_ Format; DWORD Property; } COLUMN_ID;
typedef struct {
    WORD Type, Reserved[3];
    union { LPWSTR Text; ULONGLONG Large; } Value;
} VARIANT_;
typedef struct { UINT Type; union { LPWSTR Wide; UINT Offset; char Ansi[260]; } Value; } TEXT_;
typedef struct { int Format, Characters; TEXT_ Text; } DETAILS;

typedef struct ENUMERATOR ENUMERATOR;                           /* IEnumIDList */
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(ENUMERATOR *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(ENUMERATOR *);
    ULONG    (WINAPI *Release)(ENUMERATOR *);
    HRESULT_ (WINAPI *Next)(ENUMERATOR *, ULONG wanted, ITEM **items, ULONG *given);
    HRESULT_ (WINAPI *Skip)(ENUMERATOR *, ULONG count);
    HRESULT_ (WINAPI *Reset)(ENUMERATOR *);
    HRESULT_ (WINAPI *Clone)(ENUMERATOR *, ENUMERATOR **);
} ENUMERATOR_METHODS;
struct ENUMERATOR { const ENUMERATOR_METHODS *Methods; };

typedef struct FOLDER FOLDER;                                   /* IShellFolder2 */
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(FOLDER *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(FOLDER *);
    ULONG    (WINAPI *Release)(FOLDER *);
    HRESULT_ (WINAPI *ParseDisplayName)(FOLDER *, HANDLE, PVOID, LPCWSTR, ULONG *, ITEM **list, ULONG *);
    HRESULT_ (WINAPI *EnumObjects)(FOLDER *, HANDLE, DWORD kinds, ENUMERATOR **);
    HRESULT_ (WINAPI *BindToObject)(FOLDER *, const ITEM *list, PVOID, const GUID_ *, PVOID *);
    HRESULT_ (WINAPI *BindToStorage)(FOLDER *, const ITEM *list, PVOID, const GUID_ *, PVOID *);
    HRESULT_ (WINAPI *CompareIDs)(FOLDER *, LONG_PTR rule, const ITEM *, const ITEM *);
    HRESULT_ (WINAPI *CreateViewObject)(FOLDER *, HANDLE, const GUID_ *, PVOID *);
    HRESULT_ (WINAPI *GetAttributesOf)(FOLDER *, UINT count, const ITEM *const *items, DWORD *attributes);
    HRESULT_ (WINAPI *GetUIObjectOf)(FOLDER *, HANDLE, UINT count, const ITEM *const *items, const GUID_ *, UINT *, PVOID *);
    HRESULT_ (WINAPI *GetDisplayNameOf)(FOLDER *, const ITEM *, DWORD kind, TEXT_ *);
    HRESULT_ (WINAPI *SetNameOf)(FOLDER *, HANDLE, const ITEM *, LPCWSTR name, DWORD kind, ITEM **);
    HRESULT_ (WINAPI *GetDefaultSearchGUID)(FOLDER *, GUID_ *);
    HRESULT_ (WINAPI *EnumSearches)(FOLDER *, PVOID *);
    HRESULT_ (WINAPI *GetDefaultColumn)(FOLDER *, DWORD, ULONG *, ULONG *);
    HRESULT_ (WINAPI *GetDefaultColumnState)(FOLDER *, UINT, DWORD *);
    HRESULT_ (WINAPI *GetDetailsEx)(FOLDER *, const ITEM *, const COLUMN_ID *, VARIANT_ *);
    HRESULT_ (WINAPI *GetDetailsOf)(FOLDER *, const ITEM *, UINT column, DETAILS *);
    HRESULT_ (WINAPI *MapColumnToSCID)(FOLDER *, UINT column, COLUMN_ID *);
} FOLDER_METHODS;
struct FOLDER { const FOLDER_METHODS *Methods; };

typedef struct DELEGATE DELEGATE;                               /* IDelegateFolder */
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(DELEGATE *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(DELEGATE *);
    ULONG    (WINAPI *Release)(DELEGATE *);
    HRESULT_ (WINAPI *SetItemAlloc)(DELEGATE *, ALLOCATOR *);
} DELEGATE_METHODS;
struct DELEGATE { const DELEGATE_METHODS *Methods; };

typedef struct PERSIST PERSIST;                                 /* IPersistFolder, and IPersistFreeThreadedObject */
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(PERSIST *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(PERSIST *);
    ULONG    (WINAPI *Release)(PERSIST *);
    HRESULT_ (WINAPI *GetClassID)(PERSIST *, GUID_ *);
    HRESULT_ (WINAPI *Initialize)(PERSIST *, const ITEM *place);
} PERSIST_METHODS;
struct PERSIST { const PERSIST_METHODS *Methods; };

/*---------------------------------------------------------------------------
  What the program and its DLL both know.
---------------------------------------------------------------------------*/
enum { THINGS, SHARED, KINDS };

static const GUID_ kClasses[KINDS] = {
    { 0x6A0E6C31, 0x52D4, 0x4E0B, { 0x9B, 0x6E, 0x0D, 0x3A, 0x71, 0x5C, 0x2F, 0x11 } },
    { 0x6A0E6C32, 0x52D4, 0x4E0B, { 0x9B, 0x6E, 0x0D, 0x3A, 0x71, 0x5C, 0x2F, 0x12 } },
};

/* The columns of a volume: their format (shlguid.h). */
static const GUID_ kVolume  = { 0x9B174B35, 0x40FF, 0x11D2, { 0xA2, 0x7E, 0x00, 0xC0, 0x4F, 0xC3, 0x08, 0x71 } };

#define CAPACITY_OF_A_THING 3221225472ull                       /* 3 GB */
#define FREE_ON_A_THING     1610612736ull                       /* 1.5 GB */

/* What the folders were asked last, and how many of them there are. */
typedef struct {
    LONG volatile Made[KINDS], Alive[KINDS];
    UINT  UICount;                                              /* items a menu or an icon was wanted for */
    DWORD BoundTo, BoundFurther;                                /* the item that was opened, and the one in it */
    WCHAR NewName[8];
    PVOID Behind, Answer;                                       /* what they give out: a folder, any other object */
} REPORT;

#ifdef DELEGATEFOLDER_DLL

static const GUID_ kUnknown       = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kClassFactory  = { 0x00000001, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kPersist       = { 0x0000010C, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kPersistFolder = { 0x000214EA, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kEnumerator    = { 0x000214F2, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kDelegate      = { 0xADD8BA80, 0x002B, 0x11D0, { 0x8F, 0x0F, 0x00, 0xC0, 0x4F, 0xD7, 0xD0, 0x62 } };
static const GUID_ kFreeThreaded  = { 0xC7264BF0, 0xEDB6, 0x11D1, { 0x85, 0x46, 0x00, 0x60, 0x08, 0x05, 0x93, 0x68 } };
static const GUID_ kStorage = { 0xB725F130, 0x47EF, 0x101A, { 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC } };

/*---------------------------------------------------------------------------
  The two folders. One implementation; each knows which of the two it is.
---------------------------------------------------------------------------*/
static const THING kThings[] = {
    { THING_MARK, CAN_COPY | CAN_RENAME | IS_FOLDER, 1, L"Alpha" },
    { THING_MARK, CAN_COPY | CAN_DELETE,             2, L"Beta"  },
    { THING_MARK, CAN_COPY | IS_FOLDER,              3, L"Gamma" },
};
static const struct { ULONG First, Count; } kThingsOf[KINDS] = { { 0, 2 }, { 2, 1 } };

typedef struct {
    FOLDER            Folder;                                   /* IShellFolder2 comes first */
    DELEGATE          Delegate;
    PERSIST           Persist;
    LONG volatile     References;
    int               Kind;
    ALLOCATOR        *Allocator;
    WORD              PlaceBytes;                               /* of the first item of where it is */
} THING_FOLDER;
#define OF_DELEGATE(pointer) ((THING_FOLDER *)((BYTE *)(pointer) - 4))
#define OF_PERSIST(pointer)  ((THING_FOLDER *)((BYTE *)(pointer) - 8))

typedef struct {
    ENUMERATOR    Enumerator;
    LONG volatile References;
    THING_FOLDER *Folder;
    ULONG         Next;
} THING_ENUMERATOR;

/* Something that an extension answers with: a menu, an icon, the folder behind an
   item. The test only looks whether it is this one. */
static HRESULT_ WINAPI AnswerIsAnything(UNKNOWN *object, const GUID_ *id, PVOID *result) { (void)id; *result = object; return S_OK_; }
static ULONG    WINAPI AnswerStays(UNKNOWN *object)                                      { (void)object; return 1; }

static REPORT g_report;

static HRESULT_ WINAPI BindFurther(FOLDER *folder, const ITEM *list, PVOID context, const GUID_ *id, PVOID *result);
static const FOLDER_METHODS kBehindMethods = {
    (HRESULT_ (WINAPI *)(FOLDER *, const GUID_ *, PVOID *))AnswerIsAnything,
    (ULONG (WINAPI *)(FOLDER *))AnswerStays, (ULONG (WINAPI *)(FOLDER *))AnswerStays,
    NULL, NULL, BindFurther,
};
static FOLDER g_behind = { &kBehindMethods };                   /* the folder behind each item */
static const UNKNOWN_METHODS kAnswerMethods = { AnswerIsAnything, AnswerStays, AnswerStays };
static UNKNOWN g_answer = { &kAnswerMethods };                  /* any other object */

static HRESULT_ WINAPI BindFurther(FOLDER *folder, const ITEM *list, PVOID context, const GUID_ *id, PVOID *result)
{
    (void)folder; (void)context; (void)id;
    g_report.BoundFurther = list[2];
    *result = &g_answer;
    return S_OK_;
}

static HRESULT_ WINAPI FolderQueryInterface(FOLDER *folder, const GUID_ *id, PVOID *result)
{
    THING_FOLDER *things = (THING_FOLDER *)folder;
    *result = NULL;
    if (IsSameGuid(id, &kUnknown) || IsSameGuid(id, &kFolder) || IsSameGuid(id, &kFolder2)) *result = &things->Folder;
    else if (IsSameGuid(id, &kDelegate))                                                    *result = &things->Delegate;
    else if (IsSameGuid(id, &kPersist) || IsSameGuid(id, &kPersistFolder))                  *result = &things->Persist;
    else if (IsSameGuid(id, &kFreeThreaded) && things->Kind == SHARED)                      *result = &things->Persist;
    if (*result == NULL) return E_NOINTERFACE_;
    InterlockedIncrement(&things->References);
    return S_OK_;
}
static ULONG WINAPI FolderAddRef(FOLDER *folder) { return (ULONG)InterlockedIncrement(&((THING_FOLDER *)folder)->References); }
static ULONG WINAPI FolderRelease(FOLDER *folder)
{
    THING_FOLDER *things = (THING_FOLDER *)folder;
    LONG left = InterlockedDecrement(&things->References);
    if (left == 0) {
        if (things->Allocator != NULL) things->Allocator->Methods->Release(things->Allocator);
        InterlockedDecrement(&g_report.Alive[things->Kind]);
        GlobalFree(things);
    }
    return (ULONG)left;
}

static HRESULT_ WINAPI DelegateQueryInterface(DELEGATE *delegate, const GUID_ *id, PVOID *result) { return FolderQueryInterface(&OF_DELEGATE(delegate)->Folder, id, result); }
static ULONG    WINAPI DelegateAddRef(DELEGATE *delegate)                                         { return FolderAddRef(&OF_DELEGATE(delegate)->Folder); }
static ULONG    WINAPI DelegateRelease(DELEGATE *delegate)                                        { return FolderRelease(&OF_DELEGATE(delegate)->Folder); }
static HRESULT_ WINAPI DelegateSetItemAlloc(DELEGATE *delegate, ALLOCATOR *allocator)
{
    THING_FOLDER *things = OF_DELEGATE(delegate);
    if (things->Allocator != NULL) things->Allocator->Methods->Release(things->Allocator);
    things->Allocator = allocator;
    if (allocator != NULL) allocator->Methods->AddRef(allocator);
    return S_OK_;
}
static const DELEGATE_METHODS kDelegateMethods = { DelegateQueryInterface, DelegateAddRef, DelegateRelease, DelegateSetItemAlloc };

static HRESULT_ WINAPI PersistQueryInterface(PERSIST *persist, const GUID_ *id, PVOID *result) { return FolderQueryInterface(&OF_PERSIST(persist)->Folder, id, result); }
static ULONG    WINAPI PersistAddRef(PERSIST *persist)                                         { return FolderAddRef(&OF_PERSIST(persist)->Folder); }
static ULONG    WINAPI PersistRelease(PERSIST *persist)                                        { return FolderRelease(&OF_PERSIST(persist)->Folder); }
static HRESULT_ WINAPI PersistGetClassID(PERSIST *persist, GUID_ *classId)                     { *classId = kClasses[OF_PERSIST(persist)->Kind]; return S_OK_; }
static HRESULT_ WINAPI PersistInitialize(PERSIST *persist, const ITEM *place)                  { OF_PERSIST(persist)->PlaceBytes = SIZE_OF(place); return S_OK_; }
static const PERSIST_METHODS kPersistMethods = { PersistQueryInterface, PersistAddRef, PersistRelease, PersistGetClassID, PersistInitialize };

/* ---- enumerating */
static HRESULT_ WINAPI EnumQueryInterface(ENUMERATOR *enumerator, const GUID_ *id, PVOID *result)
{
    *result = NULL;
    if (!IsSameGuid(id, &kUnknown) && !IsSameGuid(id, &kEnumerator)) return E_NOINTERFACE_;
    InterlockedIncrement(&((THING_ENUMERATOR *)enumerator)->References);
    *result = enumerator;
    return S_OK_;
}
static ULONG WINAPI EnumAddRef(ENUMERATOR *enumerator) { return (ULONG)InterlockedIncrement(&((THING_ENUMERATOR *)enumerator)->References); }
static ULONG WINAPI EnumRelease(ENUMERATOR *enumerator)
{
    THING_ENUMERATOR *all = (THING_ENUMERATOR *)enumerator;
    LONG left = InterlockedDecrement(&all->References);
    if (left == 0) {
        FolderRelease(&all->Folder->Folder);
        GlobalFree(all);
    }
    return (ULONG)left;
}
static HRESULT_ WINAPI EnumNext(ENUMERATOR *enumerator, ULONG wanted, ITEM **items, ULONG *given)
{
    THING_ENUMERATOR *all = (THING_ENUMERATOR *)enumerator;
    const BYTE *thing;
    ULONG i;

    (void)wanted;
    *items = NULL;
    if (given != NULL) *given = 0;
    if (all->Next >= kThingsOf[all->Folder->Kind].Count) return S_FALSE_;
    *items = (ITEM *)all->Folder->Allocator->Methods->Alloc(all->Folder->Allocator, sizeof(THING));
    if (*items == NULL) return E_OUTOFMEMORY_;
    thing = (const BYTE *)&kThings[kThingsOf[all->Folder->Kind].First + all->Next++];
    for (i = 0; i < sizeof(THING); i++) (*items)[PART_OFFSET + i] = thing[i];
    if (given != NULL) *given = 1;
    return S_OK_;
}
static HRESULT_ WINAPI EnumSkip(ENUMERATOR *enumerator, ULONG count)          { ((THING_ENUMERATOR *)enumerator)->Next += count; return S_OK_; }
static HRESULT_ WINAPI EnumReset(ENUMERATOR *enumerator)                      { ((THING_ENUMERATOR *)enumerator)->Next = 0; return S_OK_; }
static HRESULT_ WINAPI EnumClone(ENUMERATOR *enumerator, ENUMERATOR **copy)   { (void)enumerator; *copy = NULL; return E_NOTIMPL_; }
static const ENUMERATOR_METHODS kEnumeratorMethods = { EnumQueryInterface, EnumAddRef, EnumRelease, EnumNext, EnumSkip, EnumReset, EnumClone };

static HRESULT_ WINAPI FolderEnumObjects(FOLDER *folder, HANDLE window, DWORD kinds, ENUMERATOR **enumerator)
{
    THING_ENUMERATOR *all = (THING_ENUMERATOR *)GlobalAlloc(0, sizeof(THING_ENUMERATOR));
    (void)window; (void)kinds;
    *enumerator = NULL;
    if (all == NULL) return E_OUTOFMEMORY_;
    all->Enumerator.Methods = &kEnumeratorMethods;
    all->References = 1;
    all->Folder = (THING_FOLDER *)folder;
    all->Next = 0;
    FolderAddRef(folder);
    *enumerator = &all->Enumerator;
    return S_OK_;
}

/* ---- answering for an item */
static HRESULT_ WINAPI FolderParse(FOLDER *folder, HANDLE window, PVOID context, LPCWSTR name, ULONG *eaten, ITEM **list, ULONG *attributes)
{
    (void)folder; (void)window; (void)context; (void)name; (void)eaten; (void)attributes;
    *list = NULL;
    return E_NOTIMPL_;
}
static HRESULT_ WINAPI FolderBind(FOLDER *folder, const ITEM *list, PVOID context, const GUID_ *id, PVOID *result)
{
    const THING *thing = ThingIn(list);
    (void)folder; (void)context; (void)id;
    *result = NULL;
    if (thing == NULL) return E_FAIL_;
    g_report.BoundTo = thing->Order;
    *result = &g_behind;
    return S_OK_;
}
static HRESULT_ WINAPI FolderCompare(FOLDER *folder, LONG_PTR rule, const ITEM *first, const ITEM *second)
{
    const THING *one = ThingIn(first), *other = ThingIn(second);
    (void)folder; (void)rule;
    if (one == NULL || other == NULL) return E_FAIL_;
    return (HRESULT_)(USHORT)((int)one->Order - (int)other->Order);
}
static HRESULT_ WINAPI FolderCreateView(FOLDER *folder, HANDLE window, const GUID_ *id, PVOID *result)
{
    (void)folder; (void)window; (void)id;
    *result = NULL;
    return E_NOTIMPL_;
}
static HRESULT_ WINAPI FolderAttributes(FOLDER *folder, UINT count, const ITEM *const *items, DWORD *attributes)
{
    UINT i;
    (void)folder;
    for (i = 0; i < count; i++) {
        const THING *thing = ThingIn(items[i]);
        if (thing == NULL) return E_FAIL_;
        *attributes &= thing->Attributes;
    }
    return S_OK_;
}
static HRESULT_ WINAPI FolderUIObject(FOLDER *folder, HANDLE window, UINT count, const ITEM *const *items, const GUID_ *id, UINT *reserved, PVOID *result)
{
    (void)folder; (void)window; (void)reserved;
    *result = NULL;
    if (!IsSameGuid(id, &kContextMenu) && !IsSameGuid(id, &kExtractIcon)) return E_NOINTERFACE_;
    g_report.UICount = ThingIn(items[0]) != NULL && ThingIn(items[count - 1]) != NULL ? count : 0;
    *result = &g_answer;
    return S_OK_;
}
static HRESULT_ WINAPI FolderName(FOLDER *folder, const ITEM *item, DWORD kind, TEXT_ *text)
{
    const THING *thing = ThingIn(item);
    int i = 0, k;
    (void)folder;
    if (thing == NULL) return E_FAIL_;
    text->Type = 2;                                             /* in the structure, as the code page has it */
    if (kind & NAME_FOR_PARSING) for (; "thing:"[i] != 0; i++) text->Value.Ansi[i] = "thing:"[i];
    for (k = 0; thing->Name[k] != 0; k++) text->Value.Ansi[i++] = (char)thing->Name[k];
    text->Value.Ansi[i] = 0;
    return S_OK_;
}
static HRESULT_ WINAPI FolderRename(FOLDER *folder, HANDLE window, const ITEM *item, LPCWSTR name, DWORD kind, ITEM **renamed)
{
    THING_FOLDER *things = (THING_FOLDER *)folder;
    const THING *thing = ThingIn(item);
    int i;
    (void)window; (void)kind;
    if (renamed != NULL) *renamed = NULL;
    if (thing == NULL) return E_FAIL_;
    for (i = 0; i < 7 && name[i] != 0; i++) g_report.NewName[i] = name[i];
    g_report.NewName[i] = 0;
    if (renamed != NULL) {
        *renamed = (ITEM *)things->Allocator->Methods->Alloc(things->Allocator, sizeof(THING));
        if (*renamed == NULL) return E_OUTOFMEMORY_;
        ((THING *)(*renamed + PART_OFFSET))->Mark = THING_MARK;
        ((THING *)(*renamed + PART_OFFSET))->Order = 9;
    }
    return S_OK_;
}
static HRESULT_ WINAPI FolderNoSearch(FOLDER *folder, GUID_ *id)                                  { (void)folder; (void)id; return E_NOTIMPL_; }
static HRESULT_ WINAPI FolderNoSearches(FOLDER *folder, PVOID *all)                               { (void)folder; *all = NULL; return E_NOTIMPL_; }
static HRESULT_ WINAPI FolderNoDefaultColumn(FOLDER *folder, DWORD r, ULONG *sort, ULONG *shown)  { (void)folder; (void)r; (void)sort; (void)shown; return E_NOTIMPL_; }
static HRESULT_ WINAPI FolderNoColumnState(FOLDER *folder, UINT column, DWORD *state)             { (void)folder; (void)column; (void)state; return E_NOTIMPL_; }
static HRESULT_ WINAPI FolderNoDetails(FOLDER *folder, const ITEM *item, UINT column, DETAILS *d) { (void)folder; (void)item; (void)column; (void)d; return E_NOTIMPL_; }
static HRESULT_ WINAPI FolderNoColumnId(FOLDER *folder, UINT column, COLUMN_ID *id)               { (void)folder; (void)column; (void)id; return E_NOTIMPL_; }

static LPWSTR MakeText(LPCWSTR text)
{
    LPWSTR (WINAPI *allocate)(LPCWSTR);
    *(FARPROC *)&allocate = GetProcAddress(LoadLibraryW(L"oleaut32.dll"), "SysAllocString");
    return allocate != NULL ? allocate(text) : NULL;
}

static HRESULT_ WINAPI FolderValue(FOLDER *folder, const ITEM *item, const COLUMN_ID *column, VARIANT_ *value)
{
    const THING *thing = ThingIn(item);
    (void)folder;
    value->Type = 0;
    if (thing == NULL) return E_FAIL_;
    if (IsSameGuid(&column->Format, &kStorage) && (column->Property == 10 || column->Property == 4)) {
        value->Type = VT_TEXT;
        value->Value.Text = MakeText(column->Property == 10 ? thing->Name : L"A thing of the test");
        return S_OK_;
    }
    if (IsSameGuid(&column->Format, &kVolume) && (column->Property == 2 || column->Property == 3)) {
        value->Type = VT_LARGE;
        value->Value.Large = column->Property == 2 ? FREE_ON_A_THING : CAPACITY_OF_A_THING;
        return S_OK_;
    }
    return E_FAIL_;
}

static const FOLDER_METHODS kFolderMethods = {
    FolderQueryInterface, FolderAddRef, FolderRelease, FolderParse, FolderEnumObjects, FolderBind, FolderBind, FolderCompare,
    FolderCreateView, FolderAttributes, FolderUIObject, FolderName, FolderRename, FolderNoSearch, FolderNoSearches,
    FolderNoDefaultColumn, FolderNoColumnState, FolderValue, FolderNoDetails, FolderNoColumnId,
};

/* ---- making one */
typedef struct FACTORY FACTORY;                                 /* IClassFactory */
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(FACTORY *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(FACTORY *);
    ULONG    (WINAPI *Release)(FACTORY *);
    HRESULT_ (WINAPI *CreateInstance)(FACTORY *, PVOID outer, const GUID_ *, PVOID *);
    HRESULT_ (WINAPI *LockServer)(FACTORY *, BOOL);
} FACTORY_METHODS;
struct FACTORY { const FACTORY_METHODS *Methods; int Kind; };

static HRESULT_ WINAPI FactoryQueryInterface(FACTORY *factory, const GUID_ *id, PVOID *result)
{
    *result = IsSameGuid(id, &kUnknown) || IsSameGuid(id, &kClassFactory) ? factory : NULL;
    return *result != NULL ? S_OK_ : E_NOINTERFACE_;
}
static ULONG    WINAPI FactoryStays(FACTORY *factory)            { (void)factory; return 1; }
static HRESULT_ WINAPI FactoryLock(FACTORY *factory, BOOL lock)  { (void)factory; (void)lock; return S_OK_; }
static HRESULT_ WINAPI FactoryCreate(FACTORY *factory, PVOID outer, const GUID_ *id, PVOID *result)
{
    THING_FOLDER *things;
    HRESULT_ answer;

    *result = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION_;
    things = (THING_FOLDER *)GlobalAlloc(0, sizeof(THING_FOLDER));
    if (things == NULL) return E_OUTOFMEMORY_;
    things->Folder.Methods = &kFolderMethods;
    things->Delegate.Methods = &kDelegateMethods;
    things->Persist.Methods = &kPersistMethods;
    things->References = 1;
    things->Kind = factory->Kind;
    things->Allocator = NULL;
    things->PlaceBytes = 0xFFFF;
    InterlockedIncrement(&g_report.Made[factory->Kind]);
    InterlockedIncrement(&g_report.Alive[factory->Kind]);
    answer = FolderQueryInterface(&things->Folder, id, result);
    FolderRelease(&things->Folder);
    return answer;
}
static const FACTORY_METHODS kFactoryMethods = { FactoryQueryInterface, FactoryStays, FactoryStays, FactoryCreate, FactoryLock };
static FACTORY g_factories[KINDS] = { { &kFactoryMethods, THINGS }, { &kFactoryMethods, SHARED } };

/* ---- the DLL's functions */
HRESULT_ WINAPI GetClassObject(const GUID_ *classId, const GUID_ *id, PVOID *result)
{
    int kind;
    *result = NULL;
    for (kind = 0; kind < KINDS; kind++)
        if (IsSameGuid(classId, &kClasses[kind])) return FactoryQueryInterface(&g_factories[kind], id, result);
    return CLASS_E_CLASSNOTAVAILABLE_;
}

HRESULT_ WINAPI CanUnloadNow(void) { return S_FALSE_; }         /* the report is read at the end */

REPORT *WINAPI GetReport(void)
{
    g_report.Behind = &g_behind;
    g_report.Answer = &g_answer;
    return &g_report;
}

BOOL WINAPI DllEntry(HMODULE module, DWORD reason, PVOID reserved) { (void)module; (void)reason; (void)reserved; return TRUE; }

#else   /* the program */

static const GUID_ kDataObject    = { 0x0000010E, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kSignature = { 0x5E591A74, 0xDF96, 0x48D3, { 0x8D, 0x67, 0x17, 0x33, 0xBC, 0xEE, 0x28, 0xBA } };

/* A copy of the first item, closed as a list. */
static ITEM *Copy(const ITEM *item, ITEM *room)
{
    WORD i, bytes = SIZE_OF(item);
    for (i = 0; i < bytes; i++) room[i] = item[i];
    room[bytes] = room[bytes + 1] = 0;
    return room;
}

/*---------------------------------------------------------------------------
  The system's functions, found by name.
---------------------------------------------------------------------------*/
static HRESULT_ (WINAPI *g_initialize)(PVOID);
static VOID     (WINAPI *g_freeMemory)(PVOID);
static VOID     (WINAPI *g_releaseMedium)(PVOID);
static HRESULT_ (WINAPI *g_desktop)(PVOID *);
static LPWSTR   (WINAPI *g_formatBytes)(LONGLONG, LPWSTR, UINT);
static UINT     (WINAPI *g_registerFormat)(LPCWSTR);
static PVOID    (WINAPI *g_lock)(HANDLE);
static BOOL     (WINAPI *g_unlock)(HANDLE);

static int g_passed, g_failed;

/*---------------------------------------------------------------------------
  Output.
---------------------------------------------------------------------------*/
static void Emit(const char *text)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD length = 0, written;
    int attempt;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", 0x40000000UL, 0, NULL, 3, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, text, length, &written, NULL); CloseHandle(port); }
}

static char *Put(char *target, const char *text) { while (*text != 0) *target++ = *text++; return target; }

static char *PutNumber(char *target, DWORD value)
{
    char digits[11];
    int i = 10;
    digits[10] = 0;
    do digits[--i] = (char)('0' + value % 10); while ((value /= 10) != 0);
    return Put(target, digits + i);
}

/* One check; of a failed one the two values that explain it are shown. */
static void Check(const char *name, BOOL isRight, DWORD first, DWORD second)
{
    char line[200], *end = line;
    DWORD values[2];
    int i, shift;

    if (isRight) g_passed++; else g_failed++;
    end = Put(end, isRight ? "DELGFLD: PASS " : "DELGFLD: FAIL ");
    end = Put(end, name);
    values[0] = first;
    values[1] = second;
    for (i = 0; i < 2 && !isRight; i++) {
        *end++ = ' ';
        for (shift = 28; shift >= 0; shift -= 4) *end++ = "0123456789abcdef"[(values[i] >> shift) & 15];
    }
    end = Put(end, "\r\n");
    *end = 0;
    Emit(line);
}

static BOOL IsSameText(LPCWSTR left, LPCWSTR right)
{
    while (*left == *right && *left != 0) { left++; right++; }
    return *left == *right;
}

/*---------------------------------------------------------------------------
  The registry: the two classes named for a folder, one by the name of its key and
  one by the key's value.
---------------------------------------------------------------------------*/
static const WCHAR *const kPlaces[] = { L"MyComputer", L"Desktop", L"NetworkNeighborhood", L"ControlPanel" };
static const WCHAR *const kFolders[] = {
    L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}", NULL, L"::{208D2C60-3AEA-1069-A2D7-08002B30309D}",
    L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}\\::{21EC2020-3AEA-1069-A2DD-08002B30309D}",
};
static const BYTE kMarks[] = { 0x2E, 0x1F, 0x4D, 0x71 };
static const WCHAR kThingsKey[] = L"{6A0E6C31-52D4-4E0B-9B6E-0D3A715C2F11}";
static const WCHAR kSharedKey[] = L"{Test of ExWrapper}";
static const WCHAR kSharedClass[] = L"{6A0E6C32-52D4-4E0B-9B6E-0D3A715C2F12}";

static LPWSTR Append(LPWSTR end, LPCWSTR text) { while ((*end = *text++) != 0) end++; return end; }

/* The two classes among the user's classes, with the DLL beside this program as
   their file; or gone again. */
static WCHAR g_dllPath[300];

static void RegisterClasses(BOOL registered)
{
    static const WCHAR *const kTexts[KINDS] = { kThingsKey, kSharedClass };
    WCHAR path[200];
    LPWSTR end;
    HANDLE key;
    DWORD characters = 0;
    int i;

    while (g_dllPath[characters] != 0) characters++;
    for (i = 0; i < KINDS; i++) {
        end = Append(Append(path, L"Software\\Classes\\CLSID\\"), kTexts[i]);
        Append(end, L"\\InprocServer32");
        if (registered) {
            if (RegCreateKeyExW(CURRENT_USER, path, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) != 0) continue;
            RegSetValueExW(key, NULL, 0, REG_SZ_, (const BYTE *)g_dllPath, (characters + 1) * sizeof(WCHAR));
            RegSetValueExW(key, L"ThreadingModel", 0, REG_SZ_, (const BYTE *)L"Both", 5 * sizeof(WCHAR));
            RegCloseKey(key);
        } else {
            RegDeleteKeyW(CURRENT_USER, path);
            *end = 0;
            RegDeleteKeyW(CURRENT_USER, path);
        }
    }
}

static void KeyOf(int place, LPWSTR path)
{
    path = Append(path, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\");
    path = Append(path, kPlaces[place]);
    Append(path, L"\\NameSpace\\DelegateFolders");
}

static void NameClasses(int place, BOOL named)
{
    WCHAR path[200];
    HANDLE folders = NULL, key = NULL;

    KeyOf(place, path);
    if (RegCreateKeyExW(CURRENT_USER, path, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &folders, NULL) != 0) return;
    if (named) {
        if (RegCreateKeyExW(folders, kThingsKey, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) == 0) RegCloseKey(key);
        if (RegCreateKeyExW(folders, kSharedKey, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) == 0) {
            RegSetValueExW(key, NULL, 0, REG_SZ_, (const BYTE *)kSharedClass, sizeof(kSharedClass));
            RegCloseKey(key);
        }
    } else {
        RegDeleteKeyW(folders, kThingsKey);
        RegDeleteKeyW(folders, kSharedKey);
    }
    RegCloseKey(folders);
    if (!named) RegDeleteKeyW(CURRENT_USER, path);              /* goes only when it was the test's own */
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static FOLDER *g_desktopFolder;
static REPORT *g_report;                                        /* in the DLL */

static FOLDER *OpenFolder(int place)
{
    FOLDER *folder = NULL;
    ITEM *list = NULL;
    ULONG eaten = 0;

    if (kFolders[place] == NULL) { g_desktopFolder->Methods->AddRef(g_desktopFolder); return g_desktopFolder; }
    if (g_desktopFolder->Methods->ParseDisplayName(g_desktopFolder, NULL, NULL, kFolders[place], &eaten, &list, NULL) < 0) return NULL;
    if (g_desktopFolder->Methods->BindToObject(g_desktopFolder, list, NULL, &kFolder2, (PVOID *)&folder) < 0) folder = NULL;
    g_freeMemory(list);
    return folder;
}

/* A folder's answer as text; "" when there is none. */
static LPCWSTR TextOf(TEXT_ *text, const ITEM *item)
{
    static WCHAR wide[260];
    const char *ansi = text->Type == 1 ? (const char *)item + text->Value.Offset : text->Value.Ansi;
    int i = 0;

    if (text->Type == 0) {
        for (; text->Value.Wide != NULL && i < 259 && text->Value.Wide[i] != 0; i++) wide[i] = text->Value.Wide[i];
        g_freeMemory(text->Value.Wide);
    } else {
        for (; i < 259 && ansi[i] != 0; i++) wide[i] = (WCHAR)(BYTE)ansi[i];
    }
    wide[i] = 0;
    return wide;
}

/* The four items the questions are about, as the enumeration gave them. */
static ITEM g_alpha[200], g_beta[200], g_gamma[200], g_drive[200], g_registered[200];
static BOOL g_isThere[3];

/* Enumerates a folder; looks at the extensions' items and where they stand. */
static void Enumerate(int place, FOLDER *folder, const char *orderCheck, const char *itemCheck)
{
    static ITEM *const kRooms[] = { g_alpha, g_beta, g_gamma };
    ENUMERATOR *all = NULL;
    ITEM *item;
    ULONG given, index = 0, first = 0xFFFF, found = 0, lastRegistered = 0, firstOwn = 0xFFFF, kind;
    DWORD wrongItem = 0;

    g_isThere[0] = g_isThere[1] = g_isThere[2] = FALSE;
    if (folder->Methods->EnumObjects(folder, NULL, EVERY_KIND, &all) != S_OK_) { Check(orderCheck, FALSE, 0xE0, 0); return; }
    while (all->Methods->Next(all, 1, &item, &given) == S_OK_) {
        const THING *thing = ThingIn(item);
        if (thing != NULL) {
            const GUID_ *tail = (const GUID_ *)(item + PART_OFFSET + sizeof(THING));
            kind = thing->Order == 3 ? SHARED : THINGS;
            if (found == 0) first = index;
            /* Alpha, Beta, Gamma, one after the other */
            if (index != first + found || thing->Order < 1 || thing->Order > 3) wrongItem |= 1;
            else { Copy(item, kRooms[thing->Order - 1]); g_isThere[thing->Order - 1] = TRUE; }
            found++;
            if (SIZE_OF(item) != PART_OFFSET + sizeof(THING) + TAIL_BYTES) wrongItem |= 2;
            if (*(const WORD *)(item + 2) != kMarks[place])                wrongItem |= 4 | (DWORD)*(const WORD *)(item + 2) << 16;
            if (*(const WORD *)(item + 4) != sizeof(THING))                wrongItem |= 8;
            if (!IsSameGuid(tail, &kSignature))                            wrongItem |= 16;
            if (!IsSameGuid(tail + 1, &kClasses[kind]))                    wrongItem |= 32;
        } else if (item[2] == kMarks[place] && SIZE_OF(item) < 200) {
            /* the registry's, or an item of an extension that is installed on this computer */
            lastRegistered = index;
            if (place == 0 && SIZE_OF(g_registered) == 0) Copy(item, g_registered);
        } else if (firstOwn == 0xFFFF && SIZE_OF(item) < 200) {
            firstOwn = index;
            if (place == 0) Copy(item, g_drive);
        }
        index++;
        g_freeMemory(item);
    }
    RELEASE(all);
    Check(orderCheck, found == 3 && first >= lastRegistered && first < firstOwn, first << 16 | found, lastRegistered << 16 | firstOwn);
    Check(itemCheck, found == 3 && wrongItem == 0, wrongItem, found);
}

static void CheckName(FOLDER *folder, const char *name, const ITEM *item, DWORD kind, LPCWSTR right)
{
    TEXT_ text;
    HRESULT_ answer;
    LPCWSTR given;
    text.Type = 2;
    text.Value.Ansi[0] = 0;
    answer = folder->Methods->GetDisplayNameOf(folder, item, kind, &text);
    given = answer >= 0 ? TextOf(&text, item) : L"";
    Check(name, answer == S_OK_ && IsSameText(given, right), (DWORD)answer, given[0]);
}

static void CheckAttributes(FOLDER *folder, const char *name, UINT count, const ITEM *first, const ITEM *second, DWORD right)
{
    const ITEM *items[2];
    DWORD attributes = CAN_COPY | CAN_RENAME | CAN_DELETE | IS_FOLDER;
    HRESULT_ answer;
    items[0] = first;
    items[1] = second;
    answer = folder->Methods->GetAttributesOf(folder, count, items, &attributes);
    Check(name, answer == S_OK_ && (attributes & (CAN_COPY | CAN_RENAME | CAN_DELETE | IS_FOLDER)) == right, (DWORD)answer, attributes);
}

/* The sign of a comparison, and the opposite one the other way round. */
static void CheckOrder(FOLDER *folder, const char *name, const ITEM *first, const ITEM *second, int right)
{
    HRESULT_ one = folder->Methods->CompareIDs(folder, 0, first, second), other = folder->Methods->CompareIDs(folder, 0, second, first);
    int sign = (SHORT)one < 0 ? -1 : (SHORT)one > 0, opposite = (SHORT)other < 0 ? -1 : (SHORT)other > 0;
    Check(name, one >= 0 && other >= 0 && sign == right && opposite == -right, (DWORD)one, (DWORD)other);
}

static void CheckColumns(FOLDER *folder)
{
    static const char *const kNames[] = { "column-name", "column-type", "column-size", "column-free" };
    WCHAR size[64], free[64];
    LPCWSTR right[4];
    DETAILS details;
    HRESULT_ answer;
    LPCWSTR given;
    UINT column;

    right[0] = L"Alpha";
    right[1] = L"A thing of the test";
    right[2] = g_formatBytes(CAPACITY_OF_A_THING, size, 64);
    right[3] = g_formatBytes(FREE_ON_A_THING, free, 64);
    for (column = 0; column < 4; column++) {
        details.Text.Type = 2;
        details.Text.Value.Ansi[0] = 0;
        answer = folder->Methods->GetDetailsOf(folder, g_alpha, column, &details);
        given = answer >= 0 ? TextOf(&details.Text, g_alpha) : L"";
        Check(kNames[column], answer == S_OK_ && IsSameText(given, right[column]), (DWORD)answer, given[0]);
    }
}

static void CheckValue(FOLDER *folder)
{
    COLUMN_ID column;
    VARIANT_ value;
    HRESULT_ answer;
    column.Format = kVolume;
    column.Property = 3;
    value.Type = 0;
    value.Value.Large = 0;
    answer = folder->Methods->GetDetailsEx(folder, g_beta, &column, &value);
    Check("value", answer == S_OK_ && value.Type == VT_LARGE && value.Value.Large == CAPACITY_OF_A_THING, (DWORD)answer, value.Type);
}

static void CheckBinding(FOLDER *folder)
{
    ITEM list[240];
    PVOID behind = NULL;
    HRESULT_ answer;
    WORD end = SIZE_OF(g_beta);

    answer = folder->Methods->BindToObject(folder, g_alpha, NULL, &kFolder, &behind);
    Check("bind-item", answer == S_OK_ && behind == g_report->Behind && g_report->BoundTo == 1, (DWORD)answer, g_report->BoundTo);

    Copy(g_beta, list);                                         /* Beta, and an item of 4 bytes in it */
    list[end] = 4;
    list[end + 1] = 0;
    list[end + 2] = 0x5A;
    list[end + 3] = 0;
    list[end + 4] = list[end + 5] = 0;
    behind = NULL;
    answer = folder->Methods->BindToObject(folder, list, NULL, &kFolder, &behind);
    Check("bind-further", answer == S_OK_ && behind == g_report->Answer && g_report->BoundTo == 2 && g_report->BoundFurther == 0x5A, (DWORD)answer, g_report->BoundFurther);
}

typedef struct { WORD Format; PVOID Device; DWORD Aspect; LONG Index; DWORD Medium; } FORMAT_;
typedef struct { DWORD Medium; HANDLE Memory; PVOID ReleasedBy; } MEDIUM_;

/* The number of items in a data object of the shell. */
static DWORD ItemsIn(UNKNOWN *object)
{
    HRESULT_ (WINAPI *getData)(UNKNOWN *, const FORMAT_ *, MEDIUM_ *) = ((PVOID const *)object->Methods)[3];
    FORMAT_ format;
    MEDIUM_ medium;
    DWORD count = 0, *array;

    format.Format = (WORD)g_registerFormat(L"Shell IDList Array");
    format.Device = NULL;
    format.Aspect = 1;
    format.Index = -1;
    format.Medium = 1;
    if (getData(object, &format, &medium) != S_OK_) return 0;
    array = (DWORD *)g_lock(medium.Memory);
    if (array != NULL) { count = array[0]; g_unlock(medium.Memory); }
    g_releaseMedium(&medium);
    return count;
}

static void CheckObjects(FOLDER *folder)
{
    const ITEM *items[2];
    PVOID object = NULL;
    HRESULT_ answer;
    DWORD count = 0;

    items[0] = g_alpha;
    items[1] = g_beta;
    g_report->UICount = 0;
    answer = folder->Methods->GetUIObjectOf(folder, NULL, 1, items, &kExtractIcon, NULL, &object);
    Check("ui-icon", answer == S_OK_ && object == g_report->Answer && g_report->UICount == 1, (DWORD)answer, g_report->UICount);
    g_report->UICount = 0;
    object = NULL;
    answer = folder->Methods->GetUIObjectOf(folder, NULL, 2, items, &kContextMenu, NULL, &object);
    Check("ui-menu-of-two", answer == S_OK_ && object == g_report->Answer && g_report->UICount == 2, (DWORD)answer, g_report->UICount);
    items[1] = g_drive;
    object = NULL;
    answer = folder->Methods->GetUIObjectOf(folder, NULL, 2, items, &kDataObject, NULL, &object);
    if (answer == S_OK_ && object != NULL) { count = ItemsIn((UNKNOWN *)object); RELEASE(object); }
    Check("ui-data-with-a-drive", answer == S_OK_ && count == 2, (DWORD)answer, count);
}

static void CheckRenaming(FOLDER *folder)
{
    ITEM *renamed = NULL;
    HRESULT_ answer = folder->Methods->SetNameOf(folder, NULL, g_alpha, L"Omega", NAME_NORMAL, &renamed);
    BOOL isRight = answer == S_OK_ && IsSameText(g_report->NewName, L"Omega") && renamed != NULL && ThingIn(renamed) != NULL &&
                   ThingIn(renamed)->Order == 9 && *(const WORD *)(renamed + 2) == kMarks[0];
    Check("rename", isRight, (DWORD)answer, g_report->NewName[0]);
    if (renamed != NULL) g_freeMemory(renamed);
}

static void CheckMyComputer(FOLDER *folder)
{
    LONG madeBefore;

    Enumerate(0, folder, "order-mycomputer", "item-mycomputer");
    if (!g_isThere[0] || !g_isThere[1] || !g_isThere[2]) { Check("items", FALSE, g_isThere[0], g_isThere[2]); return; }
    Check("lifetime-after-enumerating", g_report->Alive[THINGS] == 0, (DWORD)g_report->Alive[THINGS], (DWORD)g_report->Made[THINGS]);

    CheckName(folder, "name", g_alpha, NAME_NORMAL, L"Alpha");
    CheckName(folder, "name-for-parsing", g_beta, NAME_FOR_PARSING, L"thing:Beta");
    CheckAttributes(folder, "attributes-one", 1, g_alpha, NULL, CAN_COPY | CAN_RENAME | IS_FOLDER);
    CheckAttributes(folder, "attributes-two", 2, g_alpha, g_beta, CAN_COPY);
    CheckAttributes(folder, "attributes-two-extensions", 2, g_alpha, g_gamma, CAN_COPY | IS_FOLDER);
    CheckOrder(folder, "compare-one-extension", g_alpha, g_beta, -1);
    CheckOrder(folder, "compare-two-extensions", g_alpha, g_gamma, -1);
    CheckOrder(folder, "compare-registered", g_alpha, g_registered, 1);
    CheckOrder(folder, "compare-drive", g_alpha, g_drive, 1);
    CheckBinding(folder);
    CheckObjects(folder);
    CheckColumns(folder);
    CheckValue(folder);
    CheckRenaming(folder);
    Check("lifetime-after-questions", g_report->Alive[THINGS] == 0, (DWORD)g_report->Alive[THINGS], (DWORD)g_report->Made[THINGS]);

    /* one that may be used from every thread is made once for many questions */
    CheckName(folder, "name-shared", g_gamma, NAME_NORMAL, L"Gamma");
    madeBefore = g_report->Made[SHARED];
    CheckName(folder, "name-shared-again", g_gamma, NAME_NORMAL, L"Gamma");
    CheckAttributes(folder, "attributes-shared", 1, g_gamma, NULL, CAN_COPY | IS_FOLDER);
    Check("lifetime-shared", g_report->Made[SHARED] == madeBefore && g_report->Alive[SHARED] == 1, (DWORD)(g_report->Made[SHARED] - madeBefore), (DWORD)g_report->Alive[SHARED]);
}

/* The DLL stands beside this program; the shell loads the same one later. */
static BOOL LoadExtension(void)
{
    REPORT *(WINAPI *getReport)(void);
    HMODULE extension;
    DWORD length = GetModuleFileNameW(NULL, g_dllPath, 280);

    while (length > 0 && g_dllPath[length - 1] != L'\\') length--;
    Append(g_dllPath + length, L"DELGFLD.DLL");
    extension = LoadLibraryW(g_dllPath);
    *(FARPROC *)&getReport = extension != NULL ? GetProcAddress(extension, "GetReport") : NULL;
    g_report = getReport != NULL ? getReport() : NULL;
    return g_report != NULL;
}

static BOOL LoadFunctions(void)
{
    HMODULE kernel32 = LoadLibraryW(L"kernel32.dll"), user32 = LoadLibraryW(L"user32.dll"), shell32 = LoadLibraryW(L"shell32.dll");
    HMODULE ole32 = LoadLibraryW(L"ole32.dll"), shlwapi = LoadLibraryW(L"shlwapi.dll");

    *(FARPROC *)&g_lock           = GetProcAddress(kernel32, "GlobalLock");
    *(FARPROC *)&g_unlock         = GetProcAddress(kernel32, "GlobalUnlock");
    *(FARPROC *)&g_registerFormat = GetProcAddress(user32, "RegisterClipboardFormatW");
    *(FARPROC *)&g_desktop        = GetProcAddress(shell32, "SHGetDesktopFolder");
    *(FARPROC *)&g_initialize     = GetProcAddress(ole32, "OleInitialize");
    *(FARPROC *)&g_freeMemory     = GetProcAddress(ole32, "CoTaskMemFree");
    *(FARPROC *)&g_releaseMedium  = GetProcAddress(ole32, "ReleaseStgMedium");
    *(FARPROC *)&g_formatBytes    = GetProcAddress(shlwapi, "StrFormatByteSizeW");
    return g_lock != NULL && g_unlock != NULL && g_registerFormat != NULL && g_desktop != NULL && g_initialize != NULL &&
           g_freeMemory != NULL && g_releaseMedium != NULL && g_formatBytes != NULL;
}

void start(void)
{
    static const char *const kOrderChecks[] = { "", "order-desktop", "order-network", "order-controlpanel" };
    static const char *const kItemChecks[]  = { "", "item-desktop", "item-network", "item-controlpanel" };
    FOLDER *folder;
    char line[80], *end;
    int i;

    if (!LoadFunctions() || g_initialize(NULL) < 0 || g_desktop((PVOID *)&g_desktopFolder) < 0 || !LoadExtension()) {
        Check("functions", FALSE, 0, 0);
    } else {
        RegisterClasses(TRUE);
        for (i = 0; i < 4; i++) {
            NameClasses(i, TRUE);
            folder = OpenFolder(i);
            if (folder == NULL) Check("folder", FALSE, (DWORD)i, 0);
            else {
                if (i == 0) CheckMyComputer(folder);
                else Enumerate(i, folder, kOrderChecks[i], kItemChecks[i]);
                RELEASE(folder);
            }
            NameClasses(i, FALSE);
        }
        RegisterClasses(FALSE);
    }
    end = Put(line, "DELGFLD: RESULT pass=");
    end = PutNumber(end, (DWORD)g_passed);
    end = Put(end, " fail=");
    end = PutNumber(end, (DWORD)g_failed);
    end = Put(end, "\r\n");
    *end = 0;
    Emit(line);
    ExitProcess((UINT)g_failed);
}

#endif  /* DELEGATEFOLDER_DLL */
