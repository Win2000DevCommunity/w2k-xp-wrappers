/*===========================================================================
  exshell_item.c -- Windows XP's Shell Item (IShellItem) and SHCreateShellItem,
                    for Windows 2000.

  Windows XP introduced the Shell Item: one COM object standing for one item of
  the shell namespace -- a file, a folder, a virtual item -- built from its PIDL,
  that names it (GetDisplayName), describes it (GetAttributes), compares it,
  reaches its parent (GetParent) and binds to the objects behind it
  (BindToHandler). shell32!SHCreateShellItem creates one. Office 2010 imports
  SHCreateShellItem by name -- statically from GROOVEEX.DLL (the SharePoint
  Workspace shell extension, which every process showing shell icons may load,
  Word included) and delay-loaded from OUTLOOK.EXE -- so without it the loader
  stops those modules with "The procedure entry point SHCreateShellItem could
  not be located in the dynamic link library SHELL32.dll".

  Reverse-engineered from Windows XP SP3 shell32 6.0.2900.5512:

  SHCreateShellItem(pidlParent, psfParent, pidl, ppsi)
    *ppsi = NULL; the item is created (CLSID_ShellItem, asking for IShellItem);
    with neither a parent PIDL nor a parent folder it is set from pidl through
    IPersistIDList::SetIDList (pidl absolute), otherwise through
    IParentAndItem::SetParentAndItem(pidlParent, psfParent, pidl); on success
    *ppsi receives it, on failure it is released.

  The item object (QISearch table): IShellItem, IPersistIDList, IParentAndItem.
    State: the item's absolute PIDL, its parent's absolute PIDL (none for the
    desktop), the item's last ID, and the parent's IShellFolder -- bound on
    first use with SHBindToParent(absolute), or the folder SetParentAndItem was
    given.
    SetIDList(pidl): E_INVALIDARG for NULL; clone; the parent is the clone
      less its last ID, the child its last ID; for the desktop (the empty list)
      there is no parent. GetIDList: E_UNEXPECTED before any SetIDList, else a
      clone. GetClassID: CLSID_ShellItem.
    SetParentAndItem(pidlParent, psf, pidlChild): E_INVALIDARG when both
      pidlParent and psf are NULL; a missing pidlParent is read from psf
      (SHGetIDListFromUnk: IPersistFolder2/IPersistIDList); psf is kept as the
      parent folder only when pidlChild is a single ID; E_FAIL without a parent
      PIDL; the item is the combination of the two.
    GetParentAndItem: clones of the parent and child PIDLs and the bound parent
      folder, each only if asked for.
    BindToHandler(pbc, bhid, riid, ppv): a table of bind handlers --
      BHID_SFObject      parent->BindToObject(child, pbc, riid) (the desktop:
                         the desktop folder itself);
      BHID_SFUIObject    parent->GetUIObjectOf(NULL, 1, &child, riid);
      BHID_SFViewObject  the item's own folder ->CreateViewObject(riid);
      BHID_Stream /
      BHID_Storage       parent->BindToObject(child, pbc, riid); Windows 2000's
                         file-system folder answers a file's IStream/IStorage
                         through BindToStorage, which is tried next;
      BHID_LinkTargetItem  for an item with SFGAO_LINK: its IShellLinkW
                         (GetUIObjectOf), Resolve(NULL, the bind context's
                         dwTrackFlags), GetIDList, a Shell Item of the target;
      BHID_StorageEnum   the item's own folder enumerated as IEnumShellItems;
      anything else      MK_E_NOOBJECT.
    GetParent: MK_E_NOOBJECT for the desktop, else a new item of the parent.
    GetDisplayName(sigdn): the parent's GetDisplayNameOf(child, LOWORD(sigdn))
      through StrRetToStrW; SIGDN_FILESYSPATH needs SFGAO_FILESYSTEM
      (E_INVALIDARG otherwise); SIGDN_URL turns a name that is not a URL into
      one with UrlCreateFromPathW.
    GetAttributes(mask): the parent's GetAttributesOf(1, &child) for the mask;
      S_OK when every requested attribute is set, S_FALSE otherwise.
    Compare(psi, hint): S_OK at once for the same object; with the same parent
      (the same folder object or an equal parent PIDL) the parent's
      CompareIDs(hint, child, child'), else the desktop's on the absolute
      PIDLs; the order is the HRESULT code (short); S_OK when 0, else S_FALSE.

  One deliberate difference: XP's item for the desktop itself has no parent
  folder at all, so its name and attributes cannot be read; here the desktop
  folder answers for it (as SHBindToParent does for the empty PIDL). GetParent
  of the desktop still fails as on XP.

  Everything rests on Windows 2000's own shell32 and shlwapi: SHBindToParent,
  SHGetDesktopFolder, the folders' IShellFolder methods, StrRetToStrW, UrlIsW,
  UrlCreateFromPathW and SHStrDupW -- so names, attributes and order are the
  system's, in every Windows 2000 language.
===========================================================================*/
#include "exshell_internal.h"

__declspec(dllimport) PVOID WINAPI CoTaskMemAlloc(SIZE_T cb);
__declspec(dllimport) VOID  WINAPI CoTaskMemFree(PVOID pv);
__declspec(dllimport) LONG  WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG  WINAPI InterlockedDecrement(LONG volatile *value);

/*---------------------------------------------------------------------------
  Interface and class identifiers (values from XP's shell32 / shobjidl).
---------------------------------------------------------------------------*/
const EX_GUID EXSH_IID_IUnknown     = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
const EX_GUID EXSH_IID_IShellFolder = { 0x000214E6, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const EX_GUID kIID_IShellItem      = { 0x43826D1E, 0xE718, 0x42EE, { 0xBC,0x55,0xA1,0xE2,0x61,0xC3,0x7B,0xFE } };
static const EX_GUID kIID_IPersistIDList  = { 0x1079ACFC, 0x29BD, 0x11D3, { 0x8E,0x0D,0x00,0xC0,0x4F,0x68,0x37,0xD5 } };
static const EX_GUID kIID_IParentAndItem  = { 0xB3A4B685, 0xB685, 0x4805, { 0x99,0xD9,0x5D,0xEA,0xD2,0x87,0x32,0x36 } };
static const EX_GUID kIID_IEnumShellItems = { 0x70629033, 0xE363, 0x4A28, { 0xA5,0x67,0x0D,0xB7,0x80,0x06,0xE6,0xD7 } };
static const EX_GUID kIID_IPersistFolder2 = { 0x1AC3D9F0, 0x175C, 0x11D1, { 0x95,0xBE,0x00,0x60,0x97,0x97,0xEA,0x4F } };
static const EX_GUID kIID_IShellLinkW     = { 0x000214F9, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const EX_GUID kCLSID_ShellItem     = { 0x9AC9FBE1, 0xE0A2, 0x4AD6, { 0xB4,0xEE,0xE2,0x12,0x01,0x3E,0xA9,0x17 } };

/* The bind handlers XP's CShellItem::BindToHandler knows (by its table). */
static const EX_GUID kBHID_SFObject       = { 0x3981E224, 0xF559, 0x11D3, { 0x8E,0x3A,0x00,0xC0,0x4F,0x68,0x37,0xD5 } };
static const EX_GUID kBHID_SFUIObject     = { 0x3981E225, 0xF559, 0x11D3, { 0x8E,0x3A,0x00,0xC0,0x4F,0x68,0x37,0xD5 } };
static const EX_GUID kBHID_SFViewObject   = { 0x3981E226, 0xF559, 0x11D3, { 0x8E,0x3A,0x00,0xC0,0x4F,0x68,0x37,0xD5 } };
static const EX_GUID kBHID_Storage        = { 0x3981E227, 0xF559, 0x11D3, { 0x8E,0x3A,0x00,0xC0,0x4F,0x68,0x37,0xD5 } };
static const EX_GUID kBHID_LinkTargetItem = { 0x3981E228, 0xF559, 0x11D3, { 0x8E,0x3A,0x00,0xC0,0x4F,0x68,0x37,0xD5 } };
static const EX_GUID kBHID_Stream         = { 0x1CEBB3AB, 0x7C10, 0x499A, { 0xA4,0x17,0x92,0xCA,0x16,0xC4,0xCB,0x83 } };
static const EX_GUID kBHID_StorageEnum    = { 0x4621A4E3, 0xF0D6, 0x4773, { 0x8A,0x9C,0x46,0xE7,0x7B,0x17,0x48,0x40 } };

/* SIGDN values with special handling, and the attributes they depend on. */
#define EXSH_SIGDN_FILESYSPATH      0x80058000u
#define EXSH_SIGDN_URL              0x80068000u
#define EXSH_SFGAO_LINK             0x00010000u
#define EXSH_SFGAO_FILESYSTEM       0x40000000u
#define EXSH_URLIS_URL              0
#define EXSH_INTERNET_MAX_URL       2084u          /* INTERNET_MAX_URL_LENGTH */
/* What a BHID_StorageEnum enumeration lists: folders, files and hidden items. */
#define EXSH_SHCONTF_STORAGE        (0x0020u | 0x0040u | 0x0080u)

BOOL ExShellGuidEqual(EX_REFGUID a, EX_REFGUID b)
{
    ULONG i;
    if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) return FALSE;
    for (i = 0; i < 8; i++)
        if (a->Data4[i] != b->Data4[i]) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The Windows 2000 shell32 / shlwapi routines this file builds on.
---------------------------------------------------------------------------*/
typedef HRESULT (WINAPI *PFN_SHGetDesktopFolder)(EXSH_SHELLFOLDER **desktop);
typedef HRESULT (WINAPI *PFN_SHBindToParent)(LPCITEMIDLIST pidl, EX_REFGUID riid, void **ppv,
                                             LPCITEMIDLIST *last);
typedef HRESULT (WINAPI *PFN_StrRetToStrW)(EXSH_STRRET *strret, LPCITEMIDLIST pidl, LPWSTR *ppsz);
typedef BOOL    (WINAPI *PFN_UrlIsW)(LPCWSTR url, int urlIs);
typedef HRESULT (WINAPI *PFN_UrlCreateFromPathW)(LPCWSTR path, LPWSTR url, DWORD *urlChars, DWORD reserved);
typedef HRESULT (WINAPI *PFN_SHStrDupW)(LPCWSTR source, LPWSTR *copy);

HRESULT ExShellDesktopFolder(EXSH_SHELLFOLDER **desktop)
{
    PFN_SHGetDesktopFolder getDesktop = (PFN_SHGetDesktopFolder)ExShellShell32ByName("SHGetDesktopFolder");
    *desktop = NULL;
    return getDesktop ? getDesktop(desktop) : EX_E_FAIL;
}

HRESULT ExShellBindToParent(LPCITEMIDLIST absolute, EX_REFGUID riid, void **ppv, LPCITEMIDLIST *last)
{
    PFN_SHBindToParent bindToParent = (PFN_SHBindToParent)ExShellShell32ByName("SHBindToParent");
    *ppv = NULL;
    return bindToParent ? bindToParent(absolute, riid, ppv, last) : EX_E_FAIL;
}

/* IPersistFolder2::GetCurFolder and IPersistIDList::GetIDList share vtable
   slot 5 (IUnknown 0-2, GetClassID 3, Initialize/SetIDList 4). */
typedef struct _EXSH_PIDL_SOURCE EXSH_PIDL_SOURCE;
typedef struct _EXSH_PIDL_SOURCE_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXSH_PIDL_SOURCE *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(EXSH_PIDL_SOURCE *This);
    ULONG   (WINAPI *Release)(EXSH_PIDL_SOURCE *This);
    HRESULT (WINAPI *GetClassID)(EXSH_PIDL_SOURCE *This, EX_GUID *clsid);
    HRESULT (WINAPI *SetIDList)(EXSH_PIDL_SOURCE *This, LPCITEMIDLIST pidl);
    HRESULT (WINAPI *GetIDList)(EXSH_PIDL_SOURCE *This, LPITEMIDLIST *ppidl);
} EXSH_PIDL_SOURCE_VTBL;
struct _EXSH_PIDL_SOURCE { const EXSH_PIDL_SOURCE_VTBL *lpVtbl; };

HRESULT ExShellIDListFromObject(EXSH_UNKNOWN *object, LPITEMIDLIST *ppidl)
{
    static const EX_GUID *const kSources[] = { &kIID_IPersistFolder2, &kIID_IPersistIDList };
    HRESULT result = EX_E_FAIL;
    ULONG   i;

    *ppidl = NULL;
    if (object == NULL) return EX_E_INVALIDARG;
    for (i = 0; i < 2 && *ppidl == NULL; i++) {
        EXSH_PIDL_SOURCE *source = NULL;
        if (EX_SUCCEEDED(object->lpVtbl->QueryInterface(object, kSources[i], (void **)&source)) &&
            source != NULL) {
            result = source->lpVtbl->GetIDList(source, ppidl);
            source->lpVtbl->Release(source);
            if (EX_FAILED(result)) *ppidl = NULL;
        }
    }
    return (*ppidl != NULL) ? EX_S_OK : result;
}

/*===========================================================================
  The Shell Item object.
===========================================================================*/
typedef struct _EXSH_SHELL_ITEM EXSH_SHELL_ITEM;

typedef struct _EXSH_SHELLITEM_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXSH_SHELL_ITEM *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(EXSH_SHELL_ITEM *This);
    ULONG   (WINAPI *Release)(EXSH_SHELL_ITEM *This);
    HRESULT (WINAPI *BindToHandler)(EXSH_SHELL_ITEM *This, void *pbc, EX_REFGUID bhid,
                                    EX_REFGUID riid, void **ppv);
    HRESULT (WINAPI *GetParent)(EXSH_SHELL_ITEM *This, EXSH_SHELL_ITEM **ppsi);
    HRESULT (WINAPI *GetDisplayName)(EXSH_SHELL_ITEM *This, DWORD sigdn, LPWSTR *ppszName);
    HRESULT (WINAPI *GetAttributes)(EXSH_SHELL_ITEM *This, ULONG mask, ULONG *attributes);
    HRESULT (WINAPI *Compare)(EXSH_SHELL_ITEM *This, EXSH_SHELL_ITEM *other, DWORD hint, int *order);
} EXSH_SHELLITEM_VTBL;

/* IPersistIDList and IParentAndItem take a pointer to the item's matching
   vtable field; they are reached from any Shell Item by QueryInterface. */
typedef struct _EXSH_PERSISTIDLIST_VTBL {
    HRESULT (WINAPI *QueryInterface)(void *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *GetClassID)(void *This, EX_GUID *clsid);
    HRESULT (WINAPI *SetIDList)(void *This, LPCITEMIDLIST pidl);
    HRESULT (WINAPI *GetIDList)(void *This, LPITEMIDLIST *ppidl);
} EXSH_PERSISTIDLIST_VTBL;

typedef struct _EXSH_PARENTANDITEM_VTBL {
    HRESULT (WINAPI *QueryInterface)(void *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *SetParentAndItem)(void *This, LPCITEMIDLIST pidlParent, EXSH_SHELLFOLDER *psf,
                                       LPCITEMIDLIST pidlChild);
    HRESULT (WINAPI *GetParentAndItem)(void *This, LPITEMIDLIST *ppidlParent, EXSH_SHELLFOLDER **ppsf,
                                       LPITEMIDLIST *ppidlChild);
} EXSH_PARENTANDITEM_VTBL;

struct _EXSH_SHELL_ITEM {
    const EXSH_SHELLITEM_VTBL     *shellItemVtbl;      /* IShellItem (the object's identity) */
    const EXSH_PERSISTIDLIST_VTBL *persistIdListVtbl;  /* IPersistIDList                     */
    const EXSH_PARENTANDITEM_VTBL *parentAndItemVtbl;  /* IParentAndItem                     */
    LONG              references;
    LPITEMIDLIST      absolute;        /* the item's absolute PIDL; the desktop is the empty list */
    LPITEMIDLIST      parentAbsolute;  /* the parent's absolute PIDL; NULL for the desktop        */
    LPCITEMIDLIST     child;           /* the item's last ID, inside `absolute` (the desktop: the
                                          empty list itself)                                    */
    EXSH_SHELLFOLDER *parentFolder;    /* the parent's IShellFolder once bound (or given)         */
};

#define EXSH_ITEM_FROM_PERSIST(iface) \
    ((EXSH_SHELL_ITEM *)((BYTE *)(iface) - __builtin_offsetof(EXSH_SHELL_ITEM, persistIdListVtbl)))
#define EXSH_ITEM_FROM_PARENTANDITEM(iface) \
    ((EXSH_SHELL_ITEM *)((BYTE *)(iface) - __builtin_offsetof(EXSH_SHELL_ITEM, parentAndItemVtbl)))

static const EXSH_SHELLITEM_VTBL     g_shellItemVtbl;
static const EXSH_PERSISTIDLIST_VTBL g_persistIdListVtbl;
static const EXSH_PARENTANDITEM_VTBL g_parentAndItemVtbl;

/* A new, empty item (one reference); NULL when memory is short. */
static EXSH_SHELL_ITEM *ItemAllocate(void)
{
    EXSH_SHELL_ITEM *item = (EXSH_SHELL_ITEM *)CoTaskMemAlloc(sizeof(EXSH_SHELL_ITEM));
    if (item == NULL) return NULL;
    item->shellItemVtbl     = &g_shellItemVtbl;
    item->persistIdListVtbl = &g_persistIdListVtbl;
    item->parentAndItemVtbl = &g_parentAndItemVtbl;
    item->references        = 1;
    item->absolute          = NULL;
    item->parentAbsolute    = NULL;
    item->child             = NULL;
    item->parentFolder      = NULL;
    return item;
}

/* Forget what the item stands for (XP's reset before every Set...). */
static void ItemReset(EXSH_SHELL_ITEM *item)
{
    if (item->parentFolder != NULL) item->parentFolder->lpVtbl->Release(item->parentFolder);
    ExShellILFree(item->absolute);
    ExShellILFree(item->parentAbsolute);
    item->parentFolder   = NULL;
    item->absolute       = NULL;
    item->parentAbsolute = NULL;
    item->child          = NULL;
}

/* Take ownership of an absolute PIDL: derive the parent's PIDL and the child. */
static HRESULT ItemAdoptAbsolute(EXSH_SHELL_ITEM *item, LPITEMIDLIST absolute)
{
    item->absolute = absolute;
    if (absolute->mkid.cb == 0) {                       /* the desktop: no parent */
        item->child = absolute;
        return EX_S_OK;
    }
    item->parentAbsolute = ExShellILClone(absolute);
    if (item->parentAbsolute == NULL) return EX_E_OUTOFMEMORY;
    ExShellILRemoveLastID(item->parentAbsolute);
    item->child = ExShellILFindLastID(absolute);
    return EX_S_OK;
}

/* The parent's IShellFolder, with a reference for the caller. The desktop item
   is answered for by the desktop folder (see the header note). */
static HRESULT ItemParentFolder(EXSH_SHELL_ITEM *item, EXSH_SHELLFOLDER **folder)
{
    *folder = NULL;
    if (item->absolute == NULL) return EX_E_UNEXPECTED;
    if (item->parentFolder == NULL) {
        HRESULT result;
        if (item->parentAbsolute == NULL) {
            result = ExShellDesktopFolder(&item->parentFolder);
        } else {
            LPCITEMIDLIST last = NULL;
            result = ExShellBindToParent(item->absolute, &EXSH_IID_IShellFolder,
                                         (void **)&item->parentFolder, &last);
        }
        if (EX_FAILED(result) || item->parentFolder == NULL) {
            item->parentFolder = NULL;
            return EX_FAILED(result) ? result : EX_E_FAIL;
        }
    }
    item->parentFolder->lpVtbl->AddRef(item->parentFolder);
    *folder = item->parentFolder;
    return EX_S_OK;
}

/* The item's own IShellFolder (it must be a folder), with a reference. */
static HRESULT ItemOwnFolder(EXSH_SHELL_ITEM *item, void *pbc, EXSH_SHELLFOLDER **folder)
{
    EXSH_SHELLFOLDER *parent;
    HRESULT result;
    *folder = NULL;
    if (item->absolute == NULL) return EX_E_UNEXPECTED;
    if (item->parentAbsolute == NULL) return ExShellDesktopFolder(folder);
    result = ItemParentFolder(item, &parent);
    if (EX_FAILED(result)) return result;
    result = parent->lpVtbl->BindToObject(parent, item->child, pbc, &EXSH_IID_IShellFolder, (void **)folder);
    parent->lpVtbl->Release(parent);
    if (EX_FAILED(result)) *folder = NULL;
    return result;
}

HRESULT ExShellCreateItemFromIDList(LPCITEMIDLIST absolute, EX_REFGUID riid, void **ppv)
{
    EXSH_SHELL_ITEM *item;
    HRESULT result;

    *ppv = NULL;
    if (absolute == NULL) return EX_E_INVALIDARG;
    item = ItemAllocate();
    if (item == NULL) return EX_E_OUTOFMEMORY;
    result = item->persistIdListVtbl->SetIDList(&item->persistIdListVtbl, absolute);
    if (EX_SUCCEEDED(result))
        result = item->shellItemVtbl->QueryInterface(item, riid, ppv);
    item->shellItemVtbl->Release(item);
    return result;
}

/*---------------------------------------------------------------------------
  IUnknown (shared by the three interfaces)
---------------------------------------------------------------------------*/
static HRESULT WINAPI Item_QueryInterface(EXSH_SHELL_ITEM *item, EX_REFGUID riid, void **ppv)
{
    if (ppv == NULL) return EX_E_POINTER;
    *ppv = NULL;
    if (ExShellGuidEqual(riid, &EXSH_IID_IUnknown) || ExShellGuidEqual(riid, &kIID_IShellItem))
        *ppv = item;
    else if (ExShellGuidEqual(riid, &kIID_IPersistIDList))
        *ppv = &item->persistIdListVtbl;
    else if (ExShellGuidEqual(riid, &kIID_IParentAndItem))
        *ppv = &item->parentAndItemVtbl;
    else
        return EX_E_NOINTERFACE;
    InterlockedIncrement(&item->references);
    return EX_S_OK;
}

static ULONG WINAPI Item_AddRef(EXSH_SHELL_ITEM *item)
{
    return (ULONG)InterlockedIncrement(&item->references);
}

static ULONG WINAPI Item_Release(EXSH_SHELL_ITEM *item)
{
    LONG remaining = InterlockedDecrement(&item->references);
    if (remaining == 0) {
        ItemReset(item);
        CoTaskMemFree(item);
    }
    return (ULONG)remaining;
}

/*---------------------------------------------------------------------------
  IShellItem
---------------------------------------------------------------------------*/

/* IShellLinkW: GetIDList is slot 4, Resolve slot 19. */
typedef struct _EXSH_SHELLLINK EXSH_SHELLLINK;
typedef struct _EXSH_SHELLLINK_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXSH_SHELLLINK *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(EXSH_SHELLLINK *This);
    ULONG   (WINAPI *Release)(EXSH_SHELLLINK *This);
    PVOID   GetPath;
    HRESULT (WINAPI *GetIDList)(EXSH_SHELLLINK *This, LPITEMIDLIST *ppidl);
    PVOID   SetIDList, GetDescription, SetDescription, GetWorkingDirectory, SetWorkingDirectory,
            GetArguments, SetArguments, GetHotkey, SetHotkey, GetShowCmd, SetShowCmd,
            GetIconLocation, SetIconLocation, SetRelativePath;
    HRESULT (WINAPI *Resolve)(EXSH_SHELLLINK *This, HANDLE hwnd, DWORD flags);
} EXSH_SHELLLINK_VTBL;
struct _EXSH_SHELLLINK { const EXSH_SHELLLINK_VTBL *lpVtbl; };

/* IBindCtx: GetBindOptions is slot 7; BIND_OPTS2 carries dwTrackFlags. */
typedef struct _EXSH_BIND_OPTS2 {
    DWORD cbStruct, grfFlags, grfMode, dwTickCountDeadline, dwTrackFlags, dwClassContext, locale;
    PVOID pServerInfo;
} EXSH_BIND_OPTS2;
typedef struct _EXSH_BINDCTX EXSH_BINDCTX;
typedef struct _EXSH_BINDCTX_VTBL {
    PVOID QueryInterface, AddRef, Release, RegisterObjectBound, RevokeObjectBound,
          ReleaseBoundObjects, SetBindOptions;
    HRESULT (WINAPI *GetBindOptions)(EXSH_BINDCTX *This, EXSH_BIND_OPTS2 *options);
} EXSH_BINDCTX_VTBL;
struct _EXSH_BINDCTX { const EXSH_BINDCTX_VTBL *lpVtbl; };

static HRESULT EnumShellItemsCreate(LPCITEMIDLIST folderAbsolute, EXSH_SHELLFOLDER *folder,
                                    EX_REFGUID riid, void **ppv);

/* BHID_LinkTargetItem: the Shell Item of a shortcut's (resolved) target. */
static HRESULT ItemBindToLinkTarget(EXSH_SHELL_ITEM *item, void *pbc, EX_REFGUID riid, void **ppv)
{
    EXSH_SHELLFOLDER *parent;
    EXSH_SHELLLINK   *link = NULL;
    LPITEMIDLIST      target = NULL;
    ULONG             attributes = EXSH_SFGAO_LINK;
    DWORD             resolveFlags = 0;
    HRESULT           result;

    result = ItemParentFolder(item, &parent);
    if (EX_FAILED(result)) return result;
    result = parent->lpVtbl->GetAttributesOf(parent, 1, &item->child, &attributes);
    if (EX_SUCCEEDED(result) && (attributes & EXSH_SFGAO_LINK) == 0) result = EX_E_FAIL;
    if (EX_SUCCEEDED(result))
        result = parent->lpVtbl->GetUIObjectOf(parent, NULL, 1, &item->child, &kIID_IShellLinkW,
                                               NULL, (void **)&link);
    parent->lpVtbl->Release(parent);
    if (EX_FAILED(result) || link == NULL) return EX_FAILED(result) ? result : EX_E_FAIL;

    if (pbc != NULL) {                    /* the caller's resolution flags */
        EXSH_BINDCTX   *bindContext = (EXSH_BINDCTX *)pbc;
        EXSH_BIND_OPTS2 options;
        BYTE           *raw = (BYTE *)&options;
        ULONG           i;
        for (i = 0; i < sizeof(options); i++) raw[i] = 0;
        options.cbStruct = sizeof(options);
        if (EX_SUCCEEDED(bindContext->lpVtbl->GetBindOptions(bindContext, &options)))
            resolveFlags = options.dwTrackFlags;
    }
    result = link->lpVtbl->Resolve(link, NULL, resolveFlags);
    if (result == EX_S_OK) result = link->lpVtbl->GetIDList(link, &target);
    else if (EX_SUCCEEDED(result)) result = EX_E_FAIL;  /* S_FALSE: the user cancelled */
    link->lpVtbl->Release(link);
    if (EX_FAILED(result) || target == NULL) return EX_FAILED(result) ? result : EX_E_FAIL;
    result = ExShellCreateItemFromIDList(target, riid, ppv);
    ExShellILFree(target);
    return result;
}

static HRESULT WINAPI Item_BindToHandler(EXSH_SHELL_ITEM *item, void *pbc, EX_REFGUID bhid,
                                         EX_REFGUID riid, void **ppv)
{
    EXSH_SHELLFOLDER *folder;
    HRESULT result;

    if (ppv == NULL) return EX_E_POINTER;
    *ppv = NULL;
    if (bhid == NULL || riid == NULL) return EX_E_INVALIDARG;
    if (item->absolute == NULL) return EX_E_UNEXPECTED;

    if (ExShellGuidEqual(bhid, &kBHID_SFObject)) {
        if (item->parentAbsolute == NULL) {             /* the desktop folder itself */
            result = ExShellDesktopFolder(&folder);
            if (EX_FAILED(result)) return result;
            result = folder->lpVtbl->QueryInterface(folder, riid, ppv);
        } else {
            result = ItemParentFolder(item, &folder);
            if (EX_FAILED(result)) return result;
            result = folder->lpVtbl->BindToObject(folder, item->child, pbc, riid, ppv);
        }
        folder->lpVtbl->Release(folder);
        return result;
    }
    if (ExShellGuidEqual(bhid, &kBHID_SFUIObject)) {
        result = ItemParentFolder(item, &folder);
        if (EX_FAILED(result)) return result;
        result = folder->lpVtbl->GetUIObjectOf(folder, NULL, 1, &item->child, riid, NULL, ppv);
        folder->lpVtbl->Release(folder);
        return result;
    }
    if (ExShellGuidEqual(bhid, &kBHID_SFViewObject)) {
        result = ItemOwnFolder(item, pbc, &folder);
        if (EX_FAILED(result)) return result;
        result = folder->lpVtbl->CreateViewObject(folder, NULL, riid, ppv);
        folder->lpVtbl->Release(folder);
        return result;
    }
    if (ExShellGuidEqual(bhid, &kBHID_Stream) || ExShellGuidEqual(bhid, &kBHID_Storage)) {
        if (item->parentAbsolute == NULL) return EX_E_NOINTERFACE;   /* the desktop has no data */
        result = ItemParentFolder(item, &folder);
        if (EX_FAILED(result)) return result;
        result = folder->lpVtbl->BindToObject(folder, item->child, pbc, riid, ppv);
        if (EX_FAILED(result)) {
            *ppv = NULL;
            result = folder->lpVtbl->BindToStorage(folder, item->child, pbc, riid, ppv);
        }
        folder->lpVtbl->Release(folder);
        return result;
    }
    if (ExShellGuidEqual(bhid, &kBHID_LinkTargetItem))
        return ItemBindToLinkTarget(item, pbc, riid, ppv);
    if (ExShellGuidEqual(bhid, &kBHID_StorageEnum)) {
        result = ItemOwnFolder(item, pbc, &folder);
        if (EX_FAILED(result)) return result;
        result = EnumShellItemsCreate(item->absolute, folder, riid, ppv);
        folder->lpVtbl->Release(folder);
        return result;
    }
    return EX_MK_E_NOOBJECT;
}

static HRESULT WINAPI Item_GetParent(EXSH_SHELL_ITEM *item, EXSH_SHELL_ITEM **ppsi)
{
    if (ppsi == NULL) return EX_E_POINTER;
    *ppsi = NULL;
    if (item->absolute == NULL || item->parentAbsolute == NULL) return EX_MK_E_NOOBJECT;
    return ExShellCreateItemFromIDList(item->parentAbsolute, &kIID_IShellItem, (void **)ppsi);
}

static HRESULT WINAPI Item_GetAttributes(EXSH_SHELL_ITEM *item, ULONG mask, ULONG *attributes)
{
    EXSH_SHELLFOLDER *folder;
    ULONG   found = mask;
    HRESULT result;

    if (attributes == NULL) return EX_E_POINTER;
    *attributes = 0;
    result = ItemParentFolder(item, &folder);
    if (EX_FAILED(result)) return result;
    result = folder->lpVtbl->GetAttributesOf(folder, 1, &item->child, &found);
    folder->lpVtbl->Release(folder);
    if (EX_FAILED(result)) return result;
    *attributes = found & mask;
    return (*attributes == mask) ? EX_S_OK : EX_S_FALSE;
}

static HRESULT WINAPI Item_GetDisplayName(EXSH_SHELL_ITEM *item, DWORD sigdn, LPWSTR *ppszName)
{
    PFN_StrRetToStrW strRetToStr = (PFN_StrRetToStrW)ExShellShlwapiByName("StrRetToStrW");
    EXSH_SHELLFOLDER *folder;
    EXSH_STRRET       name;
    HRESULT           result;

    if (ppszName == NULL) return EX_E_POINTER;
    *ppszName = NULL;
    if (strRetToStr == NULL) return EX_E_FAIL;

    if (sigdn == EXSH_SIGDN_FILESYSPATH) {            /* only a file-system item has a path */
        ULONG attributes = 0;
        if (Item_GetAttributes(item, EXSH_SFGAO_FILESYSTEM, &attributes) != EX_S_OK)
            return EX_E_INVALIDARG;
    }
    result = ItemParentFolder(item, &folder);
    if (EX_FAILED(result)) return result;
    name.uType = 0;
    result = folder->lpVtbl->GetDisplayNameOf(folder, item->child, sigdn & 0xFFFFu, &name);
    folder->lpVtbl->Release(folder);
    if (EX_SUCCEEDED(result)) result = strRetToStr(&name, item->child, ppszName);
    if (EX_FAILED(result)) { *ppszName = NULL; return result; }

    if (sigdn == EXSH_SIGDN_URL) {                    /* a path becomes a file: URL */
        PFN_UrlIsW             urlIs         = (PFN_UrlIsW)ExShellShlwapiByName("UrlIsW");
        PFN_UrlCreateFromPathW urlFromPath   = (PFN_UrlCreateFromPathW)ExShellShlwapiByName("UrlCreateFromPathW");
        PFN_SHStrDupW          duplicate     = (PFN_SHStrDupW)ExShellShlwapiByName("SHStrDupW");
        if (urlIs != NULL && urlFromPath != NULL && duplicate != NULL && !urlIs(*ppszName, EXSH_URLIS_URL)) {
            /* the URL buffer is INTERNET_MAX_URL_LENGTH characters, too large
               for the stack of a module built without stack probes */
            WCHAR *url = (WCHAR *)CoTaskMemAlloc(EXSH_INTERNET_MAX_URL * sizeof(WCHAR));
            DWORD  urlChars = EXSH_INTERNET_MAX_URL;
            if (url == NULL) {
                result = EX_E_OUTOFMEMORY;
            } else if (EX_SUCCEEDED(urlFromPath(*ppszName, url, &urlChars, 0))) {
                CoTaskMemFree(*ppszName);
                *ppszName = NULL;
                result = duplicate(url, ppszName);
            }
            CoTaskMemFree(url);
            if (EX_FAILED(result)) { CoTaskMemFree(*ppszName); *ppszName = NULL; }
        }
    }
    return result;
}

/* Whether two interface pointers belong to one COM object (shlwapi's
   SHIsSameObject): their IUnknown identities are compared. */
static BOOL ExShellIsSameObject(void *first, void *second)
{
    EXSH_UNKNOWN *a = (EXSH_UNKNOWN *)first, *b = (EXSH_UNKNOWN *)second;
    EXSH_UNKNOWN *identityA = NULL, *identityB = NULL;
    BOOL same;
    if (a == b) return TRUE;
    if (a == NULL || b == NULL) return FALSE;
    if (EX_FAILED(a->lpVtbl->QueryInterface(a, &EXSH_IID_IUnknown, (void **)&identityA))) identityA = NULL;
    if (EX_FAILED(b->lpVtbl->QueryInterface(b, &EXSH_IID_IUnknown, (void **)&identityB))) identityB = NULL;
    same = (identityA != NULL && identityA == identityB);
    if (identityA != NULL) identityA->lpVtbl->Release(identityA);
    if (identityB != NULL) identityB->lpVtbl->Release(identityB);
    return same;
}

static HRESULT WINAPI Item_Compare(EXSH_SHELL_ITEM *item, EXSH_SHELL_ITEM *other, DWORD hint, int *order)
{
    EXSH_SHELLFOLDER *folder = NULL, *otherFolder = NULL;
    LPITEMIDLIST      otherParent = NULL, otherChild = NULL;
    void             *otherParentAndItem = NULL;
    HRESULT           result;

    if (order == NULL) return EX_E_POINTER;
    *order = 0;
    if (other == NULL) return EX_E_INVALIDARG;
    if (ExShellIsSameObject(other, item)) return EX_S_OK;   /* the same object: equal */

    result = ItemParentFolder(item, &folder);
    if (EX_FAILED(result)) return result;
    result = other->shellItemVtbl->QueryInterface(other, &kIID_IParentAndItem, &otherParentAndItem);
    if (EX_SUCCEEDED(result)) {
        const EXSH_PARENTANDITEM_VTBL *vtbl = *(const EXSH_PARENTANDITEM_VTBL **)otherParentAndItem;
        result = vtbl->GetParentAndItem(otherParentAndItem, &otherParent, &otherFolder, &otherChild);
        vtbl->Release(otherParentAndItem);
    }
    if (EX_SUCCEEDED(result)) {
        if (ExShellIsSameObject(otherFolder, folder) ||
            (otherParent != NULL && item->parentAbsolute != NULL &&
             ExShellILIsEqual(otherParent, item->parentAbsolute))) {
            /* siblings: the common parent orders them */
            result = folder->lpVtbl->CompareIDs(folder, (LPARAM)hint, item->child, otherChild);
        } else {
            /* elsewhere in the namespace: the desktop orders the absolute PIDLs */
            LPITEMIDLIST otherAbsolute = ExShellILCombine(otherParent, otherChild);
            EXSH_SHELLFOLDER *desktop = NULL;
            result = (otherAbsolute != NULL) ? ExShellDesktopFolder(&desktop) : EX_E_OUTOFMEMORY;
            if (EX_SUCCEEDED(result)) {
                result = desktop->lpVtbl->CompareIDs(desktop, (LPARAM)hint, item->absolute, otherAbsolute);
                desktop->lpVtbl->Release(desktop);
            }
            ExShellILFree(otherAbsolute);
        }
        if (EX_SUCCEEDED(result)) {
            *order = (int)(short)EX_HRESULT_CODE(result);
            result = (*order == 0) ? EX_S_OK : EX_S_FALSE;
        }
    }
    if (otherFolder != NULL) otherFolder->lpVtbl->Release(otherFolder);
    ExShellILFree(otherParent);
    ExShellILFree(otherChild);
    folder->lpVtbl->Release(folder);
    return result;
}

static const EXSH_SHELLITEM_VTBL g_shellItemVtbl = {
    Item_QueryInterface, Item_AddRef, Item_Release,
    Item_BindToHandler, Item_GetParent, Item_GetDisplayName, Item_GetAttributes, Item_Compare
};

/*---------------------------------------------------------------------------
  IPersistIDList
---------------------------------------------------------------------------*/
static HRESULT WINAPI Persist_QueryInterface(void *This, EX_REFGUID riid, void **ppv)
{ return Item_QueryInterface(EXSH_ITEM_FROM_PERSIST(This), riid, ppv); }
static ULONG WINAPI Persist_AddRef(void *This)  { return Item_AddRef(EXSH_ITEM_FROM_PERSIST(This)); }
static ULONG WINAPI Persist_Release(void *This) { return Item_Release(EXSH_ITEM_FROM_PERSIST(This)); }

static HRESULT WINAPI Persist_GetClassID(void *This, EX_GUID *clsid)
{
    (void)This;
    if (clsid == NULL) return EX_E_POINTER;
    *clsid = kCLSID_ShellItem;
    return EX_S_OK;
}

static HRESULT WINAPI Persist_SetIDList(void *This, LPCITEMIDLIST pidl)
{
    EXSH_SHELL_ITEM *item = EXSH_ITEM_FROM_PERSIST(This);
    LPITEMIDLIST copy;
    HRESULT result;

    if (pidl == NULL) return EX_E_INVALIDARG;
    ItemReset(item);
    copy = ExShellILClone(pidl);
    if (copy == NULL) return EX_E_OUTOFMEMORY;
    result = ItemAdoptAbsolute(item, copy);
    if (EX_FAILED(result)) ItemReset(item);
    return result;
}

static HRESULT WINAPI Persist_GetIDList(void *This, LPITEMIDLIST *ppidl)
{
    EXSH_SHELL_ITEM *item = EXSH_ITEM_FROM_PERSIST(This);
    if (ppidl == NULL) return EX_E_POINTER;
    *ppidl = NULL;
    if (item->absolute == NULL) return EX_E_UNEXPECTED;
    *ppidl = ExShellILClone(item->absolute);
    return (*ppidl != NULL) ? EX_S_OK : EX_E_OUTOFMEMORY;
}

static const EXSH_PERSISTIDLIST_VTBL g_persistIdListVtbl = {
    Persist_QueryInterface, Persist_AddRef, Persist_Release,
    Persist_GetClassID, Persist_SetIDList, Persist_GetIDList
};

/*---------------------------------------------------------------------------
  IParentAndItem
---------------------------------------------------------------------------*/
static HRESULT WINAPI ParentAndItem_QueryInterface(void *This, EX_REFGUID riid, void **ppv)
{ return Item_QueryInterface(EXSH_ITEM_FROM_PARENTANDITEM(This), riid, ppv); }
static ULONG WINAPI ParentAndItem_AddRef(void *This)  { return Item_AddRef(EXSH_ITEM_FROM_PARENTANDITEM(This)); }
static ULONG WINAPI ParentAndItem_Release(void *This) { return Item_Release(EXSH_ITEM_FROM_PARENTANDITEM(This)); }

static HRESULT WINAPI ParentAndItem_SetParentAndItem(void *This, LPCITEMIDLIST pidlParent,
                                                     EXSH_SHELLFOLDER *psf, LPCITEMIDLIST pidlChild)
{
    EXSH_SHELL_ITEM *item = EXSH_ITEM_FROM_PARENTANDITEM(This);
    LPITEMIDLIST parentFromFolder = NULL, absolute;
    HRESULT result;

    if (pidlParent == NULL && psf == NULL) return EX_E_INVALIDARG;
    if (pidlChild == NULL) return EX_E_INVALIDARG;
    if (pidlParent == NULL &&
        EX_SUCCEEDED(ExShellIDListFromObject((EXSH_UNKNOWN *)psf, &parentFromFolder)))
        pidlParent = parentFromFolder;
    if (pidlParent == NULL) return EX_E_FAIL;
    /* psf is the item's parent folder only when pidlChild is a single ID */
    if (pidlChild->mkid.cb != 0 && ExShellILGetNext(pidlChild) != NULL &&
        ExShellILGetNext(pidlChild)->mkid.cb != 0)
        psf = NULL;

    /* Hold psf across the reset: it may be the very folder the item holds now. */
    if (psf != NULL) psf->lpVtbl->AddRef(psf);
    ItemReset(item);
    absolute = ExShellILCombine(pidlParent, pidlChild);
    ExShellILFree(parentFromFolder);
    result = (absolute != NULL) ? ItemAdoptAbsolute(item, absolute) : EX_E_OUTOFMEMORY;
    if (EX_SUCCEEDED(result) && psf != NULL && item->parentAbsolute != NULL) {
        item->parentFolder = psf;                     /* the held reference moves in */
        psf = NULL;
    }
    if (psf != NULL) psf->lpVtbl->Release(psf);
    if (EX_FAILED(result)) ItemReset(item);
    return result;
}

static HRESULT WINAPI ParentAndItem_GetParentAndItem(void *This, LPITEMIDLIST *ppidlParent,
                                                     EXSH_SHELLFOLDER **ppsf, LPITEMIDLIST *ppidlChild)
{
    EXSH_SHELL_ITEM *item = EXSH_ITEM_FROM_PARENTANDITEM(This);
    BOOL missing = FALSE;

    if (ppidlParent != NULL) *ppidlParent = NULL;
    if (ppsf != NULL)        *ppsf = NULL;
    if (ppidlChild != NULL)  *ppidlChild = NULL;
    if (item->absolute == NULL) return EX_E_UNEXPECTED;
    if (item->parentAbsolute == NULL) return EX_E_FAIL;  /* the desktop has no parent */

    if (ppsf != NULL && EX_FAILED(ItemParentFolder(item, ppsf))) missing = TRUE;
    if (ppidlParent != NULL && (*ppidlParent = ExShellILClone(item->parentAbsolute)) == NULL) missing = TRUE;
    if (ppidlChild != NULL && (*ppidlChild = ExShellILClone(item->child)) == NULL) missing = TRUE;
    if (missing) {
        if (ppsf != NULL && *ppsf != NULL) { (*ppsf)->lpVtbl->Release(*ppsf); *ppsf = NULL; }
        if (ppidlParent != NULL) { ExShellILFree(*ppidlParent); *ppidlParent = NULL; }
        if (ppidlChild != NULL)  { ExShellILFree(*ppidlChild);  *ppidlChild = NULL; }
        return EX_E_OUTOFMEMORY;
    }
    return EX_S_OK;
}

static const EXSH_PARENTANDITEM_VTBL g_parentAndItemVtbl = {
    ParentAndItem_QueryInterface, ParentAndItem_AddRef, ParentAndItem_Release,
    ParentAndItem_SetParentAndItem, ParentAndItem_GetParentAndItem
};

/*===========================================================================
  IEnumShellItems over a folder's IEnumIDList (BHID_StorageEnum).
===========================================================================*/
typedef struct _EXSH_ENUMIDLIST EXSH_ENUMIDLIST;
typedef struct _EXSH_ENUMIDLIST_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXSH_ENUMIDLIST *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(EXSH_ENUMIDLIST *This);
    ULONG   (WINAPI *Release)(EXSH_ENUMIDLIST *This);
    HRESULT (WINAPI *Next)(EXSH_ENUMIDLIST *This, ULONG celt, LPITEMIDLIST *rgelt, ULONG *fetched);
    HRESULT (WINAPI *Skip)(EXSH_ENUMIDLIST *This, ULONG celt);
    HRESULT (WINAPI *Reset)(EXSH_ENUMIDLIST *This);
    HRESULT (WINAPI *Clone)(EXSH_ENUMIDLIST *This, EXSH_ENUMIDLIST **ppenum);
} EXSH_ENUMIDLIST_VTBL;
struct _EXSH_ENUMIDLIST { const EXSH_ENUMIDLIST_VTBL *lpVtbl; };

typedef struct _EXSH_ENUM_ITEMS EXSH_ENUM_ITEMS;
typedef struct _EXSH_ENUM_ITEMS_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXSH_ENUM_ITEMS *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(EXSH_ENUM_ITEMS *This);
    ULONG   (WINAPI *Release)(EXSH_ENUM_ITEMS *This);
    HRESULT (WINAPI *Next)(EXSH_ENUM_ITEMS *This, ULONG celt, EXSH_SHELL_ITEM **rgelt, ULONG *fetched);
    HRESULT (WINAPI *Skip)(EXSH_ENUM_ITEMS *This, ULONG celt);
    HRESULT (WINAPI *Reset)(EXSH_ENUM_ITEMS *This);
    HRESULT (WINAPI *Clone)(EXSH_ENUM_ITEMS *This, EXSH_ENUM_ITEMS **ppenum);
} EXSH_ENUM_ITEMS_VTBL;

struct _EXSH_ENUM_ITEMS {
    const EXSH_ENUM_ITEMS_VTBL *lpVtbl;
    LONG              references;
    LPITEMIDLIST      folderAbsolute;  /* the enumerated folder's absolute PIDL */
    EXSH_SHELLFOLDER *folder;          /* that folder                           */
    EXSH_ENUMIDLIST  *children;        /* its IEnumIDList (NULL: an empty folder) */
};

static const EXSH_ENUM_ITEMS_VTBL g_enumItemsVtbl;

static HRESULT WINAPI EnumItems_QueryInterface(EXSH_ENUM_ITEMS *enumerator, EX_REFGUID riid, void **ppv)
{
    if (ppv == NULL) return EX_E_POINTER;
    *ppv = NULL;
    if (!ExShellGuidEqual(riid, &EXSH_IID_IUnknown) && !ExShellGuidEqual(riid, &kIID_IEnumShellItems))
        return EX_E_NOINTERFACE;
    InterlockedIncrement(&enumerator->references);
    *ppv = enumerator;
    return EX_S_OK;
}

static ULONG WINAPI EnumItems_AddRef(EXSH_ENUM_ITEMS *enumerator)
{
    return (ULONG)InterlockedIncrement(&enumerator->references);
}

static ULONG WINAPI EnumItems_Release(EXSH_ENUM_ITEMS *enumerator)
{
    LONG remaining = InterlockedDecrement(&enumerator->references);
    if (remaining == 0) {
        if (enumerator->children != NULL) enumerator->children->lpVtbl->Release(enumerator->children);
        enumerator->folder->lpVtbl->Release(enumerator->folder);
        ExShellILFree(enumerator->folderAbsolute);
        CoTaskMemFree(enumerator);
    }
    return (ULONG)remaining;
}

static HRESULT WINAPI EnumItems_Next(EXSH_ENUM_ITEMS *enumerator, ULONG celt, EXSH_SHELL_ITEM **rgelt,
                                     ULONG *fetched)
{
    ULONG count = 0;
    HRESULT result = EX_S_OK;

    if (rgelt == NULL || (celt > 1 && fetched == NULL)) return EX_E_INVALIDARG;
    while (count < celt && enumerator->children != NULL) {
        LPITEMIDLIST child = NULL;
        ULONG one = 0;
        EXSH_SHELL_ITEM *item;
        result = enumerator->children->lpVtbl->Next(enumerator->children, 1, &child, &one);
        if (result != EX_S_OK || one == 0 || child == NULL) {
            ExShellILFree(child);
            if (EX_SUCCEEDED(result)) result = EX_S_FALSE;   /* the end of the folder */
            break;
        }
        item = ItemAllocate();
        result = (item != NULL)
               ? item->parentAndItemVtbl->SetParentAndItem(&item->parentAndItemVtbl, enumerator->folderAbsolute,
                                                           enumerator->folder, child)
               : EX_E_OUTOFMEMORY;
        ExShellILFree(child);
        if (EX_FAILED(result)) {
            if (item != NULL) Item_Release(item);
            break;
        }
        rgelt[count++] = item;
    }
    if (EX_FAILED(result)) {                       /* hand back nothing on an error */
        while (count > 0) { Item_Release(rgelt[--count]); rgelt[count] = NULL; }
    } else {
        result = (count == celt) ? EX_S_OK : EX_S_FALSE;
    }
    if (fetched != NULL) *fetched = count;
    return result;
}

static HRESULT WINAPI EnumItems_Skip(EXSH_ENUM_ITEMS *enumerator, ULONG celt)
{
    return enumerator->children != NULL
         ? enumerator->children->lpVtbl->Skip(enumerator->children, celt) : EX_S_FALSE;
}

static HRESULT WINAPI EnumItems_Reset(EXSH_ENUM_ITEMS *enumerator)
{
    return enumerator->children != NULL
         ? enumerator->children->lpVtbl->Reset(enumerator->children) : EX_S_OK;
}

static HRESULT EnumItemsAllocate(LPCITEMIDLIST folderAbsolute, EXSH_SHELLFOLDER *folder,
                                 EXSH_ENUMIDLIST *children, EXSH_ENUM_ITEMS **created)
{
    EXSH_ENUM_ITEMS *enumerator = (EXSH_ENUM_ITEMS *)CoTaskMemAlloc(sizeof(EXSH_ENUM_ITEMS));
    *created = NULL;
    if (enumerator == NULL) return EX_E_OUTOFMEMORY;
    enumerator->folderAbsolute = ExShellILClone(folderAbsolute);
    if (enumerator->folderAbsolute == NULL) { CoTaskMemFree(enumerator); return EX_E_OUTOFMEMORY; }
    enumerator->lpVtbl     = &g_enumItemsVtbl;
    enumerator->references = 1;
    enumerator->folder     = folder;
    enumerator->children   = children;
    folder->lpVtbl->AddRef(folder);
    if (children != NULL) children->lpVtbl->AddRef(children);
    *created = enumerator;
    return EX_S_OK;
}

static HRESULT WINAPI EnumItems_Clone(EXSH_ENUM_ITEMS *enumerator, EXSH_ENUM_ITEMS **ppenum)
{
    EXSH_ENUMIDLIST *children = NULL;
    HRESULT result;
    if (ppenum == NULL) return EX_E_POINTER;
    *ppenum = NULL;
    if (enumerator->children != NULL) {
        result = enumerator->children->lpVtbl->Clone(enumerator->children, &children);
        if (EX_FAILED(result)) return result;
    }
    result = EnumItemsAllocate(enumerator->folderAbsolute, enumerator->folder, children, ppenum);
    if (children != NULL) children->lpVtbl->Release(children);
    return result;
}

static const EXSH_ENUM_ITEMS_VTBL g_enumItemsVtbl = {
    EnumItems_QueryInterface, EnumItems_AddRef, EnumItems_Release,
    EnumItems_Next, EnumItems_Skip, EnumItems_Reset, EnumItems_Clone
};

static HRESULT EnumShellItemsCreate(LPCITEMIDLIST folderAbsolute, EXSH_SHELLFOLDER *folder,
                                    EX_REFGUID riid, void **ppv)
{
    EXSH_ENUMIDLIST *children = NULL;
    EXSH_ENUM_ITEMS *enumerator;
    HRESULT result;

    *ppv = NULL;
    result = folder->lpVtbl->EnumObjects(folder, NULL, EXSH_SHCONTF_STORAGE, (void **)&children);
    if (EX_FAILED(result)) return result;
    if (result != EX_S_OK) children = NULL;            /* S_FALSE: nothing to enumerate */
    result = EnumItemsAllocate(folderAbsolute, folder, children, &enumerator);
    if (children != NULL) children->lpVtbl->Release(children);
    if (EX_FAILED(result)) return result;
    result = EnumItems_QueryInterface(enumerator, riid, ppv);
    EnumItems_Release(enumerator);
    return result;
}

/*===========================================================================
  SHCreateShellItem
===========================================================================*/
HRESULT WINAPI ExShellSHCreateShellItem(LPCITEMIDLIST pidlParent, EXSH_SHELLFOLDER *psfParent,
                                        LPCITEMIDLIST pidl, void **ppsi)
{
    EXSH_SHELL_ITEM *item;
    HRESULT result;

    if (ppsi == NULL) return EX_E_INVALIDARG;
    *ppsi = NULL;
    item = ItemAllocate();
    if (item == NULL) return EX_E_OUTOFMEMORY;
    if (pidlParent == NULL && psfParent == NULL)
        result = Persist_SetIDList(&item->persistIdListVtbl, pidl);
    else
        result = ParentAndItem_SetParentAndItem(&item->parentAndItemVtbl, pidlParent, psfParent, pidl);
    if (EX_SUCCEEDED(result))
        *ppsi = item;
    else
        Item_Release(item);
    return result;
}
