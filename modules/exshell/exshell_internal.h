/*===========================================================================
  exshell_internal.h -- declarations shared by the source files of ExShell.dll
  (the shell32.dll extension module): the ITEMIDLIST ("PIDL") types and the
  PIDL helpers of exshell.c, run-time access to the Windows 2000 shell32 and
  shlwapi entry points ExShell builds on, and the few COM definitions the shell
  objects need. Not a public header: ExShell's API is its export table.
===========================================================================*/
#ifndef EXSHELL_INTERNAL_H
#define EXSHELL_INTERNAL_H

#include "excore.h"

typedef LONG HRESULT;                       /* 32-bit COM status code */

#define EX_S_OK            ((HRESULT)0x00000000L)
#define EX_S_FALSE         ((HRESULT)0x00000001L)
#define EX_E_NOTIMPL       ((HRESULT)0x80004001L)
#define EX_E_NOINTERFACE   ((HRESULT)0x80004002L)
#define EX_E_POINTER       ((HRESULT)0x80004003L)
#define EX_E_FAIL          ((HRESULT)0x80004005L)
#define EX_E_UNEXPECTED    ((HRESULT)0x8000FFFFL)
#define EX_E_OUTOFMEMORY   ((HRESULT)0x8007000EL)
#define EX_E_INVALIDARG    ((HRESULT)0x80070057L)
#define EX_MK_E_NOOBJECT   ((HRESULT)0x800401E5L)
#define EX_SUCCEEDED(hr)   ((HRESULT)(hr) >= 0)
#define EX_FAILED(hr)      ((HRESULT)(hr) < 0)
#define EX_HRESULT_CODE(hr) ((hr) & 0xFFFF)

/*---------------------------------------------------------------------------
  PIDLs. cb is the size of one item INCLUDING the cb field itself; a
  terminating item has cb == 0 (two zero bytes). The desktop is the empty list.
---------------------------------------------------------------------------*/
#pragma pack(push,1)
typedef struct _SHITEMID {
    WORD cb;
    BYTE abID[1];
} SHITEMID;
typedef struct _ITEMIDLIST {
    SHITEMID mkid;
} ITEMIDLIST;
#pragma pack(pop)
typedef ITEMIDLIST       *LPITEMIDLIST;
typedef const ITEMIDLIST *LPCITEMIDLIST;

/* The shell task allocator (exshell.c, exported as SHAlloc and SHFree). */
PVOID        WINAPI ExShellSHAlloc(SIZE_T bytes);
VOID         WINAPI ExShellSHFree(PVOID memory);

/* The PIDL helpers (exshell.c, also exported under shell32's names). Memory is
   the OLE task allocator's, as the shell's own. */
UINT         WINAPI ExShellILGetSize(LPCITEMIDLIST pidl);
LPITEMIDLIST WINAPI ExShellILGetNext(LPCITEMIDLIST pidl);
LPITEMIDLIST WINAPI ExShellILFindLastID(LPCITEMIDLIST pidl);
LPITEMIDLIST WINAPI ExShellILClone(LPCITEMIDLIST pidl);
LPITEMIDLIST WINAPI ExShellILCloneFirst(LPCITEMIDLIST pidl);
LPITEMIDLIST WINAPI ExShellILCombine(LPCITEMIDLIST pidl1, LPCITEMIDLIST pidl2);
BOOL         WINAPI ExShellILRemoveLastID(LPITEMIDLIST pidl);
BOOL         WINAPI ExShellILIsEqual(LPCITEMIDLIST pidl1, LPCITEMIDLIST pidl2);
VOID         WINAPI ExShellILFree(LPITEMIDLIST pidl);

/* The Windows 2000 shell32 / shlwapi entry point of that name, or NULL. shell32
   is mapped in every process ExShell serves (ExShell is reached through
   shell32's forwarders); shlwapi is loaded on first use if it is not mapped. */
FARPROC ExShellShell32ByName(LPCSTR name);
FARPROC ExShellShlwapiByName(LPCSTR name);

/*---------------------------------------------------------------------------
  COM basics. Interfaces are declared as C structures of function pointers in
  vtable order; only what ExShell calls or implements is spelt out.
---------------------------------------------------------------------------*/
typedef struct _EX_GUID {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
} EX_GUID;
typedef const EX_GUID *EX_REFGUID;

/* Field-by-field GUID equality. */
BOOL ExShellGuidEqual(EX_REFGUID a, EX_REFGUID b);

extern const EX_GUID EXSH_IID_IUnknown;
extern const EX_GUID EXSH_IID_IShellFolder;       /* {000214E6-0000-0000-C000-000000000046} */

/* STRRET: how IShellFolder::GetDisplayNameOf returns a name. */
typedef struct _EXSH_STRRET {
    UINT uType;                             /* STRRET_WSTR / _OFFSET / _CSTR */
    union {
        LPWSTR pOleStr;
        UINT   uOffset;
        char   cStr[260];
    } u;
} EXSH_STRRET;

/* IShellFolder (Windows 2000 shell32), every slot in vtable order. */
typedef struct _EXSH_SHELLFOLDER EXSH_SHELLFOLDER;
typedef struct _EXSH_SHELLFOLDER_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXSH_SHELLFOLDER *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(EXSH_SHELLFOLDER *This);
    ULONG   (WINAPI *Release)(EXSH_SHELLFOLDER *This);
    HRESULT (WINAPI *ParseDisplayName)(EXSH_SHELLFOLDER *This, HANDLE hwnd, void *pbc, LPWSTR name,
                                       ULONG *eaten, LPITEMIDLIST *ppidl, ULONG *attributes);
    HRESULT (WINAPI *EnumObjects)(EXSH_SHELLFOLDER *This, HANDLE hwnd, DWORD flags, void **ppenum);
    HRESULT (WINAPI *BindToObject)(EXSH_SHELLFOLDER *This, LPCITEMIDLIST pidl, void *pbc,
                                   EX_REFGUID riid, void **ppv);
    HRESULT (WINAPI *BindToStorage)(EXSH_SHELLFOLDER *This, LPCITEMIDLIST pidl, void *pbc,
                                    EX_REFGUID riid, void **ppv);
    HRESULT (WINAPI *CompareIDs)(EXSH_SHELLFOLDER *This, LPARAM lParam, LPCITEMIDLIST pidl1,
                                 LPCITEMIDLIST pidl2);
    HRESULT (WINAPI *CreateViewObject)(EXSH_SHELLFOLDER *This, HANDLE hwndOwner, EX_REFGUID riid, void **ppv);
    HRESULT (WINAPI *GetAttributesOf)(EXSH_SHELLFOLDER *This, UINT cidl, LPCITEMIDLIST *apidl, ULONG *inOut);
    HRESULT (WINAPI *GetUIObjectOf)(EXSH_SHELLFOLDER *This, HANDLE hwndOwner, UINT cidl, LPCITEMIDLIST *apidl,
                                    EX_REFGUID riid, UINT *reserved, void **ppv);
    HRESULT (WINAPI *GetDisplayNameOf)(EXSH_SHELLFOLDER *This, LPCITEMIDLIST pidl, DWORD flags,
                                       EXSH_STRRET *name);
    HRESULT (WINAPI *SetNameOf)(EXSH_SHELLFOLDER *This, HANDLE hwnd, LPCITEMIDLIST pidl, LPCWSTR name,
                                DWORD flags, LPITEMIDLIST *ppidlOut);
} EXSH_SHELLFOLDER_VTBL;
struct _EXSH_SHELLFOLDER { const EXSH_SHELLFOLDER_VTBL *lpVtbl; };

/* Any COM object, for QueryInterface / AddRef / Release only. */
typedef struct _EXSH_UNKNOWN EXSH_UNKNOWN;
typedef struct _EXSH_UNKNOWN_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXSH_UNKNOWN *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(EXSH_UNKNOWN *This);
    ULONG   (WINAPI *Release)(EXSH_UNKNOWN *This);
} EXSH_UNKNOWN_VTBL;
struct _EXSH_UNKNOWN { const EXSH_UNKNOWN_VTBL *lpVtbl; };

/* The desktop folder (shell32!SHGetDesktopFolder). */
HRESULT ExShellDesktopFolder(EXSH_SHELLFOLDER **desktop);

/* The parent IShellFolder of an absolute PIDL and the item's last ID within
   it (shell32!SHBindToParent, Windows 2000). */
HRESULT ExShellBindToParent(LPCITEMIDLIST absolute, EX_REFGUID riid, void **ppv, LPCITEMIDLIST *last);

/* The absolute PIDL of a folder object, from IPersistFolder2::GetCurFolder or
   IPersistIDList::GetIDList -- what Windows XP's SHGetIDListFromUnk does. */
HRESULT ExShellIDListFromObject(EXSH_UNKNOWN *object, LPITEMIDLIST *ppidl);

/* Windows XP's delegate folders (exshell_delegatefolders.c): a shell extension's
   items among those of the folders with registry items, one of which is given. */
void ExShellServeDelegateFolders(EXSH_SHELLFOLDER *registryFolder);

/* In the shell's process: My Computer is shown anew when a portable device has come
   or gone (exshell_devicewatch.c). Does nothing in another one, and the second time. */
void ExShellWatchDevices(void);

/* In Explorer: running programs are asked before a disc's AUTORUN.INF starts something
   (exshell_autoplay.c). Does nothing in another program, and the second time. */
void ExShellServeAutoPlay(void);

/* The Shell Item object (exshell_item.c): a new item for an absolute PIDL. */
HRESULT ExShellCreateItemFromIDList(LPCITEMIDLIST absolute, EX_REFGUID riid, void **ppv);

#endif /* EXSHELL_INTERNAL_H */
