/*===========================================================================
  exshell_extracticon.c -- SHCreateFileExtractIconW (shell32 ordinal 743 on
                           Windows XP) for Windows 2000.

  The icon extractor of a file that need not exist: given a file name and its
  attributes, it returns an IExtractIcon object whose icon is the one the shell
  shows for that kind of file. Office 2010 imports it by ordinal 743 --
  statically from MSOXEV.DLL and delay-loaded from OneNote's ONMAIN.DLL -- and
  the Windows 2000 shell32 has no export at that ordinal, so the loader refuses
  MSOXEV.DLL outright.

  Reverse-engineered from Windows XP SP3 shell32 6.0.2900.5512:

  SHCreateFileExtractIconW(pszFile, dwFileAttributes, riid, ppv)
    *ppv = NULL; SHGetFileInfoW(pszFile, dwFileAttributes, &info,
    SHGFI_USEFILEATTRIBUTES | SHGFI_ICON | SHGFI_SYSICONINDEX) gives the
    file's index in the system image list (E_FAIL if it fails); the result is
    SHCreateDefExtIcon("*", index, index, GIL_PERCLASS | GIL_NOTFILENAME,
    -1, riid, ppv) -- the shell's default extractor over the location "*",
    which means "an index into the system image list" -- and the icon
    SHGetFileInfoW returned is destroyed.

  The default extractor, as configured here (module "*", normal and open index
  the file's, no shortcut or default index, flags GIL_PERCLASS|GIL_NOTFILENAME):
    GetIconLocation(uFlags): GIL_DEFAULTICON -> S_FALSE (no default icon);
      otherwise the location "*" (copied with a length check:
      STRSAFE_E_INSUFFICIENT_BUFFER when it does not fit), the index (the open
      index for GIL_OPENICON, which is the same here) and the stored flags.
    Extract(pszFile, index, ...): for "*" the large and small icons are
      ImageList_GetIcon(system list, index, ILD_NORMAL) from Shell_GetImageLists,
      S_OK; for any other location the shell's default file extraction
      (SHDefExtractIconW).
    IExtractIconA is the same object with the location narrowed and the file
    name widened through the system code page.

  The icons are the system image list's own, so they follow the user's shell,
  in every Windows 2000 language.
===========================================================================*/
#include "exshell_internal.h"

__declspec(dllimport) PVOID WINAPI CoTaskMemAlloc(SIZE_T cb);
__declspec(dllimport) VOID  WINAPI CoTaskMemFree(PVOID pv);
__declspec(dllimport) LONG  WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG  WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);

static const EX_GUID kIID_IExtractIconA = { 0x000214EB, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const EX_GUID kIID_IExtractIconW = { 0x000214FA, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

#define EXSH_GIL_OPENICON          0x0001u
#define EXSH_GIL_PERCLASS          0x0004u
#define EXSH_GIL_NOTFILENAME       0x0008u
#define EXSH_GIL_DEFAULTICON       0x0040u
#define EXSH_SHGFI_ICON            0x0100u
#define EXSH_SHGFI_SYSICONINDEX    0x4000u
#define EXSH_SHGFI_USEFILEATTRIBUTES 0x0010u
#define EXSH_ILD_NORMAL            0u
#define EXSH_STRSAFE_E_INSUFFICIENT_BUFFER ((HRESULT)0x8007007AL)

typedef HANDLE HICON;
typedef HANDLE HIMAGELIST;

/* SHFILEINFOW */
typedef struct _EXSH_SHFILEINFOW {
    HICON hIcon;
    int   iIcon;
    DWORD dwAttributes;
    WCHAR szDisplayName[MAX_PATH];
    WCHAR szTypeName[80];
} EXSH_SHFILEINFOW;

typedef ULONG_PTR  (WINAPI *PFN_SHGetFileInfoW)(LPCWSTR path, DWORD attributes, EXSH_SHFILEINFOW *info,
                                                UINT infoSize, UINT flags);
typedef BOOL       (WINAPI *PFN_Shell_GetImageLists)(HIMAGELIST *large, HIMAGELIST *small);
typedef HRESULT    (WINAPI *PFN_SHDefExtractIconW)(LPCWSTR iconFile, int index, UINT flags, HICON *large,
                                                   HICON *small, UINT sizes);
typedef HICON      (WINAPI *PFN_ImageList_GetIcon)(HIMAGELIST list, int index, UINT flags);
typedef BOOL       (WINAPI *PFN_DestroyIcon)(HICON icon);

/* An entry point of an already-mapped system DLL (user32 / comctl32 are mapped
   in every process that draws icons; comctl32 is loaded on first use). */
static FARPROC ExShellSystemRoutine(const WCHAR *dll, LPCSTR name, BOOL load)
{
    HMODULE module = GetModuleHandleW(dll);
    if (module == NULL && load) module = LoadLibraryW(dll);
    return module ? GetProcAddress(module, name) : NULL;
}

static const WCHAR kUser32[]   = { 'u','s','e','r','3','2','.','d','l','l', 0 };
static const WCHAR kComctl32[] = { 'c','o','m','c','t','l','3','2','.','d','l','l', 0 };

/*===========================================================================
  The extractor object: IExtractIconW (identity) and IExtractIconA.
===========================================================================*/
typedef struct _EXSH_EXTRACT_ICON EXSH_EXTRACT_ICON;

typedef struct _EXSH_EXTRACTICONW_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXSH_EXTRACT_ICON *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(EXSH_EXTRACT_ICON *This);
    ULONG   (WINAPI *Release)(EXSH_EXTRACT_ICON *This);
    HRESULT (WINAPI *GetIconLocation)(EXSH_EXTRACT_ICON *This, UINT flags, LPWSTR iconFile, UINT iconFileChars,
                                      int *index, UINT *outFlags);
    HRESULT (WINAPI *Extract)(EXSH_EXTRACT_ICON *This, LPCWSTR iconFile, UINT index, HICON *large,
                              HICON *small, UINT sizes);
} EXSH_EXTRACTICONW_VTBL;

typedef struct _EXSH_EXTRACTICONA_VTBL {
    HRESULT (WINAPI *QueryInterface)(void *This, EX_REFGUID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *GetIconLocation)(void *This, UINT flags, LPSTR iconFile, UINT iconFileChars,
                                      int *index, UINT *outFlags);
    HRESULT (WINAPI *Extract)(void *This, LPCSTR iconFile, UINT index, HICON *large, HICON *small, UINT sizes);
} EXSH_EXTRACTICONA_VTBL;

struct _EXSH_EXTRACT_ICON {
    const EXSH_EXTRACTICONW_VTBL *wideVtbl;   /* IExtractIconW (the object's identity) */
    const EXSH_EXTRACTICONA_VTBL *ansiVtbl;   /* IExtractIconA                         */
    LONG  references;
    int   systemIndex;                        /* the file's system image list index   */
};

#define EXSH_EXTRACT_FROM_ANSI(iface) \
    ((EXSH_EXTRACT_ICON *)((BYTE *)(iface) - __builtin_offsetof(EXSH_EXTRACT_ICON, ansiVtbl)))

/* The location of every icon this object hands out: the system image list. */
static const WCHAR kSystemListLocation[] = { '*', 0 };
#define EXSH_LOCATION_FLAGS  (EXSH_GIL_PERCLASS | EXSH_GIL_NOTFILENAME)

static HRESULT WINAPI ExtractW_QueryInterface(EXSH_EXTRACT_ICON *object, EX_REFGUID riid, void **ppv)
{
    if (ppv == NULL) return EX_E_POINTER;
    *ppv = NULL;
    if (ExShellGuidEqual(riid, &EXSH_IID_IUnknown) || ExShellGuidEqual(riid, &kIID_IExtractIconW))
        *ppv = object;
    else if (ExShellGuidEqual(riid, &kIID_IExtractIconA))
        *ppv = &object->ansiVtbl;
    else
        return EX_E_NOINTERFACE;
    InterlockedIncrement(&object->references);
    return EX_S_OK;
}

static ULONG WINAPI ExtractW_AddRef(EXSH_EXTRACT_ICON *object)
{
    return (ULONG)InterlockedIncrement(&object->references);
}

static ULONG WINAPI ExtractW_Release(EXSH_EXTRACT_ICON *object)
{
    LONG remaining = InterlockedDecrement(&object->references);
    if (remaining == 0) CoTaskMemFree(object);
    return (ULONG)remaining;
}

static HRESULT WINAPI ExtractW_GetIconLocation(EXSH_EXTRACT_ICON *object, UINT flags, LPWSTR iconFile,
                                               UINT iconFileChars, int *index, UINT *outFlags)
{
    ULONG i;
    if (iconFile != NULL && iconFileChars > 0) iconFile[0] = 0;
    if (flags & EXSH_GIL_DEFAULTICON) return EX_S_FALSE;   /* no default icon configured */
    if (iconFile == NULL || index == NULL || outFlags == NULL) return EX_E_INVALIDARG;
    if (iconFileChars < sizeof(kSystemListLocation) / sizeof(WCHAR)) return EXSH_STRSAFE_E_INSUFFICIENT_BUFFER;
    for (i = 0; kSystemListLocation[i] != 0; i++) iconFile[i] = kSystemListLocation[i];
    iconFile[i] = 0;
    *index    = object->systemIndex;                  /* GIL_OPENICON: the same index */
    *outFlags = EXSH_LOCATION_FLAGS;
    return EX_S_OK;
}

static HRESULT WINAPI ExtractW_Extract(EXSH_EXTRACT_ICON *object, LPCWSTR iconFile, UINT index,
                                       HICON *large, HICON *small, UINT sizes)
{
    (void)object;
    if (large != NULL) *large = NULL;
    if (small != NULL) *small = NULL;
    if (iconFile == NULL) return EX_E_INVALIDARG;

    if (iconFile[0] == '*' && iconFile[1] == 0) {     /* an index into the system image list */
        PFN_Shell_GetImageLists getLists  = (PFN_Shell_GetImageLists)ExShellShell32ByName("Shell_GetImageLists");
        PFN_ImageList_GetIcon   listIcon  = (PFN_ImageList_GetIcon)ExShellSystemRoutine(kComctl32, "ImageList_GetIcon", TRUE);
        HIMAGELIST largeList = NULL, smallList = NULL;
        if (getLists == NULL || listIcon == NULL || !getLists(&largeList, &smallList)) return EX_E_FAIL;
        if (large != NULL && largeList != NULL) *large = listIcon(largeList, (int)index, EXSH_ILD_NORMAL);
        if (small != NULL && smallList != NULL) *small = listIcon(smallList, (int)index, EXSH_ILD_NORMAL);
        return EX_S_OK;
    }
    {   /* any other location: the shell's default extraction from the file */
        PFN_SHDefExtractIconW defaultExtract = (PFN_SHDefExtractIconW)ExShellShell32ByName("SHDefExtractIconW");
        return defaultExtract ? defaultExtract(iconFile, (int)index, 0, large, small, sizes) : EX_S_FALSE;
    }
}

static const EXSH_EXTRACTICONW_VTBL g_extractIconWVtbl = {
    ExtractW_QueryInterface, ExtractW_AddRef, ExtractW_Release,
    ExtractW_GetIconLocation, ExtractW_Extract
};

/*---------------------------------------------------------------------------
  IExtractIconA: the same object, ANSI text through the system code page.
---------------------------------------------------------------------------*/
static HRESULT WINAPI ExtractA_QueryInterface(void *This, EX_REFGUID riid, void **ppv)
{ return ExtractW_QueryInterface(EXSH_EXTRACT_FROM_ANSI(This), riid, ppv); }
static ULONG WINAPI ExtractA_AddRef(void *This)  { return ExtractW_AddRef(EXSH_EXTRACT_FROM_ANSI(This)); }
static ULONG WINAPI ExtractA_Release(void *This) { return ExtractW_Release(EXSH_EXTRACT_FROM_ANSI(This)); }

static HRESULT WINAPI ExtractA_GetIconLocation(void *This, UINT flags, LPSTR iconFile, UINT iconFileChars,
                                               int *index, UINT *outFlags)
{
    WCHAR   wide[MAX_PATH];
    HRESULT result;
    if (iconFile != NULL && iconFileChars > 0) iconFile[0] = 0;
    result = ExtractW_GetIconLocation(EXSH_EXTRACT_FROM_ANSI(This), flags, wide, MAX_PATH, index, outFlags);
    if (result != EX_S_OK) return result;
    if (iconFile == NULL || iconFileChars == 0) return EX_E_INVALIDARG;
    if (ExCoreWideToAnsi(wide, -1, iconFile, (INT)iconFileChars) <= 0) {
        iconFile[0] = 0;
        return EXSH_STRSAFE_E_INSUFFICIENT_BUFFER;
    }
    return EX_S_OK;
}

static HRESULT WINAPI ExtractA_Extract(void *This, LPCSTR iconFile, UINT index, HICON *large,
                                       HICON *small, UINT sizes)
{
    WCHAR wide[MAX_PATH];
    if (iconFile == NULL) return EX_E_INVALIDARG;
    if (ExCoreAnsiToWide(iconFile, -1, wide, MAX_PATH) <= 0) return EX_E_INVALIDARG;
    return ExtractW_Extract(EXSH_EXTRACT_FROM_ANSI(This), wide, index, large, small, sizes);
}

static const EXSH_EXTRACTICONA_VTBL g_extractIconAVtbl = {
    ExtractA_QueryInterface, ExtractA_AddRef, ExtractA_Release,
    ExtractA_GetIconLocation, ExtractA_Extract
};

/*===========================================================================
  SHCreateFileExtractIconW
===========================================================================*/
HRESULT WINAPI ExShellSHCreateFileExtractIconW(LPCWSTR pszFile, DWORD dwFileAttributes,
                                               EX_REFGUID riid, void **ppv)
{
    PFN_SHGetFileInfoW getFileInfo = (PFN_SHGetFileInfoW)ExShellShell32ByName("SHGetFileInfoW");
    PFN_DestroyIcon    destroyIcon = (PFN_DestroyIcon)ExShellSystemRoutine(kUser32, "DestroyIcon", FALSE);
    EXSH_SHFILEINFOW   info;
    EXSH_EXTRACT_ICON *object;
    BYTE              *raw = (BYTE *)&info;
    HRESULT            result;
    ULONG              i;

    if (ppv == NULL) return EX_E_INVALIDARG;
    *ppv = NULL;
    if (getFileInfo == NULL || riid == NULL) return EX_E_FAIL;
    for (i = 0; i < sizeof(info); i++) raw[i] = 0;
    if (getFileInfo(pszFile, dwFileAttributes, &info, sizeof(info),
                    EXSH_SHGFI_USEFILEATTRIBUTES | EXSH_SHGFI_ICON | EXSH_SHGFI_SYSICONINDEX) == 0)
        return EX_E_FAIL;

    object = (EXSH_EXTRACT_ICON *)CoTaskMemAlloc(sizeof(EXSH_EXTRACT_ICON));
    if (object == NULL) {
        result = EX_E_OUTOFMEMORY;
    } else {
        object->wideVtbl    = &g_extractIconWVtbl;
        object->ansiVtbl    = &g_extractIconAVtbl;
        object->references  = 1;
        object->systemIndex = info.iIcon;
        result = ExtractW_QueryInterface(object, riid, ppv);
        ExtractW_Release(object);
    }
    if (info.hIcon != NULL && destroyIcon != NULL) destroyIcon(info.hIcon);
    return result;
}
