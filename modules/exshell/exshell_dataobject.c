/*===========================================================================
  exshell_dataobject.c -- Windows XP's SHGetAttributesFromDataObject: what can be
                          done with the items somebody has copied, drags or has
                          opened the menu of.

  The shell hands items around as a data object that has their identifier lists.
  Whoever gets one -- a drop target, a menu -- wants to know whether all of them can
  be copied, deleted, are folders, and so on. Windows XP's shell32 exports a
  function that asks the items' folder and leaves the answer in the data object, so
  that it is asked once. The shell extensions of Windows Media Player 10 and 11
  for portable devices (audiodev.dll, wpdshext.dll) import it by its number, 750.

    HRESULT SHGetAttributesFromDataObject(IDataObject *object, DWORD mask,
                                          DWORD *attributes, UINT *count)
      object       may be NULL: no attributes, no items.
      mask         the attributes that are asked for (SFGAO_...).
      attributes   may be NULL; those of them that all the items have.
      count        may be NULL; the number of items.
      Returns S_OK; S_FALSE when the object has no items of the shell.

  As in Windows XP SP3 (shell32 6.0.2900.5512, 0x7ca92991, read with its symbols):
    * The answer is kept in the object's format "DataObjectAttributes": the
      attributes asked for, the answer, the number of items. It is asked anew when
      something else is wanted than before, and then for what most callers want, too.
    * Of many items the first ten are asked about.
    * Items can lie deeper than the folder they are said to be in (search results,
      the history). The first one's own folder answers for one such item; others are
      left out, with all that come after them.
===========================================================================*/
#include "exshell_internal.h"

typedef HANDLE HGLOBAL;

__declspec(dllimport) UINT    WINAPI RegisterClipboardFormatW(LPCWSTR name);
__declspec(dllimport) VOID    WINAPI ReleaseStgMedium(PVOID medium);
__declspec(dllimport) HGLOBAL WINAPI GlobalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) HGLOBAL WINAPI GlobalFree(HGLOBAL memory);
__declspec(dllimport) PVOID   WINAPI GlobalLock(HGLOBAL memory);
__declspec(dllimport) BOOL    WINAPI GlobalUnlock(HGLOBAL memory);
__declspec(dllimport) SIZE_T  WINAPI GlobalSize(HGLOBAL memory);

#define GPTR_                       0x0040U     /* zeroed, and its handle is its address */
#define DVASPECT_CONTENT_           1UL
#define TYMED_HGLOBAL_              1UL
#define ITEMS_ASKED_AT_MOST         10

/* Asked for in any case: SFGAO_CANCOPY, CANMOVE, STORAGE, CANRENAME, CANDELETE, READONLY, STREAM, FOLDER. */
#define ATTRIBUTES_ALWAYS_ASKED     0x2044003BUL

typedef struct _DATA_FORMAT { WORD Format; PVOID Device; DWORD Aspect; LONG Index; DWORD Medium; } DATA_FORMAT;     /* FORMATETC */
typedef struct _DATA_MEDIUM { DWORD Medium; HGLOBAL Memory; PVOID ReleasedBy; } DATA_MEDIUM;                        /* STGMEDIUM */

/* IDataObject, as far as it is called here. */
typedef struct _DATA_OBJECT DATA_OBJECT;
typedef struct _DATA_OBJECT_FUNCTIONS {
    HRESULT (WINAPI *QueryInterface)(DATA_OBJECT *, EX_REFGUID, PVOID *);
    ULONG   (WINAPI *AddRef)(DATA_OBJECT *);
    ULONG   (WINAPI *Release)(DATA_OBJECT *);
    HRESULT (WINAPI *GetData)(DATA_OBJECT *, const DATA_FORMAT *, DATA_MEDIUM *);
    HRESULT (WINAPI *GetDataHere)(DATA_OBJECT *, const DATA_FORMAT *, DATA_MEDIUM *);
    HRESULT (WINAPI *QueryGetData)(DATA_OBJECT *, const DATA_FORMAT *);
    HRESULT (WINAPI *GetCanonicalFormatEtc)(DATA_OBJECT *, const DATA_FORMAT *, DATA_FORMAT *);
    HRESULT (WINAPI *SetData)(DATA_OBJECT *, const DATA_FORMAT *, const DATA_MEDIUM *, BOOL);
} DATA_OBJECT_FUNCTIONS;
struct _DATA_OBJECT { const DATA_OBJECT_FUNCTIONS *Functions; };

/* CIDA, the format "Shell IDList Array": the folder's list and those of the items, by their places. */
typedef struct _ITEM_LISTS { UINT Count; UINT Offsets[1]; } ITEM_LISTS;

/* What is left in the object. */
typedef struct _KEPT_ANSWER { DWORD Asked, Attributes; UINT Count; } KEPT_ANSWER;

static LPCITEMIDLIST ListAt(const ITEM_LISTS *lists, UINT index)
{
    return (LPCITEMIDLIST)((const BYTE *)lists + lists->Offsets[index]);
}

static HRESULT GetMemory(DATA_OBJECT *object, UINT format, DATA_MEDIUM *medium)
{
    DATA_FORMAT wanted = { (WORD)format, NULL, DVASPECT_CONTENT_, -1, TYMED_HGLOBAL_ };
    medium->Medium = 0;
    medium->Memory = NULL;
    medium->ReleasedBy = NULL;
    return object->Functions->GetData(object, &wanted, medium);
}

static BOOL ReadKeptAnswer(DATA_OBJECT *object, UINT format, KEPT_ANSWER *answer)
{
    DATA_MEDIUM medium;
    const KEPT_ANSWER *kept;
    BOOL isThere = FALSE;

    if (EX_FAILED(GetMemory(object, format, &medium))) return FALSE;
    kept = (const KEPT_ANSWER *)GlobalLock(medium.Memory);
    if (kept != NULL) {
        isThere = GlobalSize(medium.Memory) >= sizeof(*kept);
        if (isThere) *answer = *kept;
        GlobalUnlock(medium.Memory);
    }
    ReleaseStgMedium(&medium);
    return isThere;
}

/* An object that does not take it is asked about again the next time. */
static void KeepAnswer(DATA_OBJECT *object, UINT format, const KEPT_ANSWER *answer)
{
    DATA_FORMAT wanted = { (WORD)format, NULL, DVASPECT_CONTENT_, -1, TYMED_HGLOBAL_ };
    DATA_MEDIUM medium = { TYMED_HGLOBAL_, GlobalAlloc(GPTR_, sizeof(*answer)), NULL };

    if (medium.Memory == NULL) return;
    *(KEPT_ANSWER *)medium.Memory = *answer;
    if (EX_FAILED(object->Functions->SetData(object, &wanted, &medium, TRUE))) GlobalFree(medium.Memory);
}

/* The folder an absolute list names; the desktop is the empty one. */
static EXSH_SHELLFOLDER *BindToFolder(EXSH_SHELLFOLDER *base, LPCITEMIDLIST list)
{
    EXSH_SHELLFOLDER *desktop = NULL, *folder = NULL;
    HRESULT result;

    if (base == NULL) {
        if (EX_FAILED(ExShellDesktopFolder(&desktop)) || desktop == NULL) return NULL;
        base = desktop;
    }
    if (list == NULL || list->mkid.cb == 0) result = base->lpVtbl->QueryInterface(base, &EXSH_IID_IShellFolder, (PVOID *)&folder);
    else result = base->lpVtbl->BindToObject(base, list, NULL, &EXSH_IID_IShellFolder, (PVOID *)&folder);
    if (desktop != NULL) desktop->lpVtbl->Release(desktop);
    return EX_SUCCEEDED(result) ? folder : NULL;
}

/* The folder the last item of `list` lies in, and where that item begins. */
static EXSH_SHELLFOLDER *BindToParentOf(EXSH_SHELLFOLDER *base, LPCITEMIDLIST list, LPCITEMIDLIST *last)
{
    LPITEMIDLIST parent = ExShellILClone(list);
    EXSH_SHELLFOLDER *folder;

    *last = ExShellILFindLastID(list);
    if (parent == NULL) return NULL;
    ExShellILRemoveLastID(parent);
    folder = BindToFolder(base, parent);
    ExShellILFree(parent);
    return folder;
}

static BOOL IsDeeperThanItsFolder(LPCITEMIDLIST item)
{
    LPCITEMIDLIST second = ExShellILGetNext(item);
    return second != NULL && second->mkid.cb != 0;
}

/* The attributes that all the items have, of those in `asked`; 0 when the folder does not say. */
static DWORD AskFolder(const ITEM_LISTS *lists, DWORD asked)
{
    LPCITEMIDLIST items[ITEMS_ASKED_AT_MOST];
    EXSH_SHELLFOLDER *folder, *itemsFolder;
    DWORD attributes = asked;
    UINT count;

    if (lists->Count == 0 || (folder = BindToFolder(NULL, ListAt(lists, 0))) == NULL) return 0;
    for (count = 0; count < lists->Count && count < ITEMS_ASKED_AT_MOST; count++) {
        items[count] = ListAt(lists, count + 1);
        if (!IsDeeperThanItsFolder(items[count])) continue;
        if (count == 0 && (itemsFolder = BindToParentOf(folder, items[0], &items[0])) != NULL) {
            folder->lpVtbl->Release(folder);
            folder = itemsFolder;
            count = 1;
        }
        break;
    }
    if (EX_FAILED(folder->lpVtbl->GetAttributesOf(folder, count, items, &attributes))) attributes = 0;
    folder->lpVtbl->Release(folder);
    return attributes;
}

HRESULT WINAPI ExShellSHGetAttributesFromDataObject(DATA_OBJECT *object, DWORD mask, DWORD *attributes, UINT *count)
{
    KEPT_ANSWER answer = { 0, 0, 0 };
    HRESULT result = EX_S_OK;

    if (object != NULL) {
        UINT answerFormat = RegisterClipboardFormatW(L"DataObjectAttributes");
        if (!ReadKeptAnswer(object, answerFormat, &answer) || (answer.Asked & mask) != mask) {
            DATA_MEDIUM medium;
            const ITEM_LISTS *lists = NULL;
            answer.Asked |= mask | ATTRIBUTES_ALWAYS_ASKED;
            if (EX_SUCCEEDED(GetMemory(object, RegisterClipboardFormatW(L"Shell IDList Array"), &medium))) {
                lists = (const ITEM_LISTS *)GlobalLock(medium.Memory);
                if (lists != NULL) {
                    answer.Count = lists->Count;
                    answer.Attributes = AskFolder(lists, answer.Asked);
                    GlobalUnlock(medium.Memory);
                }
                ReleaseStgMedium(&medium);
            }
            if (lists == NULL) result = EX_S_FALSE;
            KeepAnswer(object, answerFormat, &answer);
        }
    }
    if (attributes != NULL) *attributes = answer.Attributes & mask;
    if (count != NULL) *count = answer.Count;
    return result;
}
