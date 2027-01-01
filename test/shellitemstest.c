/*===========================================================================
  shellitemstest.c -- SHITEMST.EXE: Windows XP's functions for the items of the
                      shell that programs import by their numbers: shell32's 750,
                      SHGetAttributesFromDataObject, and 747 and 748,
                      SHLimitInputEdit and SHLimitInputCombo
                      (modules/exshell/exshell_dataobject.c, exshell_limitinput.c).

  A folder of its own below the temporary one, with a file and a folder in it:

    items-*         the attributes all of several items have, and their number;
                    the answer is kept in the data object
    no-object,      without a data object, and with one that has no items of the
    no-items        shell, there are no attributes (S_OK, S_FALSE)
    edit-*          an edit control with the rule of a folder: a character that no
                    name can have is not taken and a balloon appears; one that is
                    taken lets it vanish; what is pasted goes in without the others,
                    and the clipboard has afterwards what went in
    only-*          a folder that names the characters a name may have
    combo-*         the edit control of a combo box
    no-rule         a folder without a rule: its answer, and the control as before

  The same on Windows XP SP3 and on Windows 2000 with ExWrapper. Output:
  "SHITEMST: PASS|FAIL <check>" on the console and COM1, the last line
  "SHITEMST: RESULT pass=... fail=...". Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

typedef LONG      HRESULT_;
typedef ULONG_PTR UINT_PTR_;
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } GUID_;
typedef struct { LONG X, Y; } POINT_;
typedef struct { LONG Left, Top, Right, Bottom; } RECT_;
typedef struct { HANDLE Window; UINT Number; UINT_PTR_ WParam; LONG_PTR LParam; DWORD Time; POINT_ Place; } MESSAGE_;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HANDLE  WINAPI GlobalAlloc(UINT, SIZE_T);
__declspec(dllimport) PVOID   WINAPI GlobalLock(HANDLE);
__declspec(dllimport) BOOL    WINAPI GlobalUnlock(HANDLE);

#define S_OK_                   0
#define S_FALSE_                1
#define E_NOTIMPL_              ((HRESULT_)0x80004001L)
#define E_NOINTERFACE_          ((HRESULT_)0x80004002L)
#define DV_E_FORMATETC_         ((HRESULT_)0x80040064L)

/* Attributes (shlobj.h, SFGAO_...). */
#define CAN_COPY                0x00000001u
#define CAN_DELETE              0x00000020u
#define IS_FILE_SYSTEM          0x40000000u
#define IS_FOLDER               0x20000000u
#define ASKED                   (CAN_COPY | CAN_DELETE | IS_FILE_SYSTEM | IS_FOLDER)

/* Messages and styles (winuser.h). */
#define WM_CHAR_                0x0102u
#define WM_PASTE_               0x0302u
#define WM_SETTEXT_             0x000Cu
#define WM_GETTEXT_             0x000Du
#define WS_OVERLAPPED_VISIBLE   0x10CF0000u
#define WS_CHILD_VISIBLE        0x50000000u
#define CBS_DROPDOWN_           2u
#define CF_UNICODETEXT_         13u

/* user32, shell32 and ole32, found by name and number. */
static HANDLE   (WINAPI *g_createWindow)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HANDLE, HANDLE, HANDLE, PVOID);
static BOOL     (WINAPI *g_destroyWindow)(HANDLE);
static LONG_PTR (WINAPI *g_send)(HANDLE, UINT, UINT_PTR_, LONG_PTR);
static BOOL     (WINAPI *g_peek)(MESSAGE_ *, HANDLE, UINT, UINT, UINT);
static LONG_PTR (WINAPI *g_dispatch)(const MESSAGE_ *);
static BOOL     (WINAPI *g_enumThreadWindows)(DWORD, BOOL (WINAPI *)(HANDLE, LONG_PTR), LONG_PTR);
static int      (WINAPI *g_className)(HANDLE, LPWSTR, int);
static BOOL     (WINAPI *g_isVisible)(HANDLE);
static HANDLE   (WINAPI *g_findChild)(HANDLE, HANDLE, LPCWSTR, LPCWSTR);
static HANDLE   (WINAPI *g_setFocus)(HANDLE);
static BOOL     (WINAPI *g_openClipboard)(HANDLE);
static BOOL     (WINAPI *g_emptyClipboard)(void);
static BOOL     (WINAPI *g_closeClipboard)(void);
static HANDLE   (WINAPI *g_setClipboard)(UINT, HANDLE);
static HANDLE   (WINAPI *g_getClipboard)(UINT);
static UINT     (WINAPI *g_registerFormat)(LPCWSTR);
static HRESULT_ (WINAPI *g_initialize)(PVOID);
static HRESULT_ (WINAPI *g_desktop)(PVOID *);
static VOID     (WINAPI *g_releaseMedium)(PVOID);
static HRESULT_ (WINAPI *g_attributesOf)(PVOID object, DWORD mask, DWORD *attributes, UINT *count);
static HRESULT_ (WINAPI *g_limitEdit)(HANDLE edit, PVOID folder);
static HRESULT_ (WINAPI *g_limitCombo)(HANDLE comboBox, PVOID folder);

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

static void Check(const char *name, BOOL isRight, DWORD first, DWORD second)
{
    char line[200], *end = line;
    DWORD values[2];
    int i, shift;

    if (isRight) g_passed++; else g_failed++;
    end = Put(end, isRight ? "SHITEMST: PASS " : "SHITEMST: FAIL ");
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

static void Join(LPWSTR target, LPCWSTR folder, LPCWSTR name)
{
    while (*folder != 0) *target++ = *folder++;
    while ((*target++ = *name++) != 0) { }
}

/*---------------------------------------------------------------------------
  The interfaces, as far as they are called.
---------------------------------------------------------------------------*/
static const GUID_ kFolder     = { 0x000214E6, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kDataObject = { 0x0000010E, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID_ kNameLimits = { 0x1DF0D7F1, 0xB267, 0x4D28, { 0x8B, 0x10, 0x12, 0xE2, 0x32, 0x02, 0xA5, 0xC4 } };

typedef struct FOLDER FOLDER;
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(FOLDER *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(FOLDER *);
    ULONG    (WINAPI *Release)(FOLDER *);
    HRESULT_ (WINAPI *ParseDisplayName)(FOLDER *, HANDLE, PVOID, LPCWSTR, ULONG *, PVOID *list, ULONG *);
    PVOID    EnumObjects;
    HRESULT_ (WINAPI *BindToObject)(FOLDER *, const VOID *list, PVOID, const GUID_ *, PVOID *);
    PVOID    BindToStorage, CompareIDs, CreateViewObject, GetAttributesOf;
    HRESULT_ (WINAPI *GetUIObjectOf)(FOLDER *, HANDLE, UINT, const VOID *const *lists, const GUID_ *, UINT *, PVOID *);
} FOLDER_FUNCTIONS;
struct FOLDER { const FOLDER_FUNCTIONS *Functions; };

typedef struct { WORD Format; PVOID Device; DWORD Aspect; LONG Index; DWORD Medium; } FORMAT_;
typedef struct { DWORD Medium; HANDLE Memory; PVOID ReleasedBy; } MEDIUM_;
typedef struct OBJECT OBJECT;
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(OBJECT *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(OBJECT *);
    ULONG    (WINAPI *Release)(OBJECT *);
    HRESULT_ (WINAPI *GetData)(OBJECT *, const FORMAT_ *, MEDIUM_ *);
    HRESULT_ (WINAPI *GetDataHere)(OBJECT *, const FORMAT_ *, MEDIUM_ *);
    HRESULT_ (WINAPI *QueryGetData)(OBJECT *, const FORMAT_ *);
    HRESULT_ (WINAPI *GetCanonicalFormatEtc)(OBJECT *, const FORMAT_ *, FORMAT_ *);
    HRESULT_ (WINAPI *SetData)(OBJECT *, const FORMAT_ *, const MEDIUM_ *, BOOL);
} OBJECT_FUNCTIONS;
struct OBJECT { const OBJECT_FUNCTIONS *Functions; };

static HRESULT_ WINAPI NoInterface(OBJECT *object, const GUID_ *id, PVOID *result)        { (void)object; (void)id; *result = NULL; return E_NOINTERFACE_; }
static ULONG    WINAPI KeepsOn(OBJECT *object)                                            { (void)object; return 1; }
static HRESULT_ WINAPI NoData(OBJECT *object, const FORMAT_ *format, MEDIUM_ *medium)      { (void)object; (void)format; (void)medium; return DV_E_FORMATETC_; }
static HRESULT_ WINAPI NoSuchData(OBJECT *object, const FORMAT_ *format)                   { (void)object; (void)format; return DV_E_FORMATETC_; }
static HRESULT_ WINAPI NoCanonical(OBJECT *object, const FORMAT_ *in, FORMAT_ *out)        { (void)object; (void)in; (void)out; return E_NOTIMPL_; }
static HRESULT_ WINAPI TakesNone(OBJECT *object, const FORMAT_ *format, const MEDIUM_ *medium, BOOL release)
{ (void)object; (void)format; (void)medium; (void)release; return E_NOTIMPL_; }
static const OBJECT_FUNCTIONS kEmptyObject = { NoInterface, KeepsOn, KeepsOn, NoData, NoData, NoSuchData, NoCanonical, TakesNone };

/* A folder with a rule for names; of its own functions only QueryInterface is called. */
typedef struct NAME_LIMITS NAME_LIMITS;
typedef struct {
    HRESULT_ (WINAPI *QueryInterface)(NAME_LIMITS *, const GUID_ *, PVOID *);
    ULONG    (WINAPI *AddRef)(NAME_LIMITS *);
    ULONG    (WINAPI *Release)(NAME_LIMITS *);
    HRESULT_ (WINAPI *GetValidCharacters)(NAME_LIMITS *, LPWSTR *valid, LPWSTR *invalid);
    HRESULT_ (WINAPI *GetMaxLength)(NAME_LIMITS *, LPCWSTR, int *);
} NAME_LIMITS_FUNCTIONS;
struct NAME_LIMITS { const NAME_LIMITS_FUNCTIONS *Functions; LPCWSTR Valid, Invalid; BOOL HasRule; };

static PVOID (WINAPI *g_allocate)(SIZE_T);

static HRESULT_ WINAPI LimitsQuery(NAME_LIMITS *limits, const GUID_ *id, PVOID *result)
{
    DWORD i;
    BOOL isIt = TRUE;
    for (i = 0; i < sizeof(*id); i++) isIt = isIt && ((const BYTE *)id)[i] == ((const BYTE *)&kNameLimits)[i];
    *result = isIt && limits->HasRule ? limits : NULL;
    return *result != NULL ? S_OK_ : E_NOINTERFACE_;
}
static ULONG WINAPI LimitsKeepOn(NAME_LIMITS *limits) { (void)limits; return 1; }

static LPWSTR CopyText(LPCWSTR text)
{
    DWORD length = 0, i;
    LPWSTR copy;
    if (text == NULL) return NULL;
    while (text[length] != 0) length++;
    copy = (LPWSTR)g_allocate((length + 1) * sizeof(WCHAR));
    for (i = 0; copy != NULL && i <= length; i++) copy[i] = text[i];
    return copy;
}

static HRESULT_ WINAPI LimitsCharacters(NAME_LIMITS *limits, LPWSTR *valid, LPWSTR *invalid)
{
    *valid = CopyText(limits->Valid);
    *invalid = CopyText(limits->Invalid);
    return S_OK_;
}
static HRESULT_ WINAPI LimitsLength(NAME_LIMITS *limits, LPCWSTR name, int *length) { (void)limits; (void)name; *length = 255; return S_OK_; }
static const NAME_LIMITS_FUNCTIONS kNameLimitsFunctions = { LimitsQuery, LimitsKeepOn, LimitsKeepOn, LimitsCharacters, LimitsLength };

/*---------------------------------------------------------------------------
  Attributes.
---------------------------------------------------------------------------*/
static void CheckAttributes(void)
{
    static const WCHAR kFile[] = L"FILE.TXT", kSubfolder[] = L"FOLDER";
    WCHAR folderPath[MAX_PATH], filePath[MAX_PATH], subfolderPath[MAX_PATH];
    FOLDER *desktop = NULL, *folder = NULL;
    PVOID lists[2] = { NULL, NULL }, folderList = NULL;
    OBJECT *both = NULL, *one = NULL, empty;
    FORMAT_ kept;
    MEDIUM_ medium;
    DWORD attributes, written;
    UINT count;
    HRESULT_ result;
    HANDLE file;

    GetTempPathW(MAX_PATH - 32, folderPath);
    Join(folderPath, folderPath, L"SHITEMST.TMP");
    CreateDirectoryW(folderPath, NULL);
    Join(subfolderPath, folderPath, L"\\FOLDER");
    Join(filePath, folderPath, L"\\FILE.TXT");
    CreateDirectoryW(subfolderPath, NULL);
    file = CreateFileW(filePath, 0x40000000UL, 0, NULL, 2, 0x80, NULL);
    if (file != INVALID_HANDLE_VALUE) { WriteFile(file, "text", 4, &written, NULL); CloseHandle(file); }

    result = g_desktop((PVOID *)&desktop);
    if (result >= 0) result = desktop->Functions->ParseDisplayName(desktop, NULL, NULL, folderPath, NULL, &folderList, NULL);
    if (result >= 0) result = desktop->Functions->BindToObject(desktop, folderList, NULL, &kFolder, (PVOID *)&folder);
    if (result >= 0) result = folder->Functions->ParseDisplayName(folder, NULL, NULL, kFile, NULL, &lists[0], NULL);
    if (result >= 0) result = folder->Functions->ParseDisplayName(folder, NULL, NULL, kSubfolder, NULL, &lists[1], NULL);
    if (result >= 0) result = folder->Functions->GetUIObjectOf(folder, NULL, 2, (const VOID *const *)lists, &kDataObject, NULL, (PVOID *)&both);
    if (result >= 0) result = folder->Functions->GetUIObjectOf(folder, NULL, 1, (const VOID *const *)&lists[1], &kDataObject, NULL, (PVOID *)&one);
    Check("items-prepared", result >= 0, (DWORD)result, 0);
    if (result >= 0) {
        attributes = 0xFFFFFFFFu;
        count = 99;
        result = g_attributesOf(both, ASKED, &attributes, &count);
        Check("items-file-and-folder", result == S_OK_ && (attributes & ASKED) == (CAN_COPY | CAN_DELETE | IS_FILE_SYSTEM) && count == 2, attributes, count);
        result = g_attributesOf(one, ASKED, &attributes, &count);
        Check("items-folder", result == S_OK_ && (attributes & ASKED) == ASKED && count == 1, attributes, count);
        result = g_attributesOf(both, IS_FOLDER, &attributes, NULL);
        Check("items-asked-again", result == S_OK_ && (attributes & IS_FOLDER) == 0, attributes, (DWORD)result);
        count = 99;
        result = g_attributesOf(both, IS_FOLDER, NULL, &count);
        Check("items-number-alone", result == S_OK_ && count == 2, (DWORD)result, count);

        kept.Format = (WORD)g_registerFormat(L"DataObjectAttributes");
        kept.Device = NULL;
        kept.Aspect = 1;
        kept.Index = -1;
        kept.Medium = 1;
        medium.Medium = 0;
        medium.Memory = medium.ReleasedBy = NULL;
        result = both->Functions->GetData(both, &kept, &medium);
        Check("items-answer-kept", result == S_OK_, (DWORD)result, 0);
        if (result == S_OK_) g_releaseMedium(&medium);
    }

    attributes = count = 99;
    result = g_attributesOf(NULL, ASKED, &attributes, &count);
    Check("no-object", result == S_OK_ && attributes == 0 && count == 0, (DWORD)result, attributes);
    empty.Functions = &kEmptyObject;
    attributes = count = 99;
    result = g_attributesOf(&empty, ASKED, &attributes, &count);
    Check("no-items", result == S_FALSE_ && attributes == 0 && count == 0, (DWORD)result, attributes);

    if (both != NULL) both->Functions->Release(both);
    if (one != NULL) one->Functions->Release(one);
    if (folder != NULL) folder->Functions->Release(folder);
    if (desktop != NULL) desktop->Functions->Release(desktop);
    DeleteFileW(filePath);
    RemoveDirectoryW(subfolderPath);
    RemoveDirectoryW(folderPath);
}

/*---------------------------------------------------------------------------
  Edit controls.
---------------------------------------------------------------------------*/
static void HandleMessages(void)
{
    MESSAGE_ message;
    while (g_peek(&message, NULL, 0, 0, 1)) g_dispatch(&message);
}

static BOOL WINAPI FindBalloon(HANDLE window, LONG_PTR isThere)
{
    WCHAR name[40];
    if (g_className(window, name, 40) != 0 && IsSameText(name, L"tooltips_class32") && g_isVisible(window)) *(BOOL *)isThere = TRUE;
    return TRUE;
}

static BOOL IsBalloonThere(void)
{
    BOOL isThere = FALSE;
    HandleMessages();
    g_enumThreadWindows(GetCurrentThreadId(), FindBalloon, (LONG_PTR)&isThere);
    return isThere;
}

/* A balloon can take a moment to fade away. */
static BOOL IsBalloonGone(void)
{
    int attempt;
    for (attempt = 0; attempt < 30; attempt++) {
        if (!IsBalloonThere()) return TRUE;
        Sleep(100);
    }
    return FALSE;
}

static BOOL HasText(HANDLE edit, LPCWSTR expected)
{
    WCHAR text[64];
    text[0] = 0;
    g_send(edit, WM_GETTEXT_, 64, (LONG_PTR)text);
    return IsSameText(text, expected);
}

static void Type(HANDLE edit, LPCWSTR text)
{
    while (*text != 0) g_send(edit, WM_CHAR_, *text++, 1);
}

static BOOL SetClipboard(HANDLE owner, LPCWSTR text)
{
    HANDLE memory = GlobalAlloc(0x42, 64 * sizeof(WCHAR));
    LPWSTR copy = (LPWSTR)GlobalLock(memory);
    while ((*copy++ = *text++) != 0) { }
    GlobalUnlock(memory);
    if (!g_openClipboard(owner)) return FALSE;
    g_emptyClipboard();
    g_setClipboard(CF_UNICODETEXT_, memory);
    return g_closeClipboard();
}

static BOOL HasClipboard(HANDLE owner, LPCWSTR expected)
{
    BOOL isSame = FALSE;
    HANDLE memory;
    if (!g_openClipboard(owner)) return FALSE;
    memory = g_getClipboard(CF_UNICODETEXT_);
    if (memory != NULL) {
        isSame = IsSameText((LPCWSTR)GlobalLock(memory), expected);
        GlobalUnlock(memory);
    }
    g_closeClipboard();
    return isSame;
}

static void CheckControls(void)
{
    HANDLE window = g_createWindow(0, L"STATIC", L"SHITEMST", WS_OVERLAPPED_VISIBLE, 200, 200, 400, 200, NULL, NULL, NULL, NULL);
    HANDLE edit, comboBox, comboEdit;
    NAME_LIMITS limits;
    HRESULT_ result;

    limits.Functions = &kNameLimitsFunctions;
    limits.HasRule = TRUE;
    limits.Valid = NULL;
    limits.Invalid = L"\\/:*?\"<>|";

    /* A rule like the file system's. */
    edit = g_createWindow(0, L"EDIT", L"", WS_CHILD_VISIBLE, 10, 10, 200, 20, window, NULL, NULL, NULL);
    g_setFocus(edit);
    result = g_limitEdit(edit, &limits);
    Check("edit-limited", result == S_OK_, (DWORD)result, 0);
    Type(edit, L"ab");
    Check("edit-takes", HasText(edit, L"ab") && !IsBalloonThere(), IsBalloonThere(), 0);
    Type(edit, L":");
    Check("edit-refuses", HasText(edit, L"ab"), 0, 0);
    Check("edit-balloon", IsBalloonThere(), 0, 0);
    Type(edit, L"c");
    Check("edit-balloon-gone", HasText(edit, L"abc") && IsBalloonGone(), IsBalloonThere(), 0);
    g_send(edit, WM_SETTEXT_, 0, (LONG_PTR)L"");
    SetClipboard(window, L"x:y*z");
    g_send(edit, WM_PASTE_, 0, 0);
    Check("edit-pasted", HasText(edit, L"xyz"), 0, 0);
    Check("edit-clipboard", HasClipboard(window, L"xyz"), 0, 0);
    g_destroyWindow(edit);
    Check("edit-ended", IsBalloonGone(), 0, 0);

    /* The characters a name may have. */
    limits.Valid = L"abc";
    edit = g_createWindow(0, L"EDIT", L"", WS_CHILD_VISIBLE, 10, 10, 200, 20, window, NULL, NULL, NULL);
    g_setFocus(edit);
    result = g_limitEdit(edit, &limits);
    Type(edit, L"adbec");
    Check("only-some", result == S_OK_ && HasText(edit, L"abc"), (DWORD)result, 0);
    g_destroyWindow(edit);

    /* A combo box. */
    limits.Valid = NULL;
    comboBox = g_createWindow(0, L"COMBOBOX", L"", WS_CHILD_VISIBLE | CBS_DROPDOWN_, 10, 40, 200, 100, window, NULL, NULL, NULL);
    comboEdit = g_findChild(comboBox, NULL, L"Edit", NULL);
    g_setFocus(comboEdit);
    result = g_limitCombo(comboBox, &limits);
    Type(comboEdit, L"a?b");
    Check("combo-limited", result == S_OK_ && HasText(comboEdit, L"ab"), (DWORD)result, 0);
    g_destroyWindow(comboBox);

    /* No rule. */
    limits.HasRule = FALSE;
    edit = g_createWindow(0, L"EDIT", L"", WS_CHILD_VISIBLE, 10, 10, 200, 20, window, NULL, NULL, NULL);
    result = g_limitEdit(edit, &limits);
    Type(edit, L"a:b");
    Check("no-rule", result == E_NOINTERFACE_ && HasText(edit, L"a:b"), (DWORD)result, 0);
    g_destroyWindow(window);
    HandleMessages();
}

static BOOL FindFunctions(void)
{
    HMODULE user32 = LoadLibraryW(L"user32.dll"), shell32 = LoadLibraryW(L"shell32.dll"), ole32 = LoadLibraryW(L"ole32.dll");
    LoadLibraryW(L"comctl32.dll");
    *(FARPROC *)&g_createWindow = GetProcAddress(user32, "CreateWindowExW");
    *(FARPROC *)&g_destroyWindow = GetProcAddress(user32, "DestroyWindow");
    *(FARPROC *)&g_send = GetProcAddress(user32, "SendMessageW");
    *(FARPROC *)&g_peek = GetProcAddress(user32, "PeekMessageW");
    *(FARPROC *)&g_dispatch = GetProcAddress(user32, "DispatchMessageW");
    *(FARPROC *)&g_enumThreadWindows = GetProcAddress(user32, "EnumThreadWindows");
    *(FARPROC *)&g_className = GetProcAddress(user32, "GetClassNameW");
    *(FARPROC *)&g_isVisible = GetProcAddress(user32, "IsWindowVisible");
    *(FARPROC *)&g_findChild = GetProcAddress(user32, "FindWindowExW");
    *(FARPROC *)&g_setFocus = GetProcAddress(user32, "SetFocus");
    *(FARPROC *)&g_openClipboard = GetProcAddress(user32, "OpenClipboard");
    *(FARPROC *)&g_emptyClipboard = GetProcAddress(user32, "EmptyClipboard");
    *(FARPROC *)&g_closeClipboard = GetProcAddress(user32, "CloseClipboard");
    *(FARPROC *)&g_setClipboard = GetProcAddress(user32, "SetClipboardData");
    *(FARPROC *)&g_getClipboard = GetProcAddress(user32, "GetClipboardData");
    *(FARPROC *)&g_registerFormat = GetProcAddress(user32, "RegisterClipboardFormatW");
    *(FARPROC *)&g_initialize = GetProcAddress(ole32, "OleInitialize");
    *(FARPROC *)&g_releaseMedium = GetProcAddress(ole32, "ReleaseStgMedium");
    *(FARPROC *)&g_allocate = GetProcAddress(ole32, "CoTaskMemAlloc");
    *(FARPROC *)&g_desktop = GetProcAddress(shell32, "SHGetDesktopFolder");
    *(FARPROC *)&g_attributesOf = GetProcAddress(shell32, (LPCSTR)750);
    *(FARPROC *)&g_limitEdit = GetProcAddress(shell32, (LPCSTR)747);
    *(FARPROC *)&g_limitCombo = GetProcAddress(shell32, (LPCSTR)748);
    return g_attributesOf != NULL && g_limitEdit != NULL && g_limitCombo != NULL;
}

void start(void)
{
    char result[80], *end = result;
    BOOL areThere = FindFunctions();

    Check("functions", areThere, 0, 0);
    if (areThere) {
        g_initialize(NULL);
        CheckAttributes();
        CheckControls();
    }
    end = PutNumber(Put(end, "SHITEMST: RESULT pass="), (DWORD)g_passed);
    end = Put(PutNumber(Put(end, " fail="), (DWORD)g_failed), "\r\n");
    *end = 0;
    Emit(result);
    ExitProcess((UINT)g_failed);
}
