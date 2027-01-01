/*===========================================================================
  exshell_limitinput.c -- Windows XP's SHLimitInputEdit and SHLimitInputCombo: an
                          edit control for a name takes only what may be in one.

  Who types \ or ? as part of a file's name learns of it when the name is refused.
  Since Windows XP the shell's edit controls do not take such a character at all:
  they beep, and a balloon says what a name cannot have. The functions ask the
  folder (its interface IItemNameLimits); shell32 exports them by number, 747 and
  748. Windows Media Player 11's extension of Explorer for portable devices,
  wpdshext.dll, uses the first when something on the device is renamed.

    HRESULT SHLimitInputEdit(HWND edit, IShellFolder *folder)
    HRESULT SHLimitInputCombo(HWND comboBox, IShellFolder *folder)
      Return S_OK; what QueryInterface says when the folder has no such rule (then
      the control is as before); E_FAIL, E_OUTOFMEMORY.

  As in Windows XP SP3 (shell32 6.0.2900.5512, 0x7cad5e42 and its class
  CInputLimiter, read with their symbols):
    * The folder names the characters a name may have, or those it may not have; the
      first counts when it names both.
    * A character that is typed is refused: the beep, the balloon below the middle
      of the control, for ten seconds, until one is typed that is accepted, or until
      the control loses the focus.
    * What is pasted goes in without them, with the beep and the balloon; the
      clipboard has afterwards what went in.
    * The control gives all up when it ends.
  The balloon's text in Windows XP names the characters the folder has named. Windows
  2000 has no such text in its many languages; it has the one Windows XP falls back
  to, for the characters no file name can have (shell32's text 4109), and this is
  shown where it is true. A folder with a rule of its own gets the beep alone.
===========================================================================*/
#include "exshell_internal.h"

typedef HANDLE    HGLOBAL, HWND;
typedef LONG_PTR  LRESULT;
typedef ULONG_PTR WPARAM, UINT_PTR, DWORD_PTR;

__declspec(dllimport) VOID    WINAPI CoTaskMemFree(PVOID memory);
__declspec(dllimport) HGLOBAL WINAPI GlobalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) HGLOBAL WINAPI GlobalFree(HGLOBAL memory);
__declspec(dllimport) PVOID   WINAPI GlobalLock(HGLOBAL memory);
__declspec(dllimport) BOOL    WINAPI GlobalUnlock(HGLOBAL memory);
__declspec(dllimport) SIZE_T  WINAPI GlobalSize(HGLOBAL memory);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);

typedef struct _WINDOW_RECTANGLE { LONG Left, Top, Right, Bottom; } WINDOW_RECTANGLE;       /* RECT */
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND window);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD exStyle, LPCWSTR class, LPCWSTR name, DWORD style, int x, int y,
                                                     int width, int height, HWND parent, HANDLE menu, HINSTANCE instance, PVOID parameter);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND window);
__declspec(dllimport) BOOL    WINAPI SetWindowPos(HWND window, HWND after, int x, int y, int width, int height, UINT flags);
__declspec(dllimport) BOOL    WINAPI GetWindowRect(HWND window, WINDOW_RECTANGLE *rectangle);
__declspec(dllimport) LRESULT WINAPI SendMessageW(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) UINT_PTR WINAPI SetTimer(HWND window, UINT_PTR id, UINT milliseconds, PVOID routine);
__declspec(dllimport) BOOL    WINAPI KillTimer(HWND window, UINT_PTR id);
__declspec(dllimport) BOOL    WINAPI MessageBeep(UINT type);
__declspec(dllimport) BOOL    WINAPI OpenClipboard(HWND owner);
__declspec(dllimport) BOOL    WINAPI CloseClipboard(void);
__declspec(dllimport) HANDLE  WINAPI GetClipboardData(UINT format);
__declspec(dllimport) HANDLE  WINAPI SetClipboardData(UINT format, HANDLE memory);
__declspec(dllimport) BOOL    WINAPI EnumChildWindows(HWND parent, BOOL (WINAPI *routine)(HWND, LPARAM), LPARAM parameter);
__declspec(dllimport) int     WINAPI LoadStringW(HINSTANCE instance, UINT id, LPWSTR text, int characters);

#define WM_KILLFOCUS_                   0x0008
#define WM_NCDESTROY_                   0x0082
#define WM_CHAR_                        0x0102
#define WM_TIMER_                       0x0113
#define WM_PASTE_                       0x0302
#define CF_UNICODETEXT_                 13
#define GHND_                           0x0042U     /* movable, zeroed */

/* commctrl.h */
#define TOOLTIP_STYLE                   0x80000043UL    /* WS_POPUP | TTS_BALLOON | TTS_NOPREFIX | TTS_ALWAYSTIP */
#define CW_USEDEFAULT_                  ((int)0x80000000)
#define HWND_TOPMOST_                   ((HWND)(LONG_PTR)-1)
#define SWP_NOSIZE_NOMOVE_NOACTIVATE_   0x0013U
#define TTM_TRACKACTIVATE_              0x0411U
#define TTM_TRACKPOSITION_              0x0412U
#define TTM_SETMAXTIPWIDTH_             0x0418U
#define TTM_SETMARGIN_                  0x041AU
#define TTM_ADDTOOLW_                   0x0432U
#define TTF_TRACK_TRANSPARENT_          0x0120U
typedef struct _TOOL { UINT Size, Flags; HWND Window; UINT_PTR Id; WINDOW_RECTANGLE Rectangle; HINSTANCE Instance; LPWSTR Text; LPARAM Parameter; } TOOL;

#define BALLOON_TOOL                    1
#define BALLOON_TIMER                   0x1D8       /* Windows XP's, and its numbers */
#define BALLOON_MILLISECONDS            10000
#define BALLOON_WIDTH                   500
#define BALLOON_MARGIN                  2
#define TEXT_NO_FILE_NAME_CAN_HAVE      4109        /* in shell32, in the system's language */
#define NEVER_IN_A_FILE_NAME            L"\\/:*?\"<>|"
#define BALLOON_TEXT_CHARACTERS         256

/* comctl32's subclassing of windows, by number in every version. */
typedef LRESULT (WINAPI *SUBCLASS_ROUTINE)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
typedef BOOL    (WINAPI *SET_WINDOW_SUBCLASS)(HWND, SUBCLASS_ROUTINE, UINT_PTR, DWORD_PTR);
typedef BOOL    (WINAPI *REMOVE_WINDOW_SUBCLASS)(HWND, SUBCLASS_ROUTINE, UINT_PTR);
typedef LRESULT (WINAPI *DEF_SUBCLASS_PROC)(HWND, UINT, WPARAM, LPARAM);
#define ORDINAL_SET_WINDOW_SUBCLASS     ((LPCSTR)410)
#define ORDINAL_REMOVE_WINDOW_SUBCLASS  ((LPCSTR)412)
#define ORDINAL_DEF_SUBCLASS_PROC       ((LPCSTR)413)
static SET_WINDOW_SUBCLASS    g_setWindowSubclass;
static REMOVE_WINDOW_SUBCLASS g_removeWindowSubclass;
static DEF_SUBCLASS_PROC      g_defSubclassProc;

/* IItemNameLimits, {1DF0D7F1-B267-4D28-8B10-12E23202A5C4} */
static const EX_GUID kItemNameLimits = { 0x1DF0D7F1, 0xB267, 0x4D28, { 0x8B, 0x10, 0x12, 0xE2, 0x32, 0x02, 0xA5, 0xC4 } };
typedef struct _NAME_LIMITS NAME_LIMITS;
typedef struct _NAME_LIMITS_FUNCTIONS {
    HRESULT (WINAPI *QueryInterface)(NAME_LIMITS *, EX_REFGUID, PVOID *);
    ULONG   (WINAPI *AddRef)(NAME_LIMITS *);
    ULONG   (WINAPI *Release)(NAME_LIMITS *);
    HRESULT (WINAPI *GetValidCharacters)(NAME_LIMITS *, LPWSTR *valid, LPWSTR *invalid);
    HRESULT (WINAPI *GetMaxLength)(NAME_LIMITS *, LPCWSTR name, int *length);
} NAME_LIMITS_FUNCTIONS;
struct _NAME_LIMITS { const NAME_LIMITS_FUNCTIONS *Functions; };

/* One control with a rule; the control's subclass keeps it until the control ends. */
typedef struct _LIMITED_EDIT {
    HWND  Edit, Balloon;
    BOOL  IsBalloonShown;
    BOOL  AreTheOnlyOnes;               /* Characters are those a name may have; else those it may not have */
    WCHAR Text[BALLOON_TEXT_CHARACTERS];/* the balloon's; empty: there is none that is true */
    WCHAR Characters[1];
} LIMITED_EDIT;

static BOOL IsAmong(const WCHAR *characters, WCHAR c)
{
    while (*characters != 0 && *characters != c) characters++;
    return *characters != 0;
}

static BOOL IsAccepted(const LIMITED_EDIT *limited, WCHAR c)
{
    return IsAmong(limited->Characters, c) == limited->AreTheOnlyOnes;
}

/*---------------------------------------------------------------------------
  The balloon.
---------------------------------------------------------------------------*/
static void DescribeTool(const LIMITED_EDIT *limited, TOOL *tool)
{
    tool->Size = sizeof(*tool);
    tool->Flags = TTF_TRACK_TRANSPARENT_;
    tool->Window = limited->Edit;
    tool->Id = BALLOON_TOOL;
    tool->Rectangle.Left = tool->Rectangle.Top = tool->Rectangle.Right = tool->Rectangle.Bottom = 0;
    tool->Instance = NULL;
    tool->Text = (LPWSTR)limited->Text;
    tool->Parameter = 0;
}

static void HideBalloon(LIMITED_EDIT *limited)
{
    if (!limited->IsBalloonShown) return;
    KillTimer(limited->Edit, BALLOON_TIMER);
    SendMessageW(limited->Balloon, TTM_TRACKACTIVATE_, FALSE, 0);
    limited->IsBalloonShown = FALSE;
}

static void ShowBalloon(LIMITED_EDIT *limited)
{
    WINDOW_RECTANGLE place;
    TOOL tool;

    if (limited->Text[0] == 0) return;
    DescribeTool(limited, &tool);
    if (limited->Balloon == NULL) {
        WINDOW_RECTANGLE margin = { BALLOON_MARGIN, BALLOON_MARGIN, BALLOON_MARGIN, BALLOON_MARGIN };
        limited->Balloon = CreateWindowExW(0, L"tooltips_class32", NULL, TOOLTIP_STYLE, CW_USEDEFAULT_, CW_USEDEFAULT_,
                                           CW_USEDEFAULT_, CW_USEDEFAULT_, limited->Edit, NULL, NULL, NULL);
        if (limited->Balloon == NULL) return;
        SetWindowPos(limited->Balloon, HWND_TOPMOST_, 0, 0, 0, 0, SWP_NOSIZE_NOMOVE_NOACTIVATE_);
        SendMessageW(limited->Balloon, TTM_ADDTOOLW_, 0, (LPARAM)&tool);
        SendMessageW(limited->Balloon, TTM_SETMAXTIPWIDTH_, 0, BALLOON_WIDTH);
        SendMessageW(limited->Balloon, TTM_SETMARGIN_, 0, (LPARAM)&margin);
    }
    GetWindowRect(limited->Edit, &place);
    SendMessageW(limited->Balloon, TTM_TRACKPOSITION_, 0,
                 (LPARAM)(((DWORD)place.Bottom << 16) | (WORD)((place.Left + place.Right) / 2)));
    SendMessageW(limited->Balloon, TTM_TRACKACTIVATE_, TRUE, (LPARAM)&tool);
    SetTimer(limited->Edit, BALLOON_TIMER, BALLOON_MILLISECONDS, NULL);
    limited->IsBalloonShown = TRUE;
}

static void Refuse(LIMITED_EDIT *limited)
{
    MessageBeep(0);
    ShowBalloon(limited);
}

/*---------------------------------------------------------------------------
  Pasting: the clipboard gets the text without what is refused, and the control
  pastes that.
---------------------------------------------------------------------------*/

/* What is accepted of the text, for the clipboard; NULL when nothing is, or for want of memory. */
static HGLOBAL AcceptedText(const LIMITED_EDIT *limited, const WCHAR *text, SIZE_T characters, SIZE_T *refused)
{
    HGLOBAL memory = GlobalAlloc(GHND_, (characters + 1) * sizeof(WCHAR));
    WCHAR  *accepted = memory != NULL ? (WCHAR *)GlobalLock(memory) : NULL;
    SIZE_T  i, length = 0;

    if (accepted != NULL) {
        for (i = 0; i < characters && text[i] != 0; i++) {
            if (IsAccepted(limited, text[i])) accepted[length++] = text[i];
            else (*refused)++;
        }
        GlobalUnlock(memory);
    }
    if (length != 0) return memory;
    if (memory != NULL) GlobalFree(memory);
    return NULL;
}

static void Paste(LIMITED_EDIT *limited, WPARAM wParam, LPARAM lParam)
{
    HGLOBAL memory, accepted = NULL;
    const WCHAR *text;
    SIZE_T refused = 0;

    if (!OpenClipboard(limited->Edit)) return;
    memory = (HGLOBAL)GetClipboardData(CF_UNICODETEXT_);
    text = memory != NULL ? (const WCHAR *)GlobalLock(memory) : NULL;
    if (text != NULL) {
        accepted = AcceptedText(limited, text, GlobalSize(memory) / sizeof(WCHAR), &refused);
        GlobalUnlock(memory);
    }
    if (accepted != NULL && SetClipboardData(CF_UNICODETEXT_, accepted) != NULL) {     /* the clipboard's now */
        CloseClipboard();
        g_defSubclassProc(limited->Edit, WM_PASTE_, wParam, lParam);
    } else {
        CloseClipboard();
        if (accepted != NULL) GlobalFree(accepted);
    }
    if (refused != 0) Refuse(limited);
    else HideBalloon(limited);
}

/*---------------------------------------------------------------------------
  The control.
---------------------------------------------------------------------------*/
static LRESULT WINAPI LimitedEditRoutine(HWND edit, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR id, DWORD_PTR data)
{
    LIMITED_EDIT *limited = (LIMITED_EDIT *)data;

    switch (message) {
    case WM_KILLFOCUS_:
        HideBalloon(limited);
        break;
    case WM_CHAR_:
        if (!IsAccepted(limited, (WCHAR)wParam)) {
            Refuse(limited);
            return 0;
        }
        HideBalloon(limited);
        break;
    case WM_TIMER_:
        if (wParam == BALLOON_TIMER) {
            HideBalloon(limited);
            return 0;
        }
        break;
    case WM_PASTE_:
        Paste(limited, wParam, lParam);
        return 1;
    case WM_NCDESTROY_:
        g_removeWindowSubclass(edit, LimitedEditRoutine, id);
        if (limited->Balloon != NULL) DestroyWindow(limited->Balloon);
        HeapFree(GetProcessHeap(), 0, limited);
        break;
    default:
        break;
    }
    return g_defSubclassProc(edit, message, wParam, lParam);
}

static BOOL FindSubclassing(void)
{
    HMODULE comctl32 = LoadLibraryW(L"comctl32.dll");       /* shell32 has it in any case */
    if (comctl32 == NULL) return FALSE;
    g_setWindowSubclass = (SET_WINDOW_SUBCLASS)GetProcAddress(comctl32, ORDINAL_SET_WINDOW_SUBCLASS);
    g_removeWindowSubclass = (REMOVE_WINDOW_SUBCLASS)GetProcAddress(comctl32, ORDINAL_REMOVE_WINDOW_SUBCLASS);
    g_defSubclassProc = (DEF_SUBCLASS_PROC)GetProcAddress(comctl32, ORDINAL_DEF_SUBCLASS_PROC);
    return g_setWindowSubclass != NULL && g_removeWindowSubclass != NULL && g_defSubclassProc != NULL;
}

/* Whether the two have the same characters, in any order. */
static BOOL AreTheSameCharacters(const WCHAR *some, const WCHAR *others)
{
    const WCHAR *c;
    for (c = some; *c != 0; c++) if (!IsAmong(others, *c)) return FALSE;
    for (c = others; *c != 0; c++) if (!IsAmong(some, *c)) return FALSE;
    return TRUE;
}

static HRESULT LimitEdit(HWND edit, const WCHAR *valid, const WCHAR *invalid)
{
    const WCHAR  *characters = valid != NULL ? valid : invalid;
    LIMITED_EDIT *limited;
    SIZE_T length, i;

    if (characters == NULL || !IsWindow(edit) || !FindSubclassing()) return EX_E_FAIL;
    for (length = 0; characters[length] != 0; length++) { }
    limited = (LIMITED_EDIT *)HeapAlloc(GetProcessHeap(), 0, sizeof(*limited) + length * sizeof(WCHAR));
    if (limited == NULL) return EX_E_OUTOFMEMORY;
    for (i = 0; i <= length; i++) limited->Characters[i] = characters[i];
    limited->Edit = edit;
    limited->Balloon = NULL;
    limited->IsBalloonShown = FALSE;
    limited->AreTheOnlyOnes = valid != NULL;
    limited->Text[0] = 0;
    if (valid == NULL && AreTheSameCharacters(invalid, NEVER_IN_A_FILE_NAME))
        LoadStringW(GetModuleHandleW(L"shell32.dll"), TEXT_NO_FILE_NAME_CAN_HAVE, limited->Text, BALLOON_TEXT_CHARACTERS);
    if (g_setWindowSubclass(edit, LimitedEditRoutine, 0, (DWORD_PTR)limited)) return EX_S_OK;
    HeapFree(GetProcessHeap(), 0, limited);
    return EX_E_FAIL;
}

HRESULT WINAPI ExShellSHLimitInputEdit(HWND edit, EXSH_UNKNOWN *folder)
{
    NAME_LIMITS *limits = NULL;
    LPWSTR  valid = NULL, invalid = NULL;
    HRESULT result = folder->lpVtbl->QueryInterface(folder, &kItemNameLimits, (PVOID *)&limits);

    if (EX_FAILED(result)) return result;
    result = limits->Functions->GetValidCharacters(limits, &valid, &invalid);
    if (EX_SUCCEEDED(result)) {
        result = LimitEdit(edit, valid, invalid);
        if (valid != NULL) CoTaskMemFree(valid);
        if (invalid != NULL) CoTaskMemFree(invalid);
    }
    limits->Functions->Release(limits);
    return result;
}

/* A combo box's first window is its edit control. */
typedef struct _COMBO_BOX_LIMIT { HRESULT Result; EXSH_UNKNOWN *Folder; } COMBO_BOX_LIMIT;

static BOOL WINAPI LimitFirstChild(HWND child, LPARAM parameter)
{
    COMBO_BOX_LIMIT *limit = (COMBO_BOX_LIMIT *)parameter;
    limit->Result = ExShellSHLimitInputEdit(child, limit->Folder);
    return FALSE;
}

HRESULT WINAPI ExShellSHLimitInputCombo(HWND comboBox, EXSH_UNKNOWN *folder)
{
    COMBO_BOX_LIMIT limit = { EX_E_FAIL, folder };
    EnumChildWindows(comboBox, LimitFirstChild, (LPARAM)&limit);
    return limit.Result;
}
