/*===========================================================================
  creduitest.c -- on-target test of Windows XP's credential prompt
                  (credui.dll, from the user's XP media) on Windows 2000 +
                  ExWrapper, and of the Credential Manager helpers it imports
                  from advapi32.

  credui.dll imports CredpConvertCredential, CredpConvertTargetInfo and
  CredpDecodeCredential from advapi32 -- undocumented Windows XP exports that
  Windows 2000 lacks. The augmented advapi32.dll forwards them (and
  CredpEncodeCredential) to ExAdvapi (modules/exadvapi/exadvapi_credp.c),
  which reproduces Windows XP SP3's code. This program checks, on the
  installed system -- and gives the same verdicts on Windows XP, where the
  helpers are advapi32's own:

    * credp-exports: advapi32 exports the four helpers by name; the line
      names the module that implements them;
    * convert-wide / convert-ansi / convert-from-ansi: a CREDENTIAL with
      every part (strings, a 13-byte secret, two attributes) copied
      Unicode->Unicode, Unicode->ANSI and ANSI->Unicode: the block's size and
      the place of every copied part are exactly what Windows XP's code
      produces, and the copies are equal to the originals;
    * convert-encrypt / decode: the secret encrypted on the way (credui's own
      call): ciphertext of 16 bytes, plaintext size 13, then
      CredpDecodeCredential restores the plaintext -- RtlEncryptMemory /
      RtlDecryptMemory with the cross-process option on this system;
    * convert-decrypt: an encrypted credential copied with decryption;
    * target-info / target-info-ansi: a CREDENTIAL_TARGET_INFORMATION copied,
      its size reported and laid out as Windows XP lays it out;
    * unreadable / arguments: caller memory that cannot be read and bad
      arguments give Windows XP's answers (ERROR_INVALID_PARAMETER, with the
      result untouched, left to the caller or NULL exactly as XP leaves it);
    * credui-load: credui.dll loads from the system folder (it cannot on
      Windows 2000 without the helpers);
    * parse: CredUIParseUserName splits "DOM\alice", keeps a user principal
      name whole with no domain, and refuses a bare name
      (ERROR_INVALID_ACCOUNT_NAME) -- Windows XP's answers;
    * confirm-unknown: CredUIConfirmCredentials for a target never prompted
      for is ERROR_NOT_FOUND;
    * prompt: CredUIPromptForCredentials as Outlook calls it (generic
      credentials, never persisted): a helper thread finds the dialog, types
      a user name and a password and presses OK; the call returns them.

  Results go to the console and to COM1, one "CREDUI: PASS|FAIL <check>" line
  each, "CREDUI: INFO ..." lines with details, then
  "CREDUI: RESULT pass=<n> fail=<m>". The exit code is the number of
  failures.
===========================================================================*/
#include "excore.h"

/* The window types the freestanding excore.h does not define. */
typedef PVOID     HWND;
typedef ULONG_PTR WPARAM;
typedef LONG_PTR  LRESULT;
typedef BOOL (WINAPI *WNDENUMPROC_)(HWND window, LPARAM context);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);
__declspec(dllimport) SIZE_T  WINAPI LocalSize(PVOID);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);

__declspec(dllimport) HWND    WINAPI FindWindowW(LPCWSTR, LPCWSTR);
__declspec(dllimport) HWND    WINAPI GetDlgItem(HWND, int);
__declspec(dllimport) BOOL    WINAPI EnumChildWindows(HWND, WNDENUMPROC_, LPARAM);
__declspec(dllimport) int     WINAPI GetClassNameW(HWND, LPWSTR, int);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND, int);
__declspec(dllimport) LRESULT WINAPI SendMessageW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND, UINT, WPARAM, LPARAM);

#define GENERIC_WRITE                   0x40000000UL
#define OPEN_EXISTING                   3UL
#define NO_ERROR_                       0UL
#define ERROR_NOT_FOUND_                1168UL
#define ERROR_INVALID_ACCOUNT_NAME_     1315UL
#define WAIT_INFINITE                   0xFFFFFFFFUL

#define CRED_TYPE_GENERIC_              1UL
#define CRED_PERSIST_SESSION_           1UL

/* XP's conversion codes and secret handlings (see exadvapi_credp.c). */
#define WIDE_TO_ANSI                    1UL
#define ANSI_TO_WIDE                    2UL
#define WIDE_TO_WIDE                    3UL
#define SECRET_ENCRYPT                  0UL
#define SECRET_DECRYPT                  1UL
#define SECRET_AS_IS                    2UL

/* CredUIPromptForCredentials flags (wincred.h). */
#define CREDUI_FLAGS_DO_NOT_PERSIST_        0x00002UL
#define CREDUI_FLAGS_ALWAYS_SHOW_UI_        0x00080UL
#define CREDUI_FLAGS_GENERIC_CREDENTIALS_   0x40000UL

/* The prompt dialog (credui.dll resource 101): its credential control. */
#define CREDUI_CONTROL_ID               1002
#define IDOK_                           1
#define IDCANCEL_                       2
#define WM_SETTEXT_                     0x000C
#define WM_COMMAND_                     0x0111
#define CBEM_GETEDITCONTROL_            0x0407      /* WM_USER + 7 */
#define GWL_STYLE_                      (-16)
#define ES_PASSWORD_                    0x0020L

/* A pointer nothing maps (the first 64 KB of every Windows NT process). */
#define UNMAPPED_POINTER                ((PVOID)(ULONG_PTR)0x1)
/* A value the result pointer holds before a call that must not write it. */
#define UNTOUCHED_RESULT                ((PVOID)(ULONG_PTR)0x0BADF00D)

/*---------------------------------------------------------------------------
  The Credential Manager structures (wincred.h), 32-bit layout.
---------------------------------------------------------------------------*/
typedef struct {
    PVOID  Keyword;
    DWORD  Flags;
    DWORD  ValueSize;
    BYTE  *Value;
} CREDENTIAL_ATTRIBUTE_;

typedef struct {
    DWORD                  Flags;
    DWORD                  Type;
    PVOID                  TargetName;
    PVOID                  Comment;
    FILETIME               LastWritten;
    DWORD                  CredentialBlobSize;
    BYTE                  *CredentialBlob;
    DWORD                  Persist;
    DWORD                  AttributeCount;
    CREDENTIAL_ATTRIBUTE_ *Attributes;
    PVOID                  TargetAlias;
    PVOID                  UserName;
    DWORD                  ClearCredentialBlobSize;   /* the encrypted form only */
} ENCRYPTED_CREDENTIAL_;

typedef struct {
    PVOID  TargetName;
    PVOID  NetbiosServerName;
    PVOID  DnsServerName;
    PVOID  NetbiosDomainName;
    PVOID  DnsDomainName;
    PVOID  DnsTreeName;
    PVOID  PackageName;
    DWORD  Flags;
    DWORD  CredTypeCount;
    DWORD *CredTypes;
} TARGET_INFORMATION_;

typedef struct {
    DWORD   cbSize;
    HWND    hwndParent;
    LPCWSTR pszMessageText;
    LPCWSTR pszCaptionText;
    HANDLE  hbmBanner;
} CREDUI_INFOW_;

typedef DWORD (WINAPI *PFN_CredpConvertCredential)(ULONG, ULONG, const ENCRYPTED_CREDENTIAL_ *,
                                                   ENCRYPTED_CREDENTIAL_ **);
typedef DWORD (WINAPI *PFN_CredpConvertTargetInfo)(ULONG, const TARGET_INFORMATION_ *,
                                                   TARGET_INFORMATION_ **, ULONG *);
typedef BOOL  (WINAPI *PFN_CredpCodeCredential)(ENCRYPTED_CREDENTIAL_ *);
typedef DWORD (WINAPI *PFN_CredUIParseUserNameW)(LPCWSTR, LPWSTR, ULONG, LPWSTR, ULONG);
typedef DWORD (WINAPI *PFN_CredUIConfirmCredentialsW)(LPCWSTR, BOOL);
typedef DWORD (WINAPI *PFN_CredUIPromptForCredentialsW)(CREDUI_INFOW_ *, LPCWSTR, PVOID, DWORD,
                                                        LPWSTR, ULONG, LPWSTR, ULONG, BOOL *, DWORD);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    if (text == NULL) { Emit("(null)"); return; }
    for (; *text != 0; text++) {
        unit[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(unit);
    }
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "CREDUI: PASS " : "CREDUI: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/* " name=value" */
static void EmitField(const char *name, DWORD value)
{
    Emit(" "); Emit(name); Emit("="); EmitDecimal(value);
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static BOOL SameBytes(const void *first, const void *second, DWORD length)
{
    const BYTE *a = (const BYTE *)first, *b = (const BYTE *)second;
    DWORD index;
    for (index = 0; index < length; index++)
        if (a[index] != b[index]) return FALSE;
    return TRUE;
}

static BOOL SameWide(const WCHAR *first, const WCHAR *second)
{
    if (first == NULL || second == NULL) return first == second;
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

static BOOL SameAnsi(const char *first, const char *second)
{
    if (first == NULL || second == NULL) return first == second;
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* Where `pointer` lies in `block`, as an offset; 0xFFFFFFFF when it is NULL. */
static DWORD OffsetIn(const void *block, const void *pointer)
{
    if (pointer == NULL) return 0xFFFFFFFFUL;
    return (DWORD)((const BYTE *)pointer - (const BYTE *)block);
}

/* The base name of the module holding `address` ("advapi32.dll", ...). */
static void EmitModuleOf(const void *address)
{
    static WCHAR path[260];
    MEMORY_BASIC_INFORMATION region;
    const WCHAR *name;
    if (VirtualQuery(address, &region, sizeof(region)) != sizeof(region) ||
        GetModuleFileNameW((HMODULE)region.AllocationBase, path, 260) == 0) {
        Emit("(unknown)");
        return;
    }
    for (name = path; *name != 0; name++) {}
    while (name > path && name[-1] != '\\') name--;
    EmitWide(name);
}

/*---------------------------------------------------------------------------
  The sample credential and target information.
---------------------------------------------------------------------------*/
static const WCHAR kTargetName[] = { 'E','x','W','r','a','p','p','e','r','/','c','r','e','d','p','-','t','e','s','t', 0 };
static const WCHAR kComment[]    = { 'c','o','m','m','e','n','t', 0 };
static const WCHAR kUserName[]   = { 'a','l','i','c','e', 0 };
static const WCHAR kKeyword1[]   = { 'k','w','1', 0 };
static const WCHAR kKeyword2[]   = { 'k','w','2', 0 };
static const char  kTargetNameA[] = "ExWrapper/credp-test";
static const char  kCommentA[]    = "comment";
static const char  kUserNameA[]   = "alice";
static const char  kKeyword1A[]   = "kw1";
static const char  kKeyword2A[]   = "kw2";
static const BYTE  kSecret[13]    = { 's','e','c','r','e','t','-','1','2','3','4','5','6' };
static BYTE        g_value1[3]    = { 'a','b','c' };

static CREDENTIAL_ATTRIBUTE_ g_attributes[2];
static ENCRYPTED_CREDENTIAL_ g_credential;
static BYTE g_secretCopy[13];

/* The sample, its strings Unicode (wide) or ANSI. */
static void BuildCredential(BOOL wide)
{
    ENCRYPTED_CREDENTIAL_ empty = { 0 };
    int index;
    g_credential = empty;
    for (index = 0; index < 13; index++) g_secretCopy[index] = kSecret[index];
    g_attributes[0].Keyword = wide ? (PVOID)kKeyword1 : (PVOID)kKeyword1A;
    g_attributes[0].Flags = 0;
    g_attributes[0].ValueSize = 3;
    g_attributes[0].Value = g_value1;
    g_attributes[1].Keyword = wide ? (PVOID)kKeyword2 : (PVOID)kKeyword2A;
    g_attributes[1].Flags = 0;
    g_attributes[1].ValueSize = 0;
    g_attributes[1].Value = NULL;
    g_credential.Type = CRED_TYPE_GENERIC_;
    g_credential.TargetName = wide ? (PVOID)kTargetName : (PVOID)kTargetNameA;
    g_credential.Comment = wide ? (PVOID)kComment : (PVOID)kCommentA;
    g_credential.LastWritten.dwLowDateTime = 0x11223344UL;
    g_credential.LastWritten.dwHighDateTime = 0x55667788UL;
    g_credential.CredentialBlobSize = 13;
    g_credential.CredentialBlob = g_secretCopy;
    g_credential.Persist = CRED_PERSIST_SESSION_;
    g_credential.AttributeCount = 2;
    g_credential.Attributes = g_attributes;
    g_credential.UserName = wide ? (PVOID)kUserName : (PVOID)kUserNameA;
}

/* Windows XP's layout of the sample's copy (CredpConvertCredential,
   0x77e1756e): header 0x38, secret at 0x38 (13 bytes padded to 16),
   attribute array at 0x48 (2 x 16), "abc" at 0x68 (padded to 8), then the
   strings back to back: TargetName, Comment, UserName, the two keywords;
   the total rounded up to 8. */
typedef struct {
    DWORD size, targetName, comment, userName, keyword1, keyword2;
} CREDENTIAL_LAYOUT;

static const CREDENTIAL_LAYOUT kWideLayout = { 0xC8, 0x70, 0x9A, 0xAA, 0xB6, 0xBE };   /* UTF-16 */
static const CREDENTIAL_LAYOUT kAnsiLayout = { 0xA0, 0x70, 0x85, 0x8D, 0x93, 0x97 };   /* ANSI   */

/* The copy matches XP's layout and the originals: TRUE or FALSE, with the
   offsets on the line. */
static BOOL CheckCredentialCopy(const ENCRYPTED_CREDENTIAL_ *copy, const CREDENTIAL_LAYOUT *layout,
                                BOOL wideStrings, DWORD secretSize, DWORD clearSize, BOOL plainSecret)
{
    BOOL ok = TRUE;
    DWORD size = (DWORD)LocalSize((PVOID)copy);
    ok &= size == layout->size;
    ok &= copy->Type == CRED_TYPE_GENERIC_ && copy->Flags == 0 && copy->Persist == CRED_PERSIST_SESSION_;
    ok &= copy->LastWritten.dwLowDateTime == 0x11223344UL && copy->LastWritten.dwHighDateTime == 0x55667788UL;
    ok &= copy->AttributeCount == 2;
    ok &= copy->CredentialBlobSize == secretSize && copy->ClearCredentialBlobSize == clearSize;
    ok &= OffsetIn(copy, copy->CredentialBlob) == 0x38;
    ok &= OffsetIn(copy, copy->Attributes) == 0x48;
    ok &= OffsetIn(copy, copy->TargetName) == layout->targetName;
    ok &= OffsetIn(copy, copy->Comment) == layout->comment;
    ok &= copy->TargetAlias == NULL;
    ok &= OffsetIn(copy, copy->UserName) == layout->userName;
    if (copy->Attributes != NULL) {
        ok &= OffsetIn(copy, copy->Attributes[0].Value) == 0x68 && copy->Attributes[0].ValueSize == 3 &&
              SameBytes(copy->Attributes[0].Value, g_value1, 3);
        ok &= copy->Attributes[1].Value == NULL && copy->Attributes[1].ValueSize == 0;
        ok &= OffsetIn(copy, copy->Attributes[0].Keyword) == layout->keyword1;
        ok &= OffsetIn(copy, copy->Attributes[1].Keyword) == layout->keyword2;
    }
    if (plainSecret && copy->CredentialBlob != NULL)
        ok &= SameBytes(copy->CredentialBlob, kSecret, 13);
    if (wideStrings) {
        ok &= SameWide((const WCHAR *)copy->TargetName, kTargetName) &&
              SameWide((const WCHAR *)copy->Comment, kComment) &&
              SameWide((const WCHAR *)copy->UserName, kUserName);
        if (copy->Attributes != NULL)
            ok &= SameWide((const WCHAR *)copy->Attributes[0].Keyword, kKeyword1) &&
                  SameWide((const WCHAR *)copy->Attributes[1].Keyword, kKeyword2);
    } else {
        ok &= SameAnsi((const char *)copy->TargetName, kTargetNameA) &&
              SameAnsi((const char *)copy->Comment, kCommentA) &&
              SameAnsi((const char *)copy->UserName, kUserNameA);
        if (copy->Attributes != NULL)
            ok &= SameAnsi((const char *)copy->Attributes[0].Keyword, kKeyword1A) &&
                  SameAnsi((const char *)copy->Attributes[1].Keyword, kKeyword2A);
    }
    return ok;
}

static void EmitCredentialLayout(const ENCRYPTED_CREDENTIAL_ *copy)
{
    EmitField("size", (DWORD)LocalSize((PVOID)copy));
    EmitField("secret", copy->CredentialBlobSize);
    EmitField("clear", copy->ClearCredentialBlobSize);
    EmitField("target@", OffsetIn(copy, copy->TargetName));
    EmitField("comment@", OffsetIn(copy, copy->Comment));
    EmitField("user@", OffsetIn(copy, copy->UserName));
    if (copy->Attributes != NULL) {
        EmitField("kw1@", OffsetIn(copy, copy->Attributes[0].Keyword));
        EmitField("kw2@", OffsetIn(copy, copy->Attributes[1].Keyword));
    }
}

static const WCHAR kTiTarget[]        = { 's','e','r','v','e','r', 0 };
static const WCHAR kTiNetbiosServer[] = { 'S','E','R','V','E','R', 0 };
static const WCHAR kTiNetbiosDomain[] = { 'D','O','M', 0 };
static const WCHAR kTiDnsDomain[]     = { 'd','o','m','.','e','x','a','m','p','l','e', 0 };
static const WCHAR kTiPackage[]       = { 'N','T','L','M', 0 };
static DWORD g_credTypes[2] = { 2, 1 };
static TARGET_INFORMATION_ g_targetInformation;

static void BuildTargetInformation(void)
{
    TARGET_INFORMATION_ empty = { 0 };
    g_targetInformation = empty;
    g_targetInformation.TargetName = (PVOID)kTiTarget;
    g_targetInformation.NetbiosServerName = (PVOID)kTiNetbiosServer;
    g_targetInformation.NetbiosDomainName = (PVOID)kTiNetbiosDomain;
    g_targetInformation.DnsDomainName = (PVOID)kTiDnsDomain;
    g_targetInformation.PackageName = (PVOID)kTiPackage;
    g_targetInformation.Flags = 1;
    g_targetInformation.CredTypeCount = 2;
    g_targetInformation.CredTypes = g_credTypes;
}

/*---------------------------------------------------------------------------
  The prompt helper: finds credui's dialog, types, presses OK.
---------------------------------------------------------------------------*/
static const WCHAR kPromptCaption[] = { 'E','x','W','r','a','p','p','e','r',' ','c','r','e','d','u','i',' ','t','e','s','t', 0 };
static const WCHAR kPromptUser[]    = { 't','e','s','t','e','r', 0 };
static const WCHAR kPromptPassword[] = { 'p','@','s','s','-','w','0','r','d', 0 };

typedef struct {
    BOOL foundDialog, foundUserName, foundPassword;
    HWND userNameCombo, passwordEdit;
} PROMPT_HELPER_STATE;

static PROMPT_HELPER_STATE g_helper;
static volatile LONG g_promptReturned;          /* the prompt call has returned */

static BOOL ClassIs(HWND window, const char *wanted)
{
    WCHAR name[64];
    int index;
    if (GetClassNameW(window, name, 64) == 0) return FALSE;
    for (index = 0; wanted[index] != 0; index++)
        if (name[index] != (WCHAR)wanted[index]) return FALSE;
    return name[index] == 0;
}

static BOOL WINAPI FindCredentialChildren(HWND window, LPARAM unused)
{
    (void)unused;
    if (g_helper.userNameCombo == NULL && ClassIs(window, "ComboBoxEx32"))
        g_helper.userNameCombo = window;
    if (g_helper.passwordEdit == NULL && ClassIs(window, "Edit") &&
        (GetWindowLongW(window, GWL_STYLE_) & ES_PASSWORD_) != 0)
        g_helper.passwordEdit = window;
    return TRUE;
}

static DWORD WINAPI PromptHelper(PVOID unused)
{
    static const WCHAR dialogClass[] = { '#','3','2','7','7','0', 0 };
    HWND dialog = NULL, control, userNameEdit;
    int attempt;
    (void)unused;
    for (attempt = 0; attempt < 300 && dialog == NULL; attempt++) {     /* up to 60 seconds */
        dialog = FindWindowW(dialogClass, kPromptCaption);
        if (dialog == NULL) Sleep(200);
    }
    if (dialog == NULL) return 1;
    g_helper.foundDialog = TRUE;
    Sleep(500);                                       /* let the dialog finish its WM_INITDIALOG */
    control = GetDlgItem(dialog, CREDUI_CONTROL_ID);
    EnumChildWindows(control != NULL ? control : dialog, FindCredentialChildren, 0);
    if (g_helper.userNameCombo != NULL) {
        userNameEdit = (HWND)SendMessageW(g_helper.userNameCombo, CBEM_GETEDITCONTROL_, 0, 0);
        if (userNameEdit != NULL) {
            SendMessageW(userNameEdit, WM_SETTEXT_, 0, (LPARAM)kPromptUser);
            g_helper.foundUserName = TRUE;
        }
    }
    if (g_helper.passwordEdit != NULL) {
        SendMessageW(g_helper.passwordEdit, WM_SETTEXT_, 0, (LPARAM)kPromptPassword);
        g_helper.foundPassword = TRUE;
    }
    Sleep(300);
    PostMessageW(dialog, WM_COMMAND_, IDOK_, (LPARAM)GetDlgItem(dialog, IDOK_));

    /* A dialog that does not close on OK would hold the test forever: cancel
       it after 10 seconds, and end the test if even that does not close it. */
    for (attempt = 0; attempt < 50 && !g_promptReturned; attempt++) Sleep(200);
    if (!g_promptReturned) {
        PostMessageW(dialog, WM_COMMAND_, IDCANCEL_, (LPARAM)GetDlgItem(dialog, IDCANCEL_));
        for (attempt = 0; attempt < 50 && !g_promptReturned; attempt++) Sleep(200);
        if (!g_promptReturned) {
            Emit("CREDUI: FAIL prompt the dialog does not close\r\n");
            Emit("CREDUI: RESULT pass=0 fail=1\r\n");
            ExitProcess(100);
        }
    }
    return 0;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckCredpHelpers(HMODULE advapi32)
{
    PFN_CredpConvertCredential convertCredential =
        (PFN_CredpConvertCredential)GetProcAddress(advapi32, "CredpConvertCredential");
    PFN_CredpConvertTargetInfo convertTargetInfo =
        (PFN_CredpConvertTargetInfo)GetProcAddress(advapi32, "CredpConvertTargetInfo");
    PFN_CredpCodeCredential encode = (PFN_CredpCodeCredential)GetProcAddress(advapi32, "CredpEncodeCredential");
    PFN_CredpCodeCredential decode = (PFN_CredpCodeCredential)GetProcAddress(advapi32, "CredpDecodeCredential");
    ENCRYPTED_CREDENTIAL_ *copy, *encrypted, *decrypted;
    TARGET_INFORMATION_ *information;
    ULONG informationSize;
    DWORD status, status2;
    BOOL ok;

    Verdict(convertCredential && convertTargetInfo && encode && decode, "credp-exports");
    if (convertCredential != NULL) { Emit(" implemented by "); EmitModuleOf((const void *)convertCredential); }
    Emit("\r\n");
    if (!convertCredential || !convertTargetInfo || !encode || !decode) return;

    /* Unicode -> Unicode, the secret as is */
    BuildCredential(TRUE);
    copy = (ENCRYPTED_CREDENTIAL_ *)UNTOUCHED_RESULT;
    status = convertCredential(WIDE_TO_WIDE, SECRET_AS_IS, &g_credential, &copy);
    ok = status == NO_ERROR_ && copy != NULL && copy != UNTOUCHED_RESULT &&
         CheckCredentialCopy(copy, &kWideLayout, TRUE, 13, 13, TRUE);
    Verdict(ok, "convert-wide"); EmitField("status", status);
    if (status == NO_ERROR_ && copy != NULL) { EmitCredentialLayout(copy); LocalFree(copy); }
    Emit("\r\n");

    /* Unicode -> ANSI */
    BuildCredential(TRUE);
    copy = NULL;
    status = convertCredential(WIDE_TO_ANSI, SECRET_AS_IS, &g_credential, &copy);
    ok = status == NO_ERROR_ && copy != NULL && CheckCredentialCopy(copy, &kAnsiLayout, FALSE, 13, 13, TRUE);
    Verdict(ok, "convert-ansi"); EmitField("status", status);
    if (status == NO_ERROR_ && copy != NULL) { EmitCredentialLayout(copy); LocalFree(copy); }
    Emit("\r\n");

    /* ANSI -> Unicode */
    BuildCredential(FALSE);
    copy = NULL;
    status = convertCredential(ANSI_TO_WIDE, SECRET_AS_IS, &g_credential, &copy);
    ok = status == NO_ERROR_ && copy != NULL && CheckCredentialCopy(copy, &kWideLayout, TRUE, 13, 13, TRUE);
    Verdict(ok, "convert-from-ansi"); EmitField("status", status);
    if (status == NO_ERROR_ && copy != NULL) { EmitCredentialLayout(copy); LocalFree(copy); }
    Emit("\r\n");

    /* Unicode -> Unicode, encrypted (credui's own call), then decoded */
    BuildCredential(TRUE);
    encrypted = NULL;
    status = convertCredential(WIDE_TO_WIDE, SECRET_ENCRYPT, &g_credential, &encrypted);
    ok = status == NO_ERROR_ && encrypted != NULL &&
         CheckCredentialCopy(encrypted, &kWideLayout, TRUE, 16, 13, FALSE) &&
         !SameBytes(encrypted->CredentialBlob, kSecret, 13);
    Verdict(ok, "convert-encrypt"); EmitField("status", status);
    if (status == NO_ERROR_ && encrypted != NULL) EmitCredentialLayout(encrypted);
    Emit("\r\n");
    if (status != NO_ERROR_ || encrypted == NULL) return;

    /* an encrypted credential copied with decryption */
    decrypted = NULL;
    status = convertCredential(WIDE_TO_WIDE, SECRET_DECRYPT, encrypted, &decrypted);
    ok = status == NO_ERROR_ && decrypted != NULL &&
         CheckCredentialCopy(decrypted, &kWideLayout, TRUE, 13, 13, TRUE) &&
         decrypted->CredentialBlob[13] == 0 && decrypted->CredentialBlob[14] == 0 &&
         decrypted->CredentialBlob[15] == 0;
    Verdict(ok, "convert-decrypt"); EmitField("status", status);
    if (status == NO_ERROR_ && decrypted != NULL) { EmitCredentialLayout(decrypted); LocalFree(decrypted); }
    Emit("\r\n");

    /* CredpDecodeCredential on the encrypted copy itself */
    ok = decode(encrypted) && encrypted->CredentialBlobSize == 13 &&
         SameBytes(encrypted->CredentialBlob, kSecret, 13);
    Verdict(ok, "decode"); EmitField("secret", encrypted->CredentialBlobSize); Emit("\r\n");
    /* ... and CredpEncodeCredential again */
    ok = encode(encrypted) && encrypted->CredentialBlobSize == 16 && encrypted->ClearCredentialBlobSize == 13 &&
         !SameBytes(encrypted->CredentialBlob, kSecret, 13) && decode(encrypted) &&
         SameBytes(encrypted->CredentialBlob, kSecret, 13);
    Verdict(ok, "encode-decode"); Emit("\r\n");
    LocalFree(encrypted);

    /* target information: Unicode -> Unicode with its size, Unicode -> ANSI */
    BuildTargetInformation();
    information = NULL;
    informationSize = 0;
    status = convertTargetInfo(WIDE_TO_WIDE, &g_targetInformation, &information, &informationSize);
    ok = status == NO_ERROR_ && information != NULL && informationSize == 118 &&
         LocalSize(information) == 118 && information->Flags == 1 && information->CredTypeCount == 2 &&
         OffsetIn(information, information->CredTypes) == 0x28 &&
         information->CredTypes[0] == 2 && information->CredTypes[1] == 1 &&
         OffsetIn(information, information->TargetName) == 0x30 &&
         OffsetIn(information, information->NetbiosServerName) == 0x3E &&
         information->DnsServerName == NULL &&
         OffsetIn(information, information->NetbiosDomainName) == 0x4C &&
         OffsetIn(information, information->DnsDomainName) == 0x54 &&
         information->DnsTreeName == NULL &&
         OffsetIn(information, information->PackageName) == 0x6C &&
         SameWide((const WCHAR *)information->DnsDomainName, kTiDnsDomain) &&
         SameWide((const WCHAR *)information->PackageName, kTiPackage);
    Verdict(ok, "target-info"); EmitField("status", status); EmitField("size", informationSize);
    Emit("\r\n");
    if (information != NULL) LocalFree(information);

    information = NULL;
    status = convertTargetInfo(WIDE_TO_ANSI, &g_targetInformation, &information, NULL);
    ok = status == NO_ERROR_ && information != NULL && LocalSize(information) == 83 &&
         OffsetIn(information, information->TargetName) == 0x30 &&
         OffsetIn(information, information->NetbiosServerName) == 0x37 &&
         OffsetIn(information, information->NetbiosDomainName) == 0x3E &&
         OffsetIn(information, information->DnsDomainName) == 0x42 &&
         OffsetIn(information, information->PackageName) == 0x4E &&
         SameAnsi((const char *)information->DnsDomainName, "dom.example");
    Verdict(ok, "target-info-ansi"); EmitField("status", status);
    if (information != NULL) { EmitField("size", (DWORD)LocalSize(information)); LocalFree(information); }
    Emit("\r\n");

    /* caller memory that cannot be read */
    BuildCredential(TRUE);
    g_credential.Comment = UNMAPPED_POINTER;
    copy = (ENCRYPTED_CREDENTIAL_ *)UNTOUCHED_RESULT;
    status = convertCredential(WIDE_TO_WIDE, SECRET_ENCRYPT, &g_credential, &copy);
    Verdict(status == ERROR_INVALID_PARAMETER && copy == UNTOUCHED_RESULT, "unreadable-string");
    EmitField("status", status); Emit(copy == UNTOUCHED_RESULT ? " result untouched" : " result written");
    Emit("\r\n");

    BuildCredential(TRUE);
    g_credential.CredentialBlob = (BYTE *)UNMAPPED_POINTER;
    copy = (ENCRYPTED_CREDENTIAL_ *)UNTOUCHED_RESULT;
    status = convertCredential(WIDE_TO_WIDE, SECRET_ENCRYPT, &g_credential, &copy);
    /* XP's handler leaves the half-built block to the caller */
    ok = status == ERROR_INVALID_PARAMETER && copy != NULL && copy != UNTOUCHED_RESULT &&
         LocalSize(copy) == kWideLayout.size;
    Verdict(ok, "unreadable-secret"); EmitField("status", status);
    Emit(copy == UNTOUCHED_RESULT ? " result untouched" : copy == NULL ? " result NULL" : " block left to the caller");
    Emit("\r\n");
    if (copy != NULL && copy != UNTOUCHED_RESULT) LocalFree(copy);

    BuildTargetInformation();
    g_targetInformation.DnsTreeName = UNMAPPED_POINTER;
    information = (TARGET_INFORMATION_ *)UNTOUCHED_RESULT;
    status = convertTargetInfo(WIDE_TO_WIDE, &g_targetInformation, &information, NULL);
    Verdict(status == ERROR_INVALID_PARAMETER && information == NULL, "unreadable-target-name");
    EmitField("status", status); Emit("\r\n");

    BuildTargetInformation();
    g_targetInformation.CredTypes = (DWORD *)UNMAPPED_POINTER;
    information = (TARGET_INFORMATION_ *)UNTOUCHED_RESULT;
    informationSize = 0;
    status = convertTargetInfo(WIDE_TO_WIDE, &g_targetInformation, &information, &informationSize);
    Verdict(status == ERROR_INVALID_PARAMETER && information == NULL && informationSize == 118,
            "unreadable-cred-types");
    EmitField("status", status); EmitField("size", informationSize); Emit("\r\n");

    /* arguments */
    copy = (ENCRYPTED_CREDENTIAL_ *)UNTOUCHED_RESULT;
    status = convertCredential(WIDE_TO_WIDE, SECRET_ENCRYPT, NULL, &copy);
    BuildCredential(TRUE);
    information = (TARGET_INFORMATION_ *)UNTOUCHED_RESULT;
    status2 = convertTargetInfo(WIDE_TO_WIDE, NULL, &information, NULL);
    ok = status == ERROR_INVALID_PARAMETER && copy == UNTOUCHED_RESULT &&
         status2 == ERROR_INVALID_PARAMETER && information == NULL;
    copy = (ENCRYPTED_CREDENTIAL_ *)UNTOUCHED_RESULT;
    status = convertCredential(WIDE_TO_WIDE, 5, &g_credential, &copy);
    ok = ok && status == ERROR_INVALID_PARAMETER && copy == NULL;
    Verdict(ok, "arguments"); EmitField("handling-5", status); Emit("\r\n");
}

static void CheckCredui(void)
{
    static const WCHAR creduiName[] = { 'c','r','e','d','u','i','.','d','l','l', 0 };
    static const WCHAR domainUser[] = { 'D','O','M','\\','a','l','i','c','e', 0 };
    static const WCHAR principal[]  = { 'a','l','i','c','e','@','d','o','m','.','e','x','a','m','p','l','e', 0 };
    static const WCHAR bareName[]   = { 'a','l','i','c','e', 0 };
    static const WCHAR neverPrompted[] = { 'E','x','W','r','a','p','p','e','r','-','n','e','v','e','r', 0 };
    static const WCHAR promptTarget[]  = { 'E','x','W','r','a','p','p','e','r','-','c','r','e','d','u','i', 0 };
    static WCHAR user[514], domain[514], password[256], path[260];
    HMODULE credui = LoadLibraryW(creduiName);
    PFN_CredUIParseUserNameW parse;
    PFN_CredUIConfirmCredentialsW confirm;
    PFN_CredUIPromptForCredentialsW prompt;
    DWORD status;

    Verdict(credui != NULL, "credui-load");
    if (credui != NULL && GetModuleFileNameW(credui, path, 260) != 0) { Emit(" "); EmitWide(path); }
    Emit("\r\n");
    if (credui == NULL) return;
    parse = (PFN_CredUIParseUserNameW)GetProcAddress(credui, "CredUIParseUserNameW");
    confirm = (PFN_CredUIConfirmCredentialsW)GetProcAddress(credui, "CredUIConfirmCredentialsW");
    prompt = (PFN_CredUIPromptForCredentialsW)GetProcAddress(credui, "CredUIPromptForCredentialsW");
    if (parse == NULL || confirm == NULL || prompt == NULL) {
        Verdict(FALSE, "credui-exports"); Emit("\r\n");
        return;
    }

    /* CredUIParseUserName */
    status = parse(domainUser, user, 514, domain, 514);
    Verdict(status == NO_ERROR_ && SameWide(user, bareName) && domain[0] == 'D' && domain[3] == 0, "parse");
    EmitField("status", status); Emit(" user="); EmitWide(user); Emit(" domain="); EmitWide(domain);
    Emit("\r\n");
    /* a user principal name stays whole, with no domain (Windows XP's answer) */
    status = parse(principal, user, 514, domain, 514);
    Verdict(status == NO_ERROR_ && SameWide(user, principal) && domain[0] == 0, "parse-upn");
    EmitField("status", status); Emit(" user="); EmitWide(user); Emit(" domain="); EmitWide(domain);
    Emit("\r\n");
    status = parse(bareName, user, 514, domain, 514);
    Verdict(status == ERROR_INVALID_ACCOUNT_NAME_, "parse-bare-name"); EmitField("status", status);
    Emit("\r\n");

    /* CredUIConfirmCredentials for a target never prompted for */
    status = confirm(neverPrompted, TRUE);
    Verdict(status == ERROR_NOT_FOUND_, "confirm-unknown"); EmitField("status", status); Emit("\r\n");

    /* CredUIPromptForCredentials as Outlook calls it */
    {
        CREDUI_INFOW_ information;
        HANDLE helper;
        DWORD threadId;
        information.cbSize = sizeof(information);
        information.hwndParent = NULL;
        information.pszMessageText = kPromptCaption;
        information.pszCaptionText = kPromptCaption;
        information.hbmBanner = NULL;
        user[0] = 0;
        password[0] = 0;
        helper = CreateThread(NULL, 0, PromptHelper, NULL, 0, &threadId);
        status = prompt(&information, promptTarget, NULL, 0, user, 514, password, 256, NULL,
                        CREDUI_FLAGS_GENERIC_CREDENTIALS_ | CREDUI_FLAGS_ALWAYS_SHOW_UI_ |
                        CREDUI_FLAGS_DO_NOT_PERSIST_);
        g_promptReturned = 1;
        if (helper != NULL) { WaitForSingleObject(helper, 70000); CloseHandle(helper); }
        Verdict(status == NO_ERROR_ && SameWide(user, kPromptUser) && SameWide(password, kPromptPassword),
                "prompt");
        EmitField("status", status); Emit(" user="); EmitWide(user);
        Emit(SameWide(password, kPromptPassword) ? " password=as-typed" : " password=other");
        Emit(g_helper.foundDialog ? " dialog" : " no-dialog");
        Emit(g_helper.foundUserName ? " user-field" : " no-user-field");
        Emit(g_helper.foundPassword ? " password-field" : " no-password-field");
        Emit("\r\n");
    }
}

static int RunChecks(void)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    Emit("CREDUI: START\r\n");
    CheckCredpHelpers(LoadLibraryW(advapiName));
    CheckCredui();
    Emit("CREDUI: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    return g_failed;
}

void __stdcall start(void) { ExitProcess((UINT)RunChecks()); }
