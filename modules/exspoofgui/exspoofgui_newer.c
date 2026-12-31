/*===========================================================================
  exspoofgui_newer.c -- "Run as newer NT", the entry ExWrapper's Setup adds to
                        the menu of programs and packages in Windows Explorer:

                            ExSpoofGui.exe /newer "%1" %*

  Some programs need Windows XP, some Vista, some a still newer Windows. The
  user need not know which. There are two ways to find out, and both are used:

    BEFORE THE START  ExSpoof /newer looks at the program's file and takes the
        oldest Windows that is enough (modules/exspoof/exspoof_choice.c). It
        starts the program; this one stays in the background without a window.

    AFTER IT  A program that asks for the version itself may still refuse, with
        a message. That is seen (exspoofgui_watch.c), and when the program has
        ended, the user is asked:
            "Setup.exe" did not want to run on Windows XP SP3.
            Start it again as Windows Vista SP2?
        "Yes" is remembered for this very file, so the next "Run as newer NT"
        goes there at once:
            HKEY_CURRENT_USER\Software\ExWrapper\NewerNT
                <the file's path> = "vista <size> <time>"

  Why ask, and not just start again: only the user knows whether the program has
  done what it was started for, and whether it may run a second time.

  A program that cannot be started at all is reported as Windows Explorer does
  it, in Windows' own words and language.
===========================================================================*/
#include "exspoofgui_newer.h"
#include "exspoofgui_common.h"
#include "exspoofgui_launch.h"
#include "exspoofgui_watch.h"
#include "exverpresets.h"

typedef struct _EXG_FILE_ATTRIBUTES {            /* WIN32_FILE_ATTRIBUTE_DATA */
    DWORD Attributes;
    DWORD Created[2], Accessed[2], Written[2];
    DWORD SizeHigh, SizeLow;
} EXG_FILE_ATTRIBUTES;

__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetFullPathNameW(LPCWSTR path, DWORD capacity, LPWSTR fullPath, LPWSTR *filePart);
__declspec(dllimport) BOOL   WINAPI GetFileAttributesExW(LPCWSTR path, int level, EXG_FILE_ATTRIBUTES *attributes);
__declspec(dllimport) int    WINAPI MessageBoxW(HANDLE owner, LPCWSTR text, LPCWSTR title, UINT type);
__declspec(dllimport) LONG   WINAPI RegCreateKeyExW(HANDLE key, LPCWSTR subKey, DWORD reserved, LPWSTR className,
                                                    DWORD options, DWORD access, PVOID security, HANDLE *result,
                                                    DWORD *disposition);
__declspec(dllimport) LONG   WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *result);
__declspec(dllimport) LONG   WINAPI RegQueryValueExW(HANDLE key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data,
                                                     DWORD *bytes);
__declspec(dllimport) LONG   WINAPI RegSetValueExW(HANDLE key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data,
                                                   DWORD bytes);
__declspec(dllimport) LONG   WINAPI RegCloseKey(HANDLE key);

#define EXG_CURRENT_USER         ((HANDLE)(ULONG_PTR)0x80000001u)
#define EXG_KEY_QUERY_VALUE      0x0001u
#define EXG_KEY_SET_VALUE        0x0002u
#define EXG_REG_SZ               1u
#define EXG_BOX_ERROR            0x00010010u     /* MB_ICONERROR | MB_SETFOREGROUND */
#define EXG_BOX_QUESTION         0x00010024u     /* MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND */
#define EXG_ANSWER_YES           6

static const WCHAR kChoicesKey[] = L"Software\\ExWrapper\\NewerNT";

/*---------------------------------------------------------------------------
  What the user has agreed to for a file.
---------------------------------------------------------------------------*/
#define EXG_CHOICE_CAPACITY      64

static void ExgAppendHexadecimal(WCHAR *target, ULONG *position, DWORD number)
{
    int shift;
    for (shift = 28; shift >= 0; shift -= 4) {
        DWORD digit = (number >> shift) & 0xFu;
        target[(*position)++] = (WCHAR)(digit < 10 ? '0' + digit : 'A' + digit - 10);
    }
    target[*position] = 0;
}

/* What tells this version of a file from another one: " <size> <time>". */
static BOOL ExgDescribeFile(const WCHAR *path, WCHAR *text, ULONG *position)
{
    EXG_FILE_ATTRIBUTES file;
    if (!GetFileAttributesExW(path, 0 /* GetFileExInfoStandard */, &file)) return FALSE;
    ExgAppendAscii(text, position, " ");
    ExgAppendHexadecimal(text, position, file.SizeHigh);
    ExgAppendHexadecimal(text, position, file.SizeLow);
    ExgAppendAscii(text, position, " ");
    ExgAppendHexadecimal(text, position, file.Written[1]);
    ExgAppendHexadecimal(text, position, file.Written[0]);
    return TRUE;
}

static void ExgRememberChoice(const WCHAR *path, int presetIndex)
{
    WCHAR  choice[EXG_CHOICE_CAPACITY];
    ULONG  length = 0;
    HANDLE key;

    ExgAppendAscii(choice, &length, kExVerPresets[presetIndex].token);
    if (!ExgDescribeFile(path, choice, &length)) return;
    if (RegCreateKeyExW(EXG_CURRENT_USER, kChoicesKey, 0, NULL, 0, EXG_KEY_SET_VALUE, NULL, &key, NULL) != 0) return;
    RegSetValueExW(key, path, 0, EXG_REG_SZ, (const BYTE *)choice, (length + 1) * sizeof(WCHAR));
    RegCloseKey(key);
}

/* The preset the user has agreed to for this very file, or the one every program
   gets at least. */
static int ExgRecallChoice(const WCHAR *path)
{
    WCHAR  noted[EXG_CHOICE_CAPACITY], expected[EXG_CHOICE_CAPACITY];
    DWORD  bytes = sizeof(noted) - sizeof(WCHAR), type = 0;
    HANDLE key;
    LONG   status;
    ULONG  length, i;
    int    preset;

    if (RegOpenKeyExW(EXG_CURRENT_USER, kChoicesKey, 0, EXG_KEY_QUERY_VALUE, &key) != 0) return EX_VER_PRESET_DEFAULT;
    status = RegQueryValueExW(key, path, NULL, &type, (BYTE *)noted, &bytes);
    RegCloseKey(key);
    if (status != 0 || type != EXG_REG_SZ) return EX_VER_PRESET_DEFAULT;
    noted[bytes / sizeof(WCHAR)] = 0;
    for (preset = 0; preset < EX_VER_PRESET_COUNT; preset++) {
        length = 0;
        ExgAppendAscii(expected, &length, kExVerPresets[preset].token);
        if (!ExgDescribeFile(path, expected, &length)) break;
        for (i = 0; noted[i] != 0 && noted[i] == expected[i]; i++) { }
        if (noted[i] == expected[i]) return preset;
    }
    return EX_VER_PRESET_DEFAULT;                          /* another file has taken its place */
}

/*---------------------------------------------------------------------------
  The program.
---------------------------------------------------------------------------*/

/* The first part of a command line, without its quotation marks, as a full path. */
static void ExgTargetPath(const WCHAR *target, WCHAR path[EXG_PATH_CAPACITY])
{
    WCHAR name[EXG_PATH_CAPACITY], *filePart;
    ULONG length = 0;
    BOOL  isQuoted = FALSE;
    DWORD needed;

    for (; *target != 0 && (isQuoted || (*target != ' ' && *target != '\t')); target++) {
        if (*target == '"') isQuoted = !isQuoted;
        else if (length + 1 < EXG_PATH_CAPACITY) name[length++] = *target;
    }
    name[length] = 0;
    needed = GetFullPathNameW(name, EXG_PATH_CAPACITY, path, &filePart);
    if (needed == 0 || needed >= EXG_PATH_CAPACITY) {
        length = 0;
        ExgAppend(path, &length, name);
    }
}

/* Whether to start a program again, as the Windows `next` instead of `seen`. In
   the question "%1" stands for the program, "%2" and "%3" for these. */
static BOOL ExgAskToStartAgain(const EXG_NEWER_TEXTS *texts, const WCHAR *path, int seen, int next)
{
    static WCHAR question[600 + EXG_PATH_CAPACITY];
    const WCHAR *text = texts->Refused;
    ULONG position = 0;

    for (; *text != 0; text++) {
        if (*text == '%' && text[1] >= '1' && text[1] <= '3') {
            text++;
            if (*text == '1') ExgAppend(question, &position, ExgBaseName(path));
            else ExgAppendAscii(question, &position, kExVerPresets[*text == '2' ? seen : next].displayName);
        } else {
            question[position++] = *text;
        }
    }
    question[position] = 0;
    return MessageBoxW(NULL, question, ExgBaseName(path), EXG_BOX_QUESTION | texts->ReadingOrder) == EXG_ANSWER_YES;
}

void ExgRunAsNewer(const WCHAR *target, const EXG_NEWER_TEXTS *texts)
{
    EXG_LAUNCHER launcher;
    EXS_REPORT   report;
    WCHAR path[EXG_PATH_CAPACITY];
    char  options[24];
    int   atLeast, next;

    while (*target == ' ' || *target == '\t') target++;
    ExgTargetPath(target, path);
    atLeast = ExgRecallChoice(path);
    for (;;) {
        static const char kNewer[] = "/newer:";
        const char *token = kExVerPresets[atLeast].token;
        ULONG i, k;
        for (i = 0; kNewer[i] != 0; i++) options[i] = kNewer[i];
        for (k = 0; token[k] != 0; k++) options[i + k] = token[k];
        options[i + k] = 0;

        if (!ExgStartTarget(options, target, &report, &launcher)) {
            MessageBoxW(NULL, texts->NoLauncher, ExgBaseName(path), EXG_BOX_ERROR | texts->ReadingOrder);
            return;
        }
        next = -1;
        if (report.State == ExsReportFailed) {
            ExgShowStartError(NULL, path, report.Error, texts->ReadingOrder);
        } else if (report.State == ExsReportStarted && report.PresetIndex >= 0) {
            EXG_PROCESS spoof, program;
            spoof.Id         = launcher.ProcessId;
            spoof.ParentId   = 0;
            spoof.Created    = launcher.Created;
            program.Id       = report.ProcessId;
            program.ParentId = launcher.ProcessId;
            program.Created  = report.ProcessCreated;
            next = ExgWatchForRefusal(&spoof, &program, report.PresetIndex);
        }
        CloseHandle(launcher.Process);
        if (next < 0 || !ExgAskToStartAgain(texts, path, report.PresetIndex, next)) return;
        ExgRememberChoice(path, next);
        atLeast = next;
    }
}
