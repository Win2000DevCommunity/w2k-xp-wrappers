/*===========================================================================
  autoplaytest.c -- AUTOPLAY.EXE: a running program refuses AutoPlay, as on
                    Windows XP (SHCreateQueryCancelAutoPlayMoniker,
                    IQueryCancelAutoPlay, the message "QueryCancelAutoPlay").

  WHAT
  ----
    moniker     the function gives the moniker of the class {331F1768-05A9-4DDD-
                B86E-DAE34DDC998A}, each time a new one that is equal to it;
    programs    an object in another program is found with it in COM's running
                object table and is asked: every argument arrives as it was given
                (short, empty, long and Chinese texts), every answer comes back;
    explorer    a disc comes (a folder with an AUTORUN.INF as a drive: on Windows 2000
                Explorer starts something from it like from a CD): nobody refuses; the
                object allows it; it refuses; an object of a class that is named in the
                registry refuses; the window in front refuses, and then no object is
                asked; an object that is slower than three seconds is not waited for;
                the object's program has been killed;
    stress      for some time: threads that ask an object in another program at once
                with arguments of every length, and discs that come one after the other
                with everybody's answers mixed.

  Windows XP starts nothing from such a drive, so the part "explorer" has nothing to
  say there. With real discs, for both systems:

          AUTOPLAY DISC ROUNDS

  The program asks for a disc with AUTORUN.INF (open=AUTOPLAY.EXE STARTED) on COM1
  ("disc: insert 1"), and says what each was asked and whether its program started. The
  rounds: nobody refuses, the object refuses, the one of a named class refuses, the window
  in front refuses, the object is slow.

  Usage:  AUTOPLAY [SECONDS]     SECONDS: how long the stress lasts (20)
  Output: see testkit.h.
===========================================================================*/
#define TEST_NAME "AUTOPLAY"
#include "testkit.h"

typedef LONG HRESULT;
typedef HANDLE HWND;
typedef LONG_PTR LRESULT;
typedef ULONG_PTR WPARAM;
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } CLASS_ID;
typedef struct { HWND Window; UINT Message; WPARAM WParam; LPARAM LParam; DWORD Time; LONG X, Y; } MESSAGE;
typedef LRESULT (WINAPI *WINDOW_PROCEDURE)(HWND, UINT, WPARAM, LPARAM);
typedef struct { UINT Style; WINDOW_PROCEDURE Procedure; int ClassBytes, WindowBytes; HANDLE Instance, Icon, Cursor, Brush;
                 LPCWSTR Menu, Name; } WINDOW_CLASS;

/* The interfaces, as far as they are needed here. */
typedef struct _UNKNOWN UNKNOWN;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(UNKNOWN *, const CLASS_ID *, void **);
    ULONG   (WINAPI *AddRef)(UNKNOWN *);
    ULONG   (WINAPI *Release)(UNKNOWN *);
} UNKNOWN_METHODS;
struct _UNKNOWN { const UNKNOWN_METHODS *Methods; };

typedef struct _MONIKER MONIKER;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MONIKER *, const CLASS_ID *, void **);
    ULONG   (WINAPI *AddRef)(MONIKER *);
    ULONG   (WINAPI *Release)(MONIKER *);
    PVOID   NotUsed[10];                                /* GetClassID ... Enum */
    HRESULT (WINAPI *IsEqual)(MONIKER *, MONIKER *);
    PVOID   NotUsedEither[8];                           /* Hash ... ParseDisplayName */
    HRESULT (WINAPI *IsSystemMoniker)(MONIKER *, DWORD *);
} MONIKER_METHODS;
struct _MONIKER { const MONIKER_METHODS *Methods; };

typedef struct _RUNNING_OBJECTS RUNNING_OBJECTS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(RUNNING_OBJECTS *, const CLASS_ID *, void **);
    ULONG   (WINAPI *AddRef)(RUNNING_OBJECTS *);
    ULONG   (WINAPI *Release)(RUNNING_OBJECTS *);
    HRESULT (WINAPI *Register)(RUNNING_OBJECTS *, DWORD flags, UNKNOWN *object, MONIKER *, DWORD *registration);
    HRESULT (WINAPI *Revoke)(RUNNING_OBJECTS *, DWORD registration);
    HRESULT (WINAPI *IsRunning)(RUNNING_OBJECTS *, MONIKER *);
    HRESULT (WINAPI *GetObject)(RUNNING_OBJECTS *, MONIKER *, UNKNOWN **object);
} RUNNING_OBJECTS_METHODS;
struct _RUNNING_OBJECTS { const RUNNING_OBJECTS_METHODS *Methods; };

typedef struct _JUDGE JUDGE;                            /* IQueryCancelAutoPlay */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(JUDGE *, const CLASS_ID *, void **);
    ULONG   (WINAPI *AddRef)(JUDGE *);
    ULONG   (WINAPI *Release)(JUDGE *);
    HRESULT (WINAPI *AllowAutoPlay)(JUDGE *, LPCWSTR path, DWORD contentType, LPCWSTR label, DWORD serialNumber);
} JUDGE_METHODS;
struct _JUDGE { const JUDGE_METHODS *Methods; BOOL IsNamed; };

__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID, DWORD);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI GetRunningObjectTable(DWORD, RUNNING_OBJECTS **);
__declspec(dllimport) HRESULT WINAPI CreateClassMoniker(const CLASS_ID *, MONIKER **);
__declspec(dllimport) HRESULT WINAPI CoGetPSClsid(const CLASS_ID *interfaceId, CLASS_ID *);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE, PVOID, DWORD, DWORD, DWORD, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenFileMappingW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *, LONG);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetLogicalDrives(void);
__declspec(dllimport) BOOL    WINAPI DefineDosDeviceW(DWORD, LPCWSTR, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI GetVolumeInformationW(LPCWSTR, LPWSTR, DWORD, DWORD *, DWORD *, DWORD *, LPWSTR, DWORD);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
__declspec(dllimport) UINT    WINAPI RegisterWindowMessageW(LPCWSTR);
__declspec(dllimport) WORD    WINAPI RegisterClassW(const WINDOW_CLASS *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, PVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(MESSAGE *, HWND, UINT, UINT, UINT);
__declspec(dllimport) LRESULT WINAPI DispatchMessageW(const MESSAGE *);
__declspec(dllimport) DWORD   WINAPI MsgWaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI SetForegroundWindow(HWND);
__declspec(dllimport) HWND    WINAPI GetForegroundWindow(void);
__declspec(dllimport) VOID    WINAPI keybd_event(BYTE key, BYTE scanCode, DWORD flags, ULONG_PTR extra);

typedef HRESULT (WINAPI *CREATE_MONIKER)(MONIKER **);
typedef VOID    (WINAPI *CHANGE_NOTIFY)(LONG event, UINT flags, LPCVOID first, LPCVOID second);

#define S_OK_                           ((HRESULT)0)
#define S_FALSE_                        ((HRESULT)1)
#define E_NOINTERFACE_                  ((HRESULT)0x80004002L)
#define E_ACCESSDENIED_                 ((HRESULT)0x80070005L)
#define E_NULL_REFERENCE                ((HRESULT)0x800706F4L)          /* RPC_X_NULL_REF_POINTER */
#define FAILED_(result)                 ((HRESULT)(result) < 0)
#define MKSYS_CLASSMONIKER_             7u
#define ROTFLAGS_REGISTRATIONKEEPSALIVE_ 1u
#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002u)
#define KEY_ALL_ACCESS_                 0x000F003Fu
#define SHCNE_DRIVEREMOVED_             0x00000080L
#define SHCNE_DRIVEADD_                 0x00000100L
#define SHCNE_DRIVEADDGUI_              0x00010000L
#define SHCNF_PATHW_AND_FLUSH           0x1005u
#define ARCONTENT_AUTORUNINF_           2u
#define DISC_WITH_AUTORUNINF            0x42u           /* ARCONTENT_AUTORUNINF | ARCONTENT_UNKNOWNCONTENT */
#define FILE_ATTRIBUTE_NORMAL_          0x80u

static const CLASS_ID kUnknown       = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const CLASS_ID kJudge         = { 0xDDEFE873, 0x6997, 0x4E68, { 0xBE, 0x26, 0x39, 0xB6, 0x33, 0xAD, 0xBE, 0x12 } };
static const CLASS_ID kJudgesClass   = { 0x331F1768, 0x05A9, 0x4DDD, { 0xB8, 0x6E, 0xDA, 0xE3, 0x4D, 0xDC, 0x99, 0x8A } };
static const CLASS_ID kNamedClass    = { 0x7E5A1C02, 0x3D14, 0x4B62, { 0x8A, 0x41, 0x45, 0x58, 0x57, 0x54, 0x45, 0x53 } };  /* this test's own */
static const WCHAR    kNamedClassText[] = L"7E5A1C02-3D14-4B62-8A41-455857544553";
static const WCHAR    kNamedClassesKey[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers\\CancelAutoplay\\CLSID";

/* What the test's programs have in common. */
#define ANSWER_BY_QUESTION              0x45585721L     /* the answer then depends on the question */
#define LONGEST_TEXT                    5000u
typedef struct {
    LONG  volatile Answer, NamedAnswer;                 /* what the two objects say                             */
    LONG  volatile Pause;                               /* the milliseconds they take for it                    */
    LONG  volatile Asked, NamedAsked;                   /* how often they were asked                            */
    LONG  volatile SumOfQuestions;
    DWORD ContentType, SerialNumber, PathLength, LabelLength;                           /* the last question    */
    WCHAR Path[40], Label[40];
    LONG  volatile WindowsAnswer, WindowAsked;
    DWORD WindowsDrive, WindowsContent;
    LONG  volatile Started;                             /* programs started by the disc                         */
} COMMON;
static COMMON *g_common;
static const WCHAR kCommonName[] = L"ExwAutoPlayTest";

static UINT g_askMessage;
static CHANGE_NOTIFY g_changeNotify;

/*--------------------------------------------------------------------------- the object ----------*/
static LONG SumOfText(LPCWSTR text)
{
    LONG sum = 0;
    while (*text != 0) sum = (LONG)((((DWORD)sum << 5) | ((DWORD)sum >> 27)) ^ *text++);
    return sum;
}

static LONG SumOfQuestion(LPCWSTR path, DWORD contentType, LPCWSTR label, DWORD serialNumber)
{
    return SumOfText(path) + 3 * SumOfText(label) + (LONG)(contentType * 7) + (LONG)(serialNumber ^ (serialNumber >> 16));
}

static HRESULT WINAPI JudgeQueryInterface(JUDGE *self, const CLASS_ID *interfaceId, void **object)
{
    const DWORD *wanted = (const DWORD *)interfaceId, *unknown = (const DWORD *)&kUnknown, *judge = (const DWORD *)&kJudge;
    BOOL isUnknown = TRUE, isJudge = TRUE;
    int  part;
    for (part = 0; part < 4; part++) {
        if (wanted[part] != unknown[part]) isUnknown = FALSE;
        if (wanted[part] != judge[part]) isJudge = FALSE;
    }
    *object = isUnknown || isJudge ? self : NULL;
    return *object != NULL ? S_OK_ : E_NOINTERFACE_;
}

static ULONG WINAPI JudgeReference(JUDGE *self) { (void)self; return 2; }               /* they live as long as the program */

static HRESULT WINAPI JudgeAllowAutoPlay(JUDGE *self, LPCWSTR path, DWORD contentType, LPCWSTR label, DWORD serialNumber)
{
    LONG  sum = SumOfQuestion(path, contentType, label, serialNumber);
    LONG  answer = self->IsNamed ? g_common->NamedAnswer : g_common->Answer;
    DWORD index;

    InterlockedExchangeAdd(&g_common->SumOfQuestions, sum);
    g_common->ContentType = contentType;
    g_common->SerialNumber = serialNumber;
    g_common->PathLength = WideLength(path);
    g_common->LabelLength = WideLength(label);
    for (index = 0; index < 39 && path[index] != 0; index++) g_common->Path[index] = path[index];
    g_common->Path[index] = 0;
    for (index = 0; index < 39 && label[index] != 0; index++) g_common->Label[index] = label[index];
    g_common->Label[index] = 0;
    InterlockedIncrement(self->IsNamed ? &g_common->NamedAsked : &g_common->Asked);
    if (g_common->Pause != 0) Sleep((DWORD)g_common->Pause);
    return answer == ANSWER_BY_QUESTION ? (sum & 1 ? S_FALSE_ : S_OK_) : answer;
}

static const JUDGE_METHODS kJudgeMethods = { JudgeQueryInterface, JudgeReference, JudgeReference, JudgeAllowAutoPlay };
static JUDGE g_judge = { &kJudgeMethods, FALSE }, g_namedJudge = { &kJudgeMethods, TRUE };

/* The moniker of Windows XP's function; or, without it, of the class. */
static MONIKER *JudgesMoniker(void)
{
    CREATE_MONIKER create = (CREATE_MONIKER)Routine(L"shell32.dll", "SHCreateQueryCancelAutoPlayMoniker");
    MONIKER *moniker = NULL;
    if (create != NULL) create(&moniker);
    return moniker;
}

typedef struct { RUNNING_OBJECTS *Table; DWORD Judge, NamedJudge; } REGISTRATIONS;

static BOOL RegisterJudges(REGISTRATIONS *registrations)
{
    MONIKER *moniker = JudgesMoniker(), *named = NULL;
    registrations->Judge = registrations->NamedJudge = 0;
    if (moniker == NULL || FAILED_(CreateClassMoniker(&kNamedClass, &named)) || FAILED_(GetRunningObjectTable(0, &registrations->Table)))
        return FALSE;
    registrations->Table->Methods->Register(registrations->Table, ROTFLAGS_REGISTRATIONKEEPSALIVE_, (UNKNOWN *)&g_judge, moniker,
                                            &registrations->Judge);
    registrations->Table->Methods->Register(registrations->Table, ROTFLAGS_REGISTRATIONKEEPSALIVE_, (UNKNOWN *)&g_namedJudge, named,
                                            &registrations->NamedJudge);
    moniker->Methods->Release(moniker);
    named->Methods->Release(named);
    return registrations->Judge != 0 && registrations->NamedJudge != 0;
}

static void RevokeJudges(const REGISTRATIONS *registrations)
{
    registrations->Table->Methods->Revoke(registrations->Table, registrations->Judge);
    registrations->Table->Methods->Revoke(registrations->Table, registrations->NamedJudge);
    registrations->Table->Methods->Release(registrations->Table);
}

/* "JUDGE": the program with the objects, until the test sets the event. */
static DWORD JudgesProgram(void)
{
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, L"ExwAutoPlayReady"), over = CreateEventW(NULL, TRUE, FALSE, L"ExwAutoPlayOver");
    REGISTRATIONS registrations;
    DWORD result = 1;

    if (FAILED_(CoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */))) return 2;
    if (RegisterJudges(&registrations)) {
        SetEvent(ready);
        WaitForSingleObject(over, INFINITE_);
        RevokeJudges(&registrations);
        result = 0;
    }
    CoUninitialize();
    return result;
}

static HANDLE g_judgesReady, g_judgesOver;

static HANDLE StartJudges(void)
{
    HANDLE program;
    ResetEvent(g_judgesReady);
    ResetEvent(g_judgesOver);
    program = StartMyself(L"JUDGE");
    if (program != NULL && WaitForSingleObject(g_judgesReady, 20000) != WAIT_OBJECT_0_) {
        TerminateProcess(program, 9);
        CloseHandle(program);
        program = NULL;
    }
    return program;
}

static void EndJudges(HANDLE program)
{
    if (program == NULL) return;
    SetEvent(g_judgesOver);
    if (WaitForSingleObject(program, 20000) != WAIT_OBJECT_0_) TerminateProcess(program, 9);
    CloseHandle(program);
}

/*--------------------------------------------------------------------------- moniker ------------*/
static void TestMoniker(void)
{
    MONIKER *moniker = JudgesMoniker(), *again = JudgesMoniker(), *ofClass = NULL, *other = NULL;
    DWORD kind = 0;

    if (!Check(moniker != NULL && again != NULL, "moniker", "there is one", 0)) return;
    CreateClassMoniker(&kJudgesClass, &ofClass);
    CreateClassMoniker(&kNamedClass, &other);
    Check(moniker != again, "moniker", "each time a new one", 0);
    CheckValue((DWORD)moniker->Methods->IsSystemMoniker(moniker, &kind), S_OK_, "moniker", "it is one of COM's own, answer");
    CheckValue(kind, MKSYS_CLASSMONIKER_, "moniker", "namely a class's");
    CheckValue((DWORD)moniker->Methods->IsEqual(moniker, again), S_OK_, "moniker", "equal to the next one, answer");
    CheckValue((DWORD)moniker->Methods->IsEqual(moniker, ofClass), S_OK_, "moniker", "equal to that of the documented class, answer");
    CheckValue((DWORD)moniker->Methods->IsEqual(moniker, other), S_FALSE_, "moniker", "not equal to that of another class, answer");
    CheckValue(moniker->Methods->Release(moniker), 0, "moniker", "nobody else holds it, references");
    again->Methods->Release(again);
    ofClass->Methods->Release(ofClass);
    other->Methods->Release(other);
}

/*--------------------------------------------------------------------------- programs -----------*/
/* The judge that runs, as Explorer finds it: NULL when there is none. */
static JUDGE *FindJudge(void)
{
    RUNNING_OBJECTS *table;
    MONIKER *moniker = JudgesMoniker();
    UNKNOWN *object = NULL;
    JUDGE   *judge = NULL;

    if (moniker == NULL || FAILED_(GetRunningObjectTable(0, &table))) return NULL;
    if (table->Methods->GetObject(table, moniker, &object) == S_OK_ && object != NULL) {
        if (FAILED_(object->Methods->QueryInterface(object, &kJudge, (void **)&judge))) judge = NULL;
        object->Methods->Release(object);
    }
    table->Methods->Release(table);
    moniker->Methods->Release(moniker);
    return judge;
}

static WCHAR g_longText[LONGEST_TEXT + 1], g_longLabel[LONGEST_TEXT / 2 + 1];

static void Ask(JUDGE *judge, LPCWSTR path, DWORD contentType, LPCWSTR label, DWORD serialNumber, HRESULT answer, const char *part,
                const char *what)
{
    LONG asked = g_common->Asked, sum = g_common->SumOfQuestions;
    HRESULT result;
    g_common->Answer = answer;
    result = judge->Methods->AllowAutoPlay(judge, path, contentType, label, serialNumber);
    CheckValue((DWORD)result, (DWORD)answer, part, what);
    Check(g_common->Asked == asked + 1 && g_common->SumOfQuestions == sum + SumOfQuestion(path, contentType, label, serialNumber) &&
          g_common->PathLength == WideLength(path) && g_common->LabelLength == WideLength(label) &&
          g_common->ContentType == contentType && g_common->SerialNumber == serialNumber, part, "... and every argument arrived, letters",
          g_common->PathLength + g_common->LabelLength);
}

static void TestPrograms(void)
{
    static const WCHAR kLabel[] = { 'M', 'a', 0xDF, 'e', ' ', 0x4E2D, 0x6587, ' ', 0x0416, 0 };
    static const char kPart[] = "programs";
    CLASS_ID proxyClass;
    HANDLE program;
    JUDGE *judge;
    DWORD  index;
    LONG   asked;

    for (index = 0; index < LONGEST_TEXT; index++) g_longText[index] = (WCHAR)('0' + index % 75);
    for (index = 0; index < LONGEST_TEXT / 2; index++) g_longLabel[index] = (WCHAR)(0x3041 + index % 80);
    if (!CheckValue((DWORD)CoGetPSClsid(&kJudge, &proxyClass), S_OK_, kPart, "COM knows the interface's proxy class, answer")) return;
    program = StartJudges();
    if (!Check(program != NULL, kPart, "a program has the object", GetLastError())) return;
    judge = FindJudge();
    if (Check(judge != NULL, kPart, "it is found in the running object table", 0)) {
        Ask(judge, L"Q:\\", ARCONTENT_AUTORUNINF_, kLabel, 0x89ABCDEFu, S_FALSE_, kPart, "it refuses, answer");
        Ask(judge, L"Q:\\", 0x00010000, L"AB", 1, S_OK_, kPart, "it allows, answer");
        Ask(judge, L"", 0, L"", 0, S_OK_, kPart, "nothing in the texts, answer");
        Ask(judge, g_longText, 0xFFFFFFFFu, g_longLabel, 0xFFFFFFFFu, S_FALSE_, kPart, "long texts, answer");
        Ask(judge, L"Q:\\", 2, L"X", 3, E_ACCESSDENIED_, kPart, "an error of its own, answer");
        asked = g_common->Asked;
        CheckValue((DWORD)judge->Methods->AllowAutoPlay(judge, NULL, 2, L"X", 3), (DWORD)E_NULL_REFERENCE, kPart, "no path at all, answer");
        CheckValue((DWORD)g_common->Asked, (DWORD)asked, kPart, "... and the object was not asked, questions");
        judge->Methods->Release(judge);
    }
    EndJudges(program);
    Check(FindJudge() == NULL, kPart, "afterwards there is none", 0);
}

/*--------------------------------------------------------------------------- the disc -----------*/
static WCHAR g_folder[TEST_PATH_CHARACTERS], g_root[] = L"?:\\", g_drive[] = L"?:";

/* A file in the disc's folder. */
static void OnDisc(WCHAR *path, LPCWSTR name)
{
    path[0] = 0;
    AppendWide(path, g_folder);
    AppendWide(path, L"\\");
    AppendWide(path, name);
}

static BOOL MakeDisc(void)
{
    static const char kAutoRun[] = "[autorun]\r\nopen=AUTOPLAY.EXE STARTED\r\n";
    static WCHAR path[TEST_PATH_CHARACTERS], self[TEST_PATH_CHARACTERS];
    DWORD written = 0, drives = GetLogicalDrives(), letter;
    HANDLE file;

    GetTempPathW(TEST_PATH_CHARACTERS - 40, g_folder);
    AppendWide(g_folder, L"ExwAutoPlayDisc");
    CreateDirectoryW(g_folder, NULL);
    OnDisc(path, L"AUTOPLAY.EXE");
    GetModuleFileNameW(NULL, self, TEST_PATH_CHARACTERS);
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL_);
    if (!CopyFileW(self, path, FALSE)) return FALSE;
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL_);   /* this program may be on a CD, where files are read-only */
    OnDisc(path, L"AUTORUN.INF");
    file = CreateFileW(path, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    WriteFile(file, kAutoRun, sizeof(kAutoRun) - 1, &written, NULL);
    CloseHandle(file);
    for (letter = 25; letter > 3 && (drives & (1u << letter)) != 0; letter--) { }
    g_root[0] = g_drive[0] = (WCHAR)('A' + letter);
    return letter > 3;
}

static void InsertDisc(void)
{
    DefineDosDeviceW(0, g_drive, g_folder);
    g_changeNotify(SHCNE_DRIVEADD_, SHCNF_PATHW_AND_FLUSH, g_root, NULL);
    g_changeNotify(SHCNE_DRIVEADDGUI_, SHCNF_PATHW_AND_FLUSH, g_root, NULL);
}

static void RemoveDisc(void)
{
    DefineDosDeviceW(2 /* DDD_REMOVE_DEFINITION */, g_drive, NULL);
    g_changeNotify(SHCNE_DRIVEREMOVED_, SHCNF_PATHW_AND_FLUSH, g_root, NULL);
}

static void DestroyDisc(void)
{
    static WCHAR path[TEST_PATH_CHARACTERS];
    DWORD attempt;
    OnDisc(path, L"AUTORUN.INF");
    DeleteFileW(path);
    OnDisc(path, L"AUTOPLAY.EXE");
    for (attempt = 0; attempt < 20 && !DeleteFileW(path); attempt++) Sleep(250);
    RemoveDirectoryW(g_folder);
}

/* Waits until a counter has changed: the milliseconds it took, or `milliseconds` when it did not. */
static DWORD WaitForChange(LONG volatile *counter, LONG before, DWORD milliseconds)
{
    DWORD start = GetTickCount(), passed = 0;
    while (*counter == before && passed < milliseconds) {
        Sleep(20);
        passed = GetTickCount() - start;
    }
    return *counter == before ? milliseconds : passed;
}

/* The window in front. */
static LRESULT WINAPI FrontWindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == g_askMessage && g_askMessage != 0) {
        g_common->WindowsDrive = (DWORD)wParam;
        g_common->WindowsContent = (DWORD)lParam;
        InterlockedIncrement(&g_common->WindowAsked);
        return g_common->WindowsAnswer;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

static HANDLE g_frontReady, g_frontOver;

static DWORD WINAPI FrontThread(PVOID parameter)
{
    static const WCHAR kClass[] = L"ExwAutoPlayFront";
    WINDOW_CLASS windowClass;
    MESSAGE message;
    HWND window;
    int attempt;

    (void)parameter;
    memset(&windowClass, 0, sizeof(windowClass));
    windowClass.Procedure = FrontWindowProcedure;
    windowClass.Name = kClass;
    RegisterClassW(&windowClass);
    window = CreateWindowExW(0x8 /* WS_EX_TOPMOST */, kClass, L"AUTOPLAY", 0x90C80000u /* WS_POPUP, WS_VISIBLE, a caption */, 50, 50, 300, 100,
                             NULL, NULL, NULL, NULL);
    for (attempt = 0; attempt < 10 && GetForegroundWindow() != window; attempt++) {
        keybd_event(0x12 /* VK_MENU */, 0, 0, 0);       /* whoever had the last key may come to the front */
        SetForegroundWindow(window);
        keybd_event(0x12, 0, 2 /* KEYEVENTF_KEYUP */, 0);
        Sleep(100);
    }
    SetEvent(g_frontReady);
    while (MsgWaitForMultipleObjects(1, &g_frontOver, FALSE, INFINITE_, 0xFF /* QS_ALLINPUT */) != WAIT_OBJECT_0_)
        while (PeekMessageW(&message, NULL, 0, 0, 1 /* PM_REMOVE */)) DispatchMessageW(&message);
    DestroyWindow(window);
    return 0;
}

static HANDLE OpenFrontWindow(void)
{
    HANDLE thread;
    ResetEvent(g_frontReady);
    ResetEvent(g_frontOver);
    thread = CreateThread(NULL, 0, FrontThread, NULL, 0, NULL);
    WaitForSingleObject(g_frontReady, 10000);
    return thread;
}

static void CloseFrontWindow(HANDLE thread)
{
    SetEvent(g_frontOver);
    WaitForSingleObject(thread, 10000);
    CloseHandle(thread);
}

static void NameTheClass(BOOL isNamed)
{
    HANDLE key;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, kNamedClassesKey, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) != 0) return;
    if (isNamed) RegSetValueExW(key, kNamedClassText, 0, 1 /* REG_SZ */, (const BYTE *)L"", sizeof(WCHAR));
    else         RegDeleteValueW(key, kNamedClassText);
    RegCloseKey(key);
}

static void ResetAnswers(void)
{
    g_common->Answer = g_common->NamedAnswer = S_OK_;
    g_common->Pause = 0;
    g_common->WindowsAnswer = 0;
}

#define PROGRAM_STARTS_WITHIN           20000u
#define NOTHING_STARTS_WITHIN           5000u

static DWORD g_startedAfter;                            /* milliseconds; 0: it did not start */

/* One disc. Returns whether its program has started. */
static BOOL DoesDiscStart(BOOL isExpected)
{
    LONG  before = g_common->Started;
    DWORD start = GetTickCount();

    InsertDisc();                                       /* it comes back when Explorer has dealt with it */
    WaitForChange(&g_common->Started, before, isExpected ? PROGRAM_STARTS_WITHIN : NOTHING_STARTS_WITHIN);
    g_startedAfter = g_common->Started != before ? GetTickCount() - start + 1 : 0;
    if (g_startedAfter != 0) Sleep(500);                /* its file is in use until it ends */
    RemoveDisc();
    Sleep(500);
    return g_startedAfter != 0;
}

static void CheckThatItStarts(const char *what)
{
    BOOL hasStarted = DoesDiscStart(TRUE);
    Check(hasStarted, "explorer", what, g_startedAfter);
}

static void CheckThatNothingStarts(const char *what)
{
    BOOL hasStarted = DoesDiscStart(FALSE);
    Check(!hasStarted, "explorer", what, g_startedAfter);
}

static BOOL TestExplorer(void)
{
    WCHAR  label[40];
    DWORD  serialNumber = 0;
    LONG   asked, namedAsked, windowAsked;
    HANDLE program, front;
    BOOL   isMade;

    isMade = MakeDisc();
    if (!Check(isMade, "explorer", "a folder as the disc, drive", (DWORD)(g_drive[0] - 'A'))) return FALSE;
    ResetAnswers();
    if (!DoesDiscStart(TRUE)) {
        Info("explorer", "this Windows starts nothing from such a drive", 0);
        return FALSE;
    }
    Check(TRUE, "explorer", "nobody refuses: the disc's program starts, after milliseconds", g_startedAfter);

    program = StartJudges();
    if (!Check(program != NULL, "explorer", "a program has the object", 0)) return TRUE;
    asked = g_common->Asked;
    CheckThatItStarts("the object allows it: the program starts, after milliseconds");
    CheckValue((DWORD)(g_common->Asked - asked), 1, "explorer", "the object was asked, times");
    label[0] = 0;
    DefineDosDeviceW(0, g_drive, g_folder);
    GetVolumeInformationW(g_root, label, 40, &serialNumber, NULL, NULL, NULL, 0);
    DefineDosDeviceW(2, g_drive, NULL);
    Check(IsSameWide(g_common->Path, g_root), "explorer", "... about the disc's root, letters", g_common->PathLength);
    CheckValue(g_common->ContentType, DISC_WITH_AUTORUNINF, "explorer", "... with an AUTORUN.INF, content");
    Check(IsSameWide(g_common->Label, label) && g_common->SerialNumber == serialNumber, "explorer", "... with its label and serial number",
          g_common->SerialNumber);

    g_common->Answer = S_FALSE_;
    asked = g_common->Asked;
    CheckThatNothingStarts("the object refuses: nothing starts");
    CheckValue((DWORD)(g_common->Asked - asked), 1, "explorer", "... and it was asked, times");

    /* An error is no refusal. */
    g_common->Answer = E_ACCESSDENIED_;
    CheckThatItStarts("the object fails: the program starts, after milliseconds");

    /* A class of its own. */
    g_common->Answer = S_OK_;
    g_common->NamedAnswer = S_FALSE_;
    namedAsked = g_common->NamedAsked;
    CheckThatItStarts("an object of a class nobody has named is not asked: it starts, after milliseconds");
    CheckValue((DWORD)(g_common->NamedAsked - namedAsked), 0, "explorer", "... really not, questions");
    NameTheClass(TRUE);
    asked = g_common->Asked;
    CheckThatNothingStarts("named in the registry, it can refuse: nothing starts");
    Check(g_common->NamedAsked == namedAsked + 1 && g_common->Asked == asked, "explorer", "... and the other object was not asked any more", 0);
    g_common->NamedAnswer = S_OK_;
    CheckThatItStarts("it allows: the program starts, after milliseconds");
    Check(g_common->NamedAsked == namedAsked + 2 && g_common->Asked == asked + 1, "explorer", "... and both were asked", 0);
    NameTheClass(FALSE);

    /* The window in front. */
    front = OpenFrontWindow();
    asked = g_common->Asked;
    windowAsked = g_common->WindowAsked;
    CheckThatItStarts("the window in front allows it: the program starts, after milliseconds");
    Check(g_common->WindowAsked == windowAsked + 1 && g_common->Asked == asked + 1, "explorer", "... and both window and object were asked", 0);
    CheckValue(g_common->WindowsDrive, (DWORD)(g_drive[0] - 'A'), "explorer", "... the window about the drive with this number");
    CheckValue(g_common->WindowsContent, DISC_WITH_AUTORUNINF, "explorer", "... with an AUTORUN.INF, content");
    g_common->WindowsAnswer = 1;
    CheckThatNothingStarts("the window in front refuses: nothing starts");
    Check(g_common->WindowAsked == windowAsked + 2 && g_common->Asked == asked + 1, "explorer", "... and the object was not asked any more", 0);
    g_common->WindowsAnswer = 2;
    CheckThatNothingStarts("it refuses with another answer than 1: nothing starts");
    g_common->WindowsAnswer = 0;
    CloseFrontWindow(front);

    /* Three seconds. */
    g_common->Answer = S_FALSE_;
    g_common->Pause = 1500;
    CheckThatNothingStarts("a refusal after 1.5 seconds counts: nothing starts");
    g_common->Pause = 8000;
    CheckThatItStarts("one after 8 seconds is not waited for: it starts, after milliseconds");
    Check(g_startedAfter >= 2900 && g_startedAfter < 7000, "explorer", "... namely after three seconds", g_startedAfter);
    Sleep(6000);
    ResetAnswers();

    /* The object's program is not there any more, and nobody has told COM. */
    TerminateProcess(program, 9);
    WaitForSingleObject(program, 10000);
    CloseHandle(program);
    CheckThatItStarts("the object's program was killed: the disc's starts, after milliseconds");
    return TRUE;
}

/*--------------------------------------------------------------------------- stress -------------*/
#define ASKING_THREADS                  6u
static LONG volatile g_isOver, g_questions, g_wrongAnswers, g_sumOfMine;

static DWORD WINAPI AskerThread(PVOID parameter)
{
    DWORD seed = 1000003u * ((DWORD)(ULONG_PTR)parameter + 1), pathLength, labelLength, number;
    HRESULT result;
    JUDGE *judge;
    LONG sum;
    static WCHAR texts[ASKING_THREADS][2][512];
    WCHAR *path = texts[(ULONG_PTR)parameter][0], *label = texts[(ULONG_PTR)parameter][1];

    CoInitializeEx(NULL, 0);
    while (!g_isOver) {
        judge = FindJudge();
        if (judge == NULL) { InterlockedIncrement(&g_wrongAnswers); break; }
        for (number = 0; number < 50 && !g_isOver; number++) {
            seed = seed * 1664525u + 1013904223u;
            pathLength = (seed >> 7) % 511;
            labelLength = (seed >> 17) % 511;
            path[pathLength] = label[labelLength] = 0;
            while (pathLength-- != 0) path[pathLength] = (WCHAR)(1 + ((seed >> 3) ^ (pathLength * 977)) % 0xD700);
            while (labelLength-- != 0) label[labelLength] = (WCHAR)(1 + ((seed >> 5) ^ (labelLength * 331)) % 0xD700);
            sum = SumOfQuestion(path, seed, label, ~seed);
            result = judge->Methods->AllowAutoPlay(judge, path, seed, label, ~seed);
            InterlockedExchangeAdd(&g_sumOfMine, sum);
            InterlockedIncrement(&g_questions);
            if (result != (sum & 1 ? S_FALSE_ : S_OK_)) InterlockedIncrement(&g_wrongAnswers);
        }
        judge->Methods->Release(judge);
    }
    CoUninitialize();
    return 0;
}

static void StressPrograms(DWORD seconds)
{
    static const char part[] = "stress";
    HANDLE threads[ASKING_THREADS], program = StartJudges();
    LONG asked = g_common->Asked, sum = g_common->SumOfQuestions;
    DWORD index, before, after;

    if (!Check(program != NULL, part, "a program has the object", 0)) return;
    ResetAnswers();
    g_common->Answer = ANSWER_BY_QUESTION;
    g_isOver = g_questions = g_wrongAnswers = g_sumOfMine = 0;
    for (index = 0; index < ASKING_THREADS; index++) threads[index] = CreateThread(NULL, 0, AskerThread, (PVOID)(ULONG_PTR)index, 0, NULL);
    Sleep(seconds * 250);                               /* RPC has its threads and connections by then */
    before = HandlesOfPrograms(L"AUTOPLAY.EXE");
    Sleep(seconds * 750);
    after = HandlesOfPrograms(L"AUTOPLAY.EXE");
    g_isOver = 1;
    WaitForMultipleObjects(ASKING_THREADS, threads, TRUE, 30000);
    for (index = 0; index < ASKING_THREADS; index++) CloseHandle(threads[index]);
    Check(g_questions > 100, part, "questions", (DWORD)g_questions);
    CheckValue((DWORD)(g_common->Asked - asked), (DWORD)g_questions, part, "... that arrived");
    CheckValue((DWORD)g_wrongAnswers, 0, part, "wrong answers");
    Check(g_common->SumOfQuestions - sum == g_sumOfMine, part, "all arguments of all of them arrived", (DWORD)g_sumOfMine);
    ResetAnswers();
    Info(part, "handles of these programs after a quarter of the time", before);
    Check(after <= before + 30, part, "and at its end", after);
    EndJudges(program);
}

/* Discs, one after the other, with everybody's answers mixed. */
static void StressExplorer(DWORD seconds)
{
    enum { NOBODY, ALLOWED, REFUSED, NAMED_REFUSES, IN_FRONT, KILLED, KINDS };
    HANDLE program = NULL, front = NULL;
    DWORD  start = GetTickCount(), rounds = 0, wrong = 0, before, after, kind;
    LONG   started;

    ResetAnswers();
    before = HandlesOfPrograms(L"explorer.exe");
    while (GetTickCount() - start < seconds * 1000) {
        kind = rounds++ % KINDS;
        ResetAnswers();
        if (kind != NOBODY) program = StartJudges();
        if (kind == REFUSED) g_common->Answer = S_FALSE_;
        if (kind == NAMED_REFUSES) { NameTheClass(TRUE); g_common->NamedAnswer = S_FALSE_; }
        if (kind == IN_FRONT) { front = OpenFrontWindow(); g_common->WindowsAnswer = 1; }
        if (kind == KILLED) { TerminateProcess(program, 9); WaitForSingleObject(program, 10000); }
        started = g_common->Started;
        if (kind == NOBODY || kind == ALLOWED || kind == KILLED) {
            if (!DoesDiscStart(TRUE)) wrong++;
        } else {
            InsertDisc();
            Sleep(1500);
            RemoveDisc();
            Sleep(300);
            if (g_common->Started != started) wrong++;
        }
        if (kind == NAMED_REFUSES) NameTheClass(FALSE);
        if (kind == IN_FRONT) CloseFrontWindow(front);
        EndJudges(program);
        program = NULL;
    }
    Check(rounds >= KINDS, "stress, explorer", "discs", rounds);
    CheckValue(wrong, 0, "stress, explorer", "wrong decisions");
    /* COM keeps what it has for each program it has spoken with for two or three minutes. */
    for (kind = 0; kind < 90; kind++) {
        Sleep(3000);
        after = HandlesOfPrograms(L"explorer.exe");
        if (after <= before + 30) break;
    }
    Info("stress, explorer", "Explorer's handles before", before);
    Check(after <= before + 30, "stress, explorer", "and afterwards", after);
}

/*--------------------------------------------------------------------------- real discs ---------*/
static void TellRound(const char *who, LPCWSTR text, DWORD first, DWORD second)
{
    char line[TEST_LINE_BYTES], *at = PutText(PutText(line, TEST_NAME ": INFO disc: "), who);
    if (text != NULL) at = PutText(PutWide(PutText(at, " \""), text, 60), "\"");
    at = PutValue(PutText(at, " "), first);
    PutText(PutValue(PutText(at, " "), second), "\r\n");
    Say(line);
}

static void WithRealDiscs(DWORD rounds)
{
    static const char *const kRounds[] = { "nobody refuses", "the object refuses", "the named object refuses", "the window in front refuses",
                                           "the object needs five seconds" };
    REGISTRATIONS registrations;
    HANDLE front = NULL;
    DWORD round;
    LONG asked, namedAsked, windowAsked, started;

    if (!Check(RegisterJudges(&registrations), "disc", "the objects are registered", 0)) return;
    for (round = 0; round < rounds; round++) {
        ResetAnswers();
        if (round % 5 == 1) g_common->Answer = S_FALSE_;
        if (round % 5 == 2) { NameTheClass(TRUE); g_common->NamedAnswer = S_FALSE_; }
        if (round % 5 == 3) { front = OpenFrontWindow(); g_common->WindowsAnswer = 1; }
        if (round % 5 == 4) { g_common->Pause = 5000; g_common->Answer = S_FALSE_; }
        asked = g_common->Asked;
        namedAsked = g_common->NamedAsked;
        windowAsked = g_common->WindowAsked;
        started = g_common->Started;
        Info("disc", kRounds[round % 5], round + 1);
        Line("INFO", "disc", "insert", round + 1);
        Sleep(25000);
        TellRound("started", NULL, (DWORD)(g_common->Started - started), 0);
        TellRound("window asked, times and drive", NULL, (DWORD)(g_common->WindowAsked - windowAsked), g_common->WindowsDrive);
        TellRound("window's content", NULL, g_common->WindowsContent, 0);
        TellRound("object asked, times and named one", NULL, (DWORD)(g_common->Asked - asked), (DWORD)(g_common->NamedAsked - namedAsked));
        TellRound("path and content", g_common->Path, g_common->ContentType, 0);
        TellRound("label and serial number", g_common->Label, g_common->SerialNumber, 0);
        if (round % 5 == 2) NameTheClass(FALSE);
        if (round % 5 == 3) CloseFrontWindow(front);
    }
    RevokeJudges(&registrations);
}

/* The entry: there is no C runtime. */
void __cdecl start(void)
{
    LPCWSTR arguments = TestArguments();
    DWORD   seconds;
    HANDLE  mapping;

    if (arguments[0] == 'S') {                          /* STARTED: this is the disc's program */
        mapping = OpenFileMappingW(0xF001Fu, FALSE, kCommonName);
        g_common = mapping != NULL ? (COMMON *)MapViewOfFile(mapping, 0xF001Fu, 0, 0, 0) : NULL;
        if (g_common != NULL) InterlockedIncrement(&g_common->Started);
        ExitProcess(0);
    }
    mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, 4 /* PAGE_READWRITE */, 0, sizeof(COMMON), kCommonName);
    g_common = mapping != NULL ? (COMMON *)MapViewOfFile(mapping, 0xF001Fu, 0, 0, 0) : NULL;
    if (g_common == NULL) ExitProcess(100);
    if (arguments[0] == 'J') ExitProcess(JudgesProgram());

    g_judgesReady = CreateEventW(NULL, TRUE, FALSE, L"ExwAutoPlayReady");
    g_judgesOver = CreateEventW(NULL, TRUE, FALSE, L"ExwAutoPlayOver");
    g_frontReady = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_frontOver = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_askMessage = RegisterWindowMessageW(L"QueryCancelAutoPlay");
    g_changeNotify = (CHANGE_NOTIFY)Routine(L"shell32.dll", "SHChangeNotify");
    CoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);
    if (arguments[0] == 'D') {
        WithRealDiscs(WideToNumber(arguments + 4));
        ExitProcess(TestResult());
    }
    seconds = WideToNumber(arguments);
    if (seconds == 0) seconds = 20;

    TestMoniker();
    TestPrograms();
    StressPrograms(seconds / 2);
    if (TestExplorer()) StressExplorer(seconds);
    DestroyDisc();
    ExitProcess(TestResult());
}
