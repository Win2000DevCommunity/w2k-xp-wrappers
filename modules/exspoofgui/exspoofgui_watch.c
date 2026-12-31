/*===========================================================================
  exspoofgui_watch.c -- whether a program that was just started refuses the
                        Windows it sees.

  What a program needs is in its file only as far as Windows' loader goes by it
  (modules/exspoof/exspoof_needs.c). Many programs ask for the version
  themselves, setup programs above all: they show a message, "This program
  requires Windows Vista or later", and end. "Run as newer NT" is to work for
  those, too. So ExSpoofGui, which has started the program, goes on looking at
  it for a while:
    * the processes it consists of, with those they have started
      (exspoofgui_tree.c);
    * the message windows these show: what MessageBox makes, a dialog with a
      text, an icon and a few buttons. Its text is read like any window's title,
      without a word to the program;
    * what the text says about Windows (exspoofgui_refusal.c), compared with the
      version that very process sees.
  A program that has shown such a message and ends within seconds after it was
  closed has refused. Whatever it has opened for the user besides (its web page
  in a browser) may go on.

  Nothing is changed in the programs that are watched.
===========================================================================*/
#include "exspoofgui_watch.h"
#include "exspoofgui_refusal.h"
#include "exverpresets.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) BOOL    WINAPI ReadProcessMemory(HANDLE process, const void *address, void *buffer,
                                                       SIZE_T bytes, SIZE_T *bytesRead);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI GetSystemTimeAsFileTime(ULONGLONG *time);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);

typedef BOOL (CALLBACK *EXG_WINDOW_CALLBACK)(HANDLE window, LPARAM parameter);
__declspec(dllimport) BOOL    WINAPI EnumWindows(EXG_WINDOW_CALLBACK callback, LPARAM parameter);
__declspec(dllimport) BOOL    WINAPI EnumChildWindows(HANDLE window, EXG_WINDOW_CALLBACK callback, LPARAM parameter);
__declspec(dllimport) BOOL    WINAPI IsWindowVisible(HANDLE window);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HANDLE window, DWORD *processId);
__declspec(dllimport) int     WINAPI GetClassNameW(HANDLE window, LPWSTR name, int capacity);
__declspec(dllimport) int     WINAPI GetWindowTextW(HANDLE window, LPWSTR text, int capacity);

/* How long, and how often, a program is looked at. A message stands until the
   user has read it, but a process that starts another one can be gone at once. */
#define EXG_WATCH_MS             (10u * 60u * 1000u)
#define EXG_BEGINNING_MS         (60u * 1000u)
#define EXG_INTERVAL_BEGINNING   50u
#define EXG_INTERVAL_LATER       250u

/* A program that refuses ends this soon after its message (it may have to delete
   what it has unpacked). */
#define EXG_ENDS_WITHIN_MS       8000u

/*---------------------------------------------------------------------------
  The processes there are.
---------------------------------------------------------------------------*/

/* An entry of the list NtQuerySystemInformation returns, the same in Windows
   2000 and Windows XP as far as it is used. */
typedef struct _EXG_SYSTEM_PROCESS {
    ULONG     NextEntryOffset;                   /* 0x00 */
    ULONG     ThreadCount;                       /* 0x04 */
    ULONGLONG Reserved[3];                       /* 0x08 */
    ULONGLONG Created, UserTime, KernelTime;     /* 0x20 */
    USHORT    NameBytes, NameCapacity;           /* 0x38 */
    WCHAR    *Name;
    LONG      BasePriority;                      /* 0x40 */
    ULONG_PTR ProcessId;                         /* 0x44 */
    ULONG_PTR ParentProcessId;                   /* 0x48 */
} EXG_SYSTEM_PROCESS;

#define EXG_SYSTEM_PROCESSES     5               /* SystemProcessInformation */
#define EXG_LENGTH_MISMATCH      ((LONG)0xC0000004)
#define EXG_MOST_BYTES           0x00400000u
typedef LONG (WINAPI *EXG_QUERY_SYSTEM)(int informationClass, PVOID buffer, ULONG bytes, ULONG *needed);

typedef struct _EXG_WATCH {
    EXG_TREE         Tree;
    int              Told;                       /* what ExSpoof has given the program */
    EXG_QUERY_SYSTEM QuerySystem;
    BYTE            *List;                       /* what QuerySystem fills */
    ULONG            ListBytes;
    ULONG            Capacity;                   /* how many entries Processes has room for */
    EXG_PROCESS     *Processes;                  /* the list, as the tree wants it */

    /* The message windows of the program that ask for another Windows. */
#define EXG_MESSAGES             16
    int              MessageCount;
    struct {
        HANDLE Window;
        int    Member;                           /* its process, in Tree */
        int    Next;                             /* the Windows it asks for; -1: none, or it was no refusal */
        DWORD  LastSeen;                         /* GetTickCount */
        BOOL   IsOpen;
    } Messages[EXG_MESSAGES];
    DWORD            Now;                        /* GetTickCount of this look */
} EXG_WATCH;

/* Bring the tree up to date. FALSE when there is no list to be had. */
static BOOL ExgFollowProcesses(EXG_WATCH *watch)
{
    HANDLE heap = GetProcessHeap();
    ULONGLONG before = 0, after = 0;
    ULONG offset = 0, count = 0, needed = 0, most;
    LONG  status;

    for (;;) {
        status = EXG_LENGTH_MISMATCH;
        if (watch->List != NULL) {
            GetSystemTimeAsFileTime(&before);
            status = watch->QuerySystem(EXG_SYSTEM_PROCESSES, watch->List, watch->ListBytes, &needed);
        }
        if (status != EXG_LENGTH_MISMATCH) break;
        if (watch->ListBytes >= EXG_MOST_BYTES) return FALSE;
        if (watch->List != NULL) HeapFree(heap, 0, watch->List);
        watch->ListBytes = watch->ListBytes == 0 ? 0x10000u : watch->ListBytes * 2;
        watch->List = (BYTE *)HeapAlloc(heap, 0, watch->ListBytes);
        if (watch->List == NULL) { watch->ListBytes = 0; return FALSE; }
    }
    if (status < 0) return FALSE;
    GetSystemTimeAsFileTime(&after);

    most = watch->ListBytes / sizeof(EXG_SYSTEM_PROCESS);          /* (each entry has threads behind it) */
    if (watch->Capacity < most) {
        if (watch->Processes != NULL) HeapFree(heap, 0, watch->Processes);
        watch->Processes = (EXG_PROCESS *)HeapAlloc(heap, 0, most * sizeof(EXG_PROCESS));
        watch->Capacity  = watch->Processes != NULL ? most : 0;
        if (watch->Processes == NULL) return FALSE;
    }
    for (;;) {
        const EXG_SYSTEM_PROCESS *entry = (const EXG_SYSTEM_PROCESS *)(watch->List + offset);
        if (count < watch->Capacity) {
            watch->Processes[count].Id       = (DWORD)entry->ProcessId;
            watch->Processes[count].ParentId = (DWORD)entry->ParentProcessId;
            watch->Processes[count].Created  = entry->Created;
            count++;
        }
        if (entry->NextEntryOffset == 0) break;
        offset += entry->NextEntryOffset;
    }
    ExgTreeUpdate(&watch->Tree, watch->Processes, count, before, after);
    return TRUE;
}

/* The Windows a process sees, as a preset; `otherwise` when it cannot be read. */
static int ExgWindowsSeenBy(DWORD processId, int otherwise)
{
    static PFN_NtQueryInformationProcess queryProcess;
    PROCESS_BASIC_INFORMATION information;
    ULONG  version[2];                           /* OSMajorVersion, OSMinorVersion */
    SIZE_T bytesRead = 0;
    HANDLE process;
    int    preset = otherwise;

    if (queryProcess == NULL)
        *(FARPROC *)&queryProcess = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    process = OpenProcess(0x0410u /* PROCESS_QUERY_INFORMATION | PROCESS_VM_READ */, FALSE, processId);
    if (process == NULL) return otherwise;
    if (queryProcess != NULL &&
        queryProcess(process, ProcessBasicInformation, &information, sizeof(information), NULL) >= 0 &&
        ReadProcessMemory(process, (const BYTE *)information.PebBaseAddress + 0x0A4 /* PEB.OSMajorVersion */,
                          version, sizeof(version), &bytesRead) && bytesRead == sizeof(version))
        preset = ExVerRecommendIndex(version[0], version[1]);
    CloseHandle(process);
    return preset;
}

/*---------------------------------------------------------------------------
  Message windows.
---------------------------------------------------------------------------*/
#define EXG_CLASS_CAPACITY       32
#define EXG_MESSAGE_CAPACITY     1024
#define EXG_MESSAGE_BUTTONS      4

typedef struct _EXG_DIALOG_CONTENT {
    ULONG ButtonCount, OtherCount;
    ULONG TextLength;
    WCHAR Text[EXG_MESSAGE_CAPACITY];
} EXG_DIALOG_CONTENT;

static BOOL ExgIsClass(HANDLE window, const char *name)
{
    WCHAR class[EXG_CLASS_CAPACITY];
    ULONG i;
    if (GetClassNameW(window, class, EXG_CLASS_CAPACITY) == 0) return FALSE;
    for (i = 0; name[i] != 0 && class[i] == (WCHAR)name[i]; i++) { }
    return class[i] == (WCHAR)name[i];
}

static BOOL CALLBACK ExgReadControl(HANDLE control, LPARAM parameter)
{
    EXG_DIALOG_CONTENT *content = (EXG_DIALOG_CONTENT *)parameter;
    int length;

    if (ExgIsClass(control, "Button")) {
        content->ButtonCount++;
    } else if (ExgIsClass(control, "Static")) {
        /* (GetWindowText does not ask the other program: it takes the text
           Windows keeps of each window. An icon has none.) */
        length = GetWindowTextW(control, content->Text + content->TextLength,
                                (int)(EXG_MESSAGE_CAPACITY - 1 - content->TextLength));
        if (length > 0) {
            content->TextLength += (ULONG)length;
            content->Text[content->TextLength++] = '\n';
        }
        content->Text[content->TextLength] = 0;
    } else {
        content->OtherCount++;
    }
    return TRUE;
}

static BOOL CALLBACK ExgLookAtWindow(HANDLE window, LPARAM parameter)
{
    EXG_WATCH *watch = (EXG_WATCH *)parameter;
    EXG_DIALOG_CONTENT content;
    DWORD processId = 0;
    int   member, i, next;

    if (!IsWindowVisible(window) || !ExgIsClass(window, "#32770")) return TRUE;
    GetWindowThreadProcessId(window, &processId);
    member = ExgTreeFind(&watch->Tree, processId);
    if (member == EXG_NOT_IN_TREE) return TRUE;
    for (i = 0; i < watch->MessageCount; i++) {
        if (watch->Messages[i].Window != window || watch->Messages[i].Member != member || !watch->Messages[i].IsOpen)
            continue;
        watch->Messages[i].LastSeen = watch->Now;
        return TRUE;
    }

    content.ButtonCount = content.OtherCount = content.TextLength = 0;
    content.Text[0] = 0;
    EnumChildWindows(window, ExgReadControl, (LPARAM)&content);
    if (content.OtherCount != 0 || content.ButtonCount == 0 || content.ButtonCount > EXG_MESSAGE_BUTTONS) return TRUE;
    next = ExgWindowsToTryNext(content.Text, ExgWindowsSeenBy(processId, watch->Told));
    if (next < 0 || !ExVerIsOlder(watch->Told, next)) return TRUE;

    if (watch->MessageCount == EXG_MESSAGES) {                     /* the oldest makes room */
        for (i = 1; i < EXG_MESSAGES; i++) watch->Messages[i - 1] = watch->Messages[i];
        watch->MessageCount--;
    }
    i = watch->MessageCount++;
    watch->Messages[i].Window   = window;
    watch->Messages[i].Member   = member;
    watch->Messages[i].Next     = next;
    watch->Messages[i].LastSeen = watch->Now;
    watch->Messages[i].IsOpen   = TRUE;
    return TRUE;
}

/* The Windows asked for by a message whose program has ended after it, or -1. */
static int ExgRefusalSoFar(EXG_WATCH *watch)
{
    int i;
    for (i = watch->MessageCount - 1; i >= 0; i--) {
        if (watch->Messages[i].LastSeen != watch->Now) watch->Messages[i].IsOpen = FALSE;
        if (watch->Messages[i].Next < 0) continue;
        if (ExgTreeLineHasEnded(&watch->Tree, watch->Messages[i].Member)) return watch->Messages[i].Next;
        if (watch->Now - watch->Messages[i].LastSeen > EXG_ENDS_WITHIN_MS) watch->Messages[i].Next = -1;
    }
    return -1;
}

int ExgWatchForRefusal(const EXG_PROCESS *launcher, const EXG_PROCESS *program, int told)
{
    HANDLE heap = GetProcessHeap();
    EXG_WATCH *watch = (EXG_WATCH *)HeapAlloc(heap, 0x00000008u /* HEAP_ZERO_MEMORY */, sizeof(*watch));
    DWORD began = GetTickCount();
    int   next = -1;

    if (watch == NULL) return -1;
    *(FARPROC *)&watch->QuerySystem = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    watch->Told = told;
    ExgTreeBegin(&watch->Tree, launcher, program);
    while (watch->QuerySystem != NULL && next < 0) {
        /* First the processes, then the windows: the process of a message that is
           seen is in the tree. */
        if (!ExgFollowProcesses(watch)) break;
        watch->Now = GetTickCount();
        EnumWindows(ExgLookAtWindow, (LPARAM)watch);
        next = ExgRefusalSoFar(watch);
        if (!ExgTreeIsRunning(&watch->Tree) || watch->Now - began > EXG_WATCH_MS) break;
        if (next < 0) Sleep(watch->Now - began < EXG_BEGINNING_MS ? EXG_INTERVAL_BEGINNING : EXG_INTERVAL_LATER);
    }
    if (watch->List != NULL) HeapFree(heap, 0, watch->List);
    if (watch->Processes != NULL) HeapFree(heap, 0, watch->Processes);
    HeapFree(heap, 0, watch);
    return next;
}
