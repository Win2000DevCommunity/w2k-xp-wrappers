/*===========================================================================
  exspoofgui_launch.c -- start a program by ExSpoof.exe and hear what became of
                         it.

  ExSpoof.exe is the one that knows how to give a program another Windows. It is
  a console program, but nobody is to see its console, so it gets none; the
  program it starts gets one of its own if it is a console program, too
  (/newconsole). Whether the program could be started ExSpoof writes into a
  piece of memory both processes share (/report, exspoof_report.h).
===========================================================================*/
#include "exspoofgui_launch.h"
#include "exspoofgui_common.h"

/* The structures of kernel32 used here (freestanding: no windows.h). */
typedef struct _EXG_STARTUP_INFO {
    DWORD  Size;
    LPWSTR Reserved, Desktop, Title;
    DWORD  X, Y, Width, Height, ColumnCount, RowCount, FillAttribute, Flags;
    WORD   ShowWindow, ReservedBytes;
    BYTE  *ReservedData;
    HANDLE Input, Output, Error;
} EXG_STARTUP_INFO;
typedef struct _EXG_PROCESS_INFORMATION { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } EXG_PROCESS_INFORMATION;
typedef struct _EXG_SECURITY_ATTRIBUTES { DWORD Size; PVOID Descriptor; BOOL Inherit; } EXG_SECURITY_ATTRIBUTES;

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) HANDLE WINAPI CreateFileMappingW(HANDLE file, EXG_SECURITY_ATTRIBUTES *security, DWORD protection,
                                                       DWORD sizeHigh, DWORD sizeLow, LPCWSTR name);
__declspec(dllimport) PVOID  WINAPI MapViewOfFile(HANDLE mapping, DWORD access, DWORD offsetHigh, DWORD offsetLow,
                                                  SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI UnmapViewOfFile(PVOID view);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) VOID   WINAPI GetStartupInfoW(EXG_STARTUP_INFO *startupInfo);
__declspec(dllimport) BOOL   WINAPI CreateProcessW(LPCWSTR application, LPWSTR commandLine, PVOID processSecurity,
                                                   PVOID threadSecurity, BOOL inheritHandles, DWORD flags,
                                                   PVOID environment, LPCWSTR directory, EXG_STARTUP_INFO *startupInfo,
                                                   EXG_PROCESS_INFORMATION *process);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) BOOL   WINAPI GetProcessTimes(HANDLE process, ULONGLONG *created, ULONGLONG *ended,
                                                    ULONGLONG *kernelTime, ULONGLONG *userTime);
__declspec(dllimport) DWORD  WINAPI FormatMessageW(DWORD flags, LPCVOID source, DWORD message, DWORD language,
                                                   LPWSTR text, DWORD capacity, PVOID arguments);
__declspec(dllimport) int    WINAPI MessageBoxW(HANDLE owner, LPCWSTR text, LPCWSTR title, UINT type);

#define EXG_NO_FILE              ((HANDLE)(LONG_PTR)-1)
#define EXG_PAGE_READWRITE       0x04u
#define EXG_FILE_MAP_ALL         0x000F001Fu
#define EXG_CREATE_NO_WINDOW     0x08000000u
#define EXG_USE_SHOW_WINDOW      0x00000001u     /* STARTF_USESHOWWINDOW */
#define EXG_FROM_SYSTEM          0x00001000u     /* FORMAT_MESSAGE_FROM_SYSTEM */
#define EXG_ARGUMENT_ARRAY       0x00002000u     /* FORMAT_MESSAGE_ARGUMENT_ARRAY */
#define EXG_BOX_ERROR            0x00010010u     /* MB_ICONERROR | MB_SETFOREGROUND */

/* How often ExSpoof's answer is looked for. */
#define EXG_REPORT_INTERVAL_MS   20u

BOOL ExgStartTarget(const char *options, const WCHAR *target, EXS_REPORT *report, EXG_LAUNCHER *launcher)
{
    EXG_SECURITY_ATTRIBUTES inheritable = { sizeof(inheritable), NULL, TRUE };
    EXG_STARTUP_INFO        startupInfo;
    EXG_PROCESS_INFORMATION process;
    EXS_REPORT *shared = NULL;
    HANDLE heap = GetProcessHeap(), mapping;
    WCHAR  tool[EXG_PATH_CAPACITY], *commandLine;
    ULONG  position = 0, i;
    DWORD  showFlag;
    WORD   showWindow;
    BOOL   isStarted = FALSE;

    /* How the program's window is to appear: as it was asked of this program. */
    GetStartupInfoW(&startupInfo);
    showFlag   = startupInfo.Flags & EXG_USE_SHOW_WINDOW;
    showWindow = startupInfo.ShowWindow;
    for (i = 0; i < sizeof(startupInfo); i++) ((BYTE *)&startupInfo)[i] = 0;
    startupInfo.Size       = sizeof(startupInfo);
    startupInfo.Flags      = showFlag;
    startupInfo.ShowWindow = showWindow;

    mapping = CreateFileMappingW(EXG_NO_FILE, &inheritable, EXG_PAGE_READWRITE, 0, sizeof(EXS_REPORT), NULL);
    if (mapping != NULL) shared = (EXS_REPORT *)MapViewOfFile(mapping, EXG_FILE_MAP_ALL, 0, 0, sizeof(EXS_REPORT));
    commandLine = (WCHAR *)HeapAlloc(heap, 0, (EXG_PATH_CAPACITY + 200 + ExgLength(target)) * sizeof(WCHAR));
    if (shared != NULL && commandLine != NULL) {
        ExgFindTool(ExgToolSpoof, tool);
        ExgAppendAscii(commandLine, &position, "\"");
        ExgAppend(commandLine, &position, tool);
        ExgAppendAscii(commandLine, &position, "\" ");
        ExgAppendAscii(commandLine, &position, options);
        ExgAppendAscii(commandLine, &position, " /newconsole /report:");
        ExgAppendNumber(commandLine, &position, (unsigned)(ULONG_PTR)mapping);
        ExgAppendAscii(commandLine, &position, " ");
        ExgAppend(commandLine, &position, target);
        isStarted = CreateProcessW(NULL, commandLine, NULL, NULL, TRUE, EXG_CREATE_NO_WINDOW, NULL, NULL,
                                   &startupInfo, &process);
    }
    if (isStarted) {
        ULONGLONG ended, kernelTime, userTime;
        CloseHandle(process.Thread);
        while (shared->State == ExsReportPending &&
               WaitForSingleObject(process.Process, EXG_REPORT_INTERVAL_MS) != 0) { }
        report->State          = shared->State;            /* (ExSpoof writes it last, so it is read first) */
        report->Error          = shared->Error;
        report->ProcessId      = shared->ProcessId;
        report->ProcessCreated = shared->ProcessCreated;
        report->PresetIndex    = shared->PresetIndex;
        launcher->Process      = process.Process;
        launcher->ProcessId    = process.ProcessId;
        launcher->Created      = 0;
        GetProcessTimes(process.Process, &launcher->Created, &ended, &kernelTime, &userTime);
    }
    if (commandLine != NULL) HeapFree(heap, 0, commandLine);
    if (shared != NULL) UnmapViewOfFile(shared);
    if (mapping != NULL) CloseHandle(mapping);
    return isStarted;
}

void ExgShowStartError(HANDLE owner, const WCHAR *path, DWORD error, UINT readingOrder)
{
    static const WCHAR kNothing[] = L"";
    static WCHAR message[1024 + EXG_PATH_CAPACITY];
    /* ("%1 is not a valid Win32 application."; no message has more of them.) */
    const WCHAR *arguments[8] = { path, kNothing, kNothing, kNothing, kNothing, kNothing, kNothing, kNothing };
    ULONG position = 0;

    if (FormatMessageW(EXG_FROM_SYSTEM | EXG_ARGUMENT_ARRAY, NULL, error, 0, message,
                       sizeof(message) / sizeof(message[0]), arguments) == 0) {
        ExgAppend(message, &position, path);
        ExgAppendAscii(message, &position, ": ");
        ExgAppendNumber(message, &position, error);
    }
    MessageBoxW(owner, message, ExgBaseName(path), EXG_BOX_ERROR | readingOrder);
}
