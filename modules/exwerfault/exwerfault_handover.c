/*===========================================================================
  exwerfault_handover.c -- the crash handed over to what Windows 2000 was set
                           to do with it before ExWrapper.

  Windows 2000's UnhandledExceptionFilter (kernel32 5.0.2195.6688,
  7C51BD2B) reads the AeDebug key; ExWrapper's installer made this program
  the AeDebug debugger and recorded the values it replaced
  (HKLM\SOFTWARE\ExWrapper\AeDebug: PreviousDebugger, PreviousAuto). After
  the recovery (exwerfault_recovery.c), the crash goes on exactly as it would
  have gone without ExWrapper:

  * A debugger that was started without asking ("Auto" "1") -- Windows 2000's
    own Dr. Watson, "drwtsn32 -p %ld -e %ld -g", on most machines -- is
    started the way UnhandledExceptionFilter starts it: its command formatted
    with the process ID and the event (sprintf's "%ld", here wsprintfW), on
    "Winsta0\Default", inheriting this program's inheritable handles -- the
    event among them, inherited from the crashed program with the same value
    -- so it attaches, sets the event and reports as it always did. Dr.
    Watson then ends the program; this program waits for that, so that a
    restart follows (any other debugger is a debugging session: no restart,
    as Vista restarts nothing the user chose to debug).
  * When Windows 2000 asked the user first ("Auto" "0") and the user chose
    to debug, the previous debugger gets the program as it is.
  * With no debugger before, Windows 2000 showed its "Application Error"
    message and ended the program. This program does that: it becomes the
    program's debugger for long enough to learn the exception -- it
    attaches, sets the event, and receives the second-chance exception the
    crashed thread raises when UnhandledExceptionFilter returns -- then shows
    the message as Windows 2000's winsrv words it, from the same localized
    message tables (ntdll's status messages, winsrv's "Click on OK to
    terminate the program"; the "read" / "written" of an access violation
    are English in winsrv too), with the program's name in the title, and
    ends the program with the exception's code, as Windows 2000 does.

  If the previous debugger cannot be started, the "Application Error" path
  runs instead, so the crash is always reported and the program always ends.
===========================================================================*/
#include "exwerfault_private.h"

/* The AeDebug command Windows 2000 builds is ANSI and at most 255
   characters (GetProfileStringA into a 0xFF buffer). */
#define AEDEBUG_COMMAND_LIMIT           255

/* NTSTATUS values of the "Application Error" message. */
#define STATUS_ACCESS_VIOLATION_CODE    0xC0000005UL
#define STATUS_IN_PAGE_ERROR_CODE       0xC0000006UL
#define STATUS_UNHANDLED_EXCEPTION_CODE 0xC0000144UL
#define STATUS_BREAKPOINT_CODE          0x80000003UL
/* winsrv.dll's message table (Windows 2000 5.0.2195): */
#define WINSRV_MESSAGE_CLICK_OK_TO_TERMINATE    1      /* "Click on OK to terminate the program" */
#define WINSRV_MESSAGE_UNKNOWN_EXCEPTION        4      /* "unknown software exception"           */

/* How long to wait for the second-chance exception once the crashed thread
   was let go (it raises it at once; this only guards a program that ended
   some other way meanwhile). */
#define SECOND_CHANCE_TIMEOUT_MS        30000
/* Waiting for the attach: one debug event at a time, at most this long; the
   attach breakpoint is given this long after the "create process" event. */
#define ATTACH_POLL_MS                  250
#define ATTACH_BREAKPOINT_WAIT_MS       5000

#define MESSAGE_CHARACTERS              2048

/*---------------------------------------------------------------------------
  Letting the crashed thread go on.
---------------------------------------------------------------------------*/
void WerFaultReleaseCrashedThread(WERFAULT_CRASH *crash)
{
    if (crash->ReleaseEventSignalled || crash->ReleaseEvent == NULL) return;
    SetEvent(crash->ReleaseEvent);
    crash->ReleaseEventSignalled = TRUE;
}

/*---------------------------------------------------------------------------
  The previous debugger.
---------------------------------------------------------------------------*/
/* The first word of a command (quoted or not), as a file name without its
   directory: "drwtsn32", "\"C:\\...\\vsjitdebugger.exe\"" -> its name. */
static void CommandProgramName(const WCHAR *command, WCHAR *name, DWORD capacity)
{
    const WCHAR *start = command, *end, *position;
    DWORD length, i;
    while (*start == L' ' || *start == L'\t') start++;
    if (*start == L'"') {
        start++;
        for (end = start; *end != 0 && *end != L'"'; end++) { }
    } else {
        for (end = start; *end != 0 && *end != L' ' && *end != L'\t'; end++) { }
    }
    for (position = start; position < end; position++)
        if (*position == L'\\' || *position == L'/' || *position == L':') start = position + 1;
    length = (DWORD)(end - start);
    if (length >= capacity) length = capacity - 1;
    for (i = 0; i < length; i++) name[i] = start[i];
    name[length] = 0;
}

/* Windows 2000's own Dr. Watson: it reports and ends the program. */
static BOOL IsDrWatson(const WCHAR *command)
{
    WCHAR name[64];
    CommandProgramName(command, name, 64);
    return WerFaultSameTextNoCase(name, L"drwtsn32") || WerFaultSameTextNoCase(name, L"drwtsn32.exe");
}

/* This handler itself (a record that points back here is no previous one). */
static BOOL IsThisHandler(const WCHAR *command)
{
    WCHAR name[64];
    CommandProgramName(command, name, 64);
    return WerFaultSameTextNoCase(name, L"ExWerFault.exe") || WerFaultSameTextNoCase(name, L"ExWerFault");
}

/* Start the previous debugger as UnhandledExceptionFilter starts one:
   sprintf(command, pid, event), CreateProcess(NULL, command, ..., inherit
   handles, ..., "Winsta0\Default"). */
static BOOL StartPreviousDebugger(WERFAULT_CRASH *crash, const WCHAR *debuggerCommand)
{
    static WCHAR command[1100];
    static WCHAR desktop[] = L"Winsta0\\Default";
    WERFAULT_STARTUPINFOW startup;
    WERFAULT_PROCESS_INFORMATION started;
    BYTE *clear;
    DWORD i;

    if (WerFaultTextLength(debuggerCommand) > AEDEBUG_COMMAND_LIMIT) return FALSE;
    wsprintfW(command, debuggerCommand, (LONG)crash->ProcessId, (LONG)(ULONG_PTR)crash->ReleaseEvent);
    clear = (BYTE *)&startup;
    for (i = 0; i < sizeof(startup); i++) clear[i] = 0;
    startup.cb = sizeof(startup);
    startup.lpDesktop = desktop;
    /* The debugger gets the default error mode, as the program it debugs
       would have given it -- not this handler's SEM_NOGPFAULTERRORBOX. */
    if (!CreateProcessW(NULL, command, NULL, NULL, TRUE, WERFAULT_CREATE_DEFAULT_ERROR_MODE, NULL, NULL,
                        &startup, &started))
        return FALSE;
    /* From here on the debugger sets the event. */
    crash->ReleaseEventSignalled = TRUE;
    CloseHandle(started.hThread);
    CloseHandle(started.hProcess);
    return TRUE;
}

/*---------------------------------------------------------------------------
  Windows 2000's "Application Error" message, worded as winsrv words it.
---------------------------------------------------------------------------*/
/* An entry of a message table (ntdef.h MESSAGE_RESOURCE_ENTRY). */
typedef struct _WERFAULT_MESSAGE_ENTRY {
    USHORT Length;                       /* bytes, this header included       */
    USHORT Flags;                        /* 1: the text is UTF-16             */
    BYTE   Text[1];
} WERFAULT_MESSAGE_ENTRY;
#define MESSAGE_ENTRY_UNICODE           0x0001
#define MESSAGE_ENTRY_HEADER_BYTES      4
#define RT_MESSAGETABLE_ID              11
typedef NTSTATUS (WINAPI *PFN_RtlFindMessage)(PVOID module, ULONG tableId, ULONG languageId, ULONG messageId,
                                             WERFAULT_MESSAGE_ENTRY **entry);

/* A message of a module's message table as it is stored -- the way winsrv
   reads it (RtlFindMessage, in the user's language). FormatMessage would not
   do: its "%0" ends a message, and the NTSTATUS messages' printf-style
   inserts begin with "%0" ("0x%08lx"). */
static BOOL LoadMessage(HMODULE module, DWORD messageId, WCHAR *text, DWORD capacity)
{
    static PFN_RtlFindMessage findMessage;
    WERFAULT_MESSAGE_ENTRY *entry = NULL;
    DWORD characters, i;

    text[0] = 0;
    if (module == NULL || capacity == 0) return FALSE;
    if (findMessage == NULL)
        findMessage = (PFN_RtlFindMessage)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlFindMessage");
    if (findMessage == NULL || findMessage(module, RT_MESSAGETABLE_ID, 0, messageId, &entry) < 0 || entry == NULL ||
        entry->Length < MESSAGE_ENTRY_HEADER_BYTES)
        return FALSE;
    if (entry->Flags & MESSAGE_ENTRY_UNICODE) {
        const WCHAR *source = (const WCHAR *)entry->Text;
        characters = (entry->Length - MESSAGE_ENTRY_HEADER_BYTES) / sizeof(WCHAR);
        for (i = 0; i < characters && i + 1 < capacity && source[i] != 0; i++) text[i] = source[i];
    } else {
        /* An ANSI table (none in Windows 2000's system files): ASCII as is. */
        characters = entry->Length - MESSAGE_ENTRY_HEADER_BYTES;
        for (i = 0; i < characters && i + 1 < capacity && entry->Text[i] != 0; i++) text[i] = entry->Text[i];
    }
    text[i] = 0;
    return i > 0;
}

/* Split "{Caption}\r\nBody" (the NTSTATUS message form): caption out, body
   kept in place. */
static void SplitCaption(WCHAR *message, WCHAR *caption, DWORD captionCapacity)
{
    DWORD i, end, bodyStart, j;
    caption[0] = 0;
    if (message[0] != L'{') return;
    for (end = 1; message[end] != 0 && message[end] != L'}'; end++) { }
    if (message[end] != L'}') return;
    for (i = 1; i < end && i < captionCapacity; i++) caption[i - 1] = message[i];
    caption[(i - 1 < captionCapacity) ? i - 1 : captionCapacity - 1] = 0;
    bodyStart = end + 1;
    while (message[bodyStart] == L'\r' || message[bodyStart] == L'\n') bodyStart++;
    for (j = 0; message[bodyStart + j] != 0; j++) message[j] = message[bodyStart + j];
    message[j] = 0;
}

static void TrimLineEnds(WCHAR *text)
{
    DWORD length = WerFaultTextLength(text);
    while (length > 0 && (text[length - 1] == L'\r' || text[length - 1] == L'\n' || text[length - 1] == L' '))
        text[--length] = 0;
}

/* The "Application Error" text for an unhandled exception, with the
   parameters UnhandledExceptionFilter gives the hard error: the code, the
   address, the first information word (the third for an in-page error) and
   the second. */
static void ComposeApplicationError(const WERFAULT_CRASH *crash, const WERFAULT_EXCEPTION_RECORD *exception,
                                    WCHAR *caption, DWORD captionCapacity, WCHAR *text)
{
    static WCHAR templateText[MESSAGE_CHARACTERS], description[MESSAGE_CHARACTERS], clickOk[256];
    static WCHAR applicationCaption[128];
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE winsrv = LoadLibraryExW(L"winsrv.dll", NULL, WERFAULT_LOAD_LIBRARY_AS_DATAFILE);
    ULONG_PTR code = exception->ExceptionCode;
    ULONG_PTR information0 = exception->NumberParameters > 0 ? exception->ExceptionInformation[0] : 0;
    ULONG_PTR information1 = exception->NumberParameters > 1 ? exception->ExceptionInformation[1] : 0;
    ULONG_PTR information2 = exception->NumberParameters > 2 ? exception->ExceptionInformation[2] : 0;

    /* The caption: "<program> - Application Error" (the braces of
       STATUS_UNHANDLED_EXCEPTION's message). */
    applicationCaption[0] = 0;
    if (LoadMessage(ntdll, STATUS_UNHANDLED_EXCEPTION_CODE, templateText, MESSAGE_CHARACTERS))
        SplitCaption(templateText, applicationCaption, 128);
    caption[0] = 0;
    if (crash->ImageName[0] != 0) {
        WerFaultCopyText(caption, captionCapacity, crash->ImageName);
        WerFaultAppendText(caption, captionCapacity, L" - ");
    }
    WerFaultAppendText(caption, captionCapacity, applicationCaption);

    /* The body. */
    text[0] = 0;
    if (code == STATUS_ACCESS_VIOLATION_CODE && LoadMessage(ntdll, STATUS_ACCESS_VIOLATION_CODE, templateText,
                                                            MESSAGE_CHARACTERS)) {
        /* 'The instruction at "0x%08lx" referenced memory at "0x%08lx".
            The memory could not be "%s".' -- winsrv's "read"/"written". */
        wsprintfW(text, templateText, (ULONG)(ULONG_PTR)exception->ExceptionAddress, (ULONG)information1,
                  information0 != 0 ? L"written" : L"read");
    } else if (code == STATUS_IN_PAGE_ERROR_CODE && LoadMessage(ntdll, STATUS_IN_PAGE_ERROR_CODE, templateText,
                                                                MESSAGE_CHARACTERS)) {
        wsprintfW(text, templateText, (ULONG)(ULONG_PTR)exception->ExceptionAddress, (ULONG)information1,
                  (ULONG)information2);
    } else if (LoadMessage(ntdll, STATUS_UNHANDLED_EXCEPTION_CODE, templateText, MESSAGE_CHARACTERS)) {
        static WCHAR unusedCaption[128];
        /* "The exception %s (0x%08lx) occurred in the application at
           location 0x%08lx." -- %s the exception's own description, else
           winsrv's "unknown software exception". */
        SplitCaption(templateText, unusedCaption, 128);
        if (LoadMessage(ntdll, (DWORD)code, description, MESSAGE_CHARACTERS)) {
            SplitCaption(description, unusedCaption, 128);
        } else if (!LoadMessage(winsrv, WINSRV_MESSAGE_UNKNOWN_EXCEPTION, description, MESSAGE_CHARACTERS)) {
            WerFaultCopyText(description, MESSAGE_CHARACTERS, L"unknown software exception");
        }
        TrimLineEnds(description);
        wsprintfW(text, templateText, description, (ULONG)code, (ULONG)(ULONG_PTR)exception->ExceptionAddress);
    }
    TrimLineEnds(text);

    /* "\r\n\r\nClick on OK to terminate the program" */
    if (LoadMessage(winsrv, WINSRV_MESSAGE_CLICK_OK_TO_TERMINATE, clickOk, 256)) {
        TrimLineEnds(clickOk);
        WerFaultAppendText(text, MESSAGE_CHARACTERS, L"\r\n\r\n");
        WerFaultAppendText(text, MESSAGE_CHARACTERS, clickOk);
    }
    if (winsrv != NULL) FreeLibrary(winsrv);
}

/* Attach as the program's debugger, let the crashed thread go on, take its
   second-chance exception, show the message, end the program. TRUE when the
   program has ended. */
static BOOL ReportAndEnd(WERFAULT_CRASH *crash)
{
    static WCHAR caption[WERFAULT_PATH_CHARACTERS + 128], text[MESSAGE_CHARACTERS];
    WERFAULT_DEBUG_EVENT event;
    HANDLE debuggee = crash->Process;
    BOOL ended = FALSE, reported = FALSE, attached = FALSE;
    DWORD quietMilliseconds = 0;

    if (!DebugActiveProcess(crash->ProcessId)) {
        /* Not attachable: the crashed thread goes on with no debugger, and
           Windows 2000 ends the program. */
        WerFaultReleaseCrashedThread(crash);
        if (crash->Process != NULL) {
            ended = WaitForSingleObject(crash->Process, SECOND_CHANCE_TIMEOUT_MS) == WERFAULT_WAIT_OBJECT_0;
            if (!ended) ended = TerminateProcess(crash->Process, STATUS_UNHANDLED_EXCEPTION_CODE);
        }
        return ended;
    }
    /* Windows 2000's DebugActiveProcess (kernel32 7C50DDFB) returns at once:
       a thread of this program (BaseDebugAttachThread) has the base server
       make it the debugger, which then sends the process's "create process",
       "create thread" and "load DLL" events and starts a thread in it
       (BaseAttachComplete) that hits a breakpoint. Only from then on does the
       crashed thread's second-chance exception come here; released before,
       it goes to the base server, which ends the program (STATUS_ABANDONED)
       without a word. So, as Dr. Watson does, the crashed thread is let go
       at the attach breakpoint -- or, should that breakpoint not come (the
       crashed thread holds the loader lock a new thread needs), a few seconds
       after the "create process" event, which shows the debug port is set. */
    while (!ended) {
        DWORD continueStatus = WERFAULT_DBG_CONTINUE;
        if (!WaitForDebugEvent(&event, ATTACH_POLL_MS)) {
            quietMilliseconds += ATTACH_POLL_MS;
            if (attached && quietMilliseconds >= ATTACH_BREAKPOINT_WAIT_MS) WerFaultReleaseCrashedThread(crash);
            if (quietMilliseconds >= SECOND_CHANCE_TIMEOUT_MS) break;
            continue;
        }
        quietMilliseconds = 0;
        switch (event.dwDebugEventCode) {
        case WERFAULT_CREATE_PROCESS_DEBUG_EVENT:
            if (event.u.CreateProcessInfo.hFile != NULL) CloseHandle(event.u.CreateProcessInfo.hFile);
            if (debuggee == NULL) debuggee = event.u.CreateProcessInfo.hProcess;
            attached = TRUE;
            break;
        case WERFAULT_LOAD_DLL_DEBUG_EVENT:
            if (event.u.LoadDll.hFile != NULL) CloseHandle(event.u.LoadDll.hFile);
            break;
        case WERFAULT_EXCEPTION_DEBUG_EVENT:
            if (!crash->ReleaseEventSignalled &&
                event.u.Exception.ExceptionRecord.ExceptionCode == STATUS_BREAKPOINT_CODE) {
                /* The attach breakpoint: attached; let the crashed thread go. */
                WerFaultReleaseCrashedThread(crash);
            } else if (event.u.Exception.dwFirstChance == 0 && !reported) {
                /* The unhandled exception: Windows 2000's message, then the
                   end, with the exception's code as the exit code. */
                ComposeApplicationError(crash, &event.u.Exception.ExceptionRecord, caption,
                                        WERFAULT_PATH_CHARACTERS + 128, text);
                MessageBoxW(NULL, text, caption,
                            WERFAULT_MB_OK | WERFAULT_MB_ICONHAND | WERFAULT_MB_SETFOREGROUND | WERFAULT_MB_TOPMOST);
                reported = TRUE;
                if (debuggee != NULL) TerminateProcess(debuggee, event.u.Exception.ExceptionRecord.ExceptionCode);
            } else if (event.u.Exception.ExceptionRecord.ExceptionCode != STATUS_BREAKPOINT_CODE) {
                /* Another first-chance exception (another thread's): the
                   program's own handlers see it. The breakpoint of the
                   attach is simply continued. */
                continueStatus = WERFAULT_DBG_EXCEPTION_NOT_HANDLED;
            }
            break;
        case WERFAULT_EXIT_PROCESS_DEBUG_EVENT:
            ended = TRUE;
            break;
        default:
            break;
        }
        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, continueStatus);
    }
    if (!ended && debuggee != NULL) {
        /* No second chance came (the program ended some other way, or hung):
           end it as Windows 2000 would. */
        ended = TerminateProcess(debuggee, STATUS_UNHANDLED_EXCEPTION_CODE);
    }
    return ended;
}

/*---------------------------------------------------------------------------
  The hand-over.
---------------------------------------------------------------------------*/
BOOL WerFaultHandOver(WERFAULT_CRASH *crash, const WERFAULT_AEDEBUG *configuration)
{
    BOOL previousUsable = configuration->PreviousDebuggerPresent &&
                          !IsThisHandler(configuration->PreviousDebugger);

    if (!configuration->AutoNow) {
        /* The user chose to debug: the previous debugger, nothing else. */
        if (previousUsable) (void)StartPreviousDebugger(crash, configuration->PreviousDebugger);
        return FALSE;
    }
    /* "Auto" is "1": Windows 2000 starts its debugger without asking -- the
       previous one, when there was one (the installer kept "Auto" "0" for a
       debugger that used to ask, so this is one that starts by itself, or
       one the user has since set to). */
    if (previousUsable && StartPreviousDebugger(crash, configuration->PreviousDebugger)) {
        if (!IsDrWatson(configuration->PreviousDebugger) || crash->Process == NULL)
            return FALSE;                                   /* a debugging session */
        /* Dr. Watson logs, tells the user and ends the program. */
        WaitForSingleObject(crash->Process, WERFAULT_INFINITE);
        return TRUE;
    }
    /* No debugger before (or it would not start): Windows 2000's message. */
    return ReportAndEnd(crash);
}
