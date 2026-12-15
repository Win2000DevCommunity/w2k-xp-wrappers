/*===========================================================================
  pipeoffsetprobe.c -- lab probe (PIPEOFS.EXE): what ReadFile and WriteFile
                       do on an overlapped named-pipe handle when the
                       OVERLAPPED's Offset / OffsetHigh are not zero, on
                       Windows 2000 and on Windows XP.

  Why: acceptance run #61 saw every request to ExSvcHost's job guardian end
  with ERROR_PIPE_NOT_CONNECTED -- the service accepted each connection and
  then dropped it -- in one boot of seven, and never again on the same
  machine. The guardian's pipe thread did not set its OVERLAPPED's
  Offset/OffsetHigh (the Win32 documentation: "this member must be zero" for a
  device that is not a seeking one), so they held whatever the thread's start
  had left on its stack: the DLL_THREAD_ATTACH calls of every DLL loaded at
  that moment, which differ from boot to boot with the order in which the
  service's threads and its DLL loads run. ConnectNamedPipe carries no offset;
  ReadFile and WriteFile hand it to NtReadFile / NtWriteFile, and a negative
  one is refused there ("negative file offsets are illegal") before the pipe
  file system sees the request. This probe shows that refusal directly.

  The probe makes an overlapped message-mode pipe and a client end, then has
  the server read and write one message with each offset below, and reports
  for each the immediate result, the error, and (when the call was pending)
  the completed result:

      zero                  0x00000000:00000000   (what the documentation asks)
      positive              0x00000000:12345678
      large-positive        0x7FFFFFFF:FFFFFFFF
      negative              0xFFFFFFFF:00000000
      high-bit              0x80000000:00000000
      use-file-pointer      0xFFFFFFFF:FFFFFFFE   (FILE_USE_FILE_POINTER_POSITION)
      write-to-end          0xFFFFFFFF:FFFFFFFF   (FILE_WRITE_TO_END_OF_FILE)

  ConnectNamedPipe is called with a negative offset too (it takes none).

  Result (2026-12-15), Windows 2000 SP4 and Windows XP SP3 the same: every
  negative offset is refused with ERROR_INVALID_PARAMETER (87) for a read and
  for a write, except FILE_WRITE_TO_END_OF_FILE for a write; zero and positive
  offsets are ignored; the connect is unaffected (ERROR_PIPE_CONNECTED).

  "PIPEOFS:" lines, console and COM1. Exit code 0.

  Built by hand, as build.sh leaves the lab probes out (from build/):
      clang $CFLAGS ../test/pipeoffsetprobe.c -o pipeoffsetprobe.obj
      lld-link $LDEXE pipeoffsetprobe.obj kernel32.lib /out:pipeofs.exe
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateNamedPipeW(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ConnectNamedPipe(HANDLE, PVOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE, PVOID, PDWORD, BOOL);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);

#define PIPE_ACCESS_DUPLEX_        0x00000003UL
#define FILE_FLAG_OVERLAPPED_      0x40000000UL
#define PIPE_TYPE_MESSAGE_         0x00000004UL
#define PIPE_READMODE_MESSAGE_     0x00000002UL
#define GENERIC_READ_WRITE_        0xC0000000UL
#define OPEN_EXISTING_             3UL
#define ERROR_IO_PENDING_          997UL
#define MESSAGE_BYTES              16UL

/* OVERLAPPED (32-bit). */
typedef struct _PROBE_OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    DWORD     Offset;
    DWORD     OffsetHigh;
    HANDLE    hEvent;
} PROBE_OVERLAPPED;

typedef struct _OFFSET_CASE {
    const char *name;
    DWORD offsetHigh;
    DWORD offset;
} OFFSET_CASE;

static const OFFSET_CASE kCases[] = {
    { "zero",             0x00000000UL, 0x00000000UL },
    { "positive",         0x00000000UL, 0x12345678UL },
    { "large-positive",   0x7FFFFFFFUL, 0xFFFFFFFFUL },
    { "negative",         0xFFFFFFFFUL, 0x00000000UL },
    { "high-bit",         0x80000000UL, 0x00000000UL },
    { "use-file-pointer", 0xFFFFFFFFUL, 0xFFFFFFFEUL },
    { "write-to-end",     0xFFFFFFFFUL, 0xFFFFFFFFUL },
};

/*---------------------------------------------------------------------------
  Output: one line at a time to the console and COM1.
---------------------------------------------------------------------------*/
static char  g_line[200];
static DWORD g_length;

static void Emit(const char *text)
{
    while (*text != 0 && g_length < sizeof(g_line) - 3) g_line[g_length++] = *text++;
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 15];
    text[10] = 0;
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int at = 11;
    text[at] = 0;
    do { text[--at] = (char)('0' + value % 10); value /= 10; } while (value != 0 && at > 0);
    Emit(&text[at]);
}

static void EndLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    DWORD written;
    HANDLE port;
    g_line[g_length++] = '\r';
    g_line[g_length++] = '\n';
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_length, &written, NULL);
    port = CreateFileW(serialPort, 0x40000000UL, 0, NULL, OPEN_EXISTING_, 0, NULL);
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_line, g_length, &written, NULL);
        CloseHandle(port);
    }
    g_length = 0;
}

/*---------------------------------------------------------------------------
  One overlapped transfer on the server end with the given offset: the
  immediate result and error, and the completed one when it was pending.
---------------------------------------------------------------------------*/
static void Transfer(const char *what, HANDLE server, HANDLE event, BOOL write, const OFFSET_CASE *offsetCase,
                     BOOL *completed)
{
    BYTE buffer[MESSAGE_BYTES];
    PROBE_OVERLAPPED overlapped;
    DWORD bytes = 0, error, i;
    BOOL started;

    for (i = 0; i < MESSAGE_BYTES; i++) buffer[i] = (BYTE)i;
    overlapped.Internal = 0;
    overlapped.InternalHigh = 0;
    overlapped.Offset = offsetCase->offset;
    overlapped.OffsetHigh = offsetCase->offsetHigh;
    overlapped.hEvent = event;
    ResetEvent(event);

    started = write ? WriteFile(server, buffer, MESSAGE_BYTES, NULL, &overlapped)
                    : ReadFile(server, buffer, MESSAGE_BYTES, NULL, &overlapped);
    error = started ? 0 : GetLastError();
    *completed = started;
    if (!started && error == ERROR_IO_PENDING_ && WaitForSingleObject(event, 3000) == 0)
        *completed = GetOverlappedResult(server, &overlapped, &bytes, FALSE);
    else if (started)
        GetOverlappedResult(server, &overlapped, &bytes, FALSE);

    Emit("PIPEOFS: "); Emit(what); Emit(" "); Emit(offsetCase->name);
    Emit(" offset="); EmitHex(offsetCase->offsetHigh); Emit(":"); EmitHex(offsetCase->offset);
    Emit(" started="); EmitDecimal((DWORD)started);
    Emit(" error="); EmitDecimal(error);
    Emit(" completed="); EmitDecimal((DWORD)*completed);
    Emit(" bytes="); EmitDecimal(bytes);
    EndLine();
}

void start(void)
{
    static const WCHAR pipeName[] = { '\\','\\','.','\\','p','i','p','e','\\',
                                      'E','x','w','P','i','p','e','O','f','f','s','e','t','P','r','o','b','e', 0 };
    static const OFFSET_CASE negativeConnect = { "negative", 0xFFFFFFFFUL, 0x00000000UL };
    PROBE_OVERLAPPED connectOverlapped;
    BYTE message[MESSAGE_BYTES];
    HANDLE server, client, event;
    DWORD i, bytes, error;
    BOOL connected, completed;

    for (i = 0; i < MESSAGE_BYTES; i++) message[i] = (BYTE)(0x40 + i);
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    server = CreateNamedPipeW(pipeName, PIPE_ACCESS_DUPLEX_ | FILE_FLAG_OVERLAPPED_,
                              PIPE_TYPE_MESSAGE_ | PIPE_READMODE_MESSAGE_, 1, 512, 512, 0, NULL);
    client = (server != INVALID_HANDLE_VALUE)
           ? CreateFileW(pipeName, GENERIC_READ_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL) : INVALID_HANDLE_VALUE;
    if (event == NULL || server == INVALID_HANDLE_VALUE || client == INVALID_HANDLE_VALUE) {
        Emit("PIPEOFS: FAIL setup error="); EmitDecimal(GetLastError()); EndLine();
        ExitProcess(0);
    }

    /* ConnectNamedPipe takes no offset: a negative one is simply not used
       (the client is connected already: ERROR_PIPE_CONNECTED). */
    connectOverlapped.Internal = 0;
    connectOverlapped.InternalHigh = 0;
    connectOverlapped.Offset = negativeConnect.offset;
    connectOverlapped.OffsetHigh = negativeConnect.offsetHigh;
    connectOverlapped.hEvent = event;
    connected = ConnectNamedPipe(server, &connectOverlapped);
    error = connected ? 0 : GetLastError();
    Emit("PIPEOFS: connect negative offset="); EmitHex(negativeConnect.offsetHigh); Emit(":");
    EmitHex(negativeConnect.offset); Emit(" result="); EmitDecimal((DWORD)connected);
    Emit(" error="); EmitDecimal(error);
    EndLine();

    for (i = 0; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
        BYTE drain[MESSAGE_BYTES];
        /* Read: the client sends a message, the server reads it with the offset. */
        WriteFile(client, message, MESSAGE_BYTES, &bytes, NULL);
        Transfer("read", server, event, FALSE, &kCases[i], &completed);
        if (!completed) {                                  /* take the message off with no offset */
            BOOL drained;
            Transfer("read-again", server, event, FALSE, &kCases[0], &drained);
        }
        /* Write: the server sends with the offset, the client reads it. */
        Transfer("write", server, event, TRUE, &kCases[i], &completed);
        if (completed)
            ReadFile(client, drain, MESSAGE_BYTES, &bytes, NULL);
    }

    Emit("PIPEOFS: DONE");
    EndLine();
    CloseHandle(client);
    CloseHandle(server);
    CloseHandle(event);
    ExitProcess(0);
}
