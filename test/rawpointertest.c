/*===========================================================================
  rawpointertest.c -- on-target test of the mice's own records for raw input
                      (Windows 2000 + ExWrapper: ExNtos.sys, exntos_pointer.c;
                      the protocol: include/expointer.h)

  rawinputtest.c compares the raw input API with Windows XP's, in both systems.
  This program looks at the road underneath, which only Windows 2000 needs: the
  requests ExUser makes of \Device\ExNtos, what the driver says about the
  machine's mice, and how it takes requests that are wrong, that come from many
  sides at once and that end in the middle.

  The checks (one "RAWPTR: PASS|FAIL <check> ..." line each on the console and
  COM1, "RAWPTR: RESULT pass=<n> fail=<m>" at the end; the exit code is the
  number of failures):

    open               the device opens, as it does for every program;
    start              IOCTL_EXPOINTER_START: every mouse of the machine is
                       watched, none is out of reach;
    names              the driver's mice are those GetRawInputDeviceList shows,
                       by the names of their device interfaces;
    requests-refused   buffers of a wrong size, an unknown mouse, a name into too
                       little room, an unknown request: each with its status, and
                       nothing written;
    read-positions     reading from any position, also far behind and far ahead:
                       never more records than there is room for, and a next
                       position that continues where the records end;
    many-listeners     LISTENERS open files that listen at the same time and end
                       in another order than they began;
    registrations      the raw mouse registered and removed REGISTRATIONS times
                       through the raw input API;
    stress             THREADS threads that open, start, read, ask and close in
                       every order, for STRESS_SECONDS (or as long as the command
                       line says: "stress SECONDS"), while the mouse may move.
===========================================================================*/
#include "excore.h"
#include "expointer.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
typedef DWORD (WINAPI *TEST_THREAD)(PVOID);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, TEST_THREAD, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);

typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } TEST_UNICODE_STRING;
typedef struct {
    ULONG Length; HANDLE RootDirectory; TEST_UNICODE_STRING *ObjectName; ULONG Attributes;
    PVOID SecurityDescriptor, SecurityQualityOfService;
} TEST_OBJECT_ATTRIBUTES;
typedef struct { LONG Status; ULONG_PTR Information; } TEST_IO_STATUS_BLOCK;
__declspec(dllimport) LONG WINAPI NtOpenFile(HANDLE *, ULONG, TEST_OBJECT_ATTRIBUTES *, TEST_IO_STATUS_BLOCK *, ULONG, ULONG);
__declspec(dllimport) LONG WINAPI NtDeviceIoControlFile(HANDLE, HANDLE, PVOID, PVOID, TEST_IO_STATUS_BLOCK *, ULONG, PVOID,
                                                        ULONG, PVOID, ULONG);

/* The raw input API (winuser.h, Windows XP). */
typedef struct { HANDLE hDevice; DWORD dwType; } TEST_RAWINPUTDEVICELIST;
typedef struct { USHORT usUsagePage, usUsage; DWORD dwFlags; HANDLE hwndTarget; } TEST_RAWINPUTDEVICE;
typedef UINT (WINAPI *PFN_GetRawInputDeviceList)(TEST_RAWINPUTDEVICELIST *, PUINT, UINT);
typedef UINT (WINAPI *PFN_GetRawInputDeviceInfo)(HANDLE, UINT, PVOID, PUINT);
typedef BOOL (WINAPI *PFN_RegisterRawInputDevices)(const TEST_RAWINPUTDEVICE *, UINT, UINT);
#define RIM_TYPEMOUSE                0
#define RIDI_DEVICENAME              0x20000007
#define RIDEV_REMOVE                 0x00000001

#define STATUS_INVALID_PARAMETER_       ((LONG)0xC000000D)
#define STATUS_NO_SUCH_DEVICE_          ((LONG)0xC000000E)
#define STATUS_INVALID_DEVICE_REQUEST_  ((LONG)0xC0000010)
#define STATUS_BUFFER_TOO_SMALL_        ((LONG)0xC0000023)
#define IOCTL_EXPOINTER_NOT_ONE         0x002220BCUL    /* no request of ExNtos.sys */

#define MAXIMUM_DEVICES              64
#define NAME_CHARACTERS              300
#define ANSWER_RECORDS               32
#define LISTENERS                    64
#define REGISTRATIONS                200
#define THREADS                      8
#define STRESS_SECONDS               4
#define UNTOUCHED                    0xA5

typedef struct { EXPOINTER_ANSWER answer; EXPOINTER_RECORD more[ANSWER_RECORDS - 1]; } TEST_ANSWER;

/*---------------------------------------------------------------------------
  Output: console + COM1 (see connectextest.c).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_               0x40000000UL
#define OPEN_EXISTING_               3UL
#define SERIAL_LINE_CAPACITY         240
static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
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
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(LONG value)
{
    char text[13];
    int position = 12;
    DWORD magnitude = value < 0 ? (DWORD)-value : (DWORD)value;
    text[position] = 0;
    do { text[--position] = (char)('0' + magnitude % 10); magnitude /= 10; } while (magnitude != 0);
    if (value < 0) text[--position] = '-';
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789abcdef";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitNamed(const char *name, LONG value) { Emit(" "); Emit(name); Emit("="); EmitDecimal(value); }
static void EmitNamedHex(const char *name, DWORD value) { Emit(" "); Emit(name); Emit("="); EmitHex(value); }

static void EmitWide(const WCHAR *text)
{
    char narrow[2];
    narrow[1] = 0;
    for (; *text != 0; text++) {
        narrow[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(narrow);
    }
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "RAWPTR: PASS " : "RAWPTR: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static void Fill(void *memory, BYTE value, DWORD bytes)
{
    BYTE *at = (BYTE *)memory;
    while (bytes-- != 0) *at++ = value;
}

/*---------------------------------------------------------------------------
  The device.
---------------------------------------------------------------------------*/
static LONG OpenDriver(HANDLE *driver)
{
    static const WCHAR deviceName[] = L"\\Device\\ExNtos";
    TEST_UNICODE_STRING name = { sizeof(deviceName) - sizeof(WCHAR), sizeof(deviceName), deviceName };
    TEST_OBJECT_ATTRIBUTES attributes = { sizeof(attributes), NULL, &name, 0, NULL, NULL };
    TEST_IO_STATUS_BLOCK ioStatus;
    return NtOpenFile(driver, 0x00100080 /* SYNCHRONIZE | FILE_READ_ATTRIBUTES */, &attributes, &ioStatus,
                      3 /* shared */, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */);
}

static LONG Ask(HANDLE driver, ULONG code, PVOID input, ULONG inputLength, PVOID output, ULONG outputLength, ULONG *returned)
{
    TEST_IO_STATUS_BLOCK ioStatus = { 0, 0 };
    LONG status = NtDeviceIoControlFile(driver, NULL, NULL, NULL, &ioStatus, code, input, inputLength, output, outputLength);
    *returned = (ULONG)ioStatus.Information;
    return status;
}

static LONG Start(HANDLE driver, EXPOINTER_STATE *state)
{
    ULONG returned;
    LONG status = Ask(driver, IOCTL_EXPOINTER_START, NULL, 0, state, sizeof(*state), &returned);
    return status < 0 || returned == sizeof(*state) ? status : -1;
}

static LONG Read(HANDLE driver, ULONG since, TEST_ANSWER *answer, ULONG *returned)
{
    EXPOINTER_READ_REQUEST request;
    request.Since = since;
    return Ask(driver, IOCTL_EXPOINTER_READ, &request, sizeof(request), answer, sizeof(*answer), returned);
}

/* A position may count on past 32 bits: the answer to any question is right when
   the records it says there are fit, and are as many bytes as were returned. */
static BOOL AnswerIsSound(const TEST_ANSWER *answer, ULONG returned)
{
    ULONG index;
    if (answer->answer.Count > ANSWER_RECORDS || returned != EXPOINTER_ANSWER_BYTES(answer->answer.Count)) return FALSE;
    for (index = 0; index < answer->answer.Count; index++) {
        const EXPOINTER_RECORD *record = &answer->answer.Records[index];
        if (record->Mouse >= EXPOINTER_MICE || record->Kind > EXPOINTER_INPUT_MISSED) return FALSE;
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  The mice.
---------------------------------------------------------------------------*/
static UINT BitsSet(ULONG mask)
{
    UINT count = 0;
    for (; mask != 0; mask &= mask - 1) count++;
    return count;
}

/* Device names in any letter case, from their fifth character on ("\??\" in the
   driver, "\\?\" or "\??\" in the API). */
static BOOL SameName(const WCHAR *first, const WCHAR *second)
{
    UINT index;
    for (index = 0; index < 4; index++) if (first[index] == 0 || second[index] == 0) return FALSE;
    for (;; index++) {
        WCHAR a = first[index], b = second[index];
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (WCHAR)(b + 32);
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

static void CheckNames(HANDLE driver, const EXPOINTER_STATE *state)
{
    static WCHAR driverNames[EXPOINTER_MICE][NAME_CHARACTERS], name[NAME_CHARACTERS];
    static TEST_RAWINPUTDEVICELIST devices[MAXIMUM_DEVICES];
    HMODULE user32 = LoadLibraryW(L"user32.dll");
    PFN_GetRawInputDeviceList getList = (PFN_GetRawInputDeviceList)GetProcAddress(user32, "GetRawInputDeviceList");
    PFN_GetRawInputDeviceInfo getInfo = (PFN_GetRawInputDeviceInfo)GetProcAddress(user32, "GetRawInputDeviceInfoW");
    UINT count = MAXIMUM_DEVICES, index, known, rawMice = 0, found = 0;
    ULONG returned;

    for (known = 0; known < EXPOINTER_MICE; known++) {
        ULONG number = known;
        if (Ask(driver, IOCTL_EXPOINTER_NAME, &number, sizeof(number), driverNames[known], sizeof(driverNames[0]), &returned) < 0) break;
        Emit("RAWPTR: INFO mouse"); EmitNamed("number", (LONG)known); Emit(" name="); EmitWide(driverNames[known]); Emit("\r\n");
    }
    count = getList != NULL ? getList(devices, &count, sizeof(devices[0])) : 0;
    if (count == (UINT)-1) count = 0;
    for (index = 0; index < count && getInfo != NULL; index++) {
        UINT characters = NAME_CHARACTERS, at;
        if (devices[index].dwType != RIM_TYPEMOUSE) continue;
        rawMice++;
        if (getInfo(devices[index].hDevice, RIDI_DEVICENAME, name, &characters) == (UINT)-1) continue;
        for (at = 0; at < known; at++) if (SameName(driverNames[at], name)) { found++; break; }
    }
    Verdict(rawMice != 0 && found == rawMice && known >= state->MiceWatched, "names");
    EmitNamed("raw-input-mice", (LONG)rawMice); EmitNamed("found", (LONG)found); EmitNamed("known", (LONG)known);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Wrong requests.
---------------------------------------------------------------------------*/
static void CheckRequestsRefused(HANDLE driver)
{
    static BYTE output[2048];
    static const struct { const char *what; ULONG code, input, inputLength, outputLength; LONG status; } cases[] = {
        { "start-with-input",      IOCTL_EXPOINTER_START, 0, 4, sizeof(EXPOINTER_STATE),       STATUS_INVALID_PARAMETER_ },
        { "start-little-room",     IOCTL_EXPOINTER_START, 0, 0, sizeof(EXPOINTER_STATE) - 1,   STATUS_INVALID_PARAMETER_ },
        { "start-no-room",         IOCTL_EXPOINTER_START, 0, 0, 0,                             STATUS_INVALID_PARAMETER_ },
        { "read-no-position",      IOCTL_EXPOINTER_READ,  0, 0, sizeof(output),                STATUS_INVALID_PARAMETER_ },
        { "read-long-position",    IOCTL_EXPOINTER_READ,  0, 8, sizeof(output),                STATUS_INVALID_PARAMETER_ },
        { "read-no-room",          IOCTL_EXPOINTER_READ,  0, 4, EXPOINTER_ANSWER_BYTES(1) - 1, STATUS_INVALID_PARAMETER_ },
        { "name-no-number",        IOCTL_EXPOINTER_NAME,  0, 0, sizeof(output),                STATUS_INVALID_PARAMETER_ },
        { "name-no-room",          IOCTL_EXPOINTER_NAME,  0, 4, 1,                             STATUS_INVALID_PARAMETER_ },
        { "name-little-room",      IOCTL_EXPOINTER_NAME,  0, 4, 16,                            STATUS_BUFFER_TOO_SMALL_ },
        { "name-of-no-mouse",      IOCTL_EXPOINTER_NAME,  EXPOINTER_MICE - 1, 4, sizeof(output), STATUS_NO_SUCH_DEVICE_ },
        { "name-of-any-number",    IOCTL_EXPOINTER_NAME,  0xFFFFFFFFUL, 4, sizeof(output),     STATUS_NO_SUCH_DEVICE_ },
        { "no-such-request",       IOCTL_EXPOINTER_NOT_ONE, 0, 4, sizeof(output),              STATUS_INVALID_DEVICE_REQUEST_ },
    };
    UINT index, at;
    BOOL allRight = TRUE;
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        ULONG input[2], returned;
        LONG status;
        BOOL untouched = TRUE;
        input[0] = cases[index].input; input[1] = 0;
        Fill(output, UNTOUCHED, sizeof(output));
        status = Ask(driver, cases[index].code, input, cases[index].inputLength, output, cases[index].outputLength, &returned);
        for (at = 0; at < sizeof(output); at++) if (output[at] != UNTOUCHED) untouched = FALSE;
        if (status != cases[index].status || !untouched) {
            allRight = FALSE;
            Emit("RAWPTR: INFO not-refused "); Emit(cases[index].what); EmitNamedHex("status", (DWORD)status);
            EmitNamed("untouched", untouched); Emit("\r\n");
        }
    }
    Verdict(allRight, "requests-refused");
    EmitNamed("requests", (LONG)index); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Any position.
---------------------------------------------------------------------------*/
static void CheckReadPositions(HANDLE driver)
{
    static const LONG distances[] = { 0, -1, -5, -31, -32, -33, -511, -512, -513, -100000, 1, 100, 100000, (LONG)0x80000000, 0x7FFFFFFF };
    EXPOINTER_STATE state;
    TEST_ANSWER answer;
    UINT index;
    ULONG returned;
    BOOL allRight = TRUE;
    for (index = 0; index < sizeof(distances) / sizeof(distances[0]); index++) {
        LONG status = Start(driver, &state);                /* the newest position */
        BOOL sound;
        if (status >= 0) status = Read(driver, state.Position + (ULONG)distances[index], &answer, &returned);
        sound = status >= 0 && AnswerIsSound(&answer, returned);
        if (!sound) {
            allRight = FALSE;
            Emit("RAWPTR: INFO wrong-answer"); EmitNamed("distance", distances[index]); EmitNamedHex("status", (DWORD)status);
            EmitNamed("count", (LONG)answer.answer.Count); EmitNamed("returned", (LONG)returned); Emit("\r\n");
        }
    }
    Verdict(allRight, "read-positions"); EmitNamed("positions", (LONG)index); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Many listeners, many registrations, many threads.
---------------------------------------------------------------------------*/
static void CheckManyListeners(void)
{
    static HANDLE listeners[LISTENERS];
    EXPOINTER_STATE state;
    TEST_ANSWER answer;
    ULONG returned;
    UINT index, right = 0, step;
    for (index = 0; index < LISTENERS; index++) {
        if (OpenDriver(&listeners[index]) < 0) { listeners[index] = NULL; continue; }
        if (Start(listeners[index], &state) >= 0 && Read(listeners[index], state.Position, &answer, &returned) >= 0 &&
            AnswerIsSound(&answer, returned)) right++;
    }
    /* every seventh, and again, until all have ended: 7 and 64 share no divisor */
    for (step = 0; step < LISTENERS; step++) if (listeners[step * 7 % LISTENERS] != NULL) CloseHandle(listeners[step * 7 % LISTENERS]);
    Verdict(right == LISTENERS, "many-listeners"); EmitNamed("listeners", (LONG)right); Emit("\r\n");
}

static void CheckRegistrations(void)
{
    PFN_RegisterRawInputDevices registerDevices =
        (PFN_RegisterRawInputDevices)GetProcAddress(LoadLibraryW(L"user32.dll"), "RegisterRawInputDevices");
    TEST_RAWINPUTDEVICE mouse;
    UINT index, right = 0;
    mouse.usUsagePage = 1; mouse.usUsage = 2; mouse.hwndTarget = NULL;
    for (index = 0; index < REGISTRATIONS && registerDevices != NULL; index++) {
        mouse.dwFlags = 0;
        if (!registerDevices(&mouse, 1, sizeof(mouse))) continue;
        if (index % 8 == 0) Sleep(10);                      /* sometimes long enough for a mouse's packet */
        mouse.dwFlags = RIDEV_REMOVE;
        if (registerDevices(&mouse, 1, sizeof(mouse))) right++;
    }
    Verdict(right == REGISTRATIONS, "registrations"); EmitNamed("rounds", (LONG)right); Emit("\r\n");
}

static volatile BOOL g_stop;
typedef struct { ULONG seed, rounds, records, wrong; LONG lastStatus; } TEST_WORKER;

static ULONG NextRandom(ULONG *seed) { *seed = *seed * 1103515245UL + 12345UL; return *seed >> 16; }

static DWORD WINAPI Worker(PVOID parameter)
{
    TEST_WORKER *worker = (TEST_WORKER *)parameter;
    while (!g_stop) {
        HANDLE driver;
        EXPOINTER_STATE state = { 0, 0, 0, 0 };
        TEST_ANSWER answer;
        WCHAR name[NAME_CHARACTERS];
        ULONG steps = NextRandom(&worker->seed) % 40, returned, number;
        LONG status = OpenDriver(&driver);
        worker->rounds++;
        if (status < 0) { worker->wrong++; worker->lastStatus = status; continue; }
        while (steps-- != 0) {
            switch (NextRandom(&worker->seed) % 8) {
            case 0:
                status = Start(driver, &state);
                if (status >= 0 && state.MiceWatched == 0) worker->wrong++;
                break;
            case 1:
                number = NextRandom(&worker->seed) % EXPOINTER_MICE;
                status = Ask(driver, IOCTL_EXPOINTER_NAME, &number, sizeof(number), name, sizeof(name), &returned);
                if (status == STATUS_NO_SUCH_DEVICE_) status = 0;
                break;
            case 2:
                status = Read(driver, NextRandom(&worker->seed) << 16 | NextRandom(&worker->seed), &answer, &returned);
                if (status >= 0 && !AnswerIsSound(&answer, returned)) worker->wrong++;
                break;
            default:
                status = Read(driver, state.Position, &answer, &returned);
                if (status >= 0 && !AnswerIsSound(&answer, returned)) worker->wrong++;
                if (status >= 0) { worker->records += answer.answer.Count; state.Position = answer.answer.Position; }
                break;
            }
            if (status < 0) { worker->wrong++; worker->lastStatus = status; }
        }
        CloseHandle(driver);
    }
    return 0;
}

static void CheckStress(DWORD seconds)
{
    static TEST_WORKER workers[THREADS];
    HANDLE threads[THREADS];
    ULONG rounds = 0, records = 0, wrong = 0;
    LONG lastStatus = 0;
    DWORD begin = GetTickCount();
    UINT index;
    g_stop = FALSE;
    for (index = 0; index < THREADS; index++) {
        workers[index].seed = 0x2000 + index * 7919;
        threads[index] = CreateThread(NULL, 0, Worker, &workers[index], 0, NULL);
        if (threads[index] == NULL) wrong++;
    }
    while (GetTickCount() - begin < seconds * 1000) Sleep(50);
    g_stop = TRUE;
    for (index = 0; index < THREADS; index++) {
        if (threads[index] == NULL) continue;
        if (WaitForSingleObject(threads[index], 30000) != 0) wrong++;
        CloseHandle(threads[index]);
        rounds += workers[index].rounds; records += workers[index].records; wrong += workers[index].wrong;
        if (workers[index].lastStatus != 0) lastStatus = workers[index].lastStatus;
    }
    Verdict(wrong == 0 && rounds != 0, "stress");
    EmitNamed("seconds", (LONG)seconds); EmitNamed("rounds", (LONG)rounds); EmitNamed("records", (LONG)records);
    EmitNamed("wrong", (LONG)wrong); EmitNamedHex("last-status", (DWORD)lastStatus); Emit("\r\n");
}

/* "stress SECONDS" on the command line. */
static DWORD StressSeconds(void)
{
    const WCHAR *at = GetCommandLineW();
    static const WCHAR word[] = L"stress ";
    for (; *at != 0; at++) {
        UINT index = 0;
        DWORD seconds = 0;
        while (word[index] != 0 && at[index] == word[index]) index++;
        if (word[index] != 0) continue;
        for (at += index; *at >= '0' && *at <= '9'; at++) seconds = seconds * 10 + (*at - '0');
        return seconds != 0 ? seconds : STRESS_SECONDS;
    }
    return STRESS_SECONDS;
}

void WINAPI start(void)
{
    HANDLE driver = NULL;
    EXPOINTER_STATE state = { 0, 0, 0, 0 }, again = { 0, 0, 0, 0 };
    LONG status = OpenDriver(&driver), statusAgain;

    Verdict(status >= 0, "open"); EmitNamedHex("status", (DWORD)status); Emit("\r\n");
    if (status >= 0) {
        status = Start(driver, &state);
        statusAgain = Start(driver, &again);
        Verdict(status >= 0 && statusAgain >= 0 && state.MiceWatched != 0 && state.MiceUnwatched == 0 &&
                again.MiceWatched == state.MiceWatched && BitsSet(state.MiceNotSeenYet) <= state.MiceWatched, "start");
        EmitNamedHex("status", (DWORD)status); EmitNamed("watched", (LONG)state.MiceWatched);
        EmitNamed("unwatched", (LONG)state.MiceUnwatched); EmitNamedHex("not-seen-yet", state.MiceNotSeenYet); Emit("\r\n");
        CheckNames(driver, &state);
        CheckRequestsRefused(driver);
        CheckReadPositions(driver);
        CheckManyListeners();
        CheckRegistrations();
        CheckStress(StressSeconds());
        CloseHandle(driver);
    }
    Emit("RAWPTR: RESULT"); EmitNamed("pass", g_passed); EmitNamed("fail", g_failed); Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
