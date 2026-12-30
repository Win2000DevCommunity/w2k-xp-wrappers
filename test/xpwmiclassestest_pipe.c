/*===========================================================================
  xpwmiclassestest_pipe.c -- XPWMIC.EXE /nocom, continued: other programs that do not use
                             COM, and what can go wrong between them and the provider
                             host.

    - A program that begins with COM only after its first event: what it decides then,
      its security above all, nobody has decided for it before. (Windows XP, too.)
    - A source that is closed while a DLL is being unloaded.
    - Programs that do not keep to the rules of the pipe (include/exwmipipe.h): messages
      that are too short, too long, out of turn or of no known kind, events that are none,
      hundreds of connections with bytes of chance, an ordinary user, a program that does
      not read what the host tells it. Each loses its connection, and nobody else anything.
    - The host is ended while a program is connected and somebody listens.

  The programs are this one, /nocomprogram BEHAVIOUR.
===========================================================================*/
#include "xpwmiclassestest_nocom.h"
#include "exwmipipe.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, PVOID security, DWORD disposition, DWORD flags,
                                                 HANDLE template);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, PVOID buffer, DWORD bytes, DWORD *read, PVOID overlapped);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE file, const void *buffer, DWORD bytes, DWORD *written, PVOID overlapped);
__declspec(dllimport) BOOL    WINAPI PeekNamedPipe(HANDLE pipe, PVOID buffer, DWORD bytes, DWORD *read, DWORD *available, DWORD *left);
__declspec(dllimport) HANDLE  WINAPI OpenEventW(DWORD access, BOOL inherit, LPCWSTR name);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) BOOL    WINAPI GetProcessTimes(HANDLE process, LONGLONG *created, LONGLONG *ended, LONGLONG *kernel, LONGLONG *user);
__declspec(dllimport) VOID    WINAPI GetSystemTimeAsFileTime(LONGLONG *time);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) HRESULT WINAPI CoInitializeSecurity(PVOID descriptor, LONG count, PVOID services, PVOID reserved, DWORD authenticationLevel,
                                                          DWORD impersonationLevel, PVOID list, DWORD capabilities, PVOID reserved2);

#define PIPE_OPEN_FLAGS                 0x00110000u     /* SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION */
#define ERROR_BROKEN_PIPE_              109u
#define ERROR_PIPE_BUSY_                231u
#define ERROR_NO_DATA_                  232u
#define ERROR_PIPE_NOT_CONNECTED_       233u
#define SYNCHRONIZE_                    0x00100000u
#define EVENT_MODIFY_STATE_             0x0002u
#define PROCESS_QUERY_INFORMATION_      0x0400u
#define COINIT_APARTMENTTHREADED_       2u
#define SECONDS_UNTIL_WMI_IS_OLD        65u             /* the library's own limit is a minute */
#define FILE_TIMES_IN_SECOND            10000000

/* Each program's events have a number of their own for Thread. */
enum { BARE_PROGRAM = 71, GOOD_PROGRAM, HAND_WRITTEN, BESIDE_HANGING, HOST_ENDS };

/*---------------------------------------------------------------------------
  A state to begin with.
---------------------------------------------------------------------------*/
/* ExWmiPrv.exe's note that a host runs (modules/exwmiprv/exwmiprv.c): one that finds it
   there was begun after another had been ended, with queries nobody repeats, and counts
   every event as wanted. Without the note and that host the next one knows again whether
   somebody listens. */
void BeginWithNewHost(void)
{
    if (IS_WINDOWS_XP()) return;
    AllowPrivilege(L"SeDebugPrivilege");
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\ExWrapper\\WmiProviderHostRuns");
    LookAtHosts(TRUE);
    Sleep(2000);
}

void AwaitOldWmi(void)
{
    WBEM_OBJECT *service = FindOne(g_cimv2, L"SELECT ProcessId FROM Win32_Service WHERE Name='WinMgmt'");
    HANDLE process;
    LONGLONG created, now, unused;
    DWORD seconds;
    AllowPrivilege(L"SeDebugPrivilege");
    process = service != NULL ? OpenProcess(PROCESS_QUERY_INFORMATION_, FALSE, NumberIn(service, L"ProcessId")) : NULL;
    Release(service);
    if (IS_WINDOWS_XP() || process == NULL) return;
    if (GetProcessTimes(process, &created, &unused, &unused, &unused)) {
        GetSystemTimeAsFileTime(&now);
        seconds = now < created ? 0 : now - created > (LONGLONG)SECONDS_UNTIL_WMI_IS_OLD * FILE_TIMES_IN_SECOND ? SECONDS_UNTIL_WMI_IS_OLD
                                                                                                                : (DWORD)(now - created) / FILE_TIMES_IN_SECOND;
        if (seconds < SECONDS_UNTIL_WMI_IS_OLD) Info("WMI is young: seconds to wait", SECONDS_UNTIL_WMI_IS_OLD - seconds);
        Sleep((SECONDS_UNTIL_WMI_IS_OLD - seconds) * 1000);
    }
    CloseHandle(process);
}

/*---------------------------------------------------------------------------
  The pipe, without the library.
---------------------------------------------------------------------------*/
static HANDLE OpenPipe(void)
{
    WCHAR name[EVENT_NAME_CHARACTERS];
    HANDLE pipe = INVALID_HANDLE_VALUE_;
    DWORD tries;
    MakeEventName(name, EVENT_PIPE_NAME, NOCOM_NAMESPACE, NOCOM_PROVIDER);
    for (tries = 0; tries < 200; tries++) {
        pipe = CreateFileW(name, GENERIC_READ_ | GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, PIPE_OPEN_FLAGS, NULL);
        if (pipe != INVALID_HANDLE_VALUE_ || GetLastError() != ERROR_PIPE_BUSY_) break;
        Sleep(20);                              /* the host has not made the next one yet */
    }
    return pipe;
}

/* The host has closed its end within the time. What it says until then is read. */
static BOOL IsLetGo(HANDLE pipe, DWORD milliseconds)
{
    BYTE bytes[256];
    DWORD waited, available, read;
    for (waited = 0; waited < milliseconds; waited += 10) {
        if (!PeekNamedPipe(pipe, NULL, 0, NULL, &available, NULL)) {
            DWORD error = GetLastError();
            return error == ERROR_BROKEN_PIPE_ || error == ERROR_NO_DATA_ || error == ERROR_PIPE_NOT_CONNECTED_;
        }
        if (available != 0) ReadFile(pipe, bytes, available < sizeof(bytes) ? available : sizeof(bytes), &read, NULL);
        else Sleep(10);
    }
    return FALSE;
}

/* What a program sends: messages one behind the other. */
typedef struct { union { BYTE Bytes[2048]; LONGLONG Aligned; }; DWORD Count; } WORDS_OF_PROGRAM;

static void Say(WORDS_OF_PROGRAM *words, DWORD saidBytes, DWORD kind, const void *body, DWORD bodyBytes)
{
    PIPE_HEAD head = { saidBytes, kind };
    memcpy(words->Bytes + words->Count, &head, sizeof(head));
    if (bodyBytes != 0) memcpy(words->Bytes + words->Count + sizeof(head), body, bodyBytes);
    words->Count += PIPE_ALIGNED(sizeof(head) + bodyBytes);
}
static void SayNumber(WORDS_OF_PROGRAM *words, DWORD kind, DWORD number)
{
    DWORD body[2] = { number, 0 };
    Say(words, sizeof(PIPE_NUMBER), kind, body, sizeof(body));
}
static void SayClass(WORDS_OF_PROGRAM *words, LPCWSTR name)
{
    DWORD bytes = (Length(name) + 1) * sizeof(WCHAR);
    Say(words, PIPE_ALIGNED(sizeof(PIPE_HEAD) + bytes), PIPE_CLASS, name, bytes);
}

/* An event of the class of that number: Thread and Number. */
static PIPE_EVENT_MESSAGE *SayEvent(WORDS_OF_PROGRAM *words, DWORD classNumber, DWORD thread, DWORD number)
{
    static const WCHAR className[] = COUNTED, names[2][8] = { L"Thread", L"Number" };
    PIPE_EVENT_MESSAGE *message = (PIPE_EVENT_MESSAGE *)(words->Bytes + words->Count);
    BYTE *data = (BYTE *)&message->Data;
    DWORD values[2] = { thread, number }, place = EVENT_DATA_BYTES(2), index;
    message->ClassNumber = classNumber;
    message->Data.PropertyCount = 2;
    message->Data.ClassName = place;
    memcpy(data + place, className, sizeof(className));
    place += PIPE_ALIGNED(sizeof(className));
    for (index = 0; index < 2; index++) {
        DATA_PROPERTY *property = (DATA_PROPERTY *)(data + __builtin_offsetof(EVENT_DATA, Property)) + index;
        property->Type = CIM_UINT32_;
        property->Name = place;
        memcpy(data + place, names[index], sizeof(names[index]));
        place += PIPE_ALIGNED(sizeof(names[index]));
        property->Value = place;
        property->Count = 1;
        property->Bytes = sizeof(DWORD);
        memcpy(data + place, &values[index], sizeof(DWORD));
        place += 8;
    }
    message->Data.Bytes = place;
    message->Head.Bytes = PIPE_EVENT_BYTES + place;
    message->Head.Kind = PIPE_EVENT;
    words->Count += message->Head.Bytes;
    return message;
}

/*---------------------------------------------------------------------------
  Programs that do not keep to the rules.
---------------------------------------------------------------------------*/
static const LPCWSTR kBrokenRules[] = {
    L"no HELLO", L"another version", L"HELLO without its number", L"a length of 0", L"a length of 12", L"a length of 2 GB", L"a length of 4 GB",
    L"no known kind", L"a message of the host's", L"an event of no class", L"an event that is a head only", L"an event with a place outside",
    L"an event with two values in one place", L"an event with a head of its own size", L"HEARD without its number", L"a class without an end"
};
#define BROKEN_RULES (sizeof(kBrokenRules) / sizeof(kBrokenRules[0]))

static void SayWrongThing(WORDS_OF_PROGRAM *words, DWORD rule)
{
    PIPE_EVENT_MESSAGE *event;
    DATA_PROPERTY *properties;
    memset(words, 0, sizeof(*words));
    if (rule == 0) { SayClass(words, COUNTED); return; }
    if (rule == 1) { SayNumber(words, PIPE_HELLO, PIPE_VERSION + 1); return; }
    if (rule == 2) { Say(words, sizeof(PIPE_HEAD), PIPE_HELLO, NULL, 0); return; }
    SayNumber(words, PIPE_HELLO, PIPE_VERSION);
    SayClass(words, COUNTED);
    switch (rule) {
    case 3: Say(words, 0, PIPE_CLASS, COUNTED, 16); break;
    case 4: Say(words, 12, PIPE_CLASS, COUNTED, 16); break;
    case 5: Say(words, 0x7FFFFFF8u, PIPE_EVENT, COUNTED, 16); break;
    case 6: Say(words, 0xFFFFFFF8u, PIPE_EVENT, COUNTED, 16); break;
    case 7: SayNumber(words, 77, 0); break;
    case 8: SayNumber(words, PIPE_QUERY_ENDS, 1); break;
    case 9: SayEvent(words, 1, 0, 0); break;
    case 10: SayNumber(words, PIPE_EVENT, 0); break;
    case 11: SayEvent(words, 0, 0, 0)->Data.ClassName = 0x100000; break;
    case 12:
    case 13:
        event = SayEvent(words, 0, 0, 0);
        properties = (DATA_PROPERTY *)((BYTE *)&event->Data + __builtin_offsetof(EVENT_DATA, Property));
        if (rule == 12) properties[1].Value = properties[0].Value;
        else event->Data.Bytes += 8;                            /* longer than the message */
        break;
    case 14: Say(words, sizeof(PIPE_HEAD), PIPE_HEARD, NULL, 0); break;
    default:                                    /* the host puts an end there itself: a class nobody knows, then an event of no class */
        Say(words, 24, PIPE_CLASS, L"XPWMIC_X", 16);
        SayEvent(words, 2, 0, 0);
    }
}

static DWORD g_chance;
static DWORD Chance(DWORD below)
{
    g_chance = g_chance * 1103515245u + 12345u;
    return ((g_chance >> 8) & 0xFFFFFF) % below;
}

/* Good words with some bytes changed, or bytes of chance from the beginning on. */
static void SayAnything(WORDS_OF_PROGRAM *words)
{
    DWORD index, changes;
    memset(words, 0, sizeof(*words));
    if (Chance(4) == 0) {
        words->Count = 8 + Chance(1000);
        for (index = 0; index < words->Count; index++) words->Bytes[index] = (BYTE)Chance(256);
        return;
    }
    SayNumber(words, PIPE_HELLO, PIPE_VERSION);
    SayClass(words, COUNTED);
    for (index = Chance(5); index != 0; index--) SayEvent(words, 0, 0, index);
    for (changes = Chance(6); changes != 0; changes--) {
        index = sizeof(PIPE_NUMBER) + Chance(words->Count - sizeof(PIPE_NUMBER));
        if (Chance(2) == 0) words->Bytes[index] = (BYTE)Chance(256);
        else *(DWORD *)(words->Bytes + (index & ~3u)) = Chance(4096);
    }
    if (Chance(4) == 0) words->Count -= Chance(words->Count);
}

/* The next event of a program's, or 0. */
static DWORD NextNumber(WBEM_ENUMERATOR *events, LONG milliseconds)
{
    WBEM_OBJECT *event = NextEvent(events, milliseconds);
    DWORD number = event != NULL ? NumberIn(event, L"Number") : 0;
    Release(event);
    return number;
}

#define CONNECTIONS_OF_CHANCE   400u
static void CheckBrokenRules(WBEM_SERVICES *services)
{
    static WORDS_OF_PROGRAM words;
    WBEM_ENUMERATOR *events, *handWritten;
    HANDLE source, object, pipe;
    HOSTS before, after;
    DWORD index, written, notConnected = 0;

    g_part = "nocom broken rules";
    source = g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, FALSE, 0, 0, NULL, NULL);
    object = g_library.CreateWithFormat(source, COUNTED, 0, COUNTED_FORMAT);
    events = ListenTo(services, L"SELECT * FROM " COUNTED L" WHERE Thread = 72");
    handWritten = ListenTo(services, L"SELECT * FROM " COUNTED L" WHERE Thread = 73");
    if (events == NULL || handWritten == NULL) return;
    Check(AwaitActive(object, TRUE, 20000), "a program that keeps to the rules", 0);
    before = LookAtHosts(FALSE);

    for (index = 0; index < BROKEN_RULES; index++) {
        pipe = OpenPipe();
        if (!CheckNamed(pipe != INVALID_HANDLE_VALUE_, "another connects:", kBrokenRules[index], GetLastError())) continue;
        SayWrongThing(&words, index);
        WriteFile(pipe, words.Bytes, words.Count, &written, NULL);
        CheckNamed(IsLetGo(pipe, 5000), "it is let go for", kBrokenRules[index], GetLastError());
        CloseHandle(pipe);
    }
    pipe = OpenPipe();
    memset(&words, 0, sizeof(words));
    SayNumber(&words, PIPE_HELLO, PIPE_VERSION);
    SayClass(&words, COUNTED);
    SayEvent(&words, 0, HAND_WRITTEN, 5);
    for (index = 0; index < words.Count; index += 7)            /* in pieces, none of them a message */
        WriteFile(pipe, words.Bytes + index, words.Count - index < 7 ? words.Count - index : 7, &written, NULL);
    Same("the event of one that knows them comes", NextNumber(handWritten, 20000), 5);
    Same("and it may stay", (DWORD)IsLetGo(pipe, 1000), 0);
    CloseHandle(pipe);

    g_chance = GetTickCount();
    Info("the number chance begins with", g_chance);
    for (index = 0; index < CONNECTIONS_OF_CHANCE; index++) {
        pipe = OpenPipe();
        if (pipe == INVALID_HANDLE_VALUE_) { notConnected++; continue; }
        SayAnything(&words);
        WriteFile(pipe, words.Bytes, words.Count, &written, NULL);
        if (Chance(3) == 0) IsLetGo(pipe, 50);
        CloseHandle(pipe);
    }
    Same("connections that were refused", notConnected, 0);
    g_library.SetAndCommit(object, 0, GOOD_PROGRAM, 6, L"still here");
    Same("the good program's event comes", NextNumber(events, 20000), 6);
    Sleep(3000);
    after = LookAtHosts(FALSE);
    Same("the host is the same", after.ProcessId, before.ProcessId);
    Check(after.Handles <= before.Handles + 30, "its handles", after.Handles);
    Info("... before", before.Handles);
    Check(after.Kilobytes <= before.Kilobytes + 1024, "its kilobytes", after.Kilobytes);
    Info("... before", before.Kilobytes);
    Release(handWritten);
    Release(events);
    g_library.Destroy(object);
    g_library.Disconnect(source);
}

/* What an ordinary user may do: find out that the provider is there. Everything as it should be: 7. */
static DWORD RunAsOrdinaryUser(void)
{
    WCHAR name[EVENT_NAME_CHARACTERS];
    WORDS_OF_PROGRAM words;
    HANDLE ready, pipe;
    DWORD result = 0, written;
    MakeEventName(name, EVENT_READY_NAME, NOCOM_NAMESPACE, NOCOM_PROVIDER);
    ready = OpenEventW(SYNCHRONIZE_, FALSE, name);
    if (ready != NULL && WaitForSingleObject(ready, 0) == WAIT_OBJECT_0_) result |= 1;
    if (OpenEventW(EVENT_MODIFY_STATE_, FALSE, name) == NULL) result |= 2;
    pipe = OpenPipe();
    memset(&words, 0, sizeof(words));
    SayNumber(&words, PIPE_HELLO, PIPE_VERSION);
    SayClass(&words, COUNTED);
    if (pipe == INVALID_HANDLE_VALUE_ || !WriteFile(pipe, words.Bytes, words.Count, &written, NULL) || IsLetGo(pipe, 10000)) result |= 4;
    return result;
}

static void CheckOrdinaryUser(WBEM_SERVICES *services)
{
    WBEM_ENUMERATOR *events;
    HANDLE source, object;
    DWORD exitCode = 0;
    g_part = "nocom an ordinary user";
    source = g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, FALSE, 0, 0, NULL, NULL);
    object = g_library.CreateWithFormat(source, COUNTED, 0, COUNTED_FORMAT);
    events = ListenTo(services, L"SELECT * FROM " COUNTED);
    Check(AwaitActive(object, TRUE, 20000), "somebody listens", 0);
    if (RunAsNewUser(L"/nocomprogram user", &exitCode)) Same("he sees the provider, cannot change that, and gives no events", exitCode, 7);
    Release(events);
    g_library.Destroy(object);
    g_library.Disconnect(source);
}

/*---------------------------------------------------------------------------
  Programs that hang: one does not read what the host tells it, the other never says whether
  somebody may listen. As on Windows XP nobody new may then, for nobody has said that he may.
  Who listens already gets his events here; Windows XP takes the silence as a refusal and ends
  his listening, too.
---------------------------------------------------------------------------*/
/* So many classes that the answers do not fit into the pipe. */
#define CLASSES_OF_HANGING_PROGRAM 6000u
static DWORD RunAsHangingProgram(void)
{
    static WORDS_OF_PROGRAM words;
    HANDLE pipe = OpenPipe();
    DWORD index, written;
    SayNumber(&words, PIPE_HELLO, PIPE_VERSION);
    if (pipe == INVALID_HANDLE_VALUE_ || !WriteFile(pipe, words.Bytes, words.Count, &written, NULL)) return 1;
    for (index = 0; index < CLASSES_OF_HANGING_PROGRAM; index++) {              /* the last ones never get through */
        words.Count = 0;
        SayClass(&words, COUNTED);
        if (!WriteFile(pipe, words.Bytes, words.Count, &written, NULL)) return 2;
    }
    Sleep(0xFFFFFFFFu);
    return 0;
}

static HRESULT WINAPI NeverAnswer(HANDLE source, DWORD message, PVOID user, PVOID data)
{
    (void)source; (void)user; (void)data;
    if (message == 4) Sleep(0xFFFFFFFFu);                                       /* ESM_ACCESS_CHECK */
    return S_OK_;
}

static DWORD RunAsSilentProgram(void)
{
    if (FindLibrary() != LIBRARY_FUNCTIONS) return 1;
    if (g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, FALSE, 0, 0, NULL, NeverAnswer) == NULL) return 2;
    Sleep(0xFFFFFFFFu);
    return 0;
}

/* From a new listener's beginning until it gets the first event of a program that sends
   one after the other. */
static DWORD MillisecondsToFirstEvent(WBEM_SERVICES *services, HANDLE object)
{
    DWORD start = GetTickCount(), number, tries;
    WBEM_ENUMERATOR *events = ListenTo(services, L"SELECT * FROM " COUNTED L" WHERE Thread = 74");
    for (number = 0, tries = 1; events != NULL && number == 0 && tries < 200; tries++) {
        g_library.SetAndCommit(object, 0, BESIDE_HANGING, tries, L"beside one that hangs");
        number = NextNumber(events, 200);
    }
    Check(number != 0, "a listener gets an event", tries);
    Release(events);
    return GetTickCount() - start;
}

/* A new listener is refused, after so many milliseconds. */
static void CheckNobodyMayListen(WBEM_SERVICES *services, const char *check, DWORD atLeast, DWORD atMost)
{
    BSTR language = SysAllocString(L"WQL"), query = SysAllocString(L"SELECT * FROM " COUNTED L" WHERE Thread = 75");
    WBEM_ENUMERATOR *events = NULL;
    WBEM_OBJECT *event = NULL;
    ULONG count = 0;
    DWORD start = GetTickCount(), milliseconds;
    HRESULT result = services->Methods->ExecNotificationQuery(services, language, query, WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_,
                                                              NULL, (PVOID *)&events);
    if (EXWMI_SUCCEEDED(result)) {
        GiveIdentity(events);
        result = events->Methods->Next(events, 20000, 1, &event, &count);
    }
    milliseconds = GetTickCount() - start;
    Same("a new listener learns", (DWORD)result, 0x80041001);                   /* WBEM_E_FAILED */
    Check(milliseconds >= atLeast && milliseconds < atMost, check, milliseconds);
    Release(event);
    Release(events);
    SysFreeString(query);
    SysFreeString(language);
}

static void CheckHangingProgram(WBEM_SERVICES *services, LPCWSTR behaviour, const char *part)
{
    WBEM_ENUMERATOR *others;
    HANDLE source, object, child;
    DWORD childId, exitCode = 0, milliseconds, tries;
    g_part = part;
    source = ConnectSource(NULL, NULL);
    object = g_library.CreateWithFormat(source, COUNTED, 0, COUNTED_FORMAT);
    others = ListenTo(services, L"SELECT * FROM " COUNTED L" WHERE Thread = 74");
    milliseconds = MillisecondsToFirstEvent(services, object);
    Info("milliseconds without it", milliseconds);
    child = StartSelf(behaviour, &childId);
    if (!Check(child != NULL, "it is started", GetLastError())) return;
    Same("it hangs", WaitForSingleObject(child, 5000), 258);
    GetExitCodeProcess(child, &exitCode);
    Same("... and has not ended", exitCode, 259);
    CheckNobodyMayListen(services, "... after milliseconds", 4000, 12000);
    CheckNobodyMayListen(services, "... once it is known that it hangs", 0, IS_WINDOWS_XP() ? 12000 : 3000);
    while (NextNumber(others, 500) != 0) { }
    for (tries = 0; tries < 20 && NextNumber(others, 500) == 0; tries++) g_library.SetAndCommit(object, 0, BESIDE_HANGING, 1, L"for one that has begun before");
    if (IS_WINDOWS_XP()) Info("who listens already gets his events", tries < 20);
    else Check(tries < 20, "who listens already gets his events", tries);
    TerminateProcess(child, 0);
    WaitForSingleObject(child, 5000);
    CloseHandle(child);
    Sleep(1000);
    milliseconds = MillisecondsToFirstEvent(services, object);
    Check(milliseconds < 6000, "milliseconds after it", milliseconds);
    Release(others);
    g_library.Destroy(object);
    g_library.Disconnect(source);
}

/*---------------------------------------------------------------------------
  Programs that keep to the rules.
---------------------------------------------------------------------------*/
/* The first thing it does is an event; COM comes later. 0: everything went well. */
static DWORD RunAsBareProgram(void)
{
    HANDLE source, object;
    HRESULT result;
    if (FindLibrary() != LIBRARY_FUNCTIONS) return 1;
    source = g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, FALSE, 0, 0, NULL, NULL);
    object = g_library.CreateWithFormat(source, COUNTED, 0, COUNTED_FORMAT);
    if (object == NULL || !AwaitActive(object, TRUE, 20000)) return 2;
    Sleep(2000);                                /* on Windows XP it counts as active before the provider has come */
    if (!g_library.SetAndCommit(object, 0, BARE_PROGRAM, 1, L"before COM")) return 3;
    Sleep(1000);
    result = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED_);
    if (result != S_OK_) return (DWORD)result;
    result = CoInitializeSecurity(NULL, -1, NULL, NULL, 1, 1, NULL, 0, NULL);
    if (result != S_OK_) return (DWORD)result;                  /* RPC_E_TOO_LATE: somebody has decided it before */
    if (!g_library.SetAndCommit(object, 0, BARE_PROGRAM, 2, L"after COM")) return 4;
    g_library.Destroy(object);
    g_library.Disconnect(source);
    CoUninitialize();
    return 0;
}

static void CheckBareProgram(WBEM_SERVICES *services)
{
    WBEM_ENUMERATOR *events = ListenTo(services, L"SELECT * FROM " COUNTED L" WHERE Thread = 71");
    HANDLE child;
    DWORD childId, exitCode = 0;
    g_part = "nocom before COM";
    if (events == NULL) return;
    child = StartSelf(L"/nocomprogram bare", &childId);
    if (Check(child != NULL, "a program is started", GetLastError())) {
        if (IS_WINDOWS_XP()) Info("its event before COM", NextNumber(events, 30000));       /* there it may stay in the buffer */
        else Same("its event before COM", NextNumber(events, 30000), 1);
        if (IS_WINDOWS_XP()) Info("... and the one after", NextNumber(events, 30000));
        else Same("... and the one after", NextNumber(events, 30000), 2);
        Same("it ends", WaitForSingleObject(child, 60000), WAIT_OBJECT_0_);
        GetExitCodeProcess(child, &exitCode);
        Same("nobody has decided anything about COM for it", exitCode, 0);
        CloseHandle(child);
    }
    Release(events);
}

/* While a DLL is loaded or unloaded no thread of the process can end: the lock that keeps
   it from that is taken here. */
static PVOID LoaderLock(void)
{
    BYTE *environment;                          /* the process's block: PEB.LoaderLock is at A0h on both systems */
    __asm__("movl %%fs:0x30, %0" : "=r"(environment));
    return *(PVOID *)(environment + 0xA0);
}

static void CheckClosedWhileUnloading(void)
{
    HANDLE source;
    DWORD milliseconds;
    g_part = "nocom closed while a DLL is unloaded";
    source = g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, FALSE, 0, 0, NULL, NULL);
    Sleep(1000);
    EnterCriticalSection(LoaderLock());
    milliseconds = GetTickCount();
    g_library.Disconnect(source);
    milliseconds = GetTickCount() - milliseconds;
    LeaveCriticalSection(LoaderLock());
    Check(milliseconds < 5000, "milliseconds", milliseconds);
}

/*---------------------------------------------------------------------------
  The host is ended.
---------------------------------------------------------------------------*/
static void CheckEndOfHost(WBEM_SERVICES *services)
{
    WBEM_ENUMERATOR *first, *second;
    HANDLE source, counted, everything;
    LONG stops, queries;
    DWORD ended;
    g_part = "nocom the host ended";
    memset(&g_told, 0, sizeof(g_told));
    source = g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, FALSE, 0, 0, &g_told, TakeMessage);
    counted = g_library.CreateWithFormat(source, COUNTED, 0, COUNTED_FORMAT);
    everything = g_library.CreateWithFormat(source, EVERYTHING, 0, L"Number!u!");
    first = ListenTo(services, L"SELECT * FROM " COUNTED L" WHERE Thread = 75");
    if (first == NULL) return;
    Check(AwaitActive(counted, TRUE, 20000), "somebody listens", 0);
    g_library.SetAndCommit(counted, 0, HOST_ENDS, 1, L"before");
    Same("an event", NextNumber(first, 20000), 1);

    /* nobody asks for anything new: ExWrapper's service sees to it */
    stops = g_told.Stops;
    queries = g_told.NewQueries;
    Check(LookAtHosts(TRUE).Processes != 0, "the host is ended", 0);
    ended = GetTickCount();
    Check(Await(&g_told.Stops, stops + 1, 20000), "the program is told to stop", (DWORD)g_told.Stops);
    Check(Await(&g_told.NewQueries, queries + 1, 60000), "... and of its listener again", (DWORD)g_told.NewQueries);
    Info("milliseconds until then", GetTickCount() - ended);
    Check(AwaitActive(counted, TRUE, 20000), "his events are wanted", 0);
    Check(AwaitActive(everything, FALSE, 20000), "nobody else's are", 0);
    g_library.SetAndCommit(counted, 0, HOST_ENDS, 2, L"after");
    Same("he gets the next one", NextNumber(first, 20000), 2);

    /* a new listener comes before the service has seen to it */
    g_part = "nocom the host ended, a new listener";
    Check(LookAtHosts(TRUE).Processes != 0, "the host is ended", 0);
    second = ListenTo(services, L"SELECT * FROM " EVERYTHING);
    if (second != NULL) {
        Check(AwaitActive(everything, TRUE, 60000), "his events are wanted", 0);
        Check(AwaitActive(counted, TRUE, 20000), "... and the first one's again", 0);
        Sleep(10000);                           /* now the service has seen to it, too */
        g_library.SetAndCommit(counted, 0, HOST_ENDS, 3, L"after that");
        Same("the first gets the next one", NextNumber(first, 20000), 3);
        g_library.SetAndCommit(everything, 0, 4);
        Same("and the new one his", NextNumber(second, 20000), 4);
        Same("one of each", NextNumber(first, 1000) + NextNumber(second, 1000), 0);
        Release(second);
    }
    Release(first);
    g_library.Destroy(everything);
    g_library.Destroy(counted);
    g_library.Disconnect(source);
    BeginWithNewHost();
}

/*---------------------------------------------------------------------------
  The part.
---------------------------------------------------------------------------*/
DWORD RunAsNoComProgram(LPCWSTR behaviour)
{
    switch (behaviour[0]) {
    case 'b': return RunAsBareProgram();
    case 'u': return RunAsOrdinaryUser();
    case 'h': return RunAsHangingProgram();
    case 's': return RunAsSilentProgram();
    default:  return 99;
    }
}

void CheckSilentProgram(WBEM_SERVICES *services)
{
    CheckHangingProgram(services, L"/nocomprogram silent", "nocom a program that does not answer");
}

void CheckOtherPrograms(WBEM_SERVICES *services)
{
    CheckBareProgram(services);
    CheckSilentProgram(services);
    if (IS_WINDOWS_XP()) return;                /* the pipe has another language there */
    CheckClosedWhileUnloading();
    CheckBrokenRules(services);
    CheckOrdinaryUser(services);
    CheckHangingProgram(services, L"/nocomprogram hangs", "nocom a program that hangs");
    CheckEndOfHost(services);
}
