/*===========================================================================
  exadvapi_serviceevents_hostdriver.c -- what the service controller tells WMI
  (modules/exadvapi/exadvapi_serviceevents.c) inside a model of services.exe, with real
  threads, on the build host; exadvapi_serviceevents_hosttest.py builds it 32-bit with
  the sanitizers and runs it, once for each language.

  The module's own source is part of this file. Around it stand
      * the controller: its imports, which the module redirects, and the two routines of
        its interface the module takes;
      * the event log's service, which may not be there yet;
      * the services' registry keys, the users who ask, the texts of filemgmt.dll;
      * WMI's library ncobjapi.dll, whose functions write down each event as a line:
        its class, and every property with its value.

  Output: "FAIL ..." for a check that fails, "RESULT checks failures" at the end.
  Usage: exadvapi_serviceevents_hostdriver LANGUAGE ROUNDS SEED
         LANGUAGE is the number of Windows' language; 0: English without filemgmt.dll,
         1: French without user32.dll
===========================================================================*/
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../../modules/exadvapi/exadvapi_serviceevents.c"

static int g_checks, g_failures;
static void Check(int isGood, const char *what, int value)
{
    __sync_add_and_fetch(&g_checks, 1);
    if (isGood) return;
    if (__sync_add_and_fetch(&g_failures, 1) <= 40) printf("FAIL %s (%d)\n", what, value);
    fflush(stdout);
}

/*---------------------------------------------------------------------------
  Objects that can be waited for, threads, memory.
---------------------------------------------------------------------------*/
typedef struct { int IsSet; } MODEL_OBJECT;
static pthread_mutex_t g_objectLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_objectChanged = PTHREAD_COND_INITIALIZER;
static MODEL_OBJECT    g_automaticStart;        /* the controller's first thread: set when it has ended */
static int             g_reportThreadIsIdle;    /* it waits for the next report */
static int             g_controllerWaits;       /* how often another thread had to wait */
static __thread int    g_isReportThread;
static __thread DWORD  g_lastError;
static int volatile    g_threadsFail, g_memoryFails;

DWORD GetLastError(void)        { return g_lastError; }
void  SetLastError(DWORD error) { g_lastError = error; }

HANDLE CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name)
{
    MODEL_OBJECT *event = (MODEL_OBJECT *)calloc(1, sizeof(*event));
    if (security != NULL || manualReset || initialState || name != NULL) abort();
    return event;
}
BOOL SetEvent(HANDLE event)
{
    pthread_mutex_lock(&g_objectLock);
    ((MODEL_OBJECT *)event)->IsSet = 1;
    g_reportThreadIsIdle = 0;
    pthread_cond_broadcast(&g_objectChanged);
    pthread_mutex_unlock(&g_objectLock);
    return TRUE;
}
DWORD WaitForSingleObject(HANDLE object, DWORD milliseconds)
{
    MODEL_OBJECT *waited = (MODEL_OBJECT *)object;
    DWORD result;
    pthread_mutex_lock(&g_objectLock);
    if (milliseconds != 0 && !g_isReportThread) g_controllerWaits++;
    while (!waited->IsSet && milliseconds != 0) {
        if (g_isReportThread) {
            g_reportThreadIsIdle = 1;
            pthread_cond_broadcast(&g_objectChanged);
        }
        pthread_cond_wait(&g_objectChanged, &g_objectLock);
    }
    result = waited->IsSet ? 0 : 258;
    if (waited != &g_automaticStart) waited->IsSet = 0;         /* the event resets itself */
    pthread_mutex_unlock(&g_objectLock);
    return result;
}
BOOL CloseHandle(HANDLE object) { (void)object; return TRUE; }

/* Everything that has been noted has been told. */
static void AwaitReports(void)
{
    pthread_mutex_lock(&g_objectLock);
    while (!g_reportThreadIsIdle) pthread_cond_wait(&g_objectChanged, &g_objectLock);
    pthread_mutex_unlock(&g_objectLock);
}

void InitializeCriticalSection(CRITICAL_SECTION_ *section) { pthread_mutex_init((pthread_mutex_t *)section, NULL); }
void EnterCriticalSection(CRITICAL_SECTION_ *section)      { pthread_mutex_lock((pthread_mutex_t *)section); }
void LeaveCriticalSection(CRITICAL_SECTION_ *section)      { pthread_mutex_unlock((pthread_mutex_t *)section); }
_Static_assert(sizeof(pthread_mutex_t) <= sizeof(CRITICAL_SECTION_), "a mutex fits into a critical section");
LONG InterlockedExchange(LONG volatile *target, LONG value) { return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST); }

static void *RunThread(void *parameter)
{
    (void)parameter;
    g_isReportThread = 1;
    ReportThread(NULL);
    return NULL;
}
HANDLE CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter, DWORD flags, DWORD *threadId)
{
    pthread_t thread;
    (void)security; (void)stack; (void)flags;
    if (routine != ReportThread || parameter != NULL) abort();
    if (g_threadsFail > 0) { g_threadsFail--; g_lastError = 8; return NULL; }
    *threadId = 1;
    if (pthread_create(&thread, NULL, RunThread, NULL) != 0) abort();
    pthread_detach(thread);
    return (HANDLE)1;
}
HANDLE GetCurrentThread(void) { return (HANDLE)-2; }
static DWORD g_lastThreadId = 100;
DWORD GetCurrentThreadId(void)
{
    static __thread DWORD id;
    if (id == 0) id = __sync_add_and_fetch(&g_lastThreadId, 4);
    return id;
}

static __thread PVOID t_slots[4];
DWORD TlsAlloc(void)                       { static DWORD next; return next++; }
PVOID TlsGetValue(DWORD index)             { g_lastError = 0; return t_slots[index]; }     /* as Windows': the last error is lost */
BOOL  TlsSetValue(DWORD index, PVOID value) { t_slots[index] = value; return TRUE; }

static int volatile g_blocks;
PVOID LocalAlloc(UINT flags, SIZE_T bytes)
{
    if (flags != LMEM_ZEROINIT_) abort();
    if (g_memoryFails > 0) { g_memoryFails--; g_lastError = 8; return NULL; }
    __sync_add_and_fetch(&g_blocks, 1);
    return calloc(1, bytes);
}
PVOID LocalFree(PVOID memory)
{
    if (memory != NULL) __sync_sub_and_fetch(&g_blocks, 1);
    free(memory);
    return NULL;
}

/*---------------------------------------------------------------------------
  Texts.
---------------------------------------------------------------------------*/
static DWORD Length(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}
static int IsText(LPCWSTR text, const char *expected)
{
    for (; *expected != 0; text++, expected++) if (*text != (WCHAR)(unsigned char)*expected) return 0;
    return *text == 0;
}
static void Widen(const char *text, WCHAR *wide)
{
    do *wide++ = (WCHAR)(unsigned char)*text; while (*text++ != 0);
}
/* In a line of the test's: other characters than ASCII's as "\x00e9". */
static char *Append(char *line, LPCWSTR text)
{
    if (text == NULL) return line + sprintf(line, "<none>");
    for (; *text != 0; text++) line += *text >= 0x20 && *text < 0x7F ? sprintf(line, "%c", (char)*text) : sprintf(line, "\\x%04x", *text);
    return line;
}

/*---------------------------------------------------------------------------
  Languages: filemgmt.dll's words, and what turns them into small letters.
---------------------------------------------------------------------------*/
typedef struct { DWORD Language; const char *Words[7]; const char *Expected[7]; } LANGUAGE;
/* start, stop, pause, resume; started, stopped, paused */
static const LANGUAGE kLanguages[] = {
    { 0x040C, { "D\xE9marrer", "Arr\xEAter", "Suspendre", "Reprendre", "D\xE9marr\xE9", "Arr\xEAt\xE9", "Suspendu" },
              { "d\\x00e9marrer", "arr\\x00eater", "suspendre", "reprendre", "d\\x00e9marr\\x00e9", "arr\\x00eat\\x00e9", "suspendu" } },
    { 0x0407, { "Starten", "Beenden", "Anhalten", "Fortsetzen", "Gestartet", "Beendet", "Angehalten" },
              { "starten", "beenden", "anhalten", "fortsetzen", "gestartet", "beendet", "angehalten" } },
    /* a console without some of the words */
    { 0x0415, { "Uruchom", "", "Wstrzymaj", "", "", "Zatrzymano", "Wstrzymano" },
              { "uruchom", "stop", "wstrzymaj", "continue", "running", "zatrzymano", "wstrzymano" } },
};
static const char *const kEnglish[7] = { "start", "stop", "pause", "continue", "running", "stopped", "paused" };
static const UINT kWordIds[7] = { 32875, 32877, 32879, 32881, 105, 106, 107 };
enum { WORD_START, WORD_STOP, WORD_PAUSE, WORD_CONTINUE, WORD_RUNNING, WORD_STOPPED, WORD_PAUSED };

static DWORD g_language;                        /* 0: English, no filemgmt.dll; 1: no user32.dll */
static const LANGUAGE *g_words;
static int g_consoleFile, g_consoleLoaded;

WORD GetUserDefaultUILanguage(void) { return (WORD)(g_language == 0 ? 0x0409 : g_language == 1 ? 0x040C : g_language); }
static const char *Word(int word) { return g_words != NULL ? g_words->Expected[word] : kEnglish[word]; }

HMODULE LoadLibraryExW(LPCWSTR fileName, HANDLE file, DWORD flags)
{
    if (!IsText(fileName, "filemgmt.dll") || file != NULL || flags != LOAD_AS_DATA) abort();
    Check(PRIMARY_LANGUAGE(GetUserDefaultUILanguage()) != LANGUAGE_ENGLISH, "an English Windows needs no words of the console", 0);
    if (g_words == NULL) return NULL;
    g_consoleLoaded++;
    return (HMODULE)&g_consoleFile;
}
static INT ModelLoadString(HMODULE module, UINT id, LPWSTR buffer, INT characters)
{
    int word;
    if (module != (HMODULE)&g_consoleFile || characters != 64) abort();
    for (word = 0; word < 7 && kWordIds[word] != id; word++) { }
    if (word == 7) abort();
    Widen(g_words->Words[word], buffer);
    return (INT)Length(buffer);
}
INT LCMapStringW(DWORD locale, DWORD flags, LPCWSTR source, INT sourceLength, LPWSTR target, INT targetLength)
{
    INT index;
    if (locale != LOCALE_SYSTEM_DEFAULT_ || flags != LCMAP_LOWERCASE_ || source != target || sourceLength != targetLength) abort();
    for (index = 0; index < sourceLength; index++)
        if ((source[index] >= 'A' && source[index] <= 'Z') || (source[index] >= 0xC0 && source[index] <= 0xDE && source[index] != 0xD7))
            target[index] = (WCHAR)(source[index] + 0x20);
    return sourceLength;
}

/*---------------------------------------------------------------------------
  The services' keys: a service "S5" is shown as "Service number 5"; what a name ends
  with says what its key lacks.
---------------------------------------------------------------------------*/
static int g_servicesKey, g_openKeys;
typedef struct { WCHAR Service[300]; } MODEL_KEY;
LONG RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *opened)
{
    MODEL_KEY *made;
    if (options != 0 || access != KEY_QUERY_VALUE_) abort();
    if (key == HKEY_LOCAL_MACHINE_) {
        if (!IsText(subKey, "SYSTEM\\CurrentControlSet\\Services")) abort();
        *opened = &g_servicesKey;
        __sync_add_and_fetch(&g_openKeys, 1);
        return 0;
    }
    if (key != &g_servicesKey) abort();
    if (subKey[0] != 'S') return 2;
    made = (MODEL_KEY *)calloc(1, sizeof(*made));
    memcpy(made->Service, subKey, Length(subKey) * 2);
    *opened = made;
    __sync_add_and_fetch(&g_openKeys, 1);
    return 0;
}
LONG RegCloseKey(HANDLE key)
{
    if (key != &g_servicesKey) free(key);
    __sync_sub_and_fetch(&g_openKeys, 1);
    return 0;
}
LONG RegQueryValueExW(HANDLE key, LPCWSTR name, DWORD *reserved, DWORD *type, PVOID data, DWORD *bytes)
{
    const WCHAR *service = ((MODEL_KEY *)key)->Service;
    WCHAR last = service[Length(service) - 1], value[2200] = { 0 };
    char text[340];
    DWORD length, index;
    if (reserved != NULL) abort();
    *type = REG_SZ_;
    if (IsText(name, "DisplayName")) {
        if (last == 'n') return 2;                              /* it has none     */
        if (last == 'x') *type = 4;                             /* ... or a number */
        if (last == 'e') *type = REG_EXPAND_SZ_;
        for (index = 0; service[index] != 0; index++) text[index] = (char)service[index];
        text[index] = 0;
        Widen("Service number ", value);
        Widen(text + 1, value + 15);
        if (last == 'l') for (index = 0; index < 2000; index++) value[index] = 'L';             /* too long */
        if (last == 'v') value[0] = 0;                          /* empty */
    } else {
        if (!IsText(name, "ObjectName")) abort();
        if (last == 'n') return 2;
        Widen(".\\user", value);
    }
    length = (Length(value) + (last == 'z' ? 0 : 1)) * 2;       /* 'z': without its NUL */
    if (data == NULL) {
        *bytes = length;
        return 0;
    }
    if (*bytes < length) return 234;
    memcpy(data, value, length);
    *bytes = length;
    return 0;
}

/*---------------------------------------------------------------------------
  The user whose request a thread serves.
---------------------------------------------------------------------------*/
static __thread int g_user;                     /* 0: RPC cannot tell; 1: he has no token */
static __thread int g_isImpersonating;
static LONG ModelImpersonate(PVOID binding)
{
    if (binding != NULL) abort();
    if (g_user == 0) return 1764;
    g_isImpersonating = 1;
    return 0;
}
static LONG ModelRevert(void) { g_isImpersonating = 0; return 0; }
BOOL OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token)
{
    if (thread != (HANDLE)-2 || access != TOKEN_QUERY_ || !openAsSelf || !g_isImpersonating) abort();
    if (g_user == 1) return FALSE;
    *token = (HANDLE)(ULONG_PTR)(0x1000 + g_user);
    return TRUE;
}
BOOL GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD bytes, DWORD *needed)
{
    if (informationClass != TOKEN_USER_CLASS || bytes < 76 || g_isImpersonating) abort();
    *(PVOID *)information = token;
    *needed = 36;
    return TRUE;
}
BOOL ConvertSidToStringSidW(PVOID sid, LPWSTR *text)
{
    char digits[40];
    sprintf(digits, "S-1-5-21-%u", (unsigned)(ULONG_PTR)sid - 0x1000);
    *text = (LPWSTR)LocalAlloc(LMEM_ZEROINIT_, sizeof(digits) * 2);
    if (*text == NULL) return FALSE;
    Widen(digits, *text);
    return TRUE;
}

/*---------------------------------------------------------------------------
  ncobjapi.dll: an event becomes a line.
---------------------------------------------------------------------------*/
#define LINES_AT_MOST   40000
#define LINE_BYTES      2400
static char           *g_lines[LINES_AT_MOST];
static int volatile    g_lineCount;
static int volatile    g_isListening = 1, g_libraryIsMissing;
static int             g_hangs;                 /* changed while a thread looks at it */
static int             g_libraryLoads, g_connections, g_objectCount, g_library_;
typedef struct { char ClassName[64], Format[128]; } MODEL_EVENT;

static HANDLE ModelConnect(LPCWSTR namespaceName, LPCWSTR provider, BOOL isBatched, DWORD bufferBytes, DWORD latency, PVOID user, PVOID callback)
{
    if (!IsText(namespaceName, "root\\cimv2") || !IsText(provider, "SCM Event Provider") || !isBatched || bufferBytes != 32000 ||
        latency != 100 || user != NULL || callback != NULL) abort();
    g_connections++;
    return (HANDLE)&g_connections;
}
static HANDLE ModelCreateObject(HANDLE source, LPCWSTR className, DWORD flags, LPCWSTR format)
{
    MODEL_EVENT *event = (MODEL_EVENT *)calloc(1, sizeof(*event));
    DWORD index;
    if (source != (HANDLE)&g_connections || flags != 0) abort();
    for (index = 0; className[index] != 0; index++) event->ClassName[index] = (char)className[index];
    for (index = 0; format[index] != 0; index++) event->Format[index] = (char)format[index];
    g_objectCount++;
    return event;
}
static BOOL ModelIsActive(HANDLE object) { (void)object; return g_isListening; }
static BOOL ModelSend(HANDLE object, DWORD flags, ...)
{
    const MODEL_EVENT *event = (const MODEL_EVENT *)object;
    const char *format = event->Format;
    static char line[LINE_BYTES * 8];
    char *place = line + sprintf(line, "%s", event->ClassName);
    va_list list;
    ULONG_PTR *arguments;
    if (flags != 3) abort();
    va_start(list, flags);
    arguments = *va_arg(list, ULONG_PTR **);
    va_end(list);
    while (__atomic_load_n(&g_hangs, __ATOMIC_SEQ_CST)) usleep(1000);
    while (*format != 0) {
        *place++ = ' ';
        while (*format != '!') *place++ = *format++;
        *place++ = '=';
        *place++ = '[';
        if (format[1] == 's') place = Append(place, (LPCWSTR)*arguments++);
        else if (format[1] == 'u') place += sprintf(place, "%u", (unsigned)*arguments++);
        else abort();
        *place++ = ']';
        format += 3;
        while (*format == ' ') format++;
    }
    *place = 0;
    if (g_lineCount < LINES_AT_MOST) {
        g_lines[g_lineCount] = strdup(line);
        __sync_add_and_fetch(&g_lineCount, 1);
    }
    return TRUE;
}

HMODULE LoadLibraryW(LPCWSTR fileName)
{
    if (!IsText(fileName, "ncobjapi.dll")) abort();
    if (g_libraryIsMissing) return NULL;
    g_libraryLoads++;
    return (HMODULE)&g_library_;
}
BOOL FreeLibrary(HMODULE module) { if (module == (HMODULE)&g_consoleFile) g_consoleLoaded--; else g_libraryLoads--; return TRUE; }

static int g_rpcRuntime, g_user32;
HMODULE GetModuleHandleW(LPCWSTR moduleName)
{
    if (IsText(moduleName, "rpcrt4.dll")) return (HMODULE)&g_rpcRuntime;
    if (IsText(moduleName, "user32.dll")) return g_language == 1 ? NULL : (HMODULE)&g_user32;
    abort();
}
FARPROC GetProcAddress(HMODULE module, LPCSTR name)
{
    static const struct { const int *Module; const char *Name; FARPROC Routine; } routines[] = {
        { &g_rpcRuntime, "RpcImpersonateClient", (FARPROC)ModelImpersonate }, { &g_rpcRuntime, "RpcRevertToSelf", (FARPROC)ModelRevert },
        { &g_user32, "LoadStringW", (FARPROC)ModelLoadString },
        { &g_library_, "WmiEventSourceConnect", (FARPROC)ModelConnect }, { &g_library_, "WmiCreateObjectWithFormat", (FARPROC)ModelCreateObject },
        { &g_library_, "WmiIsObjectActive", (FARPROC)ModelIsActive }, { &g_library_, "WmiSetAndCommitObject", (FARPROC)ModelSend },
    };
    unsigned index;
    for (index = 0; index < sizeof(routines) / sizeof(routines[0]); index++)
        if (module == (HMODULE)routines[index].Module && strcmp(name, routines[index].Name) == 0) return routines[index].Routine;
    abort();
}

/*---------------------------------------------------------------------------
  services.exe: what it imports, the event log, and its interface.
---------------------------------------------------------------------------*/
static int g_logIsThere = 1, g_logHandles, g_logEntries, g_logIsFull;
static HANDLE ModelRegisterEventSource(LPCWSTR server, LPCWSTR source)
{
    if (server != NULL || !IsText(source, "Service Control Manager")) abort();
    if (!g_logIsThere) { g_lastError = 1722; return NULL; }
    __sync_add_and_fetch(&g_logHandles, 1);
    return (HANDLE)&g_logHandles;
}
static BOOL ModelDeregisterEventSource(HANDLE log)
{
    if (log != (HANDLE)&g_logHandles) abort();                  /* only what the log has given */
    __sync_sub_and_fetch(&g_logHandles, 1);
    return TRUE;
}
static BOOL ModelReportEvent(HANDLE log, WORD type, WORD category, DWORD eventId, PVOID user, WORD count, DWORD dataBytes, const LPCWSTR *texts, PVOID data)
{
    if (log != (HANDLE)&g_logHandles || type != 1 || category != 0 || (eventId >> 16) != 0xC000 || user != NULL || dataBytes != 0 ||
        data != NULL || (count != 0 && texts == NULL)) abort();
    if (g_logIsFull) { g_lastError = 1502; return FALSE; }
    __sync_add_and_fetch(&g_logEntries, 1);
    return TRUE;
}
static VOID ModelInitUnicodeString(UNICODE_STRING_ *string, LPCWSTR text)
{
    string->length = (USHORT)(text != NULL ? Length(text) * 2 : 0);
    string->capacity = (USHORT)(string->length + 2);
    string->text = (LPWSTR)text;
}

static struct {
    HANDLE (WINAPI *RegisterEventSourceW)(LPCWSTR server, LPCWSTR source);
    BOOL   (WINAPI *DeregisterEventSource)(HANDLE log);
    BOOL   (WINAPI *ReportEventW)(HANDLE log, WORD type, WORD category, DWORD eventId, PVOID user, WORD count, DWORD dataBytes,
                                  const LPCWSTR *texts, PVOID data);
    VOID   (WINAPI *RtlInitUnicodeString)(UNICODE_STRING_ *string, LPCWSTR text);
} g_imports = { ModelRegisterEventSource, ModelDeregisterEventSource, ModelReportEvent, ModelInitUnicodeString };
static int g_controller;

BOOL ExCoreRedirectImport(HMODULE module, LPCSTR importedDllName, LPCSTR functionName, PVOID replacement, PVOID *original)
{
    const struct { const char *Library, *Name; PVOID *Slot; } slots[] = {
        { "advapi32.dll", "RegisterEventSourceW", (PVOID *)&g_imports.RegisterEventSourceW },
        { "advapi32.dll", "DeregisterEventSource", (PVOID *)&g_imports.DeregisterEventSource },
        { "advapi32.dll", "ReportEventW", (PVOID *)&g_imports.ReportEventW },
        { "ntdll.dll", "RtlInitUnicodeString", (PVOID *)&g_imports.RtlInitUnicodeString },
    };
    unsigned index;
    if (module != (HMODULE)&g_controller) abort();
    for (index = 0; index < sizeof(slots) / sizeof(slots[0]); index++) {
        if (strcmp(importedDllName, slots[index].Library) != 0 || strcmp(functionName, slots[index].Name) != 0) continue;
        *original = *slots[index].Slot;
        *slots[index].Slot = replacement;
        return TRUE;
    }
    abort();
}

/* How many reports wait. */
static DWORD Waiting(void)
{
    DWORD count;
    EnterCriticalSection(&g_reportsLock);
    count = g_reportCount;
    LeaveCriticalSection(&g_reportsLock);
    return count;
}

/* ScLogEvent. */
static void LogEvent(WORD number, WORD count, const char *const *values)
{
    HANDLE log = g_imports.RegisterEventSourceW(NULL, L"Service Control Manager");
    WCHAR texts[8][1600];
    LPCWSTR places[8];
    WORD index;
    if (log == NULL) return;                                    /* the controller says nothing then */
    for (index = 0; index < count; index++) {
        places[index] = values[index] != NULL ? texts[index] : NULL;
        if (values[index] != NULL) Widen(values[index], texts[index]);
    }
    g_imports.ReportEventW(log, 1, 0, 0xC0000000u | number, NULL, count, 0, count != 0 ? places : NULL, NULL);
    g_imports.DeregisterEventSource(log);
}

/* The two routines behind the interface. The state changes, and what the controller has to
   say about it is said, before the second one returns. */
static __thread DWORD g_answer;                 /* what the next call answers */
static __thread WORD  g_saysNumber;             /* ... and the message it writes; 0: none */
static __thread const char *g_says[5];
static __thread WORD  g_saysCount;
static DWORD ModelControlService(CONTROLLER_HANDLE *handle, DWORD control, SERVICE_STATUS_ *status) { (void)handle; (void)control; (void)status; return g_answer; }
static DWORD ModelSetServiceStatus(CONTROLLER_HANDLE *handle, SERVICE_STATUS_ *status)
{
    if (g_answer != 0) return g_answer;
    if (status == NULL) return 87;
    handle->service->state = status->state;
    if (g_saysNumber != 0) LogEvent(g_saysNumber, g_saysCount, g_says);
    return 0;
}
static PVOID g_table[43];
#define CONTROL_SERVICE     ((CONTROL_SERVICE_ROUTINE)g_table[1])
#define SET_SERVICE_STATUS  ((SET_STATUS_ROUTINE)g_table[7])

typedef struct { CONTROLLER_SERVICE Record; CONTROLLER_HANDLE Handle; WCHAR Name[300]; } MODEL_SERVICE;
static void MakeService(MODEL_SERVICE *service, const char *name)
{
    memset(service, 0, sizeof(*service));
    Widen(name, service->Name);
    service->Record.signature = service->Handle.signature = SERVICE_SIGNATURE_;
    service->Record.name = service->Name;
    service->Record.type = 0x10;
    service->Record.state = SERVICE_STATE_STOPPED;
    service->Handle.service = &service->Record;
}

/*---------------------------------------------------------------------------
  The checks: something happens, and these lines have to come.
---------------------------------------------------------------------------*/
static int g_expectedCount;
static void Expect(const char *format, ...)
{
    char line[LINE_BYTES * 8];
    va_list arguments;
    AwaitReports();
    va_start(arguments, format);
    vsprintf(line, format, arguments);
    va_end(arguments);
    if (g_expectedCount < g_lineCount && strcmp(g_lines[g_expectedCount], line) == 0) {
        Check(1, line, 0);
    } else {
        Check(0, line, g_expectedCount);
        printf("     came: %s\n", g_expectedCount < g_lineCount ? g_lines[g_expectedCount] : "nothing");
    }
    if (g_expectedCount < g_lineCount) g_expectedCount++;
}
static void ExpectNothing(const char *what)
{
    AwaitReports();
    Check(g_lineCount == g_expectedCount, what, g_lineCount - g_expectedCount);
    if (g_lineCount != g_expectedCount) printf("     came: %s\n", g_lines[g_expectedCount]);
    g_expectedCount = g_lineCount;
}

/* Every message of Windows 2000's controller. */
static void CheckMessages(void)
{
    static const struct { WORD Number, Count; const char *Values[6]; const char *Line; } messages[] = {
        { 7000, 2, { "Spooler", "%%2" }, "MSFT_NetServiceStartFailed Service=[Spooler] Error=[2]" },
        { 7001, 3, { "A", "B", "%%1068" }, "MSFT_NetServiceStartFailedII Service=[A] DependedOnService=[B] Error=[1068]" },
        { 7002, 2, { "A", "Group" }, "MSFT_NetServiceStartFailedGroup Service=[A] Group=[Group]" },
        { 7003, 2, { "A", "B" }, "MSFT_NetServiceStartFailedNone Service=[A] NonExistingService=[B]" },
        { 7005, 2, { "RegOpenKey", "%%5" }, "MSFT_NetCallToFunctionFailed FunctionName=[RegOpenKey] Error=[5]" },
        { 7006, 3, { "RegOpenKey", "Key", "%%5" }, "MSFT_NetCallToFunctionFailedII FunctionName=[RegOpenKey] Argument=[Key] Error=[5]" },
        { 7007, 0, { NULL }, "MSFT_NetRevertedToLastKnownGood" },
        { 7008, 0, { NULL }, "MSFT_NetBadAccount" },
        { 7009, 2, { "30000", "A" }, "MSFT_NetConnectionTimeout Milliseconds=[30000] Service=[A]" },
        { 7010, 1, { "30000" }, "MSFT_NetReadfileTimeout Milliseconds=[30000]" },
        { 7011, 2, { "30000", "A" }, "MSFT_NetTransactTimeout Milliseconds=[30000] Service=[A]" },
        { 7012, 0, { NULL }, "MSFT_NetTransactInvalid" },
        { 7015, 1, { "D" }, "MSFT_NetInvalidDriverDependency Driver=[D]" },
        { 7016, 2, { "A", "1F" }, "MSFT_NetBadServiceState Service=[A] State=[31]" },
        { 7017, 1, { "A" }, "MSFT_NetCircularDependencyDemand Service=[A]" },
        { 7018, 0, { NULL }, "MSFT_NetCircularDependencyAuto" },
        { 7019, 1, { "A" }, "MSFT_NetDependOnLaterService Service=[A]" },
        { 7020, 1, { "A" }, "MSFT_NetDependOnLaterGroup Service=[A]" },
        { 7021, 1, { "A" }, "MSFT_NetSevereServiceFailed Service=[A]" },
        { 7022, 1, { "A" }, "MSFT_NetServiceStartHung Service=[A]" },
        { 7023, 2, { "A", "%%1067" }, "MSFT_NetServiceExitFailed Service=[A] Error=[1067]" },
        { 7023, 2, { "A", "c0000034" }, "MSFT_NetServiceExitFailed Service=[A] Error=[3221225524]" },
        { 7024, 2, { "A", "77" }, "MSFT_NetServiceExitFailedSpecific Service=[A] Error=[77]" },
        { 7026, 1, { "\r\nCdrom\r\nSfloppy" }, "MSFT_NetBootSystemDriversFailed DriverList=[\\x000d\\x000aCdrom\\x000d\\x000aSfloppy]" },
        { 7028, 1, { "Key" }, "MSFT_NetTakeOwnership RegistryKey=[Key]" },
        { 7030, 1, { "A" }, "MSFT_NetServiceNotInteractive Service=[A]" },
        { 7031, 5, { "A", "2", "60000", "1", "Restart" }, "MSFT_NetServiceCrash Service=[A] TimesFailed=[2] ActionDelay=[60000] ActionType=[1] Action=[Restart]" },
        { 7031, 5, { "A", "3", "0", "0", "No action" }, "MSFT_NetServiceCrashNoAction Service=[A] TimesFailed=[3]" },
        { 7032, 4, { "1", "Restart", "A", "%%1056" }, "MSFT_NetServiceRecoveryFailed ActionType=[1] Action=[Restart] Service=[A] Error=[1056]" },
        /* values that are not there, are too many, or are none */
        { 7000, 1, { "A" }, "MSFT_NetServiceStartFailed Service=[A] Error=[0]" },
        { 7000, 2, { NULL, "%%2" }, "MSFT_NetServiceStartFailed Service=[<none>] Error=[2]" },
        { 7000, 2, { "", "" }, "MSFT_NetServiceStartFailed Service=[<none>] Error=[0]" },
        { 7000, 3, { "A", "%%2", "more" }, "MSFT_NetServiceStartFailed Service=[A] Error=[2]" },
        { 7024, 2, { "A", "4294967295" }, "MSFT_NetServiceExitFailedSpecific Service=[A] Error=[4294967295]" },
        { 7031, 4, { "A", "3", "0", "0" }, "MSFT_NetServiceCrash Service=[A] TimesFailed=[3] ActionDelay=[0] ActionType=[0] Action=[<none>]" },
    };
    static const char *const one[] = { "A" }, *const six[] = { "A", "B", "C", "D", "E", "F" };
    unsigned index;
    int entries;
    for (index = 0; index < sizeof(messages) / sizeof(messages[0]); index++) {
        LogEvent(messages[index].Number, messages[index].Count, messages[index].Values);
        Expect("%s", messages[index].Line);
    }
    Check(g_logEntries == (int)index && g_logHandles == 0, "the log has every message", g_logEntries);
    LogEvent(7004, 1, one);
    LogEvent(7013, 1, one);
    LogEvent(7999, 1, one);
    LogEvent(7000, 6, six);
    ExpectNothing("messages Windows XP has no class for, or not in this shape");

    /* before the log's service has started the controller is not left without words */
    entries = g_logEntries;
    g_logIsThere = 0;
    LogEvent(7000, 2, messages[0].Values);
    Expect("%s", messages[0].Line);
    Check(g_logEntries == entries && g_logHandles == 0, "nothing is written into a log that is not there", g_logEntries - entries);
    g_logIsThere = 1;
    g_logIsFull = 1;
    {
        HANDLE log = g_imports.RegisterEventSourceW(NULL, L"Service Control Manager");
        LPCWSTR text[1] = { L"A" };
        BOOL isWritten = g_imports.ReportEventW(log, 1, 0, 0xC0000000u | 7030, NULL, 1, 0, text, NULL);
        Check(!isWritten && g_lastError == 1502, "the controller learns that the log is full", (int)g_lastError);
        g_imports.DeregisterEventSource(log);
        Expect("MSFT_NetServiceNotInteractive Service=[A]");
    }
    g_logIsFull = 0;
}

static void CheckControls(void)
{
    static const DWORD others[] = { 4, 5, 6, 128 };
    MODEL_SERVICE service, driver;
    SERVICE_STATUS_ status = { 0 };
    CONTROLLER_HANDLE broken = { 0x12345678, 0, 0, NULL };
    unsigned index;
    MakeService(&service, "S5");
    MakeService(&driver, "S6");
    driver.Record.type = 1;
    g_answer = 0;
    g_user = 7;
    ExaServiceWasStarted(&service.Handle);
    Expect("MSFT_NetServiceControlSuccess Service=[Service number 5] Control=[%s] sid=[S-1-5-21-7]", Word(WORD_START));
    CONTROL_SERVICE(&service.Handle, 1, &status);
    Expect("MSFT_NetServiceControlSuccess Service=[Service number 5] Control=[%s] sid=[S-1-5-21-7]", Word(WORD_STOP));
    CONTROL_SERVICE(&service.Handle, 2, &status);
    Expect("MSFT_NetServiceControlSuccess Service=[Service number 5] Control=[%s] sid=[S-1-5-21-7]", Word(WORD_PAUSE));
    CONTROL_SERVICE(&service.Handle, 3, &status);
    Expect("MSFT_NetServiceControlSuccess Service=[Service number 5] Control=[%s] sid=[S-1-5-21-7]", Word(WORD_CONTINUE));
    g_user = 0;
    CONTROL_SERVICE(&service.Handle, 1, &status);
    Expect("MSFT_NetServiceControlSuccess Service=[Service number 5] Control=[%s] sid=[<none>]", Word(WORD_STOP));
    g_user = 1;
    ExaServiceWasStarted(&service.Handle);
    Expect("MSFT_NetServiceControlSuccess Service=[Service number 5] Control=[%s] sid=[<none>]", Word(WORD_START));
    g_user = 7;
    for (index = 0; index < sizeof(others) / sizeof(others[0]); index++) CONTROL_SERVICE(&service.Handle, others[index], &status);
    CONTROL_SERVICE(&driver.Handle, 1, &status);
    ExaServiceWasStarted(&broken);
    ExaServiceWasStarted(NULL);
    g_answer = 1062;
    Check(CONTROL_SERVICE(&service.Handle, 1, &status) == 1062, "the controller's answer", 0);
    g_answer = 6;
    Check(CONTROL_SERVICE(&broken, 1, &status) == 6 && CONTROL_SERVICE(NULL, 1, &status) == 6, "... to a handle that is none", 0);
    g_answer = 0;
    ExpectNothing("other controls, a driver, a request that failed, no handle");
    ExaServiceWasStarted(&driver.Handle);                       /* a driver can be started, though */
    Expect("MSFT_NetServiceControlSuccess Service=[Service number 6] Control=[%s] sid=[S-1-5-21-7]", Word(WORD_START));
}

static void SetState(MODEL_SERVICE *service, DWORD state)
{
    SERVICE_STATUS_ status = { 0x10, state, 0, 0, 0, 0, 0 };
    DWORD expected = g_answer;
    Check(SET_SERVICE_STATUS(&service->Handle, &status) == expected, "the controller's answer to a state", (int)expected);
}

static void CheckStates(void)
{
    static const struct { const char *Name, *Shown; } names[] = {
        { "S5", "Service number 5" }, { "S7e", "Service number 7e" }, { "S7n", "S7n" }, { "S7x", "S7x" }, { "S7l", "S7l" }, { "S7v", "S7v" },
        { "S7z", "Service number 7z" }, { "Q", "Q" }
    };
    static const char *const other[] = { "S5" };
    MODEL_SERVICE service;
    unsigned index;
    MakeService(&service, "S5");
    g_answer = 0;
    SetState(&service, SERVICE_STATE_START_PENDING);
    SetState(&service, SERVICE_STATE_RUNNING);
    SetState(&service, SERVICE_STATE_STOPPED);
    ExpectNothing("as long as the automatic start goes on nobody is told of states");
    g_automaticStart.IsSet = 1;
    SetState(&service, SERVICE_STATE_START_PENDING);
    ExpectNothing("a service that is about to run");
    SetState(&service, SERVICE_STATE_RUNNING);
    Expect("MSFT_NetServiceStatusSuccess Service=[Service number 5] Control=[%s]", Word(WORD_RUNNING));
    SetState(&service, SERVICE_STATE_RUNNING);
    ExpectNothing("the same state again");
    SetState(&service, SERVICE_STATE_PAUSED);
    Expect("MSFT_NetServiceStatusSuccess Service=[Service number 5] Control=[%s]", Word(WORD_PAUSED));
    SetState(&service, SERVICE_STATE_STOP_PENDING);
    SetState(&service, 5);
    SetState(&service, 6);
    ExpectNothing("states between two");
    g_answer = 13;
    SetState(&service, SERVICE_STATE_STOPPED);
    ExpectNothing("a state the controller does not take");
    g_answer = 0;
    LogEvent(7030, 1, other);
    Expect("MSFT_NetServiceNotInteractive Service=[S5]");
    ExpectNothing("... nor is it told with the next message");
    /* the state comes before what the controller has to say about it */
    g_saysNumber = 7023;
    g_saysCount = 2;
    g_says[0] = "S5";
    g_says[1] = "%%1067";
    SetState(&service, SERVICE_STATE_STOPPED);
    g_saysNumber = 0;
    Expect("MSFT_NetServiceStatusSuccess Service=[Service number 5] Control=[%s]", Word(WORD_STOPPED));
    Expect("MSFT_NetServiceExitFailed Service=[S5] Error=[1067]");
    ExpectNothing("and only once");
    for (index = 0; index < sizeof(names) / sizeof(names[0]); index++) {
        MakeService(&service, names[index].Name);
        SetState(&service, SERVICE_STATE_RUNNING);
        Expect("MSFT_NetServiceStatusSuccess Service=[%s] Control=[%s]", names[index].Shown, Word(WORD_RUNNING));
    }
    Check(SET_SERVICE_STATUS(&service.Handle, NULL) == 87, "no status at all is the controller's matter", 0);
    ExpectNothing("and no event");
}

/* A service whose user cannot log on. */
static void *LogFailedLogon(void *parameter)
{
    static const char *const error[] = { "%%1326" };
    (void)parameter;
    LogEvent(7013, 1, error);
    return NULL;
}
static void CheckLogon(void)
{
    static const char *const error[] = { "%%1326" };
    UNICODE_STRING_ string;
    WCHAR longName[400];
    char expected[300];
    pthread_t other;
    unsigned index;
    g_imports.RtlInitUnicodeString(&string, L"_SC_S5");
    Check(string.length == 12 && string.text[4] == 'S', "the string is still made", string.length);
    g_imports.RtlInitUnicodeString(&string, NULL);
    g_imports.RtlInitUnicodeString(&string, L"_S");
    g_imports.RtlInitUnicodeString(&string, L"");
    g_imports.RtlInitUnicodeString(&string, L"something else");
    LogEvent(7013, 1, error);
    Expect("MSFT_NetFirstLogonFailedII Service=[S5] Account=[.\\user] Error=[1326]");
    LogEvent(7013, 1, error);
    ExpectNothing("the name belongs to one logon");
    g_imports.RtlInitUnicodeString(&string, L"_SC_S5");
    pthread_create(&other, NULL, LogFailedLogon, NULL);
    pthread_join(other, NULL);
    ExpectNothing("and to one thread");
    LogEvent(7013, 1, error);
    ExpectNothing("which another one has taken");
    g_imports.RtlInitUnicodeString(&string, L"_SC_S7n");
    LogEvent(7013, 1, error);
    Expect("MSFT_NetFirstLogonFailedII Service=[S7n] Account=[<none>] Error=[1326]");
    Widen("_SC_S", longName);
    for (index = 5; index < 390; index++) longName[index] = 'o';
    longName[390] = 0;
    g_imports.RtlInitUnicodeString(&string, longName);
    LogEvent(7013, 1, error);
    memset(expected, 'o', sizeof(expected));
    expected[0] = 'S';
    expected[256] = 0;
    Expect("MSFT_NetFirstLogonFailedII Service=[%s] Account=[.\\user] Error=[1326]", expected);
}

/* What the controller never notices. */
static void CheckTrouble(void)
{
    static const char *const values[] = { "A", "%%2" };
    static char longText[1500];
    const char *longValues[2] = { longText, "%%2" };
    char expected[1100];
    struct timespec begun, ended;
    MODEL_SERVICE service;
    unsigned index;
    double seconds;
    int keys, waits;

    MakeService(&service, "S5");
    g_isListening = 0;
    keys = g_openKeys;
    LogEvent(7000, 2, values);
    AwaitReports();
    g_isListening = 1;
    ExpectNothing("nobody listens");
    g_memoryFails = 1;
    LogEvent(7000, 2, values);
    ExpectNothing("no memory for a report");
    memset(longText, 'x', sizeof(longText) - 1);
    LogEvent(7000, 2, longValues);
    memset(expected, 'x', sizeof(expected));
    expected[LONGEST_VALUE] = 0;
    Expect("MSFT_NetServiceStartFailed Service=[%s] Error=[2]", expected);

    /* the last error is the caller's */
    g_lastError = 4711;
    g_user = 7;
    ExaServiceWasStarted(&service.Handle);
    Expect("MSFT_NetServiceControlSuccess Service=[Service number 5] Control=[%s] sid=[S-1-5-21-7]", Word(WORD_START));

    /* WMI's library hangs: the controller goes on, and what is too much is lost */
    AwaitReports();
    __atomic_store_n(&g_hangs, 1, __ATOMIC_SEQ_CST);
    waits = g_controllerWaits;
    clock_gettime(CLOCK_MONOTONIC, &begun);
    for (index = 0; index < 5000; index++) LogEvent(7030, 1, values);
    clock_gettime(CLOCK_MONOTONIC, &ended);
    seconds = (double)(ended.tv_sec - begun.tv_sec) + (double)(ended.tv_nsec - begun.tv_nsec) / 1e9;
    Check(seconds < 5 && g_controllerWaits == waits, "the controller does not wait for WMI", (int)(seconds * 1000));
    Check(Waiting() == MOST_REPORTS, "as many reports as may wait", (int)Waiting());
    __atomic_store_n(&g_hangs, 0, __ATOMIC_SEQ_CST);
    AwaitReports();
    Check(g_lineCount - g_expectedCount >= MOST_REPORTS && g_lineCount - g_expectedCount <= MOST_REPORTS + 1, "those come later", g_lineCount - g_expectedCount);
    g_expectedCount = g_lineCount;
    LogEvent(7000, 2, values);
    Expect("MSFT_NetServiceStartFailed Service=[A] Error=[2]");
    Check(g_openKeys == keys, "every key is closed", g_openKeys - keys);
    Check(g_connections == 1 && g_libraryLoads == 1 && g_consoleLoaded == 0, "one connection to WMI, one use of the library, none of the console", g_connections);
    Check(g_objectCount <= (int)EVENT_KINDS, "one object for each kind of event", g_objectCount);
}

/* Many threads at once: each finds its own reports in its own order. */
#define THREADS 8
static int g_rounds;
static unsigned g_seed;
static void *BusyThread(void *parameter)
{
    int thread = (int)(ULONG_PTR)parameter, round;
    unsigned random = g_seed + (unsigned)thread * 7919u;
    char name[16], number[16];
    const char *values[2] = { name, number };
    sprintf(name, "T%d", thread);
    for (round = 0; round < g_rounds; round++) {
        UNICODE_STRING_ string;
        WCHAR secret[24];
        sprintf(number, "%d", round);
        random = random * 1103515245u + 12345u;
        if ((random >> 16) % 4 == 0) {
            char text[24];
            sprintf(text, "_SC_S%d", thread);
            Widen(text, secret);
            g_imports.RtlInitUnicodeString(&string, secret);
        }
        LogEvent(7024, 2, values);
        while (Waiting() > MOST_REPORTS - 2 * THREADS) usleep(200);            /* nothing is to be lost here */
    }
    return NULL;
}
static void CheckThreads(void)
{
    pthread_t threads[THREADS];
    int next[THREADS] = { 0 }, index, thread, round, isInOrder = 1;
    for (index = 0; index < THREADS; index++) pthread_create(&threads[index], NULL, BusyThread, (void *)(ULONG_PTR)index);
    for (index = 0; index < THREADS; index++) pthread_join(threads[index], NULL);
    AwaitReports();
    for (index = g_expectedCount; index < g_lineCount; index++) {
        if (sscanf(g_lines[index], "MSFT_NetServiceExitFailedSpecific Service=[T%d] Error=[%d]", &thread, &round) != 2 || next[thread]++ != round) isInOrder = 0;
    }
    Check(isInOrder, "each thread's reports come in their order", index);
    for (index = 0; index < THREADS; index++) Check(next[index] == g_rounds, "... and all of them", next[index]);
    g_expectedCount = g_lineCount;
}

int main(int argumentCount, char **arguments)
{
    static const char *const values[] = { "A", "%%2" };
    static const int controls = OPERATION_CONTROL_SERVICE, states = OPERATION_SET_SERVICE_STATUS;
    unsigned index;
    g_language = argumentCount > 1 ? (DWORD)strtoul(arguments[1], NULL, 0) : 0;
    g_rounds = argumentCount > 2 ? atoi(arguments[2]) : 1000;
    g_seed = argumentCount > 3 ? (unsigned)strtoul(arguments[3], NULL, 0) : 1;
    for (index = 0; index < sizeof(kLanguages) / sizeof(kLanguages[0]); index++)
        if (kLanguages[index].Language == g_language) g_words = &kLanguages[index];

    /* nothing is redirected or taken before it has begun */
    for (index = 0; index < 43; index++) g_table[index] = (PVOID)(ULONG_PTR)(0x1000 + index);
    ExaTakeEventRoutines(g_table, 43);
    Check(g_table[controls] == (PVOID)(ULONG_PTR)(0x1000 + controls), "the table stays as it is before the events have begun", 0);
    ExaBeginServiceEvents((HMODULE)&g_controller, &g_automaticStart);
    ExaTakeEventRoutines(g_table, 7);
    Check(g_table[controls] == (PVOID)(ULONG_PTR)(0x1000 + controls), "... and one that is too short", 0);
    g_table[controls] = (PVOID)ModelControlService;
    g_table[states] = (PVOID)ModelSetServiceStatus;
    ExaTakeEventRoutines(g_table, 43);
    for (index = 0; index < 43 && ((int)index == controls || (int)index == states || g_table[index] == (PVOID)(ULONG_PTR)(0x1000 + index)); index++) { }
    Check(index == 43 && g_table[controls] != (PVOID)ModelControlService && g_table[states] != (PVOID)ModelSetServiceStatus,
          "two routines are taken, and no other", (int)index);

    /* without a thread, and without the library, reports wait or are lost; the next one tries again */
    g_threadsFail = 2;
    LogEvent(7000, 2, values);
    LogEvent(7000, 2, values);
    Check(Waiting() == 2 && g_lineCount == 0, "reports wait for a thread", (int)Waiting());
    g_libraryIsMissing = 1;
    LogEvent(7000, 2, values);
    AwaitReports();
    Check(Waiting() == 0 && g_lineCount == 0, "without WMI's library they are forgotten", (int)Waiting());
    g_libraryIsMissing = 0;
    LogEvent(7000, 2, values);
    Expect("MSFT_NetServiceStartFailed Service=[A] Error=[2]");

    g_logEntries = 0;
    CheckMessages();
    CheckControls();
    CheckStates();
    CheckLogon();
    CheckTrouble();
    CheckThreads();
    Check(g_blocks == 0, "every block of memory has been given back", g_blocks);
    printf("RESULT %d %d\n", g_checks, g_failures);
    fflush(stdout);
    _exit(0);                                   /* the report thread waits for ever */
}
