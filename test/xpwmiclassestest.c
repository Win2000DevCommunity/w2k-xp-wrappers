/*===========================================================================
  xpwmiclassestest.c -- XPWMIC.EXE: on-target test of the WMI classes of Windows
                        XP on Windows 2000: the providers in ExWmiPrv.exe
                        (modules/exwmiprv), Windows XP's proxy of a namespace
                        (modules/exwbem/exwbem_namespace.c) and the functions
                        they need from other DLLs.

  The same program runs on Windows XP, whose answers are the reference, and on
  Windows 2000 with ExWrapper. What a class says is compared with what Windows
  itself says about the same thing, asked another way.

  PARTS (a switch each; without one, all of them but /network and /stress)
    /dns            dnsapi's DnsQueryConfigDword and DnsSetConfigDword, on a key
                    of their own
    /classes        every class of the payload is asked for: how many instances
                    there have to be, which properties and methods Windows XP
                    added                        (xpwmiclassestest_classes.c)
    /values         what the classes say: this process and its logon, the disks,
                    the network connection, the time, a job of the program's own,
                    ...                          (xpwmiclassestest_classes.c)
    /strings        the methods of a namespace with ordinary strings, one of them
                    at the very beginning of a page behind which nothing is
                                                 (xpwmiclassestest_proxy.c)
    /users          an ordinary user, and programs that let nobody act for them
                                                 (xpwmiclassestest_proxy.c)
    /methods        methods and changed instances, everything put back
                                                 (xpwmiclassestest_methods.c)
    /events         processes, threads and modules from the kernel, volumes that
                    come and go, changed routes, the clock
                                                 (xpwmiclassestest_events.c)
    /consumers      what Windows does with an event by itself: a line in a file,
                    a program started, an entry in the event log, a script run, a
                    message sent (to a post office this program plays)
                                                 (xpwmiclassestest_consumers.c)
    /filters        the filters of such subscriptions: the namespace whose events they
                    want, in every way a program writes, finds and changes them
                                                 (xpwmiclassestest_filters.c)
    /times          when an event has happened, for several listeners
                                                 (xpwmiclassestest_filters.c)
    /triggers       a program that the Task Scheduler starts when the event log
                    gets an entry                (xpwmiclassestest_consumers.c)
    /performance    the formatted performance classes: what they say about their
                    counters, the numbers in a query, by a path and in a
                    refresher                    (xpwmiclassestest_performance.c)
    /drivers        the classes of root\wmi for what Windows XP's drivers tell WMI
                    and Windows 2000's do not: a disk's SMART limits, its logs and
                    self-tests, against the disk's own answers
    /machine        what the firmware says about the machine, and its keyboards,
                    against the firmware's own tables (xpwmiclassestest_machine.c)
    /usb            the firmware revision of USB devices, and the event about drivers that
                    begin and end to give WMI data; a device goes and comes back
                                                 (xpwmiclassestest_usb.c)
    /network        the same for a network adapter: a wireless one of the test's
                    own (XPWLANT.SYS, beside this program) comes and goes
                                                 (xpwmiclassestest_network.c)
    /decoupled      programs that have a WMI provider of their own: objects, methods,
                    events, who may register one, programs that come, go and are
                    killed (xpwmiclassestest_decoupled.c; such a program is this
                    one, xpwmiclassestest_program.c); who may get whose events
                                                 (xpwmiclassestest_sinksecurity.c)
    /nocom          events of programs that do not use COM, through ncobjapi.dll, also of
                    some that do not keep to the rules; on Windows XP the test has to
                    run as the system for it     (xpwmiclassestest_nocom.c, _pipe.c)
    /services       what the service controller says about services of the test's
                    own: they start, stop, pause, fail, crash
                                                 (xpwmiclassestest_services.c)
    /like           queries with LIKE: the patterns' signs, the enumerator and the
                    sink for them, events, patterns of chance
                                                 (xpwmiclassestest_like.c)
    /sessions       the sessions of event tracing and the logs of "Performance Logs and
                    Alerts" as objects (root\wmi), against what the system itself says
                                                 (xpwmiclassestest_sessions.c)
    /providers      the providers WMI has loaded, as objects: suspended, unloaded and
                    loaded again, and the events about them
                                                 (xpwmiclassestest_providers.c)
    /eventsystem    what WMI's event system tells about itself: who listens, which queries are
                    on, the providers of permanent consumers; and why it refuses a query
                                                 (xpwmiclassestest_eventsystem.c)
    /scenarios      the consumers of root\subscription that work with many events:
                    objects that are there as long as the service, statements that
                    change objects, templates    (xpwmiclassestest_scenarios.c)
    /forwarding     events for another computer; here both are this one
                                                 (xpwmiclassestest_scenarios.c)
    /blocks         every class and many objects as the block of memory that goes to
                    another computer: ExWrapper's host has to take each of them
                                                 (xpwmiclassestest_blocks.c)
    /again          a provider that fails (XPWMICF.DLL, beside this program) while many
                    programs ask: the service asks it once more and goes on
                                                 (xpwmiclassestest_again.c)
    /changes        events stream while classes come and go, after the end of a provider's
                    process                      (xpwmiclassestest_events.c)
    /stress SECONDS all of it from many threads at once; the host's memory and
                    handles before and after     (xpwmiclassestest_stress.c)
    /listen SECONDS QUERY   no test: shows the events that answer the query
                                                 (xpwmiclassestest_events.c)
    /elsewhere      with a part: the program works with the proxy MIDL has generated, as one
                    on another computer does. WMI's service gets each call as it is written

  It has to run as an administrator.

  OUTPUT (console and COM1): "XPWMIC: PASS|FAIL|INFO <part> <check> <value>",
  at the end "XPWMIC: RESULT pass=<n> fail=<m>" (a copy that /users and /network
  run as an ordinary user: "XPWMIC: AS USER ..."); the exit code is the number of
  failed checks. Win32 and COM only, no C runtime.
===========================================================================*/
#include "xpwmiclassestest.h"

/*---------------------------------------------------------------------------
  Output: console + COM1.
---------------------------------------------------------------------------*/
#define LINE_CAPACITY           600
#define SERIAL_OPEN_ATTEMPTS    50
#define SERIAL_RETRY_DELAY_MS   10
const char *g_part = "";
static char  g_line[LINE_CAPACITY];
static DWORD g_lineLength;
static LONG volatile g_lineIsTaken;             /* by the thread that writes it */
static int   g_passed, g_failed;

static void FlushLine(void)
{
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS && port == INVALID_HANDLE_VALUE_; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE_) Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_line, g_lineLength, &written, NULL);
        CloseHandle(port);
    }
    g_lineLength = 0;
}

static void Put(const char *text) { while (*text != 0 && g_lineLength < LINE_CAPACITY - 2) g_line[g_lineLength++] = *text++; }

static void PutNumberText(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(text + position);
}

static void PutHexDigits(DWORD value, int digits)
{
    char text[9];
    text[digits] = 0;
    while (digits-- > 0) { text[digits] = "0123456789ABCDEF"[value & 15u]; value >>= 4; }
    Put(text);
}

/* Characters a serial line cannot carry are shown as \XXXX. */
static void PutQuoted(LPCWSTR text)
{
    char one[2] = { 0, 0 };
    if (text == NULL) { Put("(none)"); return; }
    Put("\"");
    for (; *text != 0; text++) {
        if (*text >= ' ' && *text < 0x7F) { one[0] = (char)*text; Put(one); }
        else { Put("\\"); PutHexDigits(*text, 4); }
    }
    Put("\"");
}

static void Begin(const char *verdict, const char *check)
{
    while (InterlockedExchange(&g_lineIsTaken, TRUE)) Sleep(1);
    Put("XPWMIC: "); Put(verdict); Put(" "); Put(g_part); Put(" "); Put(check); Put(" ");
}

static void PutValue(DWORD value)
{
    if (value > 99999999u) { Put("0x"); PutHexDigits(value, 8); } else PutNumberText(value);
}

static void EndLine(void)
{
    Put("\r\n");
    FlushLine();
    InterlockedExchange(&g_lineIsTaken, FALSE);
}

static const char *Count(BOOL passed)
{
    if (passed) g_passed++; else g_failed++;
    return passed ? "PASS" : "FAIL";
}

BOOL Check(BOOL passed, const char *check, DWORD value)
{
    Begin(Count(passed), check); PutValue(value); EndLine();
    return passed;
}

BOOL Same(const char *check, DWORD value, DWORD expected)
{
    BOOL passed = value == expected;
    Begin(Count(passed), check); PutValue(value);
    if (!passed) { Put(" not "); PutValue(expected); }
    EndLine();
    return passed;
}

BOOL SameText(const char *check, LPCWSTR value, LPCWSTR expected)
{
    BOOL passed = value != NULL && expected != NULL && lstrcmpiW(value, expected) == 0;
    Begin(Count(passed), check); PutQuoted(value);
    if (!passed) { Put(" not "); PutQuoted(expected); }
    EndLine();
    return passed;
}

BOOL CheckNamed(BOOL passed, const char *check, LPCWSTR name, DWORD value)
{
    Begin(Count(passed), check); PutQuoted(name); Put(" "); PutValue(value); EndLine();
    return passed;
}

DWORD FailedChecks(void) { return (DWORD)g_failed; }

void Info(const char *what, DWORD value) { Begin("INFO", what); PutValue(value); EndLine(); }
void InfoText(const char *what, LPCWSTR text) { Begin("INFO", what); PutQuoted(text); EndLine(); }

/*---------------------------------------------------------------------------
  Memory and texts.
---------------------------------------------------------------------------*/
void *memcpy(void *target, const void *source, unsigned int bytes)
{
    BYTE *to = (BYTE *)target;
    const BYTE *from = (const BYTE *)source;
    while (bytes-- != 0) *to++ = *from++;
    return target;
}

void *memset(void *target, int value, unsigned int bytes)
{
    BYTE *to = (BYTE *)target;
    while (bytes-- != 0) *to++ = (BYTE)value;
    return target;
}

DWORD Length(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

void Append(WCHAR *text, LPCWSTR more)
{
    DWORD length = Length(text);
    while (*more != 0 && length < TEXT_CHARACTERS - 1) text[length++] = *more++;
    text[length] = 0;
}

void SetText(WCHAR *text, LPCWSTR value)
{
    text[0] = 0;
    Append(text, value);
}

void AppendNumber(WCHAR *text, DWORD number)
{
    WCHAR digits[11];
    int position = 10;
    digits[position] = 0;
    do { digits[--position] = (WCHAR)('0' + number % 10); number /= 10; } while (number != 0);
    Append(text, digits + position);
}

static WCHAR SmallLetter(WCHAR character) { return character >= 'A' && character <= 'Z' ? (WCHAR)(character + 32) : character; }

BOOL Contains(LPCWSTR text, LPCWSTR part)
{
    for (; text != NULL && *text != 0; text++) {
        DWORD index = 0;
        while (part[index] != 0 && SmallLetter(text[index]) == SmallLetter(part[index])) index++;
        if (part[index] == 0) return TRUE;
    }
    return FALSE;
}

DWORD NumberOf(LPCWSTR digits)
{
    DWORD number = 0;
    while (digits != NULL && *digits >= '0' && *digits <= '9') number = number * 10 + (*digits++ - '0');
    return number;
}

LPCWSTR SwitchValue(LPCWSTR name)
{
    LPCWSTR line = GetCommandLineW();
    DWORD length = Length(name);
    for (; *line != 0; line++) {
        DWORD index = 0;
        while (index < length && line[index] == name[index]) index++;
        if (index == length && (line[index] == 0 || line[index] == ' ')) {
            line += index;
            while (*line == ' ') line++;
            return line;
        }
    }
    return NULL;
}

FARPROC Function(LPCWSTR module, LPCSTR name)
{
    HMODULE loaded = LoadLibraryW(module);
    return loaded != NULL ? GetProcAddress(loaded, name) : NULL;
}

/*---------------------------------------------------------------------------
  WMI.
---------------------------------------------------------------------------*/
#define COINIT_MULTITHREADED_           0u
#define CLSCTX_INPROC_SERVER_           1u
#define RPC_C_AUTHN_WINNT_              10u
#define RPC_C_AUTHZ_NONE_               0u
#define RPC_C_AUTHN_LEVEL_CALL_         3u
#define RPC_C_IMP_LEVEL_IMPERSONATE_    3u
#define EOAC_NONE_                      0u

static const EXWMI_GUID kClsidWbemLocator = EXWMI_CLSID_WBEM_LOCATOR;
static const EXWMI_GUID kIidWbemLocator = EXWMI_IID_WBEM_LOCATOR;
WBEM_SERVICES *g_cimv2;

void Release(PVOID object)
{
    if (object != NULL) ((COM_UNKNOWN *)object)->Methods->Release((COM_UNKNOWN *)object);
}

HRESULT ConnectAtLevel(LPCWSTR namespacePath, DWORD impersonationLevel, WBEM_SERVICES **services)
{
    WBEM_LOCATOR *locator;
    BSTR path = SysAllocString(namespacePath);
    HRESULT result = CoCreateInstance(&kClsidWbemLocator, NULL, CLSCTX_INPROC_SERVER_, &kIidWbemLocator, (PVOID *)&locator);
    *services = NULL;
    if (EXWMI_SUCCEEDED(result)) {
        result = locator->Methods->ConnectServer(locator, path, NULL, NULL, NULL, 0, NULL, NULL, services);
        Release(locator);
    }
    if (EXWMI_SUCCEEDED(result))
        result = CoSetProxyBlanket(*services, RPC_C_AUTHN_WINNT_, RPC_C_AUTHZ_NONE_, NULL, RPC_C_AUTHN_LEVEL_CALL_,
                                   impersonationLevel, NULL, EOAC_NONE_);
    SysFreeString(path);
    return result;
}

HRESULT Connect(LPCWSTR namespacePath, WBEM_SERVICES **services)
{
    return ConnectAtLevel(namespacePath, RPC_C_IMP_LEVEL_IMPERSONATE_, services);
}

void GiveIdentity(PVOID proxy)
{
    CoSetProxyBlanket(proxy, RPC_C_AUTHN_WINNT_, RPC_C_AUTHZ_NONE_, NULL, RPC_C_AUTHN_LEVEL_CALL_, RPC_C_IMP_LEVEL_IMPERSONATE_, NULL, EOAC_NONE_);
}

HRESULT AskFor(WBEM_SERVICES *services, LPCWSTR text, WBEM_ENUMERATOR **answers)
{
    BSTR language = SysAllocString(L"WQL"), query = SysAllocString(text);
    HRESULT result = services->Methods->ExecQuery(services, language, query, WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_,
                                                  NULL, (PVOID *)answers);
    SysFreeString(query);
    SysFreeString(language);
    if (EXWMI_SUCCEEDED(result)) GiveIdentity(*answers);
    return result;
}

void ReadAnswers(WBEM_ENUMERATOR *answers, FOUND *found)
{
    found->Count = 0;
    found->Result = S_OK_;
    for (;;) {
        WBEM_OBJECT *object = NULL;
        ULONG returned = 0;
        HRESULT result = answers->Methods->Next(answers, WBEM_INFINITE_, 1, &object, &returned);
        if (result != S_OK_ || returned != 1) {
            if (EXWMI_FAILED(result)) found->Result = result;
            break;
        }
        if (found->Count < FOUND_AT_MOST) found->Object[found->Count++] = object;
        else Release(object);
    }
    Release(answers);
}

void Find(WBEM_SERVICES *services, LPCWSTR query, FOUND *found)
{
    WBEM_ENUMERATOR *answers;
    DWORD start = GetTickCount();
    HRESULT result = AskFor(services, query, &answers);
    if (EXWMI_SUCCEEDED(result)) {
        ReadAnswers(answers, found);
    } else {
        found->Count = 0;
        found->Result = result;
    }
    found->Milliseconds = GetTickCount() - start;
}

void Forget(FOUND *found)
{
    while (found->Count > 0) Release(found->Object[--found->Count]);
}

WBEM_OBJECT *FindOne(WBEM_SERVICES *services, LPCWSTR query)
{
    WBEM_ENUMERATOR *answers;
    WBEM_OBJECT *object = NULL;
    ULONG returned = 0;
    if (EXWMI_FAILED(AskFor(services, query, &answers))) return NULL;
    if (answers->Methods->Next(answers, WBEM_INFINITE_, 1, &object, &returned) != S_OK_) object = NULL;
    Release(answers);
    return object;
}

WBEM_OBJECT *GetOne(WBEM_SERVICES *services, LPCWSTR path)
{
    WBEM_OBJECT *object = NULL;
    BSTR text = SysAllocString(path);
    if (EXWMI_FAILED(services->Methods->GetObject(services, text, 0, NULL, (PVOID *)&object, NULL))) object = NULL;
    SysFreeString(text);
    return object;
}

static BOOL Get(WBEM_OBJECT *object, LPCWSTR property, WMI_VALUE *value)
{
    value->Kind = VT_EMPTY_;
    return object != NULL && EXWMI_SUCCEEDED(object->Methods->Get(object, property, 0, value, NULL, NULL));
}

BSTR TextOf(WBEM_OBJECT *object, LPCWSTR property)
{
    WMI_VALUE value;
    if (!Get(object, property, &value)) return NULL;
    if (value.Kind == VT_BSTR_) return value.Text;
    VariantClear(&value);
    return NULL;
}

DWORD NumberIn(WBEM_OBJECT *object, LPCWSTR property)
{
    WMI_VALUE value;
    DWORD number = 0;
    if (!Get(object, property, &value)) return 0;
    if (value.Kind == VT_I4_) number = (DWORD)value.Number;
    else if (value.Kind == VT_BOOL_ || value.Kind == VT_I2_) number = value.Truth != 0 ? (DWORD)(WORD)value.Truth : 0;
    else if (value.Kind == VT_BSTR_) number = NumberOf(value.Text);     /* the 64-bit numbers */
    else if (value.Kind == VT_UI1_) number = value.Bytes[0];
    VariantClear(&value);
    return number;
}

BOOL HasValue(WBEM_OBJECT *object, LPCWSTR property)
{
    WMI_VALUE value;
    BOOL has = Get(object, property, &value) && value.Kind != VT_NULL_ && value.Kind != VT_EMPTY_;
    if (has) VariantClear(&value);
    return has;
}

BOOL HasProperty(WBEM_OBJECT *object, LPCWSTR property)
{
    WMI_VALUE value;
    if (!Get(object, property, &value)) return FALSE;
    VariantClear(&value);
    return TRUE;
}

BOOL HasMethod(WBEM_OBJECT *classObject, LPCWSTR method)
{
    WBEM_OBJECT *input = NULL, *output = NULL;
    BOOL has = classObject != NULL && EXWMI_SUCCEEDED(classObject->Methods->GetMethod(classObject, method, 0, &input, &output));
    Release(input);
    Release(output);
    return has;
}

HRESULT PutText(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR text)
{
    WMI_VALUE value;
    HRESULT result;
    value.Kind = VT_BSTR_;
    value.Text = SysAllocString(text);
    result = object->Methods->Put(object, property, 0, &value, 0);
    VariantClear(&value);
    return result;
}

HRESULT PutNumber(WBEM_OBJECT *object, LPCWSTR property, DWORD number)
{
    WMI_VALUE value;
    value.Kind = VT_I4_;
    value.Number = (LONG)number;
    return object->Methods->Put(object, property, 0, &value, 0);
}

HRESULT PutTruth(WBEM_OBJECT *object, LPCWSTR property, BOOL isTrue)
{
    WMI_VALUE value;
    value.Kind = VT_BOOL_;
    value.Truth = isTrue ? -1 : 0;
    return object->Methods->Put(object, property, 0, &value, 0);
}

WBEM_OBJECT *NewInstance(LPCWSTR className)
{
    WBEM_OBJECT *classObject = GetOne(g_cimv2, className), *instance = NULL;
    if (classObject != NULL && EXWMI_FAILED(classObject->Methods->SpawnInstance(classObject, 0, &instance))) instance = NULL;
    Release(classObject);
    return instance;
}

void PutObject(WBEM_OBJECT *object, LPCWSTR property, WBEM_OBJECT *held)
{
    WMI_VALUE value;
    value.Kind = VT_UNKNOWN_;
    value.Object = held;
    object->Methods->Put(object, property, 0, &value, 0);
}

/* A property that holds a list, whose elements the caller fills in. */
static WMI_ARRAY *NewList(WORD kind, DWORD count)
{
    WMI_ARRAY *(WINAPI *createVector)(WORD, LONG, ULONG) =
        (WMI_ARRAY *(WINAPI *)(WORD, LONG, ULONG))Function(L"oleaut32.dll", "SafeArrayCreateVector");
    return createVector(kind, 0, count);
}

void PutListOfOneObject(WBEM_OBJECT *object, LPCWSTR property, WBEM_OBJECT *held)
{
    WMI_VALUE value;
    value.Kind = VT_ARRAY_ | VT_UNKNOWN_;
    value.Array = NewList(VT_UNKNOWN_, 1);
    held->Methods->AddRef(held);                        /* VariantClear releases it */
    ((WBEM_OBJECT **)value.Array->Data)[0] = held;
    object->Methods->Put(object, property, 0, &value, 0);
    VariantClear(&value);
}

void PutList(WBEM_OBJECT *object, LPCWSTR property, WORD kind, const void *elements, DWORD bytesOfOne, DWORD count)
{
    WMI_VALUE value;
    value.Kind = VT_ARRAY_ | kind;
    value.Array = NewList(kind, count);
    memcpy(value.Array->Data, elements, bytesOfOne * count);
    object->Methods->Put(object, property, 0, &value, 0);
    VariantClear(&value);
}

void PutBytes(WBEM_OBJECT *object, LPCWSTR property, const BYTE *bytes, DWORD count)
{
    PutList(object, property, VT_UI1_, bytes, sizeof(BYTE), count);
}

WBEM_OBJECT *HeldObject(WBEM_OBJECT *object, LPCWSTR property, DWORD place)
{
    WMI_VALUE value;
    WBEM_OBJECT *held = NULL;
    memset(&value, 0, sizeof(value));
    if (object == NULL || EXWMI_FAILED(object->Methods->Get(object, property, 0, &value, NULL, NULL))) return NULL;
    if (value.Kind == VT_UNKNOWN_) held = (WBEM_OBJECT *)value.Object;
    else if (value.Kind == (VT_ARRAY_ | VT_UNKNOWN_) && place < value.Array->Count) held = ((WBEM_OBJECT **)value.Array->Data)[place];
    if (held != NULL) held->Methods->AddRef(held);
    VariantClear(&value);
    return held;
}

DWORD BytesIn(WBEM_OBJECT *object, LPCWSTR property, BYTE *buffer, DWORD capacity)
{
    WMI_VALUE value;
    DWORD count = 0;
    value.Kind = VT_EMPTY_;
    if (EXWMI_FAILED(object->Methods->Get(object, property, 0, &value, NULL, NULL))) return 0;
    if (value.Kind == (VT_ARRAY_ | VT_UI1_)) {
        count = value.Array->Count;
        memcpy(buffer, value.Array->Data, count < capacity ? count : capacity);
    }
    VariantClear(&value);
    return count;
}

WBEM_OBJECT *MethodInputIn(WBEM_SERVICES *services, LPCWSTR className, LPCWSTR method)
{
    WBEM_OBJECT *classObject = GetOne(services, className), *input = NULL, *output = NULL, *instance = NULL;
    if (classObject != NULL && EXWMI_SUCCEEDED(classObject->Methods->GetMethod(classObject, method, 0, &input, &output)) &&
        input != NULL && EXWMI_FAILED(input->Methods->SpawnInstance(input, 0, &instance))) instance = NULL;
    Release(output);
    Release(input);
    Release(classObject);
    return instance;
}

DWORD CallIn(WBEM_SERVICES *services, LPCWSTR path, LPCWSTR method, WBEM_OBJECT *input, WBEM_OBJECT **output)
{
    BSTR pathText = SysAllocString(path), methodText = SysAllocString(method);
    WBEM_OBJECT *answer = NULL;
    HRESULT result = services->Methods->ExecMethod(services, pathText, methodText, 0, NULL, input, (PVOID *)&answer, NULL);
    DWORD value = EXWMI_FAILED(result) ? (DWORD)result : answer != NULL ? NumberIn(answer, L"ReturnValue") : 0;
    SysFreeString(methodText);
    SysFreeString(pathText);
    if (output != NULL) *output = answer;
    else Release(answer);
    return value;
}

WBEM_OBJECT *MethodInput(LPCWSTR className, LPCWSTR method)
{
    return MethodInputIn(g_cimv2, className, method);
}

DWORD Call(LPCWSTR path, LPCWSTR method, WBEM_OBJECT *input, WBEM_OBJECT **output)
{
    return CallIn(g_cimv2, path, method, input, output);
}

/*---------------------------------------------------------------------------
  The sink.
---------------------------------------------------------------------------*/
static const EXWMI_GUID kIidUnknown = EXWMI_IID_UNKNOWN;
static const EXWMI_GUID kIidObjectSink = { 0x7C857801, 0x7381, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };

static HRESULT WINAPI SinkQueryInterface(TEST_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&self->References);
    return S_OK_;
}

static ULONG WINAPI SinkAddRef(TEST_SINK *self) { return (ULONG)InterlockedIncrement(&self->References); }

static ULONG WINAPI SinkRelease(TEST_SINK *self)
{
    LONG remaining = InterlockedDecrement(&self->References);
    if (remaining == 0) {
        CloseHandle(self->Done);
        HeapFree(GetProcessHeap(), 0, self);
    }
    return (ULONG)remaining;
}

static HRESULT WINAPI SinkIndicate(TEST_SINK *self, LONG count, WBEM_OBJECT **objects)
{
    LONG index;
    for (index = 0; index < count; index++) {
        InterlockedIncrement(&self->Objects);
        if (self->OnObject != NULL) self->OnObject(objects[index], self->Context);
    }
    return S_OK_;
}

static HRESULT WINAPI SinkSetStatus(TEST_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object)
{
    (void)text;
    (void)object;
    if (flags != 0) return S_OK_;                       /* a report on the way (WBEM_STATUS_COMPLETE is 0) */
    if (self->ResultCount < RESULTS_KEPT) self->Results[self->ResultCount] = result;
    InterlockedIncrement(&self->ResultCount);
    self->Result = result;
    SetEvent(self->Done);
    return S_OK_;
}

TEST_SINK *MakeSink(void (*onObject)(WBEM_OBJECT *, PVOID), PVOID context)
{
    static const TEST_SINK_METHODS methods = { SinkQueryInterface, SinkAddRef, SinkRelease, SinkIndicate, SinkSetStatus };
    TEST_SINK *sink = (TEST_SINK *)HeapAlloc(GetProcessHeap(), 0, sizeof(*sink));
    if (sink == NULL) return NULL;
    sink->Methods = &methods;
    sink->References = 1;
    sink->Objects = sink->ResultCount = 0;
    sink->Done = CreateEventW(NULL, TRUE, FALSE, NULL);
    sink->Result = WBEM_S_TIMEDOUT_;
    sink->OnObject = onObject;
    sink->Context = context;
    return sink;
}

HRESULT WaitForSink(TEST_SINK *sink, DWORD milliseconds)
{
    return WaitForSingleObject(sink->Done, milliseconds) == WAIT_OBJECT_0_ ? sink->Result : WBEM_S_TIMEDOUT_;
}

HELD HeldBy(LPCWSTR condition)
{
    static WCHAR query[TEXT_CHARACTERS];
    WBEM_OBJECT *process;
    HELD held;
    SetText(query, L"SELECT * FROM Win32_Process WHERE ");
    Append(query, condition);
    process = FindOne(g_cimv2, query);
    held.Handles = NumberIn(process, L"HandleCount");
    held.Kilobytes = NumberIn(process, L"PageFileUsage") / 1024;
    Release(process);
    return held;
}

/*---------------------------------------------------------------------------
  This program once more.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD Size; LPWSTR Reserved, Desktop, Title; DWORD X, Y, Width, Height, Columns, Rows, Fill, Flags; WORD Show, ReservedBytes;
    BYTE *ReservedData; HANDLE Input, Output, Error;
} STARTUP;
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } STARTED;
__declspec(dllimport) BOOL WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL WINAPI LookupPrivilegeValueW(LPCWSTR, LPCWSTR, PVOID);
__declspec(dllimport) BOOL WINAPI AdjustTokenPrivileges(HANDLE, BOOL, PVOID, DWORD, PVOID, DWORD *);
__declspec(dllimport) BOOL WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, STARTUP *, STARTED *);

void AllowPrivilege(LPCWSTR name)
{
    struct { DWORD Count, Luid[2], Attributes; } privilege = { 1, { 0, 0 }, 2 /* SE_PRIVILEGE_ENABLED */ };
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), 0x28 /* TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY */, &token)) return;
    if (LookupPrivilegeValueW(NULL, name, privilege.Luid)) AdjustTokenPrivileges(token, FALSE, &privilege, 0, NULL, NULL);
    CloseHandle(token);
}

BOOL CompileText(const char *definitions, const char *check)
{
    static const EXWMI_GUID compilerClass = EXWMI_CLSID_MOF_COMPILER, compilerInterface = EXWMI_IID_MOF_COMPILER;
    MOF_COMPILER *compiler;
    MOF_COMPILER_STATUS status;
    LONG length = 0;
    HRESULT result = CoCreateInstance(&compilerClass, NULL, 1 /* CLSCTX_INPROC_SERVER */, &compilerInterface, (PVOID *)&compiler);
    if (!Same("the class compiler", (DWORD)result, 0)) return FALSE;
    while (definitions[length] != 0) length++;
    memset(&status, 0, sizeof(status));
    result = compiler->Methods->CompileBuffer(compiler, length, (BYTE *)definitions, NULL, NULL, NULL, NULL, 0, 0, 0, &status);
    Release(compiler);
    if (result != S_OK_) Info("the classes' line", (DWORD)status.FirstLine);
    return Same(check, (DWORD)(result != S_OK_ ? status.Result : result), 0);
}

HANDLE StartSelf(LPCWSTR arguments, DWORD *processId)
{
    static WCHAR line[TEXT_CHARACTERS], program[TEXT_CHARACTERS];
    STARTUP startup;
    STARTED started;
    memset(&startup, 0, sizeof(startup));
    startup.Size = sizeof(startup);
    GetModuleFileNameW(NULL, program, TEXT_CHARACTERS);
    SetText(line, L"\"");
    Append(line, program);
    Append(line, L"\" ");
    Append(line, arguments);
    if (!CreateProcessW(program, line, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &started)) return NULL;
    CloseHandle(started.Thread);
    *processId = started.ProcessId;
    return started.Process;
}

/*---------------------------------------------------------------------------
  /dns: DnsQueryConfigDword and DnsSetConfigDword on the settings of an adapter
  there is none of: nobody reads them.
---------------------------------------------------------------------------*/
#define TEST_ADAPTER                L"{0B2F5D1C-3E7A-4C55-9A41-E8F0C0DE0001}"
#define ADAPTER_KEY                 L"System\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" TEST_ADAPTER
#define REGISTRATION_ENABLED        0x10010u            /* DnsConfigRegistrationEnabled               */
#define WAIT_FOR_NAME_ERROR         0x10011u            /* DnsConfigWaitForNameErrorOnAll             */
#define ADAPTER_NAME_REGISTRATION   10u                 /* DnsConfigAdapterHostNameRegistrationEnabled */
#define ADDRESS_COUNT               11u                 /* DnsConfigAddressRegistrationMaxCount        */
#define ADAPTER_DOMAIN_NAME         3u                  /* only for an adapter                        */
#define ERROR_INVALID_PARAMETER_    87u

typedef DWORD (WINAPI *QUERY_CONFIG)(DWORD, LPCWSTR);
typedef LONG  (WINAPI *SET_CONFIG)(DWORD, LPCWSTR, DWORD);

static DWORD NumberInKey(HKEY key, LPCWSTR name, DWORD whenMissing)
{
    DWORD number = 0, type = 0, bytes = sizeof(number);
    return RegQueryValueExW(key, name, NULL, &type, (BYTE *)&number, &bytes) == 0 && type == REG_DWORD_ ? number : whenMissing;
}

void CheckDnsConfiguration(void)
{
    static const struct { DWORD ConfigId; const char *Name; LPCWSTR NewName, OldName; BOOL IsTheOpposite; } settings[] = {
        { REGISTRATION_ENABLED,      "registration-enabled", L"RegistrationEnabled", L"DisableDynamicUpdate", TRUE },
        { ADAPTER_NAME_REGISTRATION, "adapter-name",         L"RegisterAdapterName", L"EnableAdapterDomainNameRegistration", FALSE },
        { ADDRESS_COUNT,             "address-count",        L"RegistrationMaxAddressCount", L"MaxNumberOfAddressesToRegister", FALSE },
    };
    static const DWORD five = 5, zero = 0;
    QUERY_CONFIG query = (QUERY_CONFIG)Function(L"dnsapi.dll", "DnsQueryConfigDword");
    SET_CONFIG set = (SET_CONFIG)Function(L"dnsapi.dll", "DnsSetConfigDword");
    DWORD index, number, error;
    HKEY key;

    g_part = "dns";
    if (!Check(query != NULL && set != NULL, "both functions are exported", 0)) return;
    if (!Same("the adapter's key", (DWORD)RegCreateKeyExW(HKEY_LOCAL_MACHINE_, ADAPTER_KEY, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL), 0)) return;
    for (index = 0; index < sizeof(settings) / sizeof(settings[0]); index++) {
        DWORD configId = settings[index].ConfigId;
        g_part = settings[index].Name;
        Same("nothing set: 1", query(configId, TEST_ADAPTER), 1);
        Same("set to 0", (DWORD)set(configId, TEST_ADAPTER, 0), 0);
        Same("reads 0", query(configId, TEST_ADAPTER), 0);
        /* Windows 2000's DNS client reads the older name, Windows XP's the new one. */
        Same("where the system's own DNS client looks",
             NumberInKey(key, IS_WINDOWS_XP() ? settings[index].NewName : settings[index].OldName, 99),
             !IS_WINDOWS_XP() && settings[index].IsTheOpposite ? 1 : 0);
        Same("set to 1", (DWORD)set(configId, TEST_ADAPTER, 1), 0);
        Same("reads 1", query(configId, TEST_ADAPTER), 1);
        RegDeleteValueW(key, settings[index].NewName);
        RegDeleteValueW(key, settings[index].OldName);
        RegSetValueExW(key, settings[index].OldName, 0, REG_DWORD_, (const BYTE *)&five, sizeof(five));
        Same("the older name's value", query(configId, TEST_ADAPTER), settings[index].IsTheOpposite ? 0 : five);
        RegSetValueExW(key, settings[index].NewName, 0, REG_DWORD_, (const BYTE *)&five, sizeof(five));
        Same("the new name goes first", query(configId, TEST_ADAPTER), five);
        RegSetValueExW(key, settings[index].NewName, 0, REG_SZ_, (const BYTE *)L"1", 4);
        RegSetValueExW(key, settings[index].OldName, 0, REG_DWORD_, (const BYTE *)&zero, sizeof(zero));
        Same("a value of another type does not count", query(configId, TEST_ADAPTER), settings[index].IsTheOpposite ? 1 : 0);
        RegDeleteValueW(key, settings[index].NewName);
        RegDeleteValueW(key, settings[index].OldName);
    }
    g_part = "dns";
    SetLastError(0);
    number = query(12345, NULL);
    error = GetLastError();
    Same("no such setting", number, 0);
    Same("its error", error, ERROR_INVALID_PARAMETER_);
    Same("setting it", (DWORD)set(12345, NULL, 1), ERROR_INVALID_PARAMETER_);
    Same("a setting no adapter has", (DWORD)set(WAIT_FOR_NAME_ERROR, TEST_ADAPTER, 1), ERROR_INVALID_PARAMETER_);
    Same("one only an adapter has", (DWORD)set(ADAPTER_DOMAIN_NAME, NULL, 1), ERROR_INVALID_PARAMETER_);
    Same("an adapter there is not", query(REGISTRATION_ENABLED, L"{0B2F5D1C-3E7A-4C55-9A41-E8F0C0DE0002}"), 1);
    Check(query(REGISTRATION_ENABLED, NULL) <= 1, "the machine's", query(REGISTRATION_ENABLED, NULL));
    RegCloseKey(key);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, ADAPTER_KEY);
}

DWORD SecondAhead(DWORD ahead)
{
    CLOCK now;
    GetLocalTime(&now);
    return (now.Second + ahead) % 60;
}

/*---------------------------------------------------------------------------
  The program.
---------------------------------------------------------------------------*/
typedef struct { LPCWSTR Switch; void (*Run)(void); BOOL IsOnRequest; } PART;
static const PART kParts[] = {
    { L"/dns", CheckDnsConfiguration }, { L"/classes", CheckClasses }, { L"/values", CheckValues }, { L"/strings", CheckStrings },
    { L"/users", CheckUsers }, { L"/methods", CheckMethods }, { L"/events", CheckEvents }, { L"/consumers", CheckConsumers },
    { L"/filters", CheckFilters }, { L"/times", CheckTimes }, { L"/triggers", CheckTriggers }, { L"/performance", CheckPerformance }, { L"/drivers", CheckDrivers },
    { L"/machine", CheckMachine }, { L"/usb", CheckUsbDevices }, { L"/network", CheckNetwork, TRUE }, { L"/decoupled", CheckDecoupled },
    { L"/nocom", CheckNoCom }, { L"/services", CheckServices }, { L"/like", CheckLike }, { L"/sessions", CheckSessions },
    { L"/providers", CheckProviders }, { L"/eventsystem", CheckEventSystem }, { L"/scenarios", CheckScenarios }, { L"/forwarding", CheckForwarding },
    { L"/blocks", CheckBlocks },
    { L"/again", CheckAskedAgain }, { L"/changes", CheckWhileClassesChange },  /* the last ones: when they fail WMI is gone */
};
#define PART_COUNT (sizeof(kParts) / sizeof(kParts[0]))
/* What is no part, or is started by this program itself. */
static const LPCWSTR kOtherSwitches[] = {
    L"/stress", L"/wait", L"/listen", L"/asuser", L"/asnetworkuser", L"/program", L"/ask", L"/service", L"/nocomprogram", L"/elsewhere"
};

/* The proxy both systems have for the namespaces of another computer's WMI, in the place of the
   one that is registered (Windows XP's fastprox.dll has it, and ExWbem.dll). */
static void WorkAsElsewhere(void)
{
    static const EXWMI_GUID services = EXWMI_IID_WBEM_SERVICES, generatedProxy = { 0x7C857801, 0x7381, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
    Same("the proxy of a program elsewhere", (DWORD)CoRegisterPSClsid(&services, &generatedProxy), 0);
}

/* Whether the first switch is one of them, or there is none. A mistyped one must not be taken
   for none: all parts take a long time, and change things. */
static BOOL IsUnderstood(void)
{
    LPCWSTR line = GetCommandLineW(), known;
    WCHAR end = *line == '"' ? *line++ : ' ';
    DWORD index, length;
    while (*line != 0 && *line != end) line++;                  /* the program's name */
    while (*line == end || *line == ' ') line++;
    if (*line == 0) return TRUE;
    for (index = 0; index < PART_COUNT + sizeof(kOtherSwitches) / sizeof(kOtherSwitches[0]); index++) {
        known = index < PART_COUNT ? kParts[index].Switch : kOtherSwitches[index - PART_COUNT];
        for (length = 0; known[length] != 0 && line[length] == known[length]; length++) { }
        if (known[length] == 0 && (line[length] == 0 || line[length] == ' ')) return TRUE;
    }
    return FALSE;
}

void EndTest(void)
{
    BOOL isAsUser = SwitchValue(L"/asuser") != NULL || SwitchValue(L"/asnetworkuser") != NULL;
    Put(isAsUser ? "XPWMIC: AS USER pass=" : "XPWMIC: RESULT pass="); PutNumberText((DWORD)g_passed); Put(" fail="); PutNumberText((DWORD)g_failed); EndLine();
    ExitProcess((UINT)g_failed);
}

void __stdcall start(void)
{
    LPCWSTR stress = SwitchValue(L"/stress"), wait = SwitchValue(L"/wait"), listen = SwitchValue(L"/listen");
    LPCWSTR program = SwitchValue(L"/program"), ask = SwitchValue(L"/ask"), service = SwitchValue(L"/service");
    LPCWSTR withoutCom = SwitchValue(L"/nocomprogram");
    BOOL isAsUser = SwitchValue(L"/asuser") != NULL || SwitchValue(L"/asnetworkuser") != NULL;     /* started by this program */
    BOOL everything = stress == NULL && listen == NULL && !isAsUser;
    DWORD index;

    if (!IsUnderstood()) {
        Put("XPWMIC: there is no such switch");
        EndLine();
        ExitProcess(87);                                /* ERROR_INVALID_PARAMETER */
    }
    if (wait != NULL) {                                 /* a process others look at */
        Sleep(NumberOf(wait));
        ExitProcess(7);
    }
    if (program != NULL) ExitProcess(RunAsProgram(program));    /* one with a provider of its own */
    if (ask != NULL) ExitProcess(RunAsRequester(ask));          /* one that asks such a program */
    if (withoutCom != NULL) ExitProcess(RunAsNoComProgram(withoutCom));         /* one that has events, but no COM */
    if (service != NULL) {                              /* a service of this test's */
        RunAsService(service);
        ExitProcess(0);
    }
    for (index = 0; index < PART_COUNT; index++) if (SwitchValue(kParts[index].Switch) != NULL) everything = FALSE;
    g_part = "start";
    AllowPrivilege(L"SeSystemtimePrivilege");           /* COM gives WMI the privileges that are on now */
    Same("COM", (DWORD)CoInitializeEx(NULL, COINIT_MULTITHREADED_), 0);
    if (SwitchValue(L"/elsewhere") != NULL) WorkAsElsewhere();
    if (Same("root\\cimv2", (DWORD)Connect(L"root\\cimv2", &g_cimv2), 0)) {
        for (index = 0; index < PART_COUNT; index++)
            if ((everything && !kParts[index].IsOnRequest) || SwitchValue(kParts[index].Switch) != NULL) kParts[index].Run();
        if (SwitchValue(L"/asuser") != NULL) CheckAsUser();
        if (SwitchValue(L"/asnetworkuser") != NULL) CheckNetworkAsUser();
        if (stress != NULL) CheckUnderStress(NumberOf(stress));
        if (listen != NULL) {
            LPCWSTR query = listen;
            while (*query >= '0' && *query <= '9') query++;
            while (*query == ' ') query++;
            ListenAndShow(NumberOf(listen), query);
        }
        Release(g_cimv2);
    }
    CoUninitialize();
    EndTest();
}
