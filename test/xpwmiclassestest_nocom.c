/*===========================================================================
  xpwmiclassestest_nocom.c -- XPWMIC.EXE /nocom: WMI events of programs that do not use
                              COM (ncobjapi.dll, Windows XP).

  The test is the program: it makes a namespace with classes and a provider for them,
  connects to it with the library's functions, describes its events in each of the three
  ways, and listens to them with WMI's: every kind of value, lists, objects in objects,
  what is refused, what the program is told about the listeners, and thousands of
  events from several threads. Other programs, some of which do not keep to the rules,
  are in xpwmiclassestest_pipe.c.

  Windows XP SP3 is the reference where it can be:
    - Its provider lets only the system and the two service accounts through
      (ncprov.dll: "D:(A;;GA;;;SY)(A;;GRGW;;;LS)(A;;GRGW;;;NS)"): the test must run as the
      system there.
    - A program that connects when WMI is there already never gets out of the state "not
      yet" (ncobjapi.dll, CConnection::StartWaitWMIInitThread): all events count as wanted,
      those sent one by one stay in the buffer once the provider has come, and what does not
      fit into a full buffer is lost instead of waited with. There the test collects its
      events in a large buffer.
    - The service repeats the query when the program connects, and then takes back both.
===========================================================================*/
#include "xpwmiclassestest_nocom.h"
#include "exwmidecoupled.h"

#define CLSCTX_INPROC_SERVER_           1u
#define CIM_STRING_                     8
#define CIM_UINT32_                     19
#define CIM_DATETIME_                   101
#define CIM_FLAG_ARRAY_                 0x2000
#define LARGE_BUFFER                    0x100000u
#define SET_NOT_REQUIRED                1u              /* WMI_SENDCOMMIT_SET_NOT_REQUIRED */
#define USE_VA_LIST                     2u              /* WMI_USE_VA_LIST                 */

int _fltused = 0;                                       /* the compiler asks for it: numbers with fractions */

/*---------------------------------------------------------------------------
  The library.
---------------------------------------------------------------------------*/
NOCOM_LIBRARY g_library;

DWORD FindLibrary(void)
{
    static const struct { const char *Name; DWORD Ordinal; PVOID *Place; } functions[] = {
        { "WmiEventSourceConnect", 7, (PVOID *)&g_library.Connect },          { "WmiEventSourceDisconnect", 8, (PVOID *)&g_library.Disconnect },
        { "WmiCreateObject", 3, (PVOID *)&g_library.Create },                 { "WmiCreateObjectWithFormat", 4, (PVOID *)&g_library.CreateWithFormat },
        { "WmiCreateObjectWithProps", 5, (PVOID *)&g_library.CreateWithProps }, { "WmiAddObjectProp", 2, (PVOID *)&g_library.AddProp },
        { "WmiDestroyObject", 6, (PVOID *)&g_library.Destroy },               { "WmiIsObjectActive", 9, (PVOID *)&g_library.IsActive },
        { "WmiCommitObject", 1, (PVOID *)&g_library.Commit },                 { "WmiSetAndCommitObject", 10, (PVOID *)&g_library.SetAndCommit },
    };
    DWORD index, found = 0;
    for (index = 0; index < sizeof(functions) / sizeof(functions[0]); index++) {
        *functions[index].Place = (PVOID)Function(L"ncobjapi.dll", functions[index].Name);
        if (*functions[index].Place != NULL &&
            *functions[index].Place == (PVOID)Function(L"ncobjapi.dll", (LPCSTR)(ULONG_PTR)functions[index].Ordinal)) found++;
    }
    return found;
}

/*---------------------------------------------------------------------------
  The classes.
---------------------------------------------------------------------------*/
static const char kNamespace[] =
    "#pragma namespace(\"\\\\\\\\.\\\\root\")\r\n"
    "instance of __Namespace { Name = \"XPWMICNoCom\"; };\r\n"
    "#pragma namespace(\"\\\\\\\\.\\\\root\\\\XPWMICNoCom\")\r\n";
static const char kProviderOfXp[] =
    "instance of __Win32Provider as $P { Name = \"XPWMICNoCom\"; HostingModel = \"Decoupled:NonCOM\"; };\r\n";
/* what mofcomp.exe makes of it on Windows 2000 (ExCompat); this program compiles by itself */
static const char kProviderHere[] =
    "class XPWMIC_NoComProvider : __Win32Provider { string HostingModel; };\r\n"
    "instance of XPWMIC_NoComProvider as $P\r\n"
    "{ Name = \"XPWMICNoCom\"; HostingModel = \"Decoupled:NonCOM\"; ClsId = \"{54D8502C-527D-43F7-A506-A9DA075E229C}\"; };\r\n";
static const char kClasses[] =
    "class XPWMIC_Part { [key] string Name; uint32 Count; };\r\n"
    "class XPWMIC_Everything : __ExtrinsicEvent\r\n"
    "{\r\n"
    "    uint32 Step;\r\n"
    "    uint8 Byte; sint8 Small; sint16 Short; uint16 Word; sint32 Integer; uint32 Number; sint64 Big; uint64 Huge;\r\n"
    "    real32 Narrow; real64 Wide; boolean Truth; string Text; datetime When; char16 Letter; XPWMIC_Part ref Path;\r\n"
    "    uint8 Bytes[]; sint16 Shorts[]; uint16 Words[]; sint32 Integers[]; uint32 Numbers[]; sint64 Bigs[]; real32 Narrows[];\r\n"
    "    real64 Wides[]; boolean Truths[]; string Texts[]; datetime Times[]; char16 Letters[];\r\n"
    "    XPWMIC_Part Part; XPWMIC_Part Copy;\r\n"
    "};\r\n"
    "class XPWMIC_Counted : __ExtrinsicEvent { uint32 Thread; uint32 Number; string Text; };\r\n"
    "class XPWMIC_CountedMore : XPWMIC_Counted { uint32 More; };\r\n"
    "instance of __EventProviderRegistration\r\n"
    "{\r\n"
    "    Provider = $P;\r\n"
    "    EventQueryList = { \"select * from XPWMIC_Everything\", \"select * from XPWMIC_Counted\" };\r\n"
    "};\r\n";

static BOOL CompileNoComClasses(void)
{
    static char text[sizeof(kNamespace) + sizeof(kProviderHere) + sizeof(kClasses)];
    const char *provider = IS_WINDOWS_XP() ? kProviderOfXp : kProviderHere;
    DWORD providerLength = 0;
    while (provider[providerLength] != 0) providerLength++;
    memcpy(text, kNamespace, sizeof(kNamespace) - 1);
    memcpy(text + sizeof(kNamespace) - 1, provider, providerLength);
    memcpy(text + sizeof(kNamespace) - 1 + providerLength, kClasses, sizeof(kClasses));
    return CompileText(text, "the test's classes");
}

static void RemoveNoComNamespace(BOOL isChecked)
{
    WBEM_SERVICES *root;
    BSTR path = SysAllocString(L"__Namespace.Name=\"XPWMICNoCom\"");
    HRESULT result = Connect(L"root", &root);
    if (EXWMI_SUCCEEDED(result)) {
        result = root->Methods->DeleteInstance(root, path, 0, NULL, NULL);
        Release(root);
    }
    SysFreeString(path);
    if (isChecked) Same("the namespace is gone", (DWORD)result, 0);
}

/*---------------------------------------------------------------------------
  A listener: its events one after the other.
---------------------------------------------------------------------------*/
WBEM_ENUMERATOR *ListenTo(WBEM_SERVICES *services, LPCWSTR query)
{
    BSTR language = SysAllocString(L"WQL"), text = SysAllocString(query);
    WBEM_ENUMERATOR *events = NULL;
    HRESULT result = services->Methods->ExecNotificationQuery(services, language, text, WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_,
                                                              NULL, (PVOID *)&events);
    SysFreeString(text);
    SysFreeString(language);
    return Same("somebody listens", (DWORD)result, 0) ? events : NULL;
}

WBEM_OBJECT *NextEvent(WBEM_ENUMERATOR *events, LONG milliseconds)
{
    WBEM_OBJECT *event = NULL;
    ULONG returned = 0;
    HRESULT result = events->Methods->Next(events, milliseconds, 1, &event, &returned);
    if (EXWMI_FAILED(result)) Info("the listener's error", (DWORD)result);
    return result == S_OK_ && returned == 1 ? event : NULL;
}

/* A value as WMI writes it: "Number = 7;". */
static void Expect(BSTR text, LPCWSTR line)
{
    CheckNamed(text != NULL && Contains(text, line), "the event says", line, 0);
}

static BSTR TextOfEvent(WBEM_OBJECT *event)
{
    BSTR text = NULL;
    return event != NULL && EXWMI_SUCCEEDED(event->Methods->GetObjectText(event, 0, &text)) ? text : NULL;
}

/*---------------------------------------------------------------------------
  What the library tells the program.
---------------------------------------------------------------------------*/
TOLD g_told;

HRESULT WINAPI TakeMessage(HANDLE source, DWORD message, PVOID user, PVOID data)
{
    typedef struct { DWORD Id; LPCWSTR Language, Query; } NEW_QUERY;
    typedef struct { LPCWSTR Language, Query; DWORD SidBytes; const BYTE *Sid; } ACCESS_CHECK;
    const ACCESS_CHECK *question = (const ACCESS_CHECK *)data;
    if (user != (PVOID)&g_told) InterlockedIncrement(&g_told.Others);
    g_told.Source = source;
    switch (message) {
    case 0: InterlockedIncrement(&g_told.Starts); break;
    case 1: InterlockedIncrement(&g_told.Stops); break;
    case 2:
        SetText(g_told.LastQuery, ((NEW_QUERY *)data)->Query);
        InterlockedIncrement(&g_told.NewQueries);
        break;
    case 3: InterlockedIncrement(&g_told.CancelledQueries); break;
    case 4:                                                             /* may somebody listen? */
        SetText(g_told.AskedQuery, question->Query);
        g_told.ToldBefore = g_told.NewQueries;
        g_told.SidBytes = question->SidBytes;
        g_told.HasSid = question->Sid != NULL;
        InterlockedIncrement(&g_told.AccessChecks);
        return g_told.Answer;
    default: InterlockedIncrement(&g_told.Others);
    }
    return S_OK_;
}

BOOL Await(LONG volatile *number, LONG value, DWORD milliseconds)
{
    DWORD waited;
    for (waited = 0; waited < milliseconds && *number < value; waited += 50) Sleep(50);
    return *number >= value;
}

/* A source that sends each event at once. With Windows XP's library nothing of such a one
   arrives: there it collects them for a tenth of a second. */
HANDLE ConnectSource(PVOID user, CALLBACK_FUNCTION callback)
{
    return IS_WINDOWS_XP() ? g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, TRUE, LARGE_BUFFER, 100, user, callback)
                           : g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, FALSE, 0, 0, user, callback);
}

BOOL AwaitActive(HANDLE object, BOOL isActive, DWORD milliseconds)
{
    DWORD waited;
    for (waited = 0; waited < milliseconds && (g_library.IsActive(object) != 0) != isActive; waited += 50) Sleep(50);
    return (g_library.IsActive(object) != 0) == isActive;
}

/*---------------------------------------------------------------------------
  What is refused.
---------------------------------------------------------------------------*/
static void CheckRefusals(HANDLE source)
{
    static LPCWSTR names[] = { L"Number", L"Text" };
    static LONG types[] = { CIM_UINT32_, CIM_STRING_ }, badTypes[] = { CIM_UINT32_, 12 };
    static const struct { LPCWSTR Name; BOOL IsGood; } properties[] = {
        { L"Number", TRUE }, { L"NUMBER", FALSE }, { L"_Hidden", FALSE }, { L"Hidden_", FALSE }, { L"In_between", TRUE }, { L"1st", FALSE },
        { L"No1", TRUE }, { L"With blank", FALSE }, { L"\x0444\x4E2D", TRUE }, { L"", FALSE }, { L"x", TRUE },
    };
    static const struct { LPCWSTR Format; BOOL IsGood; } formats[] = {
        { L"Number!u! Text!s!", TRUE }, { L"Number!u!", TRUE }, { L"  Number!u!   Text!s! ", TRUE }, { L"Numbers!u[]! Texts!s[]!", TRUE },
        { L"A!c! B!d! C!i! D!w! E!b! F!f! G!g! H!I64d! I!I64i! J!I64u! K!o! L!O!", TRUE }, { L"Number", FALSE }, { L"Number!u", FALSE },
        { L"Number!q!", FALSE }, { L"Number!u! number!u!", FALSE }, { L"Number!!", FALSE }, { L"Part!o[]!", FALSE }, { L"", TRUE },
    };
    HANDLE object;
    DWORD index, place = 77;

    Same("no namespace", g_library.Connect(NULL, NOCOM_PROVIDER, FALSE, 0, 0, NULL, NULL) != NULL, 0);
    Same("no provider", g_library.Connect(NOCOM_NAMESPACE, NULL, FALSE, 0, 0, NULL, NULL) != NULL, 0);
    Same("no source", g_library.Create(NULL, COUNTED, 0) != NULL, 0);
    Same("no class", g_library.Create(source, NULL, 0) != NULL, 0);
    Same("flags there are not", g_library.Create(source, COUNTED, 2) != NULL, 0);
    Same("no format", g_library.CreateWithFormat(source, COUNTED, 0, NULL) != NULL, 0);
    Same("a kind there is not", g_library.CreateWithProps(source, COUNTED, 0, 2, names, badTypes) != NULL, 0);
    if (!IS_WINDOWS_XP())                       /* there it is an object without properties */
        Same("names at a bad address", g_library.CreateWithProps(source, COUNTED, 0, 2, (LPCWSTR *)(ULONG_PTR)16, types) != NULL, 0);
    Same("arguments at a bad address", (DWORD)g_library.SetAndCommit(NULL, USE_VA_LIST, (PVOID)(ULONG_PTR)16), 0);
    Same("nothing destroyed", (DWORD)g_library.Destroy(NULL), 0);
    Same("nothing sent", (DWORD)g_library.Commit(NULL), 0);
    Same("nothing set", (DWORD)g_library.SetAndCommit(NULL, 0), 0);
    Same("nothing active", (DWORD)g_library.IsActive(NULL), 0);
    Same("a bad address sent", (DWORD)g_library.Commit((HANDLE)(ULONG_PTR)16), 0);
    Same("a bad address asked", (DWORD)g_library.IsActive((HANDLE)(ULONG_PTR)16), 0);

    object = g_library.Create(source, COUNTED, 1);
    Check(object != NULL, "an object, for several threads", 0);
    for (index = 0; index < sizeof(properties) / sizeof(properties[0]); index++)
        CheckNamed((g_library.AddProp(object, properties[index].Name, CIM_UINT32_, &place) != 0) == properties[index].IsGood, "a property's name:",
                   properties[index].Name, place);
    Same("the last one's place", place, 4);
    Same("a kind there is not", (DWORD)g_library.AddProp(object, L"Other", 12, NULL), 0);
    Same("a flag there is not", (DWORD)g_library.SetAndCommit(object, 4), 0);
    Same("it goes", (DWORD)g_library.Destroy(object), 1);
    for (index = 0; index < sizeof(formats) / sizeof(formats[0]); index++) {
        object = g_library.CreateWithFormat(source, COUNTED, 0, formats[index].Format);
        CheckNamed((object != NULL) == formats[index].IsGood, "a format:", formats[index].Format, index);
        if (object != NULL) g_library.Destroy(object);
    }
}

/*---------------------------------------------------------------------------
  Every kind of value.
---------------------------------------------------------------------------*/
static BOOL __cdecl SetWithList(HANDLE object, DWORD flags, ...)
{
    __builtin_va_list arguments;
    BOOL result;
    __builtin_va_start(arguments, flags);
    result = g_library.SetAndCommit(object, flags | USE_VA_LIST, &arguments);
    __builtin_va_end(arguments);
    return result;
}

/* A number with a fraction, of either size. */
static double FractionIn(WBEM_OBJECT *object, LPCWSTR name)
{
    WMI_VALUE value;
    double fraction = 0;
    memset(&value, 0, sizeof(value));
    if (EXWMI_FAILED(object->Methods->Get(object, name, 0, &value, NULL, NULL))) return 0;
    if (value.Kind == VT_R4_) fraction = *(float *)value.Bytes;
    if (value.Kind == VT_R8_) fraction = value.Real;
    VariantClear(&value);
    return fraction;
}

/* One property for each event: what arrives says what became of just this kind of value. A
   list has more than it should be looked at: a library that takes a wrong size for its
   elements is seen. */
static const DWORD    kNumbers[] = { 1, 20, 0xFFFFFFFFu, 4 };
static const LONG     kIntegers[] = { -1, 5, 0, 0 };
static const WORD     kWords[] = { 7, 65535, 3, 4, 5, 6 };
static const SHORT    kShorts[] = { -7, 300, 3, 4, 5, 6 };
static const WORD     kTruths[] = { 0xFFFF, 0, 0xFFFF, 0, 0, 0 };
static const WORD     kLetters[] = { 'a', 'z', 'c', 'd', 0, 0 };
static const LPCWSTR  kTexts[] = { L"one", L"", L"\x0444\x4E2D", L"more" };
static const LPCWSTR  kTimes[] = { L"20261228123456.000000+060", L"20000101000000.000000+000" };
static const BYTE     kBytes[] = { 1, 2, 255, 4 };
static const LONGLONG kBigs[] = { -1, 0x123456789ALL, 3 };
static const double   kWides[] = { 0.5, -2.0, 3.0 };
static const float    kNarrows[] = { 0.5f, -2.0f, 3.0f };
typedef enum { IN_32_BITS, IN_64_BITS, FRACTION, ADDRESS, LIST } PASSED_AS;
static const struct {
    LPCWSTR Property; LONG Type; PASSED_AS As; LONGLONG Number; double Fraction; const void *Address; DWORD Count;
    LPCWSTR Line;                                               /* what the event's text has then; NULL: the fraction is compared */
} kValues[] = {
    { L"Byte",      17, IN_32_BITS, 200, 0, NULL, 0, L"Byte = 200;" },
    { L"Small",     16, IN_32_BITS, -100, 0, NULL, 0, L"Small = -100;" },
    { L"Short",      2, IN_32_BITS, -300, 0, NULL, 0, L"Short = -300;" },
    { L"Word",      18, IN_32_BITS, 60000, 0, NULL, 0, L"Word = 60000;" },
    { L"Integer",    3, IN_32_BITS, -70000, 0, NULL, 0, L"Integer = -70000;" },
    { L"Number",    19, IN_32_BITS, 4000000000LL, 0, NULL, 0, L"Number = 4000000000;" },
    { L"Big",       20, IN_64_BITS, -5000000000LL, 0, NULL, 0, L"Big = \"-5000000000\";" },
    { L"Huge",      21, IN_64_BITS, -1, 0, NULL, 0, L"Huge = \"18446744073709551615\";" },
    { L"Narrow",     4, FRACTION, 0, 1.5, NULL, 0, NULL },
    { L"Wide",       5, FRACTION, 0, -2.25, NULL, 0, NULL },
    { L"Truth",     11, IN_32_BITS, 1, 0, NULL, 0, L"Truth = TRUE;" },
    { L"Truth",     11, IN_32_BITS, 0, 0, NULL, 0, L"Truth = FALSE;" },
    { L"Text",       8, ADDRESS, 0, 0, L"a text", 0, L"Text = \"a text\";" },
    { L"Text",       8, ADDRESS, 0, 0, L"", 0, L"Text = \"\";" },
    { L"When",     101, ADDRESS, 0, 0, L"20261228123456.000000+060", 0, L"When = \"20261228123456.000000+060\";" },
    { L"Path",     102, ADDRESS, 0, 0, L"XPWMIC_Part.Name=1", 0, L"Path = \"XPWMIC_Part.Name=1\";" },
    { L"Letter",   103, IN_32_BITS, 'x', 0, NULL, 0, L"Letter = " },         /* the two systems write it differently */
    { L"Bytes",     17 | CIM_FLAG_ARRAY_, LIST, 0, 0, kBytes, 3, L"Bytes = {1, 2, 255};" },
    { L"Shorts",     2 | CIM_FLAG_ARRAY_, LIST, 0, 0, kShorts, 2, L"Shorts = {-7, 300};" },
    { L"Words",     18 | CIM_FLAG_ARRAY_, LIST, 0, 0, kWords, 2, L"Words = {7, 65535};" },
    { L"Integers",   3 | CIM_FLAG_ARRAY_, LIST, 0, 0, kIntegers, 2, L"Integers = {-1, 5};" },
    { L"Numbers",   19 | CIM_FLAG_ARRAY_, LIST, 0, 0, kNumbers, 3, L"Numbers = {1, 20, 4294967295};" },
    { L"Bigs",      20 | CIM_FLAG_ARRAY_, LIST, 0, 0, kBigs, 2, L"Bigs = {\"-1\", \"78187493530\"};" },
    { L"Narrows",    4 | CIM_FLAG_ARRAY_, LIST, 0, 0, kNarrows, 2, L"Narrows = {" },
    { L"Wides",      5 | CIM_FLAG_ARRAY_, LIST, 0, 0, kWides, 2, L"Wides = {" },
    { L"Truths",    11 | CIM_FLAG_ARRAY_, LIST, 0, 0, kTruths, 2, L"Truths = {TRUE, FALSE};" },
    { L"Texts",      8 | CIM_FLAG_ARRAY_, LIST, 0, 0, kTexts, 2, L"Texts = {\"one\", \"\"};" },
    { L"Times",    101 | CIM_FLAG_ARRAY_, LIST, 0, 0, kTimes, 1, L"Times = {\"20261228123456.000000+060\"};" },
    { L"Letters",  103 | CIM_FLAG_ARRAY_, LIST, 0, 0, kLetters, 2, L"Letters = {" },
    /* no value at all */
    { L"Text",       8, ADDRESS, 0, 0, NULL, 0, L"XPWMIC_Everything" },
    { L"When",     101, ADDRESS, 0, 0, NULL, 0, L"XPWMIC_Everything" },
    { L"Numbers",   19 | CIM_FLAG_ARRAY_, LIST, 0, 0, NULL, 0, L"XPWMIC_Everything" },
    { L"Texts",      8 | CIM_FLAG_ARRAY_, LIST, 0, 0, NULL, 0, L"XPWMIC_Everything" },
    { L"Part",      13, ADDRESS, 0, 0, NULL, 0, L"XPWMIC_Everything" },
    /* a kind the class does not have for the property, and a property it does not have */
    { L"Number",     8, ADDRESS, 0, 0, L"12", 0, NULL },
    { L"Nowhere",   19, IN_32_BITS, 1, 0, NULL, 0, NULL },
};
#define VALUE_COUNT (sizeof(kValues) / sizeof(kValues[0]))
#define REFUSED_VALUES 2                                        /* the last ones: only reported */

static BOOL SendValue(HANDLE source, DWORD index)
{
    HANDLE object = g_library.Create(source, EVERYTHING, 0);
    BOOL isSent = g_library.AddProp(object, L"Step", CIM_UINT32_, NULL) && g_library.AddProp(object, kValues[index].Property, kValues[index].Type, NULL);
    if (isSent) {
        switch (kValues[index].As) {
        case IN_32_BITS: isSent = g_library.SetAndCommit(object, 0, index, (DWORD)kValues[index].Number); break;
        case IN_64_BITS: isSent = g_library.SetAndCommit(object, 0, index, kValues[index].Number); break;
        case FRACTION:   isSent = g_library.SetAndCommit(object, 0, index, kValues[index].Fraction); break;
        case ADDRESS:    isSent = g_library.SetAndCommit(object, 0, index, kValues[index].Address); break;
        case LIST:       isSent = g_library.SetAndCommit(object, 0, index, kValues[index].Address, kValues[index].Count); break;
        }
    }
    g_library.Destroy(object);
    return isSent;
}

static void LookAtValue(WBEM_OBJECT *event, DWORD index)
{
    BSTR text;
    if (kValues[index].Line == NULL) {
        CheckNamed(FractionIn(event, kValues[index].Property) == kValues[index].Fraction, "a value of", kValues[index].Property, index);
        return;
    }
    text = TextOfEvent(event);
    CheckNamed(text != NULL && Contains(text, kValues[index].Line), "a value of", kValues[index].Property, index);
    if (kValues[index].As == IN_32_BITS && kValues[index].Number > 1)
        CheckNamed(NumberIn(event, kValues[index].Property) == (DWORD)kValues[index].Number, "... and as a number", kValues[index].Property, index);
    if (kValues[index].As == LIST && kValues[index].Address == NULL) CheckNamed(!HasValue(event, kValues[index].Property), "... is none", kValues[index].Property, 0);
    if (text == NULL || !Contains(text, kValues[index].Line)) InfoText("the event", text);
    SysFreeString(text);
}

static void CheckEachValue(HANDLE source, WBEM_ENUMERATOR *events)
{
    static BOOL hasCome[VALUE_COUNT];
    WBEM_OBJECT *event;
    DWORD index;
    g_part = "nocom each value";
    memset(hasCome, 0, sizeof(hasCome));
    for (index = 0; index < VALUE_COUNT; index++) CheckNamed(SendValue(source, index), "sent", kValues[index].Property, index);
    while ((event = NextEvent(events, 5000)) != NULL) {
        index = NumberIn(event, L"Step");
        if (Check(index < VALUE_COUNT, "an event of ours", index)) {
            hasCome[index] = TRUE;
            if (index < VALUE_COUNT - REFUSED_VALUES) LookAtValue(event, index);
        }
        Release(event);
    }
    for (index = 0; index < VALUE_COUNT; index++) {
        if (index >= VALUE_COUNT - REFUSED_VALUES) InfoText(hasCome[index] ? "arrives without the value" : "is lost with the value", kValues[index].Property);
        else CheckNamed(hasCome[index], "the event has come", kValues[index].Property, index);
    }
}

/* All of them in one event, with the objects. */
static void CheckValuesTogether(HANDLE source, WBEM_SERVICES *services, WBEM_ENUMERATOR *events)
{
    HANDLE part, object;
    WBEM_OBJECT *event, *partClass, *partObject = NULL, *held;
    BSTR text;

    g_part = "nocom all values";
    part = g_library.CreateWithFormat(source, L"XPWMIC_Part", 0, L"Name!s! Count!u!");
    Same("the object inside gets its values", (DWORD)g_library.SetAndCommit(part, 0, L"inside", 5), 1);
    object = g_library.CreateWithFormat(source, EVERYTHING, 0,
        L"Byte!c! Integer!d! Number!u! Big!I64d! Huge!I64u! Narrow!f! Wide!g! Truth!b! Text!s! "
        L"Numbers!u[]! Texts!s[]! Bytes!c[]! Bigs!I64d[]! Wides!g[]! Part!o! Copy!O!");
    if (!Check(object != NULL, "an object with everything", 0)) return;
    Same("a time", (DWORD)g_library.AddProp(object, L"When", CIM_DATETIME_, NULL), 1);
    partClass = GetOne(services, L"XPWMIC_Part");
    if (partClass != NULL && EXWMI_SUCCEEDED(partClass->Methods->SpawnInstance(partClass, 0, &partObject))) {
        PutText(partObject, L"Name", L"a WMI object");
        PutNumber(partObject, L"Count", 6);
    }
    Check(AwaitActive(object, TRUE, 20000), "it is active", 0);
    Same("sent", (DWORD)g_library.SetAndCommit(object, 0, 200, -70000, 4000000000u, -5000000000LL, 18446744073709551615ULL, 1.5, -2.25, 1,
                                               L"text \"\x0444\x4E2D\"", kNumbers, 3, kTexts, 3, kBytes, 3, kBigs, 2, kWides, 2, part, partObject,
                                               L"20261228123456.000000+060"), 1);
    event = NextEvent(events, 20000);
    if (Check(event != NULL, "the event comes", 0)) {
        text = TextOfEvent(event);
        Expect(text, L"Byte = 200;");
        Expect(text, L"Integer = -70000;");
        Expect(text, L"Number = 4000000000;");
        Expect(text, L"Big = \"-5000000000\";");
        Expect(text, L"Huge = \"18446744073709551615\";");
        Expect(text, L"Truth = TRUE;");
        Expect(text, L"Numbers = {1, 20, 4294967295};");
        Expect(text, L"Texts = {\"one\", \"\", ");
        Expect(text, L"Bytes = {1, 2, 255};");
        Expect(text, L"Bigs = {\"-1\", \"78187493530\"};");
        Expect(text, L"When = \"20261228123456.000000+060\";");
        SysFreeString(text);
        text = TextOf(event, L"Text");
        SameText("a text in any language", text, L"text \"\x0444\x4E2D\"");
        SysFreeString(text);
        held = HeldObject(event, L"Part", 0);
        text = held != NULL ? TextOf(held, L"Name") : NULL;
        SameText("the object inside", text, L"inside");
        Same("... and its number", held != NULL ? NumberIn(held, L"Count") : 0, 5);
        SysFreeString(text);
        Release(held);
        held = HeldObject(event, L"Copy", 0);
        text = held != NULL ? TextOf(held, L"Name") : NULL;
        SameText("the WMI object inside", text, L"a WMI object");
        SysFreeString(text);
        Release(held);
        Release(event);
    }
    /* the values stay until there are others; none at all is one, too */
    Same("sent as it is", (DWORD)g_library.Commit(object), 1);
    event = NextEvent(events, 20000);
    Same("the values are still there", event != NULL ? NumberIn(event, L"Number") : 0, 4000000000u);
    Release(event);
    Same("the arguments as a list", (DWORD)SetWithList(object, 0, 1, 4, 5, 6LL, 7ULL, 0.0, 0.0, 0, NULL, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, NULL,
                                                       NULL), 1);
    event = NextEvent(events, 20000);
    if (Check(event != NULL, "the event comes", 0)) {
        Same("the values out of the list", NumberIn(event, L"Number"), 5);
        if (!IS_WINDOWS_XP()) {                 /* its provider fills one object again and again: what has no value now has the last one */
            Same("no text", (DWORD)HasValue(event, L"Text"), 0);
            Same("no list", (DWORD)HasValue(event, L"Numbers"), 0);
            Same("no texts", (DWORD)HasValue(event, L"Texts"), 0);
            Same("no object", (DWORD)HasValue(event, L"Part"), 0);
        }
        Release(event);
    }
    Same("a text at a bad address", (DWORD)g_library.SetAndCommit(part, 0, (LPCWSTR)(ULONG_PTR)16, 5), 0);
    Release(partObject);
    Release(partClass);
    g_library.Destroy(object);
    g_library.Destroy(part);
}

/*---------------------------------------------------------------------------
  Many events.
---------------------------------------------------------------------------*/
#define SENDING_THREADS     4
#define EVENTS_OF_A_THREAD  1000
typedef struct { HANDLE Source; DWORD Thread; LONG volatile *Refused; } SENDER;

static DWORD WINAPI SendMany(PVOID parameter)
{
    SENDER *sender = (SENDER *)parameter;
    HANDLE object = g_library.CreateWithFormat(sender->Source, COUNTED, 0, COUNTED_FORMAT);
    DWORD number;
    AwaitActive(object, TRUE, 20000);
    for (number = 1; number <= EVENTS_OF_A_THREAD; number++)
        if (!g_library.SetAndCommit(object, SET_NOT_REQUIRED, sender->Thread, number, L"one of many")) InterlockedIncrement(sender->Refused);
    g_library.Destroy(object);
    return 0;
}

/* `isReference`: Windows XP can do it, too. */
static void CheckMany(WBEM_SERVICES *services, const char *part, BOOL isBatched, DWORD bufferBytes, BOOL isReference)
{
    static DWORD last[SENDING_THREADS];
    HANDLE source, threads[SENDING_THREADS];
    SENDER senders[SENDING_THREADS];
    LONG volatile refused = 0;
    WBEM_ENUMERATOR *events;
    WBEM_OBJECT *event;
    DWORD index, count = 0, outOfTurn = 0, start = GetTickCount();
    g_part = part;
    source = g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, isBatched, bufferBytes, 200, NULL, NULL);
    if (!Check(source != NULL, "a source", 0)) return;
    events = ListenTo(services, L"SELECT * FROM " COUNTED);
    if (events == NULL) return;
    memset(last, 0, sizeof(last));
    Sleep(5000);                                                /* until the source knows it */
    for (index = 0; index < SENDING_THREADS; index++) {
        senders[index].Source = source;
        senders[index].Thread = index;
        senders[index].Refused = &refused;
        threads[index] = CreateThread(NULL, 0, SendMany, &senders[index], 0, NULL);
    }
    while (count < SENDING_THREADS * EVENTS_OF_A_THREAD && (event = NextEvent(events, 20000)) != NULL) {
        DWORD thread = NumberIn(event, L"Thread"), number = NumberIn(event, L"Number");
        if (thread >= SENDING_THREADS || number != last[thread] + 1) outOfTurn++;
        if (thread < SENDING_THREADS) last[thread] = number;
        count++;
        Release(event);
    }
    if (isReference || !IS_WINDOWS_XP()) Same("events", count, SENDING_THREADS * EVENTS_OF_A_THREAD);
    else Info("events", count);
    Same("... out of turn", outOfTurn, 0);
    Same("... refused", (DWORD)refused, 0);
    Info("milliseconds", GetTickCount() - start);
    for (index = 0; index < SENDING_THREADS; index++) {
        WaitForSingleObject(threads[index], 60000);
        CloseHandle(threads[index]);
    }
    Release(events);
    g_library.Disconnect(source);
}

/*---------------------------------------------------------------------------
  The part.
---------------------------------------------------------------------------*/
static void CheckSource(WBEM_SERVICES *services)
{
    static WCHAR bigText[90000];
    HANDLE source, everything, counted, more;
    WBEM_ENUMERATOR *events, *others;
    WBEM_OBJECT *event;
    DWORD index;

    g_part = "nocom source";
    memset(&g_told, 0, sizeof(g_told));
    source = ConnectSource(&g_told, TakeMessage);
    if (!Check(source != NULL, "a source", 0)) return;
    g_part = "nocom refusals";
    CheckRefusals(source);

    g_part = "nocom listeners";
    everything = g_library.CreateWithFormat(source, EVERYTHING, 0, L"Number!u! Text!s!");
    counted = g_library.CreateWithFormat(source, COUNTED, 0, L"Number!u! Text!s!");
    more = g_library.CreateWithFormat(source, L"XPWMIC_CountedMore", 0, L"Number!u! More!u!");
    if (!IS_WINDOWS_XP()) {
        Check(AwaitActive(everything, FALSE, 20000), "nobody listens", 0);
        Same("nothing is sent", (DWORD)g_library.Commit(everything), 0);
        Same("values that need not be set", (DWORD)g_library.SetAndCommit(everything, SET_NOT_REQUIRED, 1, (LPCWSTR)(ULONG_PTR)16), 1);
        Same("values that are", (DWORD)g_library.SetAndCommit(everything, 0, 1, L"x"), 1);
    }
    events = ListenTo(services, L"SELECT * FROM " EVERYTHING);
    if (events == NULL) return;
    if (!Check(Await(&g_told.NewQueries, 1, 30000), "the program is told", (DWORD)g_told.NewQueries)) return;
    Same("... once to start", (DWORD)g_told.Starts, 1);
    Check(g_told.Source == source, "... by its source", 0);
    Check(Contains(g_told.LastQuery, EVERYTHING), "... of the query", 0);
    Check(AwaitActive(everything, TRUE, 20000), "these events are wanted", 0);
    if (!IS_WINDOWS_XP()) Check(AwaitActive(counted, FALSE, 20000), "others are not", 0);
    CheckEachValue(source, events);
    CheckValuesTogether(source, services, events);

    g_part = "nocom listeners";
    others = ListenTo(services, L"SELECT * FROM " COUNTED L" WHERE Number > 10");
    if (others != NULL) {
        Check(Await(&g_told.NewQueries, 2, 30000), "a second listener", (DWORD)g_told.NewQueries);
        Check(AwaitActive(counted, TRUE, 20000), "now the others are wanted, too", 0);
        Check(AwaitActive(more, TRUE, 20000), "... and those of a class derived from theirs", 0);
        for (index = 9; index <= 12; index++) g_library.SetAndCommit(counted, 0, index, L"counted");
        g_library.SetAndCommit(more, 0, 13, 99);
        event = NextEvent(others, 20000);
        Same("only what the query asks for", event != NULL ? NumberIn(event, L"Number") : 0, 11);
        Release(event);
        event = NextEvent(others, 20000);
        Same("... and the next", event != NULL ? NumberIn(event, L"Number") : 0, 12);
        Release(event);
        event = NextEvent(others, 20000);
        Same("... and the derived one", event != NULL ? NumberIn(event, L"More") : 0, 99);
        Release(event);
        Release(others);
    }
    Same("nothing of it for the first", NextEvent(events, 500) != NULL, 0);
    for (index = 0; index < sizeof(bigText) / sizeof(bigText[0]) - 1; index++) bigText[index] = 'b';
    if (!IS_WINDOWS_XP()) {
        Same("values too big for the buffer are taken", (DWORD)g_library.SetAndCommit(everything, 0, 1, bigText), 1);
        Same("... the event is not", (DWORD)g_library.Commit(everything), 0);
        Same("... and does not come", NextEvent(events, 2000) != NULL, 0);
    }
    bigText[20000] = 0;
    g_library.SetAndCommit(everything, 0, 1, bigText);
    event = NextEvent(events, 20000);
    if (IS_WINDOWS_XP()) Info("a big one comes", event != NULL);
    else Check(event != NULL, "a big one", 0);
    if (event != NULL) {
        BSTR text = TextOf(event, L"Text");
        Same("... whole", text != NULL ? Length(text) : 0, 20000);
        SysFreeString(text);
        Release(event);
    }
    Release(events);
    if (IS_WINDOWS_XP()) {                                      /* there it takes minutes */
        Info("queries that ended", (DWORD)g_told.CancelledQueries);
        Info("questions who may listen", (DWORD)g_told.AccessChecks);
    } else {
        Check(Await(&g_told.CancelledQueries, 2, 60000), "both queries have ended", (DWORD)g_told.CancelledQueries);
        Check(Await(&g_told.Stops, 1, 10000), "the program is told to stop", (DWORD)g_told.Stops);
        Check(AwaitActive(everything, FALSE, 20000), "nothing is wanted any more", 0);
    }
    Same("messages nobody knows", (DWORD)g_told.Others, 0);
    g_library.Disconnect(source);
    Same("the source is gone: active", (DWORD)g_library.IsActive(everything), 0);
    Same("... sent", (DWORD)g_library.Commit(everything), 0);
    g_library.Destroy(more);
    g_library.Destroy(counted);
    g_library.Destroy(everything);
}

/*---------------------------------------------------------------------------
  Who may listen: the program is asked, and what it says counts.
---------------------------------------------------------------------------*/
#define COUNTED_QUERY       L"SELECT * FROM " COUNTED

/* An event that the administrators may get, and one that nobody here may: which of them comes, 1
   and 2. */
static DWORD ProtectedEventsThatCome(HANDLE source, WBEM_ENUMERATOR *events)
{
    BYTE protection[256];
    DWORD bytes, kind, came = 0;
    HANDLE objects[3];
    WBEM_OBJECT *event;
    for (kind = 0; kind < 3; kind++) {                          /* the third one, for everybody, says that there are no more */
        objects[kind] = g_library.CreateWithFormat(source, COUNTED, 0, kind < 2 ? L"Number!u! SECURITY_DESCRIPTOR!c[]!" : L"Number!u!");
        AwaitActive(objects[kind], TRUE, 20000);
        bytes = ProtectionFor(kind == 1, protection, sizeof(protection));
        if (!(kind < 2 ? g_library.SetAndCommit(objects[kind], 0, kind + 1, protection, bytes) : g_library.SetAndCommit(objects[kind], 0, 4)))
            Info("not sent", kind);
    }
    while ((event = NextEvent(events, 20000)) != NULL && NumberIn(event, L"Number") != 4) {
        came |= NumberIn(event, L"Number");
        Release(event);
    }
    Check(event != NULL, "one for everybody", came);
    Release(event);
    for (kind = 0; kind < 3; kind++) g_library.Destroy(objects[kind]);
    return came;
}

static void CheckQuestions(WBEM_SERVICES *services)
{
    static const struct { const char *Name; HRESULT Answer, Learned; DWORD Coming, Questions; } cases[] = {
        { "he may",                      S_OK_,                         S_OK_,                         3, 1 },
        { "as the events say",           WBEM_S_SUBJECT_TO_SDS_,        S_OK_,                         1, 1 },
        { "he may not",                  (HRESULT)0x80041003L,          (HRESULT)0x80041003L,          0, 1 },
        { "it cannot say",               WBEM_E_PROVIDER_NOT_CAPABLE_,  S_OK_,                         3, 1 },
        { "it is in trouble",            (HRESULT)0x80004005L,          (HRESULT)0x80004005L,          0, 2 },
    };
    WBEM_ENUMERATOR *events;
    HANDLE source;
    HRESULT result;
    DWORD index;
    g_part = "nocom who may listen";
    memset(&g_told, 0, sizeof(g_told));
    source = ConnectSource(&g_told, TakeMessage);
    Sleep(IS_WINDOWS_XP() ? 5000 : 0);                          /* there only one that has been connected already is asked */
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        LONG asked = g_told.AccessChecks, told = g_told.NewQueries;
        Info(cases[index].Name, (DWORD)cases[index].Answer);
        g_told.Answer = cases[index].Answer;
        result = BeginListening(services, COUNTED_QUERY, &events);
        if (cases[index].Questions == 2) {                      /* the provider is loaded anew, and the program is not connected with it yet */
            Info("the listener learns", (DWORD)result);
            Release(events);
            continue;
        }
        Same("the listener learns", (DWORD)result, (DWORD)cases[index].Learned);
        Same("how often it was asked", (DWORD)(g_told.AccessChecks - asked), cases[index].Questions);
        SameText("the query it was asked about", g_told.AskedQuery, COUNTED_QUERY);
        Same("before it was told", (DWORD)(g_told.ToldBefore - told), 0);
        Same("nobody says who he is", g_told.SidBytes, 0);
        if (EXWMI_SUCCEEDED(result) && events != NULL) {
            Check(Await(&g_told.NewQueries, told + 1, 20000), "it is told of his query", (DWORD)g_told.NewQueries);
            Same("the events he gets", ProtectedEventsThatCome(source, events), cases[index].Coming);
        } else {
            Same("it is not told of his query", (DWORD)(g_told.NewQueries - told), 0);
        }
        Release(events);
    }
    g_library.Disconnect(source);

    g_part = "nocom who may listen, a program that does not say it";
    source = ConnectSource(NULL, NULL);
    Sleep(IS_WINDOWS_XP() ? 5000 : 0);
    if (Same("the listener learns", (DWORD)BeginListening(services, COUNTED_QUERY, &events), 0))
        Same("the events he gets", ProtectedEventsThatCome(source, events), 3);
    Release(events);
    g_library.Disconnect(source);
}

/* Sources that come and go, some of them before WMI has noticed: what is left of them in
   this program. */
#define SOURCES_THAT_GO     20
static void CheckComingAndGoing(void)
{
    static WCHAR itself[TEXT_CHARACTERS];
    HELD before = { 0, 0 }, after;
    DWORD index, wrong = 0;
    g_part = "nocom coming and going";
    SetText(itself, L"ProcessId=");
    AppendNumber(itself, GetCurrentProcessId());
    for (index = 0; index < 2 * SOURCES_THAT_GO; index++) {
        HANDLE source = g_library.Connect(NOCOM_NAMESPACE, NOCOM_PROVIDER, (index & 1) != 0, 0, 0, NULL, NULL), object;
        object = g_library.CreateWithFormat(source, COUNTED, 0, L"Number!u! Text!s!");
        if (source == NULL || object == NULL || !g_library.SetAndCommit(object, 0, index, L"goes")) wrong++;
        if (index % 4 == 3) Sleep(500);
        if ((index & 2) != 0) g_library.Destroy(object);
        if (source != NULL) g_library.Disconnect(source);
        if ((index & 2) == 0) g_library.Destroy(object);        /* one that has outlived its source */
        if (index == SOURCES_THAT_GO - 1) before = HeldBy(itself);
    }
    Same("sources that did not work", wrong, 0);
    after = HeldBy(itself);
    Info("kilobytes before", before.Kilobytes);
    Info("kilobytes after", after.Kilobytes);
    Check(after.Handles != 0 && after.Handles <= before.Handles + 10, "the handles after them", after.Handles);
    Check(after.Kilobytes <= before.Kilobytes + 256, "the kilobytes after them", after.Kilobytes);
}

/* The WMI service ends and starts again while the program has a source: it is connected
   again without doing anything for it. */
#define EVENTS_AFTER_RESTART    20u
static void CheckRestartedService(WBEM_SERVICES *formerServices)
{
    WBEM_SERVICES *services = NULL;
    WBEM_ENUMERATOR *events;
    WBEM_OBJECT *event;
    HANDLE source, counted;
    LONG stops, queries;
    DWORD number, wrong = 0;
    g_part = "nocom, the WMI service restarted";
    memset(&g_told, 0, sizeof(g_told));
    source = ConnectSource(&g_told, TakeMessage);
    counted = g_library.CreateWithFormat(source, COUNTED, 0, COUNTED_FORMAT);
    events = ListenTo(formerServices, L"SELECT * FROM " COUNTED);
    if (events == NULL) return;
    Check(Await(&g_told.NewQueries, 1, 30000), "the program is told of a listener", (DWORD)g_told.NewQueries);
    Check(AwaitActive(counted, TRUE, 20000), "his events are wanted", 0);
    stops = g_told.Stops;
    if (RestartWmi() && Same("a new connection", (DWORD)Connect(NOCOM_NAMESPACE, &services), 0)) {
        Release(events);
        Check(Await(&g_told.Stops, stops + 1, 20000), "the program is told to stop", (DWORD)g_told.Stops);
        queries = g_told.NewQueries;
        events = ListenTo(services, L"SELECT * FROM " COUNTED);
        Check(Await(&g_told.NewQueries, queries + 1, 60000), "... and of a new listener", (DWORD)g_told.NewQueries);
        Check(AwaitActive(counted, TRUE, 20000), "his events are wanted", 0);
        for (number = 1; number <= EVENTS_AFTER_RESTART; number++) g_library.SetAndCommit(counted, 0, 1, number, L"after the restart");
        for (number = 1; number <= EVENTS_AFTER_RESTART; number++) {
            event = NextEvent(events, 20000);
            if (event == NULL || NumberIn(event, L"Number") != number) wrong++;
            Release(event);
        }
        Same("events that do not come, or not in their order", wrong, 0);
        Same("more than there should be", NextEvent(events, 2000) != NULL, 0);
        Release(services);
    }
    Release(events);
    g_library.Destroy(counted);
    g_library.Disconnect(source);
}

static void CheckEverything(WBEM_SERVICES *services)
{
    CheckSource(services);
    CheckQuestions(services);
    CheckMany(services, "nocom many, in a large buffer", TRUE, LARGE_BUFFER, TRUE);
    CheckMany(services, "nocom many, collected", TRUE, 0, FALSE);
    CheckMany(services, "nocom many, in a small buffer", TRUE, 4096, FALSE);
    if (!IS_WINDOWS_XP()) CheckMany(services, "nocom many, one by one", FALSE, 0, FALSE);
    CheckComingAndGoing();
    CheckOtherPrograms(services);
    CheckRestartedService(services);
}

/* "/nocom guard": only who may listen. */
void CheckNoCom(void)
{
    WBEM_SERVICES *services = NULL;
    LPCWSTR step = SwitchValue(L"/nocom");
    g_part = "nocom";
    if (!Same("the library's functions, with their ordinals", FindLibrary(), LIBRARY_FUNCTIONS)) return;
    BeginWithNewHost();
    AwaitOldWmi();
    RemoveNoComNamespace(FALSE);
    if (CompileNoComClasses() && Same("their namespace", (DWORD)Connect(NOCOM_NAMESPACE, &services), 0)) {
        if (step != NULL && Contains(step, L"guard")) {
            CheckQuestions(services);
            CheckSilentProgram(services);
        } else {
            CheckEverything(services);
        }
        Release(services);
        g_part = "nocom";
    }
    RemoveNoComNamespace(TRUE);
}
