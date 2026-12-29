/*===========================================================================
  xpwmiclassestest_performance.c -- XPWMIC.EXE /performance: the formatted
      performance classes (Win32_PerfFormattedData_...), and the same on Windows
      XP: what they say about their counters, the numbers they give in a query,
      by a path and in a refresher, and what they leave behind.
===========================================================================*/
#include "xpwmiclassestest.h"
#include "exwmiperf.h"

typedef struct { DWORD Length, Load; SIZE_T Physical, FreePhysical, PageFile, FreePageFile, Virtual, FreeVirtual; } MEMORY_STATUS;
typedef struct { DWORD Architecture, PageBytes; PVOID First, Last; ULONG_PTR Mask; DWORD Processors, Type, Granularity; WORD Level, Revision; } SYSTEM_INFO_;
__declspec(dllimport) VOID WINAPI GlobalMemoryStatus(MEMORY_STATUS *);
__declspec(dllimport) VOID WINAPI GetSystemInfo(SYSTEM_INFO_ *);

#define CLSCTX_INPROC_SERVER_           1u
#define WITH_TEXTS                      0x20000     /* WBEM_FLAG_USE_AMENDED_QUALIFIERS */
#define LOCAL_ONLY                      0x10        /* WBEM_FLAG_LOCAL_ONLY             */
#define WBEM_E_BUFFER_TOO_SMALL_        ((HRESULT)0x8004103CL)
#define PROCESSORS_AT_MOST              32

static const EXWMI_GUID kClsidRefresher =    EXWMI_CLSID_WBEM_REFRESHER;
static const EXWMI_GUID kIidRefresher =      EXWMI_IID_REFRESHER;
static const EXWMI_GUID kIidConfiguration =  EXWMI_IID_REFRESHER_CONFIGURATION;

static const WCHAR kProcessorTotal[] =  L"Win32_PerfFormattedData_PerfOS_Processor.Name=\"_Total\"";
static const WCHAR kMemory[] =          L"Win32_PerfFormattedData_PerfOS_Memory=@";
static const WCHAR kProcesses[] =       L"Win32_PerfFormattedData_PerfProc_Process";
static const WCHAR kRawProcesses[] =    L"Win32_PerfRawData_PerfProc_Process";

/*---------------------------------------------------------------------------
  The classes.
---------------------------------------------------------------------------*/
/* The counters' types that the two systems have, and their names. */
static const struct { DWORD Type; LPCWSTR Name; } kTypes[] = {
    { 0x00010000u, L"PERF_COUNTER_RAWCOUNT" },        { 0x00010100u, L"PERF_COUNTER_LARGE_RAWCOUNT" },
    { 0x00000000u, L"PERF_COUNTER_RAWCOUNT_HEX" },    { 0x00000100u, L"PERF_COUNTER_LARGE_RAWCOUNT_HEX" },
    { 0x10410400u, L"PERF_COUNTER_COUNTER" },         { 0x10410500u, L"PERF_COUNTER_BULK_COUNT" },
    { 0x20020400u, L"PERF_RAW_FRACTION" },            { 0x20C20400u, L"PERF_SAMPLE_FRACTION" },
    { 0x20410500u, L"PERF_COUNTER_TIMER" },           { 0x00410400u, L"PERF_SAMPLE_COUNTER" },
    { 0x20510500u, L"PERF_100NSEC_TIMER" },           { 0x21510500u, L"PERF_100NSEC_TIMER_INV" },
    { 0x20470500u, L"PERF_PRECISION_SYSTEM_TIMER" },  { 0x20570500u, L"PERF_PRECISION_100NS_TIMER" },
    { 0x20670500u, L"PERF_PRECISION_OBJECT_TIMER" },  { 0x30020400u, L"PERF_AVERAGE_TIMER" },
    { 0x30240500u, L"PERF_ELAPSED_TIME" },            { 0x40020500u, L"PERF_AVERAGE_BULK" },
    { 0x00450500u, L"PERF_COUNTER_LARGE_QUEUELEN_TYPE" }, { 0x00550500u, L"PERF_COUNTER_100NS_QUEUELEN_TYPE" },
    { 0x00450400u, L"PERF_COUNTER_QUEUELEN_TYPE" },
};

static BOOL ReadQualifier(QUALIFIER_SET *qualifiers, LPCWSTR name, WMI_VALUE *value)
{
    value->Kind = VT_EMPTY_;
    return qualifiers != NULL && EXWMI_SUCCEEDED(qualifiers->Methods->Get(qualifiers, name, 0, value, NULL));
}

static BOOL IsQualifierText(QUALIFIER_SET *qualifiers, LPCWSTR name, LPCWSTR expected)
{
    WMI_VALUE value;
    BOOL isSame = ReadQualifier(qualifiers, name, &value) && value.Kind == VT_BSTR_ && lstrcmpiW(value.Text, expected) == 0;
    VariantClear(&value);
    return isSame;
}

/* The same qualifier with the same value on both. */
static BOOL IsQualifierShared(QUALIFIER_SET *first, QUALIFIER_SET *second, LPCWSTR name)
{
    WMI_VALUE one, other;
    BOOL isSame = ReadQualifier(first, name, &one) & ReadQualifier(second, name, &other);
    isSame = isSame && one.Kind == other.Kind && (one.Kind == VT_BSTR_ ? lstrcmpW(one.Text, other.Text) == 0 : one.Number == other.Number);
    VariantClear(&one);
    VariantClear(&other);
    return isSame;
}

static LPCWSTR TypeName(QUALIFIER_SET *ofRaw)
{
    WMI_VALUE value;
    DWORD index;
    if (!ReadQualifier(ofRaw, L"countertype", &value)) return NULL;
    for (index = 0; index < sizeof(kTypes) / sizeof(kTypes[0]); index++) if (kTypes[index].Type == (DWORD)value.Number) return kTypes[index].Name;
    Info("a type the test does not know", (DWORD)value.Number);
    return NULL;
}

static BOOL IsBase(LPCWSTR name)
{
    DWORD length = Length(name);
    return length > 5 && lstrcmpiW(name + length - 5, L"_Base") == 0;
}

/* One counter in both classes. */
static BOOL IsPropertyRight(WBEM_OBJECT *raw, WBEM_OBJECT *formatted, LPCWSTR name, LONG rawType)
{
    QUALIFIER_SET *ofRaw = NULL, *own = NULL;
    static WCHAR base[TEXT_CHARACTERS];
    WMI_VALUE value;
    LPCWSTR type;
    LONG formattedType = 0;
    BOOL isRight;

    if (EXWMI_FAILED(formatted->Methods->Get(formatted, name, 0, NULL, &formattedType, NULL))) return FALSE;
    raw->Methods->GetPropertyQualifierSet(raw, name, (PVOID *)&ofRaw);
    formatted->Methods->GetPropertyQualifierSet(formatted, name, (PVOID *)&own);
    type = TypeName(ofRaw);
    SetText(base, name);
    Append(base, L"_Base");
    value.Kind = VT_EMPTY_;
    isRight = formattedType == rawType && type != NULL && IsQualifierText(own, L"CookingType", type) &&
              IsQualifierText(own, L"Counter", name) && IsQualifierShared(ofRaw, own, L"perfindex") && IsQualifierShared(ofRaw, own, L"helpindex") &&
              IsQualifierShared(ofRaw, own, L"DisplayName") && ReadQualifier(own, L"Description", &value) && value.Kind == VT_BSTR_ &&
              Length(value.Text) != 0 && IsQualifierText(own, L"Base", base) == HasProperty(raw, base) &&
              HasProperty(raw, Contains(type, L"100N") ? L"TimeStamp_Sys100NS" : L"Timestamp_PerfTime");
    VariantClear(&value);
    if (isRight && !Contains(type, L"OBJECT") && lstrcmpW(type, L"PERF_ELAPSED_TIME") != 0) {
        BOOL is100Ns = Contains(type, L"100N");
        isRight = IsQualifierText(own, L"PerfTimeStamp", is100Ns ? L"TimeStamp_Sys100NS" : L"Timestamp_PerfTime") &&
                  IsQualifierText(own, L"PerfTimeFreq", is100Ns ? L"Frequency_Sys100NS" : L"Frequency_PerfTime");
    }
    Release(ofRaw);
    Release(own);
    return isRight;
}

static WBEM_OBJECT *GetWithTexts(LPCWSTR path)
{
    WBEM_OBJECT *object = NULL;
    BSTR text = SysAllocString(path);
    if (EXWMI_FAILED(g_cimv2->Methods->GetObject(g_cimv2, text, WITH_TEXTS, NULL, (PVOID *)&object, NULL))) object = NULL;
    SysFreeString(text);
    return object;
}

/* The formatted class of a raw one. */
static void CheckClassOf(LPCWSTR rawName)
{
    static const WCHAR kRawBeginning[] = L"Win32_PerfRawData_";
    static WCHAR name[TEXT_CHARACTERS];
    WBEM_OBJECT *raw = GetWithTexts(rawName), *formatted;
    QUALIFIER_SET *ofRaw = NULL, *own = NULL;
    DWORD wrong = 0, properties = 0, formattedProperties = 0;
    BSTR property;
    LONG type;

    SetText(name, L"Win32_PerfFormattedData_");
    Append(name, rawName + sizeof(kRawBeginning) / sizeof(WCHAR) - 1);
    formatted = GetWithTexts(name);
    if (!CheckNamed(raw != NULL && formatted != NULL, "its formatted class is there", rawName, 0)) {
        Release(raw);
        Release(formatted);
        return;
    }
    raw->Methods->GetQualifierSet(raw, (PVOID *)&ofRaw);
    formatted->Methods->GetQualifierSet(formatted, (PVOID *)&own);
    if (!IsQualifierText(own, L"AutoCook_RawClass", rawName) || !IsQualifierText(own, L"provider", L"HiPerfCooker_v1") ||
        !IsQualifierShared(ofRaw, own, L"registrykey") || !IsQualifierShared(ofRaw, own, L"perfindex") ||
        !IsQualifierShared(ofRaw, own, L"helpindex") || !IsQualifierShared(ofRaw, own, L"DisplayName") ||
        !IsQualifierShared(ofRaw, own, L"locale")) wrong++;
    raw->Methods->BeginEnumeration(raw, LOCAL_ONLY);
    while (raw->Methods->Next(raw, 0, &property, NULL, &type, NULL) == S_OK_) {
        if (!IsBase(property) && lstrcmpiW(property, L"Name") != 0) {
            properties++;
            if (!IsPropertyRight(raw, formatted, property, type)) {
                if (wrong == 0) CheckNamed(FALSE, "a counter", property, (DWORD)type);
                wrong++;
            }
        }
        SysFreeString(property);
    }
    raw->Methods->EndEnumeration(raw);
    formatted->Methods->BeginEnumeration(formatted, LOCAL_ONLY);
    while (formatted->Methods->Next(formatted, 0, &property, NULL, NULL, NULL) == S_OK_) {
        if (lstrcmpiW(property, L"Name") != 0) formattedProperties++;
        SysFreeString(property);
    }
    formatted->Methods->EndEnumeration(formatted);
    CheckNamed(wrong == 0 && properties == formattedProperties, "its formatted class is as it should be", rawName, properties);
    Release(ofRaw);
    Release(own);
    Release(raw);
    Release(formatted);
}

static void CheckDefinitions(void)
{
    static FOUND raw, formatted;
    WBEM_OBJECT *base = GetOne(g_cimv2, L"Win32_PerfFormattedData"), *provider;
    QUALIFIER_SET *qualifiers = NULL;
    WMI_VALUE value;
    DWORD index;

    g_part = "performance, classes";
    if (Check(base != NULL, "the base class", 0)) {
        BSTR ancestor = TextOf(base, L"__SUPERCLASS");
        SameText("what it derives from", ancestor, L"Win32_Perf");
        SysFreeString(ancestor);
        base->Methods->GetQualifierSet(base, (PVOID *)&qualifiers);
        Check(ReadQualifier(qualifiers, L"abstract", &value), "it is abstract", 0);
        VariantClear(&value);
        Release(qualifiers);
        Release(base);
    }
    provider = GetOne(g_cimv2, L"__Win32Provider.Name=\"HiPerfCooker_v1\"");
    if (Check(provider != NULL, "the provider", 0)) {
        BSTR client = TextOf(provider, L"ClientLoadableCLSID");
        SameText("its class for a program", client, L"{B0A2AB46-F612-4469-BEC4-7AB038BC476C}");
        SysFreeString(client);
        Release(provider);
    }
    Find(g_cimv2, L"SELECT * FROM meta_class WHERE __SUPERCLASS=\"Win32_PerfRawData\"", &raw);
    Find(g_cimv2, L"SELECT * FROM meta_class WHERE __SUPERCLASS=\"Win32_PerfFormattedData\"", &formatted);
    Check(raw.Count >= 20, "raw classes", raw.Count);
    Same("formatted classes", formatted.Count, raw.Count);
    for (index = 0; index < raw.Count; index++) {
        BSTR name = TextOf(raw.Object[index], L"__CLASS");
        if (name != NULL) CheckClassOf(name);
        SysFreeString(name);
    }
    Forget(&formatted);
    Forget(&raw);
}

/*---------------------------------------------------------------------------
  Work for the processors.
---------------------------------------------------------------------------*/
static LONG volatile g_isBusy;

static DWORD WINAPI KeepBusy(PVOID parameter)
{
    DWORD volatile count = 0;
    (void)parameter;
    while (g_isBusy) count++;
    return 0;
}

static DWORD ProcessorCount(void)
{
    SYSTEM_INFO_ information;
    GetSystemInfo(&information);
    return information.Processors;
}

/* A thread for each processor that works until EndWork; they are not joined. */
static void BeginWork(void)
{
    DWORD index, threadId;
    g_isBusy = 1;
    for (index = 0; index < ProcessorCount() && index < PROCESSORS_AT_MOST; index++)
        CloseHandle(CreateThread(NULL, 0, KeepBusy, NULL, 0, &threadId));
}

static void EndWork(void)
{
    g_isBusy = 0;
    Sleep(200);
}

/*---------------------------------------------------------------------------
  The numbers of a query, and of an object by its path.
---------------------------------------------------------------------------*/
static BOOL IsNear(DWORD value, DWORD expected, DWORD distance)
{
    return value >= expected ? value - expected <= distance : expected - value <= distance;
}

static HRESULT ResultOfGetting(LPCWSTR path)
{
    WBEM_OBJECT *object = NULL;
    BSTR text = SysAllocString(path);
    HRESULT result = g_cimv2->Methods->GetObject(g_cimv2, text, 0, NULL, (PVOID *)&object, NULL);
    SysFreeString(text);
    Release(EXWMI_SUCCEEDED(result) ? object : NULL);
    return result;
}

static void CheckNumbers(void)
{
    static FOUND found;
    WBEM_OBJECT *one;
    MEMORY_STATUS memory;
    DWORD index, own = 0, running, busy = 0, before, after, drift;
    static WCHAR query[TEXT_CHARACTERS];

    g_part = "performance, numbers";
    one = FindOne(g_cimv2, L"SELECT * FROM Win32_PerfFormattedData_PerfOS_Memory");
    memory.Length = sizeof(memory);
    GlobalMemoryStatus(&memory);
    Check(IsNear(NumberIn(one, L"AvailableMBytes"), (DWORD)(memory.FreePhysical >> 20), 32), "free memory", NumberIn(one, L"AvailableMBytes"));
    Check(IsNear(NumberIn(one, L"AvailableKBytes") / 1024, NumberIn(one, L"AvailableMBytes"), 1), "the same in kilobytes",
          NumberIn(one, L"AvailableKBytes"));
    Release(one);

    Find(g_cimv2, L"SELECT Handle FROM Win32_Process", &found);
    running = found.Count;
    Forget(&found);
    before = GetTickCount() / 1000;                             /* a slow machine takes its time for the answer */
    one = FindOne(g_cimv2, L"SELECT * FROM Win32_PerfFormattedData_PerfOS_System");
    after = GetTickCount() / 1000;
    Check(IsNear(NumberIn(one, L"Processes"), running, 3), "running processes", NumberIn(one, L"Processes"));
    /* The number comes from the system's clock, which Windows sets by the machine's
       now and then, the ticks from its timer: in a virtual machine with two
       processors the two were found one second in a hundred apart. */
    drift = 5 + before / 50;
    if (!Check(NumberIn(one, L"SystemUpTime") + drift >= before && NumberIn(one, L"SystemUpTime") <= after + drift, "seconds since the start",
               NumberIn(one, L"SystemUpTime"))) Info("the clock says", after);
    Check(NumberIn(one, L"Threads") > running, "threads", NumberIn(one, L"Threads"));
    Release(one);

    Find(g_cimv2, L"SELECT * FROM Win32_PerfFormattedData_PerfOS_PagingFile", &found);
    for (index = 0; index < found.Count; index++)
        if (NumberIn(found.Object[index], L"PercentUsage") > 100) busy++;
    Check(EXWMI_SUCCEEDED(found.Result) && busy == 0, "paging files", found.Count);
    Forget(&found);

    BeginWork();
    Find(g_cimv2, L"SELECT * FROM Win32_PerfFormattedData_PerfOS_Processor", &found);
    Same("processors, and all of them", found.Count, ProcessorCount() + 1);
    for (index = 0; index < found.Count; index++) {
        DWORD percent = NumberIn(found.Object[index], L"PercentProcessorTime");
        Check(percent >= 50 && percent <= 100, "a processor that works, in percent", percent);
        Check(NumberIn(found.Object[index], L"PercentUserTime") <= 100, "its user time", NumberIn(found.Object[index], L"PercentUserTime"));
    }
    Info("milliseconds for them", found.Milliseconds);
    Forget(&found);
    Find(g_cimv2, L"SELECT * FROM Win32_PerfFormattedData_PerfOS_Processor WHERE Name=\"_Total\"", &found);
    Same("one asked for by its name", found.Count, 1);
    Forget(&found);

    SetText(query, L"SELECT * FROM Win32_PerfFormattedData_PerfProc_Process WHERE IDProcess=");
    AppendNumber(query, GetCurrentProcessId());
    Find(g_cimv2, query, &found);
    if (Same("this program", found.Count, 1)) {
        own = NumberIn(found.Object[0], L"PercentProcessorTime");
        Check(NumberIn(found.Object[0], L"ThreadCount") > ProcessorCount(), "its threads", NumberIn(found.Object[0], L"ThreadCount"));
        /* Windows XP takes the two samples of this class right behind each other */
        if (IS_WINDOWS_XP()) Info("its work, in percent", own);
        else Check(own >= 40 * ProcessorCount(), "its work, in percent", own);
    }
    Forget(&found);
    EndWork();

    one = GetOne(g_cimv2, kProcessorTotal);
    Check(one != NULL && NumberIn(one, L"PercentProcessorTime") <= 100, "an object by its path", NumberIn(one, L"PercentProcessorTime"));
    Release(one);
    one = GetOne(g_cimv2, kMemory);
    Check(one != NULL && IsNear(NumberIn(one, L"AvailableMBytes"), (DWORD)(memory.FreePhysical >> 20), 32), "the only object of a class",
          NumberIn(one, L"AvailableMBytes"));
    Release(one);
    /* (Windows XP makes one up, without numbers) */
    Same("a processor there is not", (DWORD)ResultOfGetting(L"Win32_PerfFormattedData_PerfOS_Processor.Name=\"77\""),
         IS_WINDOWS_XP() ? 0 : (DWORD)WBEM_E_NOT_FOUND_);
}

/* Every class answers. */
static void CheckEveryClass(void)
{
    static FOUND classes, found;
    DWORD index;
    g_part = "performance, every class";
    Find(g_cimv2, L"SELECT * FROM meta_class WHERE __SUPERCLASS=\"Win32_PerfFormattedData\"", &classes);
    for (index = 0; index < classes.Count; index++) {
        static WCHAR query[TEXT_CHARACTERS];
        BSTR name = TextOf(classes.Object[index], L"__CLASS");
        /* those of a process's address space take many seconds for all of them; and
           Windows XP refuses a class whose service has no counters yet */
        if (name != NULL && !Contains(name, L"_Costly") && !Contains(name, L"_PSched_")) {
            SetText(query, L"SELECT * FROM ");
            Append(query, name);
            Find(g_cimv2, query, &found);
            CheckNamed(EXWMI_SUCCEEDED(found.Result), "a class answers", name, EXWMI_SUCCEEDED(found.Result) ? found.Count : (DWORD)found.Result);
            Forget(&found);
        }
        SysFreeString(name);
    }
    Forget(&classes);
}

/*---------------------------------------------------------------------------
  A refresher.
---------------------------------------------------------------------------*/
typedef struct {
    REFRESHER               *Refresher;
    REFRESHER_CONFIGURATION *Configuration;
    REFRESHED_SET           *Processes, *RawProcesses;
    WBEM_OBJECT             *Processor;
    LONG                     ProcessesId, RawProcessesId, ProcessorId;
} WATCH;

static HRESULT BeginWatch(WATCH *watch, BOOL withRawData)
{
    HRESULT result;
    memset(watch, 0, sizeof(*watch));
    result = CoCreateInstance(&kClsidRefresher, NULL, CLSCTX_INPROC_SERVER_, &kIidRefresher, (PVOID *)&watch->Refresher);
    if (EXWMI_SUCCEEDED(result))
        result = watch->Refresher->Methods->QueryInterface(watch->Refresher, &kIidConfiguration, (PVOID *)&watch->Configuration);
    if (EXWMI_SUCCEEDED(result))
        result = watch->Configuration->Methods->AddEnum(watch->Configuration, g_cimv2, kProcesses, 0, NULL, &watch->Processes, &watch->ProcessesId);
    if (EXWMI_SUCCEEDED(result) && withRawData)
        result = watch->Configuration->Methods->AddEnum(watch->Configuration, g_cimv2, kRawProcesses, 0, NULL, &watch->RawProcesses,
                                                        &watch->RawProcessesId);
    if (EXWMI_SUCCEEDED(result))
        result = watch->Configuration->Methods->AddObjectByPath(watch->Configuration, g_cimv2, kProcessorTotal, 0, NULL, &watch->Processor,
                                                                &watch->ProcessorId);
    return result;
}

static void EndWatch(WATCH *watch)
{
    Release(watch->Processor);
    Release(watch->Processes);
    Release(watch->RawProcesses);
    Release(watch->Configuration);
    Release(watch->Refresher);
}

static HRESULT Refresh(WATCH *watch) { return watch->Refresher->Methods->Refresh(watch->Refresher, 0); }

/* The process with this number in a set, the caller's to release, and how many
   there are. */
static WBEM_OBJECT *ProcessIn(REFRESHED_SET *set, DWORD processId, DWORD *count)
{
    OBJECT_ACCESS **objects = NULL;
    WBEM_OBJECT *process = NULL;
    ULONG room = 64, returned = 0, index;
    HRESULT result = WBEM_E_BUFFER_TOO_SMALL_;
    while (result == WBEM_E_BUFFER_TOO_SMALL_) {
        HeapFree(GetProcessHeap(), 0, objects);
        objects = (OBJECT_ACCESS **)HeapAlloc(GetProcessHeap(), 0, room * sizeof(*objects));
        result = set->Methods->GetObjects(set, 0, room, objects, &returned);
        room = returned + 64;
    }
    if (EXWMI_FAILED(result)) returned = 0;
    for (index = 0; index < returned; index++) {
        WBEM_OBJECT *object = (WBEM_OBJECT *)objects[index];
        if (process == NULL && NumberIn(object, L"IDProcess") == processId && processId != 0) process = object;
        else Release(object);
    }
    HeapFree(GetProcessHeap(), 0, objects);
    if (count != NULL) *count = returned;
    return process;
}

/* What two samples of the raw data come to: hundredths of the time between. */
static DWORD PercentBetween(ULONGLONG count, ULONGLONG time, ULONGLONG laterCount, ULONGLONG laterTime)
{
    DWORD counted = (DWORD)(laterCount - count), passed = (DWORD)(laterTime - time);        /* some seconds at 100 ns each */
    return passed / 100 != 0 ? counted / (passed / 100) : 0;
}

static ULONGLONG LongNumberIn(WBEM_OBJECT *object, LPCWSTR property)
{
    BSTR text = TextOf(object, property);
    ULONGLONG number = 0;
    LPCWSTR at;
    for (at = text; at != NULL && *at >= '0' && *at <= '9'; at++) number = number * 10 + (*at - '0');
    SysFreeString(text);
    return number;
}

static void CheckRefresher(void)
{
    WATCH watch;
    WBEM_OBJECT *own, *raw, *child;
    ULONGLONG count = 0, time = 0;
    DWORD processes = 0, more = 0, childId = 0, percent, fromRaw;
    HANDLE childProcess;

    g_part = "performance, refresher";
    if (!Same("things put into it", (DWORD)BeginWatch(&watch, TRUE), 0)) {
        EndWatch(&watch);
        return;
    }
    Same("a first refresh", (DWORD)Refresh(&watch), 0);
    Release(own = ProcessIn(watch.Processes, GetCurrentProcessId(), &processes));
    /* (Windows XP's objects have their numbers from the second refresh on) */
    Check(own != NULL || IS_WINDOWS_XP(), "this program is there", processes);
    raw = ProcessIn(watch.RawProcesses, GetCurrentProcessId(), &more);
    Check(IsNear(processes, more, 1), "as many as in the raw data", more);

    BeginWork();
    Sleep(500);
    Same("a refresh while it works", (DWORD)Refresh(&watch), 0);
    count = LongNumberIn(raw, L"PercentProcessorTime");
    time = LongNumberIn(raw, L"Timestamp_Sys100NS");
    Sleep(2000);
    Same("... and two seconds later", (DWORD)Refresh(&watch), 0);
    EndWork();
    percent = NumberIn(watch.Processor, L"PercentProcessorTime");
    Check(percent >= 60 && percent <= 100, "all processors", percent);
    own = ProcessIn(watch.Processes, GetCurrentProcessId(), NULL);
    percent = NumberIn(own, L"PercentProcessorTime");
    fromRaw = PercentBetween(count, time, LongNumberIn(raw, L"PercentProcessorTime"), LongNumberIn(raw, L"Timestamp_Sys100NS"));
    if (fromRaw > 100) fromRaw = 100;
    Check(percent >= 50, "this program's work, in percent", percent);
    Check(IsNear(percent, fromRaw, 10), "the same out of the raw data", fromRaw);

    childProcess = StartSelf(L"/wait 60000", &childId);
    Sleep(1000);
    Same("a refresh after a program's start", (DWORD)Refresh(&watch), 0);
    child = ProcessIn(watch.Processes, childId, &more);
    Check(child != NULL, "the program has come", more);
    Release(child);
    TerminateProcess(childProcess, 0);
    WaitForSingleObject(childProcess, 10000);
    CloseHandle(childProcess);
    Sleep(500);
    Same("a refresh after its end", (DWORD)Refresh(&watch), 0);
    child = ProcessIn(watch.Processes, childId, &more);
    Check(child == NULL, "it has gone", more);
    Release(child);
    Release(own);
    own = ProcessIn(watch.Processes, GetCurrentProcessId(), NULL);
    Check(own != NULL, "this program is still there", 0);
    Release(own);
    Release(raw);

    Same("one thing taken out", (DWORD)watch.Configuration->Methods->Remove(watch.Configuration, watch.ProcessesId, 0), 0);
    Same("a refresh of the rest", (DWORD)Refresh(&watch), 0);
    Check(NumberIn(watch.Processor, L"PercentProcessorTime") <= 100, "the rest is up to date", NumberIn(watch.Processor, L"PercentProcessorTime"));
    EndWatch(&watch);
}

/*---------------------------------------------------------------------------
  What is left behind.
---------------------------------------------------------------------------*/
static void WatchOnce(void)
{
    WATCH watch;
    if (EXWMI_SUCCEEDED(BeginWatch(&watch, FALSE))) {
        Refresh(&watch);
        Refresh(&watch);
    }
    EndWatch(&watch);
}

static void CheckLeftovers(void)
{
    static WCHAR condition[TEXT_CHARACTERS];
    HELD before, after;
    DWORD round, attempt, wrong = 0;
    static FOUND found;

    g_part = "performance, leftovers";
    SetText(condition, L"ProcessId=");
    AppendNumber(condition, GetCurrentProcessId());
    for (round = 0; round < 5; round++) WatchOnce();
    before = HeldBy(condition);
    for (round = 0; round < 60; round++) WatchOnce();
    after = HeldBy(condition);
    Check(after.Handles <= before.Handles + 10, "handles after sixty refreshers", after.Handles);
    Check(after.Kilobytes <= before.Kilobytes + 1024, "... and kilobytes", after.Kilobytes);
    Info("handles before", before.Handles);
    Info("kilobytes before", before.Kilobytes);

    if (IS_WINDOWS_XP()) return;                /* there a host of its own answers, for as long as it lives */
    for (round = 0; round < 5; round++) Release(GetOne(g_cimv2, kMemory));
    /* the service begins and ends other things meanwhile: what the queries leave is there each time */
    for (attempt = 0; attempt < 3; attempt++) {
        before = HeldBy(L"Name='WinMgmt.exe'");
        for (round = 0; round < 60; round++) {
            Find(g_cimv2, round % 2 == 0 ? L"SELECT * FROM Win32_PerfFormattedData_PerfOS_Processor" : L"SELECT * FROM Win32_PerfFormattedData_PerfProc_Process", &found);
            if (EXWMI_FAILED(found.Result) || found.Count < 2) wrong++;
            Forget(&found);
        }
        after = HeldBy(L"Name='WinMgmt.exe'");
        if (after.Handles <= before.Handles + 20 && after.Kilobytes <= before.Kilobytes + 1024) break;
    }
    Same("sixty queries without an answer", wrong, 0);
    Check(after.Handles <= before.Handles + 20, "the service's handles after them", after.Handles);
    Check(after.Kilobytes <= before.Kilobytes + 1024, "... and its kilobytes", after.Kilobytes);
    Info("handles before", before.Handles);
    Info("kilobytes before", before.Kilobytes);
}

void CheckPerformance(void)
{
    CheckDefinitions();
    CheckNumbers();
    CheckEveryClass();
    CheckRefresher();
    CheckLeftovers();
}
