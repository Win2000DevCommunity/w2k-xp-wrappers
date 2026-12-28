/*===========================================================================
  exwmicookr_class.c -- a formatted performance class: what its definition says
                        about each property, and the arithmetic.

  A formatted class names its raw class in the qualifier AutoCook_RawClass. Each
  of its properties says with qualifiers
      CookingType     the counter's type by name, "PERF_100NSEC_TIMER"
      Counter         the raw property it is made of
      Base            the raw property that divides it, for the types that have one
      PerfTimeStamp   the raw property with the time, and
      PerfTimeFreq    ... with that time's ticks in a second
      Scale           10 to this power multiplies the answer
      SampleWindow    how many samples the statistics (COOKER_...) look at
  Base, PerfTimeStamp and PerfTimeFreq can also stand on the class, for all of its
  properties; there the three times have names of their own. (Windows XP:
  CCookingProperty::Initialize, wmicookr.dll 59973EA9.)

  The arithmetic is that of the performance counter library, which Windows XP's
  wmicookr.dll holds a copy of (_AssignCalcFunction 5997B097 and what it leads to):
  an answer below zero is zero, a percentage above a hundred is a hundred, and
  the fraction is cut off.
===========================================================================*/
#include "exwmicookr.h"

typedef enum {
    NOTHING,                    /* a base, a text: 0                                            */
    AS_IT_IS,                   /* the counter                                                  */
    AS_IT_IS_REAL,              /* the counter, a double                                        */
    DIFFERENCE,                 /* of two samples                                               */
    PER_SECOND,                 /* the difference by the seconds between                        */
    PART_OF_TIME,               /* the difference by the time between                           */
    REST_OF_TIME,               /* what is left of 1 from that                                  */
    FRACTION,                   /* the counter by its base                                      */
    SECONDS_EACH,               /* the difference, in seconds, by the base's difference         */
    SECONDS_SINCE,              /* from the counter to the time                                 */
    AVERAGE_OF_ALL, LEAST_OF_ALL, MOST_OF_ALL, RANGE_OF_ALL, VARIANCE_OF_ALL
} ARITHMETIC;

/* What "the time" of a counter is. */
#define DIVIDED_BY_TIME         0
#define DIVIDED_BY_BASE         1

#define PERCENT_TYPES           0x20000000u     /* PERF_DISPLAY_PERCENT ...                 */
#define DISPLAY_MASK            0xF0000000u     /* ... among the ways a counter is displayed */
#define TIMER_100NS             0x00100000u     /* PERF_TIMER_100NS                          */
#define OBJECT_TIMER            0x00200000u     /* PERF_OBJECT_TIMER                         */
#define STATISTICS_AT_MOST      256u            /* samples                                   */

static const struct { LPCWSTR Name; DWORD Type; BYTE Arithmetic, DividedBy; } kCounterTypes[] = {
    { L"PERF_COUNTER_RAWCOUNT_HEX",           0x00000000u, AS_IT_IS,        0 },
    { L"COOKER_AVERAGE",                      0x00000001u, AVERAGE_OF_ALL,  0 },
    { L"COOKER_MIN",                          0x00000002u, LEAST_OF_ALL,    0 },
    { L"COOKER_MAX",                          0x00000003u, MOST_OF_ALL,     0 },
    { L"COOKER_RANGE",                        0x00000004u, RANGE_OF_ALL,    0 },
    { L"COOKER_VARIANCE",                     0x00000005u, VARIANCE_OF_ALL, 0 },
    { L"PERF_COUNTER_LARGE_RAWCOUNT_HEX",     0x00000100u, AS_IT_IS,        0 },
    { L"PERF_COUNTER_TEXT",                   0x00000B00u, NOTHING,         0 },
    { L"PERF_COUNTER_RAWCOUNT",               0x00010000u, AS_IT_IS,        0 },
    { L"PERF_COUNTER_LARGE_RAWCOUNT",         0x00010100u, AS_IT_IS,        0 },
    { L"PERF_DOUBLE_RAW",                     0x00012000u, AS_IT_IS_REAL,   0 },
    { L"PERF_COUNTER_DELTA",                  0x00400400u, DIFFERENCE,      0 },
    { L"PERF_COUNTER_LARGE_DELTA",            0x00400500u, DIFFERENCE,      0 },
    { L"PERF_SAMPLE_COUNTER",                 0x00410400u, PER_SECOND,      DIVIDED_BY_TIME },
    { L"PERF_COUNTER_QUEUELEN_TYPE",          0x00450400u, PART_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_COUNTER_LARGE_QUEUELEN_TYPE",    0x00450500u, PART_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_COUNTER_100NS_QUEUELEN_TYPE",    0x00550500u, PART_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_COUNTER_OBJ_TIME_QUEUELEN_TYPE", 0x00650500u, PART_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_COUNTER_COUNTER",                0x10410400u, PER_SECOND,      DIVIDED_BY_TIME },
    { L"PERF_COUNTER_BULK_COUNT",             0x10410500u, PER_SECOND,      DIVIDED_BY_TIME },
    { L"PERF_RAW_FRACTION",                   0x20020400u, FRACTION,        DIVIDED_BY_BASE },
    { L"PERF_COUNTER_TIMER",                  0x20410500u, PART_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_PRECISION_SYSTEM_TIMER",         0x20470500u, PART_OF_TIME,    DIVIDED_BY_BASE },
    { L"PERF_100NSEC_TIMER",                  0x20510500u, PART_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_PRECISION_100NS_TIMER",          0x20570500u, PART_OF_TIME,    DIVIDED_BY_BASE },
    { L"PERF_OBJ_TIME_TIMER",                 0x20610500u, PART_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_PRECISION_OBJECT_TIMER",         0x20670500u, PART_OF_TIME,    DIVIDED_BY_BASE },
    { L"PERF_SAMPLE_FRACTION",                0x20C20400u, PART_OF_TIME,    DIVIDED_BY_BASE },
    { L"PERF_COUNTER_TIMER_INV",              0x21410500u, REST_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_100NSEC_TIMER_INV",              0x21510500u, REST_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_COUNTER_MULTI_TIMER",            0x22410500u, PART_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_100NSEC_MULTI_TIMER",            0x22510500u, PART_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_COUNTER_MULTI_TIMER_INV",        0x23410500u, REST_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_100NSEC_MULTI_TIMER_INV",        0x23510500u, REST_OF_TIME,    DIVIDED_BY_TIME },
    { L"PERF_AVERAGE_TIMER",                  0x30020400u, SECONDS_EACH,    DIVIDED_BY_BASE },
    { L"PERF_ELAPSED_TIME",                   0x30240500u, SECONDS_SINCE,   DIVIDED_BY_TIME },
    { L"PERF_COUNTER_NODATA",                 0x40000200u, NOTHING,         0 },
    { L"PERF_AVERAGE_BULK",                   0x40020500u, PART_OF_TIME,    DIVIDED_BY_BASE },
    { L"PERF_SAMPLE_BASE",                    0x40030401u, NOTHING,         0 },
    { L"PERF_AVERAGE_BASE",                   0x40030402u, NOTHING,         0 },
    { L"PERF_RAW_BASE",                       0x40030403u, NOTHING,         0 },
    { L"PERF_PRECISION_TIMESTAMP",            0x40030500u, NOTHING,         0 },
    { L"PERF_LARGE_RAW_BASE",                 0x40030503u, NOTHING,         0 },
    { L"PERF_COUNTER_MULTI_BASE",             0x42030500u, NOTHING,         0 },
    { L"PERF_COUNTER_HISTOGRAM_TYPE",         0x80000000u, NOTHING,         0 },
};
#define COUNTER_TYPES (sizeof(kCounterTypes) / sizeof(kCounterTypes[0]))

LPCWSTR NameOfCounterType(DWORD counterType)
{
    DWORD index;
    for (index = 0; index < COUNTER_TYPES; index++) if (kCounterTypes[index].Type == counterType) return kCounterTypes[index].Name;
    return NULL;
}

void TimesOfCounterType(DWORD counterType, LPCWSTR *time, LPCWSTR *frequency)
{
    if ((counterType & TIMER_100NS) != 0)       { *time = L"TimeStamp_Sys100NS"; *frequency = L"Frequency_Sys100NS"; }
    else if ((counterType & OBJECT_TIMER) != 0) { *time = L"Timestamp_Object";   *frequency = L"Frequency_Object"; }
    else                                        { *time = L"Timestamp_PerfTime"; *frequency = L"Frequency_PerfTime"; }
}

/*---------------------------------------------------------------------------
  The definition.
---------------------------------------------------------------------------*/
/* A qualifier's value when it is of this kind; the caller clears it. */
static BOOL ReadQualifier(QUALIFIER_SET *qualifiers, LPCWSTR name, WORD kind, WMI_VALUE *value)
{
    VariantInit(value);
    if (qualifiers == NULL || EXWMI_FAILED(qualifiers->Methods->Get(qualifiers, name, 0, value, NULL))) return FALSE;
    if (value->Kind == kind) return TRUE;
    VariantClear(value);
    return FALSE;
}

static BOOL IsTrue(QUALIFIER_SET *qualifiers, LPCWSTR name)
{
    WMI_VALUE value;
    return ReadQualifier(qualifiers, name, VT_BOOL_, &value) && value.Truth != 0;
}

/* The raw property a qualifier names. FALSE: it names one there is not. */
static BOOL FindRaw(QUALIFIER_SET *qualifiers, LPCWSTR qualifier, OBJECT_ACCESS *raw, RAW_PROPERTY *property)
{
    WMI_VALUE name;
    LONG type = 0;
    HRESULT result;
    if (property->IsThere || !ReadQualifier(qualifiers, qualifier, VT_BSTR_, &name)) return TRUE;
    result = raw->Methods->GetPropertyHandle(raw, name.Text, &type, &property->Handle);
    VariantClear(&name);
    if (EXWMI_FAILED(result)) return FALSE;
    property->IsLong = type == CIM_UINT64_ || type == CIM_SINT64_;
    property->IsThere = property->IsLong || type == CIM_UINT32_ || type == CIM_SINT32_;
    return property->IsThere;
}

/* What the qualifiers of one property come to. FALSE: it is not a formatted one, or
   not to be understood; it stays as the class has it. */
static BOOL ReadProperty(QUALIFIER_SET *own, QUALIFIER_SET *ofTheClass, OBJECT_ACCESS *raw, FORMATTED_PROPERTY *property)
{
    WMI_VALUE value;
    DWORD index;
    LPCWSTR time, frequency;

    if (!ReadQualifier(own, L"CookingType", VT_BSTR_, &value)) return FALSE;
    for (index = 0; index < COUNTER_TYPES; index++) if (lstrcmpiW(kCounterTypes[index].Name, value.Text) == 0) break;
    VariantClear(&value);
    if (index == COUNTER_TYPES) return FALSE;
    property->CounterType = kCounterTypes[index].Type;
    property->Arithmetic = kCounterTypes[index].Arithmetic;
    switch (property->Arithmetic) {
    case NOTHING: case AS_IT_IS: case AS_IT_IS_REAL: case FRACTION: case SECONDS_SINCE:
        property->SampleCount = 1;
        break;
    case AVERAGE_OF_ALL: case LEAST_OF_ALL: case MOST_OF_ALL: case RANGE_OF_ALL: case VARIANCE_OF_ALL:
        property->SampleCount = 2;
        if (ReadQualifier(own, L"SampleWindow", VT_I4_, &value) && value.Number > 0)
            property->SampleCount = (DWORD)value.Number < STATISTICS_AT_MOST ? (DWORD)value.Number : STATISTICS_AT_MOST;
        break;
    default:
        property->SampleCount = 2;
        break;
    }
    if (ReadQualifier(own, L"Scale", VT_I4_, &value)) property->Scale = value.Number;

    if (!FindRaw(own, L"Counter", raw, &property->Counter) || !property->Counter.IsThere) return FALSE;
    if (!FindRaw(own, L"Base", raw, &property->Base) || !FindRaw(ofTheClass, L"Base", raw, &property->Base)) return FALSE;
    if (kCounterTypes[index].DividedBy == DIVIDED_BY_BASE && !property->Base.IsThere) return FALSE;
    /* On the class each of the three times has qualifiers of its own. */
    if ((property->CounterType & OBJECT_TIMER) != 0)     { time = L"PerfObjTimeStamp";   frequency = L"PerfObjTimeFreq"; }
    else if ((property->CounterType & TIMER_100NS) != 0) { time = L"Perf100NSTimeStamp"; frequency = L"Perf100NSTimeFreq"; }
    else                                                 { time = L"PerfSysTimeStamp";   frequency = L"PerfSysTimeFreq"; }
    if (!FindRaw(own, L"PerfTimeStamp", raw, &property->Time) || !FindRaw(ofTheClass, time, raw, &property->Time)) return FALSE;
    if (!FindRaw(own, L"PerfTimeFreq", raw, &property->Frequency) || !FindRaw(ofTheClass, frequency, raw, &property->Frequency))
        return FALSE;
    if (kCounterTypes[index].DividedBy == DIVIDED_BY_BASE && property->Arithmetic != SECONDS_EACH) property->Time = property->Base;
    return TRUE;
}

static HRESULT GetClass(WBEM_SERVICES *services, LPCWSTR name, PVOID context, WBEM_OBJECT **definition)
{
    BSTR path = SysAllocString(name);
    HRESULT result = path == NULL ? WBEM_E_OUT_OF_MEMORY_
                                  : services->Methods->GetObject(services, path, 0, context, (PVOID *)definition, NULL);
    SysFreeString(path);
    return result;
}

HRESULT LoadFormattedClass(WBEM_SERVICES *services, LPCWSTR className, PVOID context, FORMATTED_CLASS **formatted)
{
    WBEM_OBJECT *definition = NULL, *rawDefinition = NULL;
    OBJECT_ACCESS *access = NULL, *raw = NULL;
    QUALIFIER_SET *ofTheClass = NULL;
    FORMATTED_CLASS *made = NULL;
    WMI_ARRAY *names = NULL;
    WMI_VALUE value;
    HRESULT result;
    DWORD index;

    *formatted = NULL;
    result = GetClass(services, className, context, &definition);
    if (EXWMI_SUCCEEDED(result)) result = definition->Methods->GetQualifierSet(definition, (PVOID *)&ofTheClass);
    if (EXWMI_SUCCEEDED(result)) {
        /* The class says that it is one, and what of. */
        VariantInit(&value);
        if (!IsTrue(ofTheClass, L"Hiperf") || !IsTrue(ofTheClass, L"Cooked") ||
            !ReadQualifier(ofTheClass, L"AutoCook", VT_I4_, &value) || value.Number != 1 ||
            !ReadQualifier(ofTheClass, L"AutoCook_RawClass", VT_BSTR_, &value)) {
            result = WBEM_E_INVALID_CLASS_;
        } else {
            result = GetClass(services, value.Text, context, &rawDefinition);
        }
    }
    if (EXWMI_SUCCEEDED(result)) result = definition->Methods->QueryInterface(definition, &kIidObjectAccess, (PVOID *)&access);
    if (EXWMI_SUCCEEDED(result)) result = rawDefinition->Methods->QueryInterface(rawDefinition, &kIidObjectAccess, (PVOID *)&raw);
    if (EXWMI_SUCCEEDED(result)) result = definition->Methods->GetNames(definition, NULL, 0x40 /* WBEM_FLAG_NONSYSTEM_ONLY */, NULL, &names);
    if (EXWMI_SUCCEEDED(result)) {
        made = (FORMATTED_CLASS *)Allocate(sizeof(*made) + names->Count * sizeof(FORMATTED_PROPERTY));
        if (made == NULL) result = WBEM_E_OUT_OF_MEMORY_;
    }
    if (EXWMI_SUCCEEDED(result)) {
        LONG type;
        made->References = 1;
        made->Definition = definition;
        definition->Methods->AddRef(definition);
        made->Name = SysAllocString(className);
        made->RawName = SysAllocString(value.Text);
        made->HasName = !IsTrue(ofTheClass, L"Singleton") &&
                        EXWMI_SUCCEEDED(raw->Methods->GetPropertyHandle(raw, L"Name", &type, &made->RawNameHandle));
        for (index = 0; index < names->Count; index++) {
            FORMATTED_PROPERTY *property = &made->Property[made->PropertyCount];
            LPCWSTR name = ((BSTR *)names->Data)[index];
            QUALIFIER_SET *own = NULL;
            if (EXWMI_FAILED(access->Methods->GetPropertyHandle(access, name, &type, &property->Handle)) ||
                EXWMI_FAILED(definition->Methods->GetPropertyQualifierSet(definition, name, (PVOID *)&own))) continue;
            property->IsLong = type == CIM_UINT64_ || type == CIM_SINT64_;
            if ((property->IsLong || type == CIM_UINT32_ || type == CIM_SINT32_) && ReadProperty(own, ofTheClass, raw, property)) {
                made->PropertyCount++;
                made->SamplesOfAll += property->SampleCount;
                if (property->SampleCount > 1) made->NeedsTwoSamples = TRUE;
            } else {
                Clear(property, sizeof(*property));
            }
            Release(own);
        }
        if (made->Name == NULL || made->RawName == NULL) result = WBEM_E_OUT_OF_MEMORY_;
    }
    VariantClear(&value);
    if (names != NULL) SafeArrayDestroy(names);
    Release(raw);
    Release(access);
    Release(rawDefinition);
    Release(ofTheClass);
    Release(definition);
    if (EXWMI_FAILED(result)) {
        if (made != NULL) ReleaseFormattedClass(made);
        return result;
    }
    *formatted = made;
    return S_OK_;
}

void ReleaseFormattedClass(FORMATTED_CLASS *formatted)
{
    if (InterlockedDecrement(&formatted->References) != 0) return;
    Release(formatted->Definition);
    SysFreeString(formatted->RawName);
    SysFreeString(formatted->Name);
    Free(formatted);
}

/*---------------------------------------------------------------------------
  The arithmetic.
---------------------------------------------------------------------------*/
static double PartOf(LONGLONG part, LONGLONG whole) { return part > 0 && whole > 0 ? (double)part / (double)whole : 0.0; }

/* `samples` with the newest first; `count` of them, at least one. */
static double Calculate(const FORMATTED_PROPERTY *property, const SAMPLE *samples, DWORD count, LONGLONG frequency)
{
    LONGLONG counter = (LONGLONG)samples[0].Counter, time = (LONGLONG)samples[0].Time, base = (LONGLONG)samples[0].Base;
    LONGLONG least = counter, most = counter;
    double sum = 0.0, sumOfSquares = 0.0, answer = 0.0;
    DWORD index;

    switch (property->Arithmetic) {
    case AS_IT_IS:
        return (double)counter;
    case AS_IT_IS_REAL:
        return *(const double *)&samples[0].Counter;
    case FRACTION:
        answer = PartOf(counter, base);
        break;
    case SECONDS_SINCE:
        return PartOf(time - counter, frequency);
    case AVERAGE_OF_ALL: case LEAST_OF_ALL: case MOST_OF_ALL: case RANGE_OF_ALL: case VARIANCE_OF_ALL:
        for (index = 0; index < count; index++) {
            LONGLONG one = (LONGLONG)samples[index].Counter;
            if (one < least) least = one;
            if (one > most) most = one;
            sum += (double)one;
            sumOfSquares += (double)one * (double)one;
        }
        if (property->Arithmetic == LEAST_OF_ALL) return (double)least;
        if (property->Arithmetic == MOST_OF_ALL) return (double)most;
        if (property->Arithmetic == RANGE_OF_ALL) return (double)(most - least);
        if (property->Arithmetic == AVERAGE_OF_ALL) return sum / count;
        return sumOfSquares / count - (sum / count) * (sum / count);
    default:
        if (count < 2) return 0.0;
        counter -= (LONGLONG)samples[1].Counter;
        time -= (LONGLONG)samples[1].Time;
        base -= (LONGLONG)samples[1].Base;
        switch (property->Arithmetic) {
        case DIFFERENCE:   return counter > 0 ? (double)counter : 0.0;
        case PER_SECOND:   return frequency > 0 ? PartOf(counter, time) * (double)frequency : 0.0;
        case SECONDS_EACH: return frequency > 0 ? PartOf(counter, base) / (double)frequency : 0.0;
        case PART_OF_TIME: answer = PartOf(counter, time); break;
        case REST_OF_TIME: answer = time > 0 && counter >= 0 ? 1.0 - PartOf(counter, time) : 0.0; break;
        default:           return 0.0;
        }
    }
    if ((property->CounterType & DISPLAY_MASK) == PERCENT_TYPES) {
        answer *= 100.0;
        if (answer > 100.0) answer = 100.0;
    }
    return answer;
}

static ULONGLONG ReadRaw(OBJECT_ACCESS *raw, const RAW_PROPERTY *property)
{
    ULONGLONG value = 0;
    DWORD half = 0;
    if (!property->IsThere) return 0;
    if (property->IsLong) return raw->Methods->ReadQWORD(raw, property->Handle, &value) == S_OK_ ? value : 0;
    return raw->Methods->ReadDWORD(raw, property->Handle, &half) == S_OK_ ? half : 0;
}

/* The whole part of a number that is not below zero. The conversion the compiler
   would call for is a function of the C library, which this module has not. */
static ULONGLONG WholePart(double number)
{
    const double twoToThe32 = 4294967296.0, twoToThe31 = 2147483648.0;
    ULONG high, low;
    double rest;
    if (!(number >= 1.0)) return 0;
    if (number >= twoToThe31 * twoToThe32) return 0x7FFFFFFFFFFFFFFFull;
    high = (ULONG)(LONG)(number / twoToThe32);
    rest = number - (double)(LONG)high * twoToThe32;
    low = rest >= twoToThe31 ? (ULONG)(LONG)(rest - twoToThe31) + 0x80000000u : (ULONG)(LONG)rest;
    return (ULONGLONG)high << 32 | low;
}

void TakeSamples(const FORMATTED_CLASS *formatted, OBJECT_ACCESS *raw, SAMPLE *samples, DWORD taken, OBJECT_ACCESS *instance)
{
    DWORD index;
    for (index = 0; index < formatted->PropertyCount; index++) {
        const FORMATTED_PROPERTY *property = &formatted->Property[index];
        DWORD older = taken < property->SampleCount ? taken : property->SampleCount - 1, at;
        LONG power = property->Scale;
        ULONGLONG whole;
        double answer;

        for (at = older; at > 0; at--) samples[at] = samples[at - 1];
        samples[0].Counter = ReadRaw(raw, &property->Counter);
        samples[0].Base = ReadRaw(raw, &property->Base);
        samples[0].Time = ReadRaw(raw, &property->Time);
        answer = Calculate(property, samples, older + 1, (LONGLONG)ReadRaw(raw, &property->Frequency));
        for (; power > 0; power--) answer *= 10.0;
        for (; power < 0; power++) answer /= 10.0;
        whole = WholePart(answer);
        if (property->IsLong) instance->Methods->WriteQWORD(instance, property->Handle, whole);
        else instance->Methods->WriteDWORD(instance, property->Handle, whole > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)whole);
        samples += property->SampleCount;
    }
}
