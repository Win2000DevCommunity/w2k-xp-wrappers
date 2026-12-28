/*===========================================================================
  exwmicookr.h -- what the source files of wmicookr.dll share:
                    exwmicookr.c           the module, its class, the provider
                    exwmicookr_class.c     a formatted class, and the arithmetic
                    exwmicookr_refresher.c its instances, brought up to date
                    exwmicookr_maker.c     the classes, made of the raw ones
===========================================================================*/
#ifndef EXWMICOOKR_H
#define EXWMICOOKR_H

#include "exwmiperf.h"

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) LONG   WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG   WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) void   WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void   WINAPI DeleteCriticalSection(PVOID section);
__declspec(dllimport) void   WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void   WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) void   WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) INT    WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) INT    WINAPI lstrlenW(LPCWSTR text);
__declspec(dllimport) BSTR   WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) void   WINAPI SysFreeString(BSTR text);
__declspec(dllimport) void   WINAPI VariantInit(WMI_VALUE *value);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) HRESULT WINAPI SafeArrayDestroy(WMI_ARRAY *list);

#define HEAP_ZERO_MEMORY_               0x00000008UL
#define WBEM_E_FAILED_                  ((HRESULT)0x80041001L)
#define WBEM_E_INVALID_CLASS_           ((HRESULT)0x80041010L)
#define WBEM_E_BUFFER_TOO_SMALL_        ((HRESULT)0x8004103CL)

typedef ULONG_PTR CRITICAL_SECTION_[8];         /* CRITICAL_SECTION is 24 bytes */

static __inline PVOID Allocate(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, bytes); }
static __inline void  Free(PVOID memory)     { if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory); }

static __inline void  Clear(PVOID memory, SIZE_T bytes) { while (bytes-- != 0) ((BYTE volatile *)memory)[bytes] = 0; }

/* Any COM object, or NULL. */
static __inline void Release(PVOID object) { if (object != NULL) ((COM_UNKNOWN *)object)->Methods->Release((COM_UNKNOWN *)object); }

/* What is alive in the module, for DllCanUnloadNow. */
extern LONG volatile g_liveObjects;
extern const EXWMI_GUID kIidUnknown, kIidObjectAccess, kIidRefresher;

/*---------------------------------------------------------------------------
  A formatted class (exwmicookr_class.c).
---------------------------------------------------------------------------*/
/* One property of the raw data. */
typedef struct { BOOL IsThere; LONG Handle; BOOL IsLong; } RAW_PROPERTY;

/* A property of the formatted class: what it is made of, and how. */
typedef struct {
    DWORD        CounterType;                   /* winperf.h's, or one of the statistics         */
    BYTE         Arithmetic;                    /* ARITHMETIC                                     */
    DWORD        SampleCount;                   /* the samples it is made of                      */
    LONG         Scale;                         /* the answer is multiplied by 10 to this power  */
    LONG         Handle;                        /* where the answer goes in the instance          */
    BOOL         IsLong;                        /* ... as 64 bits                                 */
    RAW_PROPERTY Counter, Base, Time, Frequency;
} FORMATTED_PROPERTY;

typedef struct {
    LONG volatile References;
    WBEM_OBJECT  *Definition;
    BSTR          Name, RawName;                /* the class, and the class of its raw data       */
    BOOL          HasName;                      /* its instances have names: it has more than one */
    LONG          RawNameHandle;                /* the property "Name" of the raw data            */
    BOOL          NeedsTwoSamples;
    DWORD         PropertyCount, SamplesOfAll;
    FORMATTED_PROPERTY Property[1];
} FORMATTED_CLASS;

/* What is read of the raw data for one property at one moment. */
typedef struct { ULONGLONG Counter, Base, Time; } SAMPLE;

/* A counter's type by name, "PERF_100NSEC_TIMER", or NULL; and the raw properties with
   the time a counter of this type is measured by, and with that time's frequency. */
LPCWSTR NameOfCounterType(DWORD counterType);
void    TimesOfCounterType(DWORD counterType, LPCWSTR *time, LPCWSTR *frequency);

HRESULT LoadFormattedClass(WBEM_SERVICES *services, LPCWSTR className, PVOID context, FORMATTED_CLASS **formatted);
void    ReleaseFormattedClass(FORMATTED_CLASS *formatted);
/* The samples of `raw` are put before those in `samples` (those of all properties in
   a row, the newest first), of which there have been `taken`; the answers go to
   `instance`. */
void    TakeSamples(const FORMATTED_CLASS *formatted, OBJECT_ACCESS *raw, SAMPLE *samples, DWORD taken, OBJECT_ACCESS *instance);

/*---------------------------------------------------------------------------
  Instances (exwmicookr_refresher.c).
---------------------------------------------------------------------------*/
/* An instance of a formatted class with the samples it is made of. */
typedef struct _FORMATTED_INSTANCE {
    struct _FORMATTED_INSTANCE *Next;
    OBJECT_ACCESS *Object;
    LONG           Id;
    BSTR           Name;                        /* NULL: the class has one instance              */
    DWORD          NameSum;                     /* the same for the same name                    */
    BOOL           IsSeen;                      /* the raw data has it still                     */
    DWORD          Taken;                       /* samples                                       */
    SAMPLE         Samples[1];
} FORMATTED_INSTANCE;

/* All the instances of a class. */
typedef struct {
    FORMATTED_CLASS    *Class;
    FORMATTED_INSTANCE *First;
    LONG                NextId;
    REFRESHED_SET      *ShownIn;                /* a program's: it is told what comes and goes; NULL: nobody is */
} FORMATTED_SET;

/* The set brought in line with the raw data there is now. */
HRESULT UpdateSet(FORMATTED_SET *set, OBJECT_ACCESS **raw, DWORD count);
void    EmptySet(FORMATTED_SET *set);

/* The refresher this provider makes for a program (IWbemRefresher), and what is in it. */
HRESULT MakeRefresher(REFRESHER **refresher);
HRESULT RefreshObject(REFRESHER *refresher, WBEM_SERVICES *services, OBJECT_ACCESS *object, PVOID context, OBJECT_ACCESS **refreshed,
                      LONG *id);
HRESULT RefreshClass(REFRESHER *refresher, WBEM_SERVICES *services, LPCWSTR className, PVOID context, REFRESHED_SET *set, LONG *id);
HRESULT StopRefreshing(REFRESHER *refresher, LONG id);

/* Every instance as it is now, taken from the namespace. */
HRESULT ReadClass(WBEM_SERVICES *services, LPCWSTR className, PVOID context, FORMATTED_SET *set);

/*---------------------------------------------------------------------------
  The classes in WMI's database (exwmicookr_maker.c).
---------------------------------------------------------------------------*/
/* A formatted class for every raw one, in every language; ExWbem.dll calls it. */
HRESULT WINAPI ExMakeFormattedClasses(void);
/* The database without them. */
HRESULT RemoveFormattedClasses(void);

#endif /* EXWMICOOKR_H */
