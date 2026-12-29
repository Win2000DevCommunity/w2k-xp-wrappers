/*===========================================================================
  exncobjapi.h -- what the source files of ncobjapi.dll share:
                    exncobjapi.c          the functions programs call, and the
                                          event objects behind their handles
                    exncobjapi_data.c     an event on its way: a copy of what
                                          the object holds, and the WMI object
                                          that is made of it
                    exncobjapi_source.c   a connection to WMI: its thread, the
                                          events that wait, the questions of
                                          the listeners
===========================================================================*/
#ifndef EXNCOBJAPI_H
#define EXNCOBJAPI_H

#include "exwmi.h"

__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI DeleteCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);

#define HEAP_ZERO_MEMORY_               0x8u
typedef ULONG_PTR CRITICAL_SECTION_[8];                 /* CRITICAL_SECTION is 24 bytes */
extern HMODULE g_module;                                /* exncobjapi.c: this library   */

static __inline PVOID Take(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, bytes); }
static __inline void  Give(PVOID memory) { if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory); }

static __inline void CopyBytes(PVOID target, const void *source, DWORD count)
{
    BYTE *to = (BYTE *)target;
    const BYTE *from = (const BYTE *)source;
    while (count-- != 0) *to++ = *from++;
}

static __inline DWORD TextLength(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}
static __inline DWORD TextBytes(LPCWSTR text) { return (TextLength(text) + 1) * sizeof(WCHAR); }

static __inline void ReleaseUnknown(PVOID object)
{
    if (object != NULL) ((COM_UNKNOWN *)object)->Methods->Release((COM_UNKNOWN *)object);
}

/*---------------------------------------------------------------------------
  The interface of Windows XP's ncobjapi.h.
---------------------------------------------------------------------------*/
typedef enum {                                          /* EVENT_SOURCE_MSG ... with its data */
    ESM_START_SENDING_EVENTS, ESM_STOP_SENDING_EVENTS,  /* none                               */
    ESM_NEW_QUERY,                                      /* ES_NEW_QUERY                       */
    ESM_CANCEL_QUERY,                                   /* ES_CANCEL_QUERY                    */
    ESM_ACCESS_CHECK                                    /* never here: Windows 2000's service
                                                           does not ask a provider that       */
} EVENT_SOURCE_MSG;
typedef HRESULT (WINAPI *EVENT_SOURCE_CALLBACK)(HANDLE source, EVENT_SOURCE_MSG message, PVOID user, PVOID data);
typedef struct { DWORD Id; LPCWSTR Language, Query; } ES_NEW_QUERY;
typedef struct { DWORD Id; } ES_CANCEL_QUERY;

/* CIMTYPE: the kinds of values. */
#define CIM_SINT16_                     2
#define CIM_SINT32_                     3
#define CIM_REAL32_                     4
#define CIM_REAL64_                     5
#define CIM_STRING_                     8
#define CIM_BOOLEAN_                    11
#define CIM_OBJECT_                     13
#define CIM_SINT8_                      16
#define CIM_UINT8_                      17
#define CIM_UINT16_                     18
#define CIM_UINT32_                     19
#define CIM_SINT64_                     20
#define CIM_UINT64_                     21
#define CIM_DATETIME_                   101
#define CIM_REFERENCE_                  102
#define CIM_CHAR16_                     103
#define CIM_WMI_OBJECT_                 104             /* the library's own: an IWbemClassObject ("%O") */
#define CIM_FLAG_ARRAY_                 0x2000

/*---------------------------------------------------------------------------
  exncobjapi_data.c: the values of an event.
---------------------------------------------------------------------------*/
/* How many bytes a value of a kind has; 0 for texts and objects, whose size is their own.
   FALSE: there is no such kind. */
BOOL ElementBytesOf(LONG type, DWORD *bytes);

typedef struct {                                        /* a property and what it holds         */
    WCHAR *Name;
    LONG   Type;
    BOOL   HasValue;
    DWORD  Count;                                       /* elements; 1 when it is no list       */
    DWORD  Bytes;
    BYTE  *Value;                                       /* numbers as they are; a text with its NUL,
                                                           several one behind the other; EVENT_DATA;
                                                           a WBEM_OBJECT *, held                 */
} PROPERTY;
void ReleaseValue(PROPERTY *property);                  /* it has none then */

typedef struct {                                        /* one in EVENT_DATA: places, counted from
                                                           the block's beginning                 */
    LONG  Type;
    DWORD Name, Value;                                  /* Value 0: none                         */
    DWORD Count, Bytes;
} DATA_PROPERTY;
typedef struct _EVENT_DATA {                            /* an event in one piece                 */
    struct _EVENT_DATA *Next;                           /* in a source's queue                   */
    DWORD               Bytes, ClassName, PropertyCount;
    DATA_PROPERTY       Property[1];
} EVENT_DATA;
/* A copy of what an event object holds, the caller's to release; NULL without memory. */
EVENT_DATA *MakeEventData(LPCWSTR className, const PROPERTY *properties, DWORD count);
EVENT_DATA *CopyEventData(const EVENT_DATA *data);
void        ReleaseEventData(EVENT_DATA *data);
static __inline LPCWSTR ClassOfData(const EVENT_DATA *data) { return (LPCWSTR)((const BYTE *)data + data->ClassName); }

/* The WMI object an event is: an instance of `definition` with the event's values. A property
   the class does not have, or not for such a value, is left out (Windows XP lets the whole
   event go). `services`: for the classes of objects in it. */
HRESULT MakeInstance(WBEM_SERVICES *services, WBEM_OBJECT *definition, const EVENT_DATA *data, WBEM_OBJECT **instance);
HRESULT TakeDefinition(WBEM_SERVICES *services, LPCWSTR className, WBEM_OBJECT **definition);

/*---------------------------------------------------------------------------
  exncobjapi_source.c: a connection.
---------------------------------------------------------------------------*/
typedef struct _SOURCE SOURCE;
SOURCE *OpenSource(LPCWSTR namespaceName, LPCWSTR provider, BOOL isBatched, DWORD bufferBytes, DWORD latency, PVOID user,
                   EVENT_SOURCE_CALLBACK callback);
void    CloseSource(SOURCE *source);                    /* what it was opened for is over; whoever holds it still may */
void    HoldSource(SOURCE *source);
void    LetSourceGo(SOURCE *source);

/* A class whose events the source is to send, the source's own; NULL without memory. */
typedef struct _EVENT_CLASS EVENT_CLASS;
EVENT_CLASS *ClassOfSource(SOURCE *source, LPCWSTR className);
/* Whether somebody listens to it. As long as that is not known: yes. */
BOOL    IsClassWanted(SOURCE *source, const EVENT_CLASS *eventClass);
/* Takes `data` over. FALSE: it cannot be sent. */
BOOL    SendEventData(SOURCE *source, EVENT_DATA *data);

#endif /* EXNCOBJAPI_H */
