/*===========================================================================
  exncobjapi.h -- what the source files of ncobjapi.dll share:
                    exncobjapi.c          the functions programs call, and the
                                          event objects behind their handles
                    exncobjapi_data.c     an event on its way: a copy of what
                                          the object holds, in one piece
                    exncobjapi_source.c   a connection to WMI: its thread, the
                                          events that wait, the questions of
                                          the listeners
                    exncobjapi_wmi.c      whether WMI runs, and since when
===========================================================================*/
#ifndef EXNCOBJAPI_H
#define EXNCOBJAPI_H

#include "exwmi.h"
#include "exwmipipe.h"

__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI DeleteCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);

#define HEAP_ZERO_MEMORY_               0x00000008UL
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

/*---------------------------------------------------------------------------
  The interface of Windows XP's ncobjapi.h.
---------------------------------------------------------------------------*/
typedef enum {                                          /* EVENT_SOURCE_MSG ... with its data */
    ESM_START_SENDING_EVENTS, ESM_STOP_SENDING_EVENTS,  /* none                               */
    ESM_NEW_QUERY,                                      /* ES_NEW_QUERY                       */
    ESM_CANCEL_QUERY,                                   /* ES_CANCEL_QUERY                    */
    ESM_ACCESS_CHECK                                    /* ES_ACCESS_CHECK: the result says it */
} EVENT_SOURCE_MSG;
typedef HRESULT (WINAPI *EVENT_SOURCE_CALLBACK)(HANDLE source, EVENT_SOURCE_MSG message, PVOID user, PVOID data);
typedef struct { DWORD Id; LPCWSTR Language, Query; } ES_NEW_QUERY;
typedef struct { DWORD Id; } ES_CANCEL_QUERY;
typedef struct { LPCWSTR Language, Query; DWORD SidBytes; const BYTE *Sid; } ES_ACCESS_CHECK;

/*---------------------------------------------------------------------------
  exncobjapi_data.c: the values of an event.
---------------------------------------------------------------------------*/
typedef struct {                                        /* a property and what it holds         */
    WCHAR *Name;
    LONG   Type;
    BOOL   HasValue;
    DWORD  Count;                                       /* as in DATA_PROPERTY                  */
    DWORD  Bytes;
    BYTE  *Value;
} PROPERTY;
void ReleaseValue(PROPERTY *property);                  /* it has none then */

/* What the property holds is a copy. FALSE: no memory for it, or, for an object of WMI's, COM
   does not give it out of its hands. */
BOOL TakeBytes(PROPERTY *property, const void *bytes, DWORD count, DWORD byteCount);
BOOL TakeTexts(PROPERTY *property, const LPCWSTR *texts, DWORD count);
BOOL TakeWmiObject(PROPERTY *property, PVOID object);

/* The block for what an event object holds, how long it is and how it is written. */
DWORD BytesOfEventData(LPCWSTR className, const PROPERTY *properties, DWORD count);
void  WriteEventData(EVENT_DATA *data, DWORD bytes, LPCWSTR className, const PROPERTY *properties, DWORD count);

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
/* Whether somebody listens to it, or may soon. */
BOOL    IsClassWanted(SOURCE *source, const EVENT_CLASS *eventClass);

typedef struct _WAITING_EVENT {                         /* an event in the source's queue       */
    struct _WAITING_EVENT *Next;
    DWORD                  Reserved;                    /* the message lies on a multiple of 8  */
    PIPE_EVENT_MESSAGE     Message;
} WAITING_EVENT;
/* One of the class, for a block of so many bytes, the caller's to fill in and to send; NULL
   without memory. */
WAITING_EVENT *MakeWaitingEvent(const EVENT_CLASS *eventClass, DWORD dataBytes);
/* Takes `event` over. FALSE: it cannot be sent. */
BOOL    SendWaitingEvent(SOURCE *source, WAITING_EVENT *event);

/*---------------------------------------------------------------------------
  exncobjapi_wmi.c: the WMI service.
---------------------------------------------------------------------------*/
BOOL    IsWmiLoaded(void);
DWORD   AgeOfWmi(void);                                 /* since the start of its process, in milliseconds, up to ten minutes;
                                                           0 when that is not known */

#endif /* EXNCOBJAPI_H */
