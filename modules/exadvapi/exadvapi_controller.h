/*===========================================================================
  exadvapi_controller.h -- Windows 2000's service controller (services.exe) as the
                           files that work inside it see it:
                             exadvapi_servicestart.c   serves programs while the
                                                       automatic services start
                             exadvapi_serviceevents.c  tells WMI what happens to the
                                                       services
                             exadvapi_wmidelivery.c    lets nobody wait for the listeners
                                                       of the WMI service, which lives in
                                                       services.exe, too
===========================================================================*/
#ifndef EXADVAPI_CONTROLLER_H
#define EXADVAPI_CONTROLLER_H

#include "excore.h"

/*---------------------------------------------------------------------------
  The controller's own records (services.exe 5.0.2195.6700 and 5.0.2195.7035; names from
  the symbols, fields nobody uses here without a comment).
---------------------------------------------------------------------------*/
#define SERVICE_SIGNATURE_              0x76724573UL     /* "sErv": a service's record, and a handle to it */

/* CONTROLLER_SERVICE.state, SERVICE_STATUS's dwCurrentState. */
#define SERVICE_STATE_STOPPED           1
#define SERVICE_STATE_START_PENDING     2
#define SERVICE_STATE_STOP_PENDING      3
#define SERVICE_STATE_RUNNING           4
#define SERVICE_STATE_PAUSED            7                /* the last one */
/* .type */
#define SERVICE_TYPE_WIN32              0x00000030UL     /* a process of its own, or a shared one; else a driver */
/* .startType and .errorControl */
#define START_TYPE_DISABLED             4
#define ERROR_CONTROL_NORMAL            1
#define ERROR_CONTROL_LAST              3                /* critical */
/* .flags */
#define SERVICE_FLAG_DELETED            0x00000001UL
#define SERVICE_FLAG_START_REQUESTED    0x00000004UL     /* one of the services the automatic start is about */

/* .startState: how far the start loop is with a service. */
#define START_STATE_NEVER               0                /* not begun */
#define START_STATE_NOW                 1                /* the loop starts it as soon as it can */
#define START_STATE_PENDING             2                /* started, and has not reported in yet */
#define START_STATE_STARTED             3
#define START_STATE_FAILED              4

/* .startError: a Windows error -- or this, while the loop has not come to a
   service that has been marked for a request. */
#define START_ERROR_NOT_YET             0xFFFFFFFFUL

/* CONTROLLER_DEPENDENCY.kind */
#define DEPENDS_ON_SERVICE              0x80             /* the other kind is a load order group */

struct CONTROLLER_SERVICE_;

typedef struct CONTROLLER_DEPENDENCY_ {
    struct CONTROLLER_DEPENDENCY_ *next;
    DWORD                          kind;
    struct CONTROLLER_SERVICE_    *service;
} CONTROLLER_DEPENDENCY;

typedef struct CONTROLLER_SERVICE_ {                     /* SERVICE_RECORD */
    struct CONTROLLER_SERVICE_ *previous, *next;         /* 00 04  the list of all services */
    LPCWSTR        name;                                 /* 08 */
    LPCWSTR        displayName;                          /* 0C */
    DWORD          resumeNumber;                         /* 10 */
    DWORD          announcedBits;                        /* 14 */
    DWORD          signature;                            /* 18     SERVICE_SIGNATURE_ */
    DWORD          useCount;                             /* 1C */
    DWORD          flags;                                /* 20     SERVICE_FLAG_... */
    PVOID          process;                              /* 24 */
    DWORD          type;                                 /* 28     SERVICE_TYPE_..., the first field of its status */
    DWORD volatile state;                                /* 2C     SERVICE_STATE_... */
    DWORD          acceptedControls;                     /* 30 */
    DWORD          exitCode;                             /* 34 */
    DWORD          ownExitCode;                          /* 38 */
    DWORD          checkPoint;                           /* 3C */
    DWORD          waitHint;                             /* 40 */
    DWORD          startType;                            /* 44     START_TYPE_... */
    DWORD          errorControl;                         /* 48     ERROR_CONTROL_... */
    DWORD          tag;                                  /* 4C */
    CONTROLLER_DEPENDENCY *dependencies;                 /* 50     what it needs */
    PVOID          startDependents;                      /* 54 */
    PVOID          stopDependents;                       /* 58 */
    LPCWSTR        dependencyNames;                      /* 5C */
    DWORD volatile startError;                           /* 60     the result of its last start */
    DWORD volatile startState;                           /* 64     START_STATE_... */
    PVOID          group;                                /* 68 */
} CONTROLLER_SERVICE;

typedef struct {                                         /* what a client's handle to a service stands for */
    DWORD               signature;                       /* 00     SERVICE_SIGNATURE_ */
    DWORD               version;                         /* 04 */
    DWORD               grantedAccess;                   /* 08 */
    CONTROLLER_SERVICE *service;                         /* 0C */
} CONTROLLER_HANDLE;

/* The compiler checks the offsets the comments promise. */
#define OFFSET_IS(type, field, offset) \
    _Static_assert(__builtin_offsetof(type, field) == (offset), #type "." #field " is not where services.exe has it")
OFFSET_IS(CONTROLLER_SERVICE, signature, 0x18);
OFFSET_IS(CONTROLLER_SERVICE, state, 0x2C);
OFFSET_IS(CONTROLLER_SERVICE, startType, 0x44);
OFFSET_IS(CONTROLLER_SERVICE, dependencies, 0x50);
OFFSET_IS(CONTROLLER_SERVICE, startError, 0x60);
OFFSET_IS(CONTROLLER_SERVICE, startState, 0x64);
OFFSET_IS(CONTROLLER_HANDLE, service, 0x0C);

/* A handle of a program's, or of a service that reports its state, that leads to a record. */
static __inline BOOL IsServiceHandle(const CONTROLLER_HANDLE *handle)
{
    return handle != NULL && handle->signature == SERVICE_SIGNATURE_ && handle->service != NULL &&
           handle->service->signature == SERVICE_SIGNATURE_;
}

/*---------------------------------------------------------------------------
  exadvapi_serviceevents.c, for exadvapi_servicestart.c, which begins before the
  controller's own code runs.
---------------------------------------------------------------------------*/
/* `controllerThread`: the one that starts the automatic services, and ends right behind it. */
void ExaBeginServiceEvents(HMODULE controller, HANDLE controllerThread);
/* The controller's interface is registered: its table of routines, one for every operation
   number, gets those that see what programs and services say. */
void ExaTakeEventRoutines(PVOID *routines, DWORD count);
/* A program has started the service. */
void ExaServiceWasStarted(const CONTROLLER_HANDLE *handle);

/*---------------------------------------------------------------------------
  exadvapi_wmidelivery.c, for exadvapi_servicestart.c.
---------------------------------------------------------------------------*/
/* services.exe is about to register an interface with the RPC runtime: is the WMI service there now? */
void ExaTakeWmiDeliveries(void);

#endif /* EXADVAPI_CONTROLLER_H */
