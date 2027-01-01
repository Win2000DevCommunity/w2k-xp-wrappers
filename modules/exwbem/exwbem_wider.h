/*===========================================================================
  exwbem_wider.h -- WMI objects with properties that Windows XP's classes have and Windows
                    2000's have not (exwbem_wider.c), and events with those of Windows
                    XP's __Event (exwbem_eventclasses.c). For ExWbem.dll and ExWmiPrv.exe.
===========================================================================*/
#ifndef EXWBEM_WIDER_H
#define EXWBEM_WIDER_H

#include "exwmi.h"

/* A property to be added, and the class it is from: the object's own or one above it. */
typedef struct { LPCWSTR Name; LONG Type; LPCWSTR Origin; } ADDED_PROPERTY;

/* Whether the object has the first of them. */
BOOL         ExwbemIsWide(WBEM_OBJECT *object, const ADDED_PROPERTY *added);
/* What takes the object's place, with a reference, or NULL: it has them already, or it is
   not possible. */
WBEM_OBJECT *ExwbemMakeWider(WBEM_OBJECT *object, const ADDED_PROPERTY *added, DWORD count);
/* The two halves of that for an instance: its class, wider, and a new instance of such a
   class with the values of the old one. NULL: not possible, or the class does not fit. */
WBEM_OBJECT *ExwbemMakeWiderClass(WBEM_OBJECT *object, const ADDED_PROPERTY *added, DWORD count);
WBEM_OBJECT *ExwbemMakeInstanceLike(WBEM_OBJECT *class, WBEM_OBJECT *object);

/* Once, when the module or the program is loaded; and a new event like this one, with
   TIME_CREATED and SECURITY_DESCRIPTOR: without a value, unless it has had them already. The
   caller's to release; NULL: not possible. */
void         ExwbemPrepareEventClasses(void);
WBEM_OBJECT *ExwbemWiderEvent(WBEM_OBJECT *event);
/* A class a provider is given: when it is one of events, it gets the two. */
void         ExwbemCompleteEventClass(WBEM_OBJECT *class);
/* Whether a class is one of events that has them. `areItsOwn`, or NULL: itself, not from a class
   above it. And to take them from such a one. */
BOOL         ExwbemIsWideEventClass(WBEM_OBJECT *class, BOOL *areItsOwn);
void         ExwbemTakeFromEventClass(WBEM_OBJECT *class);

#endif /* EXWBEM_WIDER_H */
