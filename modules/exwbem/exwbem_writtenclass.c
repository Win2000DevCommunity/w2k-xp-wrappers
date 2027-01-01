/*===========================================================================
  exwbem_writtenclass.c -- a class of events that a program writes, as the service knows it.

  A program with a provider of its own gets every class of events with the two properties
  Windows XP's __Event has (exwbem_eventclasses.c). When it makes another class from one --
  the class compiler in the program does for each "class X : __ExtrinsicEvent", and so do
  the programs of the .NET Framework for their events --, that class has them from the one
  above it. Windows 2000's service looks at the class above as it has it itself, finds
  neither of them there, and refuses the new class: WBEM_E_FAILED.

  So the service gets what the program would have made without them:
    - They come from above: the program's class is put under the service's own. Windows 2000
      has that in wbemcomn.dll, the library every WMI object of a program comes from; the
      service does it with all classes below one that is changed (CWbemClass::Update).
    - The class is one of the service's, which the program has changed and writes back: there
      they are its own, and are taken out.
  Who has declared them himself for a class of his keeps them.

  The program's object stays as it is. On Windows XP there is nothing of this kind: its
  service has the two in __Event.
===========================================================================*/
#include "exwbem.h"
#include "exwmiclient.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) PVOID   WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);

#define THISCALL                        __attribute__((thiscall))       /* a C++ method: the object in ECX */
#define WBEM_FLAG_UPDATE_SAFE_MODE_     0x20            /* nothing may be lost */

typedef HRESULT (THISCALL *UPDATE_CLASS)(WBEM_OBJECT *above, WBEM_OBJECT *class, LONG flags, WBEM_OBJECT **updated);
typedef struct { WBEM_OBJECT *Above, *Class, *Updated; } MOVE;

/* The library's methods throw C++ exceptions when there is no memory: a guarded call's. */
static void MoveClass(void *argument)
{
    MOVE *move = (MOVE *)argument;
    UPDATE_CLASS update = (UPDATE_CLASS)GetProcAddress(GetModuleHandleW(L"wbemcomn.dll"), "?Update@CWbemClass@@QAEJPAV1@JPAPAV1@@Z");
    if (update == NULL || EXWMI_FAILED(update(move->Above, move->Class, WBEM_FLAG_UPDATE_SAFE_MODE_, &move->Updated))) move->Updated = NULL;
}

/* The class with another one above it, which has the same name, or NULL. */
static WBEM_OBJECT *PutUnder(WBEM_OBJECT *above, WBEM_OBJECT *class)
{
    MOVE move = { above, class, NULL };
    if (!ExwbemIsOfTheLibrary(above) || !ExwbemIsOfTheLibrary(class) || ExCoreGuardedCall(MoveClass, &move) != 0) return NULL;
    return move.Updated;
}

/* The same without the two, which are the class's own, or NULL. */
static WBEM_OBJECT *TakeThemOut(WBEM_OBJECT *class)
{
    WBEM_OBJECT *copy;
    if (EXWMI_FAILED(class->Methods->Clone(class, &copy))) return NULL;
    ExwbemTakeFromEventClass(copy);
    return copy;
}

/* `services`: the service itself. */
HRESULT ExwbemStoredClass(WBEM_SERVICES *services, WBEM_OBJECT *class, WBEM_OBJECT **stored)
{
    BSTR asked;
    WBEM_OBJECT *known = NULL;
    BOOL areItsOwn;
    *stored = NULL;
    if (!g_hasOwnProvider || class == NULL || !ExwbemIsWideEventClass(class, &areItsOwn)) return S_FALSE_;
    asked = ExWmiText(class, areItsOwn ? L"__CLASS" : L"__SUPERCLASS");
    if (asked != NULL && EXWMI_SUCCEEDED(services->Methods->GetObject(services, asked, 0, NULL, (PVOID *)&known, NULL)) && known != NULL) {
        if (!ExwbemIsWideEventClass(known, NULL)) *stored = areItsOwn ? TakeThemOut(class) : PutUnder(known, class);
        known->Methods->Release(known);
    }
    SysFreeString(asked);
    return *stored != NULL ? S_OK_ : S_FALSE_;  /* without another one the service judges the program's */
}
