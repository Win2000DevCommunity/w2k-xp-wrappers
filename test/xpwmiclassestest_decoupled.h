/*===========================================================================
  xpwmiclassestest_decoupled.h -- what XPWMIC.EXE /decoupled and the programs it
                                  starts share: Windows XP's registrar for a
                                  program's own WMI provider (wbemprov.idl), the
                                  test's classes and the names of its events.
===========================================================================*/
#ifndef XPWMICLASSESTEST_DECOUPLED_H
#define XPWMICLASSESTEST_DECOUPLED_H
#include "exwmi.h"
#include "exwmidecoupled.h"

#define CLSID_REGISTRAR         { 0x4CFC7932, 0x0F9D, 0x4BEF, { 0x9C, 0x32, 0x8E, 0xA2, 0xA6, 0xB5, 0x6F, 0xCB } }
#define IID_REGISTRAR           { 0x1005CBCF, 0xE64F, 0x4646, { 0xBC, 0xD3, 0x3A, 0x08, 0x9D, 0x8A, 0x84, 0xB4 } }
#define CLSID_BASIC_PROVIDER    { 0xF5F75737, 0x2843, 0x4F22, { 0x93, 0x3D, 0xC7, 0x6A, 0x97, 0xCD, 0xA6, 0x2F } }
#define IID_BASIC_PROVIDER      { 0x86336D20, 0xCA11, 0x4786, { 0x9E, 0xF1, 0xBC, 0x8A, 0x94, 0x6B, 0x42, 0xFC } }

typedef struct _REGISTRAR REGISTRAR;    /* IWbemDecoupledRegistrar; the last two are IWbemDecoupledBasicEventProvider's */
typedef struct {
    EXWMI_UNKNOWN_METHODS(REGISTRAR);
    HRESULT (WINAPI *Register)(REGISTRAR *self, LONG flags, PVOID context, LPCWSTR user, LPCWSTR locale, LPCWSTR scope,
                               LPCWSTR registration, COM_UNKNOWN *provider);
    HRESULT (WINAPI *UnRegister)(REGISTRAR *self);
    HRESULT (WINAPI *GetSink)(REGISTRAR *self, LONG flags, PVOID context, WBEM_OBJECT_SINK **sink);
    HRESULT (WINAPI *GetService)(REGISTRAR *self, LONG flags, PVOID context, WBEM_SERVICES **services);
} REGISTRAR_METHODS;
struct _REGISTRAR { const REGISTRAR_METHODS *Methods; };

#define TEST_NAMESPACE          L"root\\XPWMICTest"
#define ITEM_CLASS              L"XPWMIC_Item"
#define ACTING_PROVIDER         L"XPWMICActing"         /* one that may act for the one who asks, ... */
#define ACTING_CLASS            L"XPWMIC_ActingItem"    /* ... and its item                           */
#define PROGRAM_CLASS           L"XPWMIC_Program"
#define HAPPENING_CLASS         L"XPWMIC_Happening"
#define BASIC_PROVIDER          L"XPWMICBasic"          /* one of a program with events only, and its events */
#define BASIC_CLASS             L"XPWMIC_BasicHappening"
#define EVERYBODYS_EVENTS       L"XPWMICEverybodysEvents"       /* one every user may provide, and its events */
#define EVERYBODYS_CLASS        L"XPWMIC_EverybodysHappening"
#define EVERYBODYS_NUMBER       4242                            /* the number of the one there is */
#define GUARDING_PROVIDER       L"XPWMICGuarding"       /* one that says who may listen to its events; two more names begin so */
#define GUARDED_CLASS           L"XPWMIC_GuardedHappening"
#define ITEMS_OF_A_PROGRAM      3

#define READY_EVENT             L"XPWMIC ready "
#define STOP_EVENT              L"XPWMIC stop "
/* Parts of /decoupled: xpwmiclassestest_sinksecurity.c, _guard.c. */
void CheckSinkSecurity(WBEM_SERVICES *services);
void CheckGuard(WBEM_SERVICES *services);
DWORD ListenAsAnother(WBEM_SERVICES *services, LPCWSTR line);   /* what an ordinary user learns who wants to listen */
/* Whose identity a call has: 1 this program's user, 2 another one, 0 nobody's that can be
   asked about; and whether the program may act with it (xpwmiclassestest_program.c). */
DWORD IdentityOfCall(DWORD *mayAct);

/* `kind` + `ticket` in a buffer of TEXT_CHARACTERS. */
LPCWSTR EventName(WCHAR *text, LPCWSTR kind, LPCWSTR ticket);

#endif /* XPWMICLASSESTEST_DECOUPLED_H */
