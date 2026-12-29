/*===========================================================================
  exwbem_loading.c -- the WMI service asks for a provider whose process has just ended.

  WHY
  ---
  Windows XP's providers run in a process of their own (modules/exwmiprv). When an error of
  a provider ends it, the service notices with the next call to a provider in it, asks COM
  for the provider's class once more, and COM starts another process. But COM's service
  manager needs a moment to notice the end itself. Until then the class is one that a
  process offers; the call to that process fails, and CoGetClassObject answers
  RPC_S_SERVER_UNAVAILABLE. The service takes this for a provider that cannot be loaded, and
  who has asked gets WBEM_E_PROVIDER_LOAD_FAILURE. (Seen on a computer with two processors,
  once in some twenty ends of the host.)

  HOW IT IS DONE HERE
  -------------------
  The error says that nobody has got the call, so it can be made again. ExWbem.dll is in the
  service's process because of the event system (exwbem.c); wbemcore.dll's import of
  CoGetClassObject goes through this file, in memory, which asks again until COM knows.
===========================================================================*/
#include "exwbem.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);

#define SERVER_UNAVAILABLE              ((HRESULT)0x800706BAL)      /* HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE) */
#define PAUSE_MS                        50
#define ASK_AT_MOST                     40                          /* two seconds */

typedef HRESULT (WINAPI *GET_CLASS_OBJECT)(const EXWMI_GUID *classId, DWORD context, PVOID server, const EXWMI_GUID *interfaceId,
                                           PVOID *object);
static GET_CLASS_OBJECT g_getClassObject;

static HRESULT WINAPI GetClassObjectPatiently(const EXWMI_GUID *classId, DWORD context, PVOID server, const EXWMI_GUID *interfaceId,
                                              PVOID *object)
{
    HRESULT result = g_getClassObject(classId, context, server, interfaceId, object);
    DWORD asked;
    for (asked = 1; result == SERVER_UNAVAILABLE && server == NULL && asked < ASK_AT_MOST; asked++) {
        Sleep(PAUSE_MS);
        result = g_getClassObject(classId, context, server, interfaceId, object);
    }
    return result;
}

/* Each time the service makes its event system: it may have loaded wbemcore.dll anew. */
void ExwbemPrepareLoading(void)
{
    HMODULE service = GetModuleHandleW(L"wbemcore.dll");
    if (service != NULL)
        ExCoreRedirectImport(service, "ole32.dll", "CoGetClassObject", GetClassObjectPatiently, (PVOID *)&g_getClassObject);
}
