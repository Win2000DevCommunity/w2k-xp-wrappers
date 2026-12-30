/*===========================================================================
  exwbem_eventaccess.c -- in WMI's service: an event says who may get it (Windows XP's
                          __Event.SECURITY_DESCRIPTOR), and a filter whose events it takes
                          (__EventFilter.EventAccess).

  WHAT WINDOWS XP DOES (wbemess.dll 5.1.2600.5512, read with its symbols:
  CEventFilter::CheckFilterAccessToEvent and CheckEventAccessToFilter)
  ----------------------------------------------------------------------
  An event can bring a security descriptor along. Then it goes only to those whom that
  grants WBEM_RIGHT_SUBSCRIBE: a program that listens is the user who runs it, a permanent
  subscription the user who has made it. The others do not learn of the event. Forwarded
  events have one when the sender's MSFT_ForwardingConsumer says so (TargetSD), and all of a
  provider's sink when the provider does (IWbemEventSink::SetSinkSecurity).
  The other way round, the filter of a permanent subscription can have one: it gets events
  only from those whom that grants WBEM_RIGHT_PUBLISH. The sender is whoever runs the process
  with the event's provider. A provider in the service itself, and what WMI tells on its own
  (an instance has been made), nobody asks. A text that is no descriptor lets nothing through.

  HOW IT IS DONE HERE
  -------------------
  Windows 2000's event system gives an event to everyone whose query it meets, but it keeps
  with each listener's query the identity of the call that has asked it, and with a permanent
  subscription the SID of its maker, from which exwbem_maker.c makes an identity. With that the
  event's descriptor is asked before the event goes on (exwbem_eventsystem.c).
  An event of another process is a call of its provider, through all of the event system. So
  the sender is the one who calls, as on Windows XP. For its own events WMI's core has an
  object of its own there, which stands for the program whose request it works on.
===========================================================================*/
#include "exwbem_eventsystem.h"

typedef struct { PVOID BaseAddress, AllocationBase; DWORD AllocationProtect; SIZE_T RegionSize; DWORD State, Protect, Type; } MEMORY_REGION;

__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI DuplicateToken(HANDLE token, DWORD level, HANDLE *copy);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID address, MEMORY_REGION *region, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI InitializeSecurityDescriptor(PVOID descriptor, DWORD revision);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorOwner(PVOID descriptor, PVOID owner, BOOL isDefaulted);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorGroup(PVOID descriptor, PVOID group, BOOL isDefaulted);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorDacl(PVOID descriptor, BOOL isPresent, PVOID list, BOOL isDefaulted);
__declspec(dllimport) BOOL    WINAPI GetSecurityDescriptorDacl(PVOID descriptor, BOOL *isPresent, PVOID *list, BOOL *isDefaulted);
__declspec(dllimport) BOOL    WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR text, DWORD revision, PVOID *descriptor,
                                                                                          DWORD *bytes);
__declspec(dllimport) HRESULT WINAPI CoGetCallContext(const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) BOOL    WINAPI AccessCheck(PVOID descriptor, HANDLE token, DWORD wanted, const PVOID mapping, PVOID privileges,
                                                 DWORD *privilegeBytes, DWORD *granted, BOOL *isGranted);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD length,
                                                         PDWORD returned);
__declspec(dllimport) BOOL    WINAPI EqualSid(PVOID one, PVOID other);

#define TOKEN_USER_CLASS                1u
#define TOKEN_DUPLICATE_                0x0002u
#define TOKEN_QUERY_                    0x0008u
#define SECURITY_IDENTIFICATION_        1u              /* enough for AccessCheck */
#define WBEM_RIGHT_SUBSCRIBE_           0x40u
#define WBEM_RIGHT_PUBLISH_             0x80u
#define SDDL_REVISION_1_                1u
#define ERROR_NOT_ENOUGH_MEMORY_        8u

static const EXWMI_GUID kIidServerSecurity = { 0x0000013E, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct _CALL_SECURITY CALL_SECURITY;                            /* IServerSecurity */
typedef struct {
    EXWMI_UNKNOWN_METHODS(CALL_SECURITY);
    HRESULT (WINAPI *QueryBlanket)(CALL_SECURITY *self, DWORD *authentication, DWORD *authorization, PVOID *serverName, DWORD *level,
                                   DWORD *impersonation, PVOID *identity, DWORD *capabilities);
    HRESULT (WINAPI *ImpersonateClient)(CALL_SECURITY *self);
    HRESULT (WINAPI *RevertToSelf)(CALL_SECURITY *self);
    BOOL    (WINAPI *IsImpersonating)(CALL_SECURITY *self);
} CALL_SECURITY_METHODS;
struct _CALL_SECURITY { const CALL_SECURITY_METHODS *Methods; };

HANDLE ExwbemIdentityOfCall(PVOID callContext)
{
    CALL_SECURITY *call = (CALL_SECURITY *)callContext;
    HANDLE token = NULL, own;
    if (call != NULL) {
        if (EXWMI_FAILED(call->Methods->ImpersonateClient(call))) return NULL;
        if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &token)) token = NULL;
        call->Methods->RevertToSelf(call);
        return token;
    }
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_ | TOKEN_DUPLICATE_, &own)) return NULL;
    if (!DuplicateToken(own, SECURITY_IDENTIFICATION_, &token)) token = NULL;
    CloseHandle(own);
    return token;
}

const BYTE g_systemSid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };           /* S-1-5-18 */

BOOL ExwbemIsCallOfSystem(PVOID callContext)
{
    struct { PVOID Sid; DWORD Attributes; BYTE Room[SID_BYTES_AT_MOST]; } user;
    HANDLE identity = ExwbemIdentityOfCall(callContext);
    DWORD bytes;
    BOOL isSystems;
    if (identity == NULL) return FALSE;
    isSystems = GetTokenInformation(identity, TOKEN_USER_CLASS, &user, sizeof(user), &bytes) && EqualSid(user.Sid, (PVOID)g_systemSid);
    CloseHandle(identity);
    return isSystems;
}

static BOOL IsGranted(const void *descriptor, HANDLE identity, DWORD right)
{
    static const DWORD noGenericRights[4];              /* GENERIC_MAPPING */
    DWORD privileges[16], privilegeBytes = sizeof(privileges), granted = 0;
    BOOL isGranted = FALSE;
    return identity != NULL && AccessCheck((PVOID)descriptor, identity, right, (const PVOID)noGenericRights, privileges, &privilegeBytes, &granted,
                                           &isGranted) && isGranted;
}

/*---------------------------------------------------------------------------
  Who may get an event.
---------------------------------------------------------------------------*/
BOOL ExwbemIsProtected(WBEM_OBJECT *event, WMI_VALUE *descriptor)
{
    descriptor->Kind = VT_EMPTY_;
    if (EXWMI_FAILED(event->Methods->Get(event, L"SECURITY_DESCRIPTOR", 0, descriptor, NULL, NULL))) return FALSE;      /* no such property */
    if (descriptor->Kind == VT_NULL_ || descriptor->Kind == VT_EMPTY_) return FALSE;
    return TRUE;
}

/* The descriptor may come from another computer: AccessCheck has the kernel read it, which
   takes nothing in it for granted. */
BOOL ExwbemIsAllowed(const WMI_VALUE *descriptor, HANDLE identity)
{
    if (descriptor->Kind != (VT_ARRAY_ | VT_UI1_) || descriptor->Array->Count == 0) return FALSE;
    return IsGranted(descriptor->Array->Data, identity, WBEM_RIGHT_SUBSCRIBE_);
}

/*---------------------------------------------------------------------------
  Whose events a filter takes.
---------------------------------------------------------------------------*/

HRESULT ExwbemReadAccess(LPCWSTR text, PVOID *access)
{
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1_, access, NULL)) return S_OK_;
    *access = NULL;
    return GetLastError() == ERROR_NOT_ENOUGH_MEMORY_ ? WBEM_E_OUT_OF_MEMORY_ : S_FALSE_;
}

/* Only the list counts. An owner and a group a descriptor must have, but a filter may name
   none: Windows XP takes the filter's maker for both, whom nothing here depends on. */
static BOOL TakesFrom(PVOID access, HANDLE sender)
{
    DWORD whole[5];                                     /* SECURITY_DESCRIPTOR */
    PVOID list = NULL;
    BOOL isPresent = FALSE, isDefaulted = FALSE;
    return GetSecurityDescriptorDacl(access, &isPresent, &list, &isDefaulted) && InitializeSecurityDescriptor(whole, 1) &&
           SetSecurityDescriptorDacl(whole, isPresent, list, isDefaulted) && SetSecurityDescriptorOwner(whole, (PVOID)g_systemSid, TRUE) &&
           SetSecurityDescriptorGroup(whole, (PVOID)g_systemSid, TRUE) && IsGranted(whole, sender, WBEM_RIGHT_PUBLISH_);
}

/* The call of a provider in another process, with a reference: COM has made the object for
   it. NULL: it is no such event. */
static CALL_SECURITY *CallOfAProvider(void)
{
    CALL_SECURITY *call = NULL;
    MEMORY_REGION region;
    if (EXWMI_FAILED(CoGetCallContext(&kIidServerSecurity, (PVOID *)&call))) return NULL;
    if (VirtualQuery(call->Methods, &region, sizeof(region)) != 0 && region.AllocationBase == (PVOID)GetModuleHandleW(L"ole32.dll")) return call;
    call->Methods->Release(call);
    return NULL;
}

BOOL ExwbemMaySend(PVOID access)
{
    CALL_SECURITY *call = CallOfAProvider();
    HANDLE sender;
    BOOL maySend;
    if (call == NULL) return TRUE;
    sender = ExwbemIdentityOfCall(call);
    call->Methods->Release(call);
    maySend = TakesFrom(access, sender);
    if (sender != NULL) CloseHandle(sender);
    return maySend;
}
