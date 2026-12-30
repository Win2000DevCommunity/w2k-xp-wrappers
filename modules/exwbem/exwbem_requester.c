/*===========================================================================
  exwbem_requester.c -- who asks a program's own WMI provider: the call a request
                        comes in gets the identity of the one who has sent it.

  modules/exwmiprv/exwmiprv_requester.c tells why, and what Windows XP does. The
  provider host has put a handle to the requester's token into the request's context.
  Here it is taken out, and for the time of the provider's method the call has a
  security object of this file's in the place of COM's (CoSwitchCallContext): it is
  what CoImpersonateClient, CoRevertToSelf, CoQueryClientBlanket and CoGetCallContext
  ask. A provider can keep it beyond the end of the method, as Windows XP's.
  The same for the question whether somebody may listen to the provider's events, which has
  no context: there the handle comes in the place of his SID (exwmidecoupled.h).
===========================================================================*/
#include "exwbem.h"
#include "exwmidecoupled.h"
#include "../exwmiprv/exwmiprv.h"

typedef struct _SERVER_SECURITY SERVER_SECURITY;                        /* IServerSecurity */
typedef struct {
    EXWMI_UNKNOWN_METHODS(SERVER_SECURITY);
    HRESULT (WINAPI *QueryBlanket)(SERVER_SECURITY *self, DWORD *authentication, DWORD *authorization, LPWSTR *serverName,
                                   DWORD *authenticationLevel, DWORD *impersonationLevel, PVOID *clientName, DWORD *capabilities);
    HRESULT (WINAPI *ImpersonateClient)(SERVER_SECURITY *self);
    HRESULT (WINAPI *RevertToSelf)(SERVER_SECURITY *self);
    BOOL    (WINAPI *IsImpersonating)(SERVER_SECURITY *self);
} SERVER_SECURITY_METHODS;
struct _SERVER_SECURITY { const SERVER_SECURITY_METHODS *Methods; };

__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE fromProcess, HANDLE handle, HANDLE toProcess, HANDLE *copy, DWORD access,
                                                     BOOL inherit, DWORD options);
__declspec(dllimport) BOOL    WINAPI SetThreadToken(HANDLE *thread, HANDLE token);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD length,
                                                         PDWORD returned);
__declspec(dllimport) BOOL    WINAPI LookupAccountSidW(LPCWSTR system, PVOID sid, LPWSTR name, PDWORD nameLength, LPWSTR domain,
                                                       PDWORD domainLength, DWORD *use);
__declspec(dllimport) HRESULT WINAPI CoSwitchCallContext(COM_UNKNOWN *context, COM_UNKNOWN **former);

#define DUPLICATE_SAME_ACCESS_          2u
#define TOKEN_USER_CLASS                1u
#define TOKEN_LEVEL_CLASS               9u              /* TokenImpersonationLevel */
#define RPC_C_AUTHN_WINNT_              10u
#define RPC_C_AUTHZ_NONE_               0u
#define RPC_C_AUTHN_LEVEL_PKT_PRIVACY_  6u              /* a call on one machine */
#define ACCOUNT_CHARACTERS              260             /* of a domain's name or a user's, with the NUL */

static const EXWMI_GUID kIidServerSecurity = { 0x0000013E, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct {
    SERVER_SECURITY Security;
    LONG volatile   References;
    HANDLE          Token;                      /* the requester's                                  */
    HANDLE          PutDown;                    /* what the thread had before, NULL mostly          */
    BOOL            IsImpersonating;
    COM_UNKNOWN    *OfCom;                      /* the call's own object, only during the call      */
    WCHAR           Name[2 * ACCOUNT_CHARACTERS];                       /* "DOMAIN\user", once asked for */
} REQUESTER;

static HRESULT WINAPI RequesterQueryInterface(SERVER_SECURITY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    REQUESTER *requester = (REQUESTER *)self;
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidServerSecurity))
        /* whatever else COM's object for a call can do */
        return requester->OfCom != NULL ? requester->OfCom->Methods->QueryInterface(requester->OfCom, interfaceId, object) : E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&requester->References);
    return S_OK_;
}

static ULONG WINAPI RequesterAddRef(SERVER_SECURITY *self) { return (ULONG)InterlockedIncrement(&((REQUESTER *)self)->References); }

static ULONG WINAPI RequesterRelease(SERVER_SECURITY *self)
{
    REQUESTER *requester = (REQUESTER *)self;
    LONG remaining = InterlockedDecrement(&requester->References);
    if (remaining == 0) {
        if (requester->Token != NULL) CloseHandle(requester->Token);
        ExwbemFree(requester);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

/* "DOMAIN\user"; empty when nobody knows the account any more. */
static LPWSTR NameOf(REQUESTER *requester)
{
    struct { PVOID Sid; DWORD Attributes; BYTE Room[68]; } user;
    WCHAR name[ACCOUNT_CHARACTERS];
    DWORD nameLength = ACCOUNT_CHARACTERS, domainLength = ACCOUNT_CHARACTERS, use, bytes, length, index;
    if (requester->Name[0] == 0 && GetTokenInformation(requester->Token, TOKEN_USER_CLASS, &user, sizeof(user), &bytes) &&
        LookupAccountSidW(NULL, user.Sid, name, &nameLength, requester->Name, &domainLength, &use)) {
        for (length = 0; requester->Name[length] != 0; length++) { }
        requester->Name[length++] = '\\';
        for (index = 0; (requester->Name[length] = name[index]) != 0; index++) length++;
    }
    return requester->Name;
}

static HRESULT WINAPI RequesterQueryBlanket(SERVER_SECURITY *self, DWORD *authentication, DWORD *authorization, LPWSTR *serverName,
                                            DWORD *authenticationLevel, DWORD *impersonationLevel, PVOID *clientName, DWORD *capabilities)
{
    REQUESTER *requester = (REQUESTER *)self;
    DWORD level = 0, bytes;
    if (impersonationLevel != NULL) {
        if (!GetTokenInformation(requester->Token, TOKEN_LEVEL_CLASS, &level, sizeof(level), &bytes)) return WBEM_E_ACCESS_DENIED_;
        *impersonationLevel = level + 1;                        /* COM counts from 1 on */
    }
    if (authentication != NULL) *authentication = RPC_C_AUTHN_WINNT_;
    if (authorization != NULL) *authorization = RPC_C_AUTHZ_NONE_;
    if (serverName != NULL) *serverName = NULL;
    if (authenticationLevel != NULL) *authenticationLevel = RPC_C_AUTHN_LEVEL_PKT_PRIVACY_;
    if (clientName != NULL) *clientName = NameOf(requester);
    if (capabilities != NULL) *capabilities = 0;
    return S_OK_;
}

static HRESULT WINAPI RequesterImpersonateClient(SERVER_SECURITY *self)
{
    REQUESTER *requester = (REQUESTER *)self;
    if (requester->IsImpersonating) return S_OK_;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_ | TOKEN_IMPERSONATE_, TRUE, &requester->PutDown)) requester->PutDown = NULL;
    requester->IsImpersonating = SetThreadToken(NULL, requester->Token);
    if (requester->IsImpersonating) return S_OK_;
    if (requester->PutDown != NULL) CloseHandle(requester->PutDown);
    requester->PutDown = NULL;
    return WBEM_E_ACCESS_DENIED_;
}

static HRESULT WINAPI RequesterRevertToSelf(SERVER_SECURITY *self)
{
    REQUESTER *requester = (REQUESTER *)self;
    if (!requester->IsImpersonating) return S_OK_;
    SetThreadToken(NULL, requester->PutDown);
    if (requester->PutDown != NULL) CloseHandle(requester->PutDown);
    requester->PutDown = NULL;
    requester->IsImpersonating = FALSE;
    return S_OK_;
}

static BOOL WINAPI RequesterIsImpersonating(SERVER_SECURITY *self) { return ((REQUESTER *)self)->IsImpersonating; }

static const SERVER_SECURITY_METHODS kRequesterMethods = {
    RequesterQueryInterface, RequesterAddRef, RequesterRelease, RequesterQueryBlanket, RequesterImpersonateClient, RequesterRevertToSelf,
    RequesterIsImpersonating
};

/*---------------------------------------------------------------------------
  Around a method of the provider's (HOSTED_PROVIDER.Before, .After).
---------------------------------------------------------------------------*/
/* `there`: the handle the host has given, which stays the host's. */
static HRESULT PutTokenInCall(HANDLE there, PVOID *put)
{
    REQUESTER *requester = (REQUESTER *)ExwbemAllocate(sizeof(*requester));
    HRESULT result;
    *put = NULL;
    if (requester == NULL) return WBEM_E_OUT_OF_MEMORY_;
    requester->Security.Methods = &kRequesterMethods;
    requester->References = 1;
    requester->PutDown = NULL;
    requester->IsImpersonating = FALSE;
    requester->OfCom = NULL;
    requester->Name[0] = 0;
    InterlockedIncrement(&g_liveObjects);
    if (!DuplicateHandle(GetCurrentProcess(), there, GetCurrentProcess(), &requester->Token, 0, FALSE, DUPLICATE_SAME_ACCESS_)) {
        requester->Token = NULL;
        result = WBEM_E_ACCESS_DENIED_;
    } else {
        result = CoSwitchCallContext((COM_UNKNOWN *)&requester->Security, &requester->OfCom);
    }
    if (EXWMI_FAILED(result)) RequesterRelease(&requester->Security);
    else *put = requester;
    return result;
}

HRESULT PutRequesterInCall(PVOID requestsContext, PVOID *put)
{
    WBEM_CONTEXT *context = (WBEM_CONTEXT *)requestsContext;
    WMI_VALUE value;
    *put = NULL;
    value.Kind = VT_EMPTY_;
    if (context == NULL || EXWMI_FAILED(context->Methods->GetValue(context, DECOUPLED_REQUESTER, 0, &value))) return S_OK_;     /* the host does not know */
    context->Methods->DeleteValue(context, DECOUPLED_REQUESTER, 0);                     /* nothing for the provider */
    return value.Kind == VT_I4_ ? PutTokenInCall((HANDLE)(ULONG_PTR)(DWORD)value.Number, put) : WBEM_E_ACCESS_DENIED_;
}

void TakeRequesterOut(PVOID put)
{
    REQUESTER *requester = (REQUESTER *)put;
    COM_UNKNOWN *mine;
    if (requester == NULL) return;
    RequesterRevertToSelf(&requester->Security);                /* as COM does for a method that forgets it */
    CoSwitchCallContext(requester->OfCom, &mine);
    requester->OfCom = NULL;
    RequesterRelease(&requester->Security);
}

HRESULT AskWhetherHeMayListen(HOSTED_PROVIDER *hosted, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid)
{
    EVENT_SECURITY *provider = hosted->ProviderSecurity;
    const DECOUPLED_LISTENER *listener = (const DECOUPLED_LISTENER *)sid;
    LONG makerBytes = sidBytes - DECOUPLED_LISTENER_BYTES(0);
    PVOID put = NULL;
    HRESULT answer = S_OK_;
    if (makerBytes < 0 || listener->Signature != DECOUPLED_LISTENER_SIGNATURE)
        return provider->Methods->AccessCheck(provider, language, query, sidBytes, sid);
    if (listener->Token != 0) answer = PutTokenInCall((HANDLE)(ULONG_PTR)listener->Token, &put);
    if (EXWMI_SUCCEEDED(answer))
        answer = provider->Methods->AccessCheck(provider, language, query, makerBytes, makerBytes != 0 ? listener->Sid : NULL);
    TakeRequesterOut(put);
    return answer;
}
