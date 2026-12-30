/*===========================================================================
  exwbem_admission.c -- in WMI's service: a provider is asked whether somebody may listen
                        to its events (IWbemEventProviderSecurity).

  Windows 2000's event system does ask, as Windows XP's: before a provider is told of a
  query, its AccessCheck gets the query and the SID of a permanent subscription's maker; for a
  program that listens the service puts that program's call in the place of its own, and the
  provider finds out from it who it is (CoImpersonateClient). That is enough for a provider
  in the service's process. Windows XP's are in a process of their own (modules/exwmiprv),
  and the call to them would come from the service. So it is made in the name of the one who
  listens. If he lets others know who he is, but not act for him, it cannot be: then the
  provider is given his SID.

  Three rules of Windows XP's (wbemess.dll 5.1.2600.5512, CRecord::ActualExecNewQuery and
  CProviderSinkServer::DeliverProviderRequest):
      a provider that says WBEM_E_PROVIDER_NOT_CAPABLE, now or when it is told the query,
          has nothing against it;
      one that says S_OK, and not WBEM_S_SUBJECT_TO_SDS, has decided for all its events:
          they are not asked any more who may get them (exwbem_eventsystem.c);
      a provider in programs that refuses somebody who listens already, because another
          program has come, ends that for him (exwbem_subsystem.c).
===========================================================================*/
#include "exwbem_providers.h"
#include "exwbem_eventsystem.h"

__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD length,
                                                         PDWORD returned);
__declspec(dllimport) DWORD   WINAPI GetLengthSid(PVOID sid);
__declspec(dllimport) HRESULT WINAPI CoImpersonateClient(void);
__declspec(dllimport) HRESULT WINAPI CoRevertToSelf(void);
__declspec(dllimport) HRESULT WINAPI CoGetCallContext(const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoCopyProxy(PVOID proxy, PVOID *copy);
__declspec(dllimport) HRESULT WINAPI CoSetProxyBlanket(PVOID proxy, DWORD authentication, DWORD authorization, LPCWSTR principal,
                                                       DWORD authenticationLevel, DWORD impersonationLevel, PVOID identity,
                                                       DWORD capabilities);

#define TOKEN_USER_CLASS                1u
#define TOKEN_LEVEL_CLASS               9u              /* TokenImpersonationLevel */
#define SECURITY_IMPERSONATION_         2u
#define RPC_C_AUTHN_WINNT_              10u
#define RPC_C_AUTHZ_NONE_               0u
#define RPC_C_AUTHN_LEVEL_CONNECT_      2u              /* as the service calls a provider for a request */
#define RPC_C_IMP_LEVEL_IMPERSONATE_    3u
#define EOAC_STATIC_CLOAKING_           0x20u

static const EXWMI_GUID kIidClientSecurity = { 0x0000013D, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const EXWMI_GUID kIidServerSecurity = { 0x0000013E, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static BOOL IsInAnotherProcess(EVENT_SECURITY *provider)
{
    COM_UNKNOWN *security;
    if (EXWMI_FAILED(provider->Methods->QueryInterface(provider, &kIidClientSecurity, (PVOID *)&security))) return FALSE;
    security->Methods->Release(security);
    return TRUE;
}

/* With the listener's identity on the thread, which is `token`. */
static HRESULT AskInHisName(EVENT_SECURITY *provider, HANDLE token, LPCWSTR language, LPCWSTR query)
{
    struct { PVOID Sid; DWORD Attributes; BYTE Room[SID_BYTES_AT_MOST]; } user;
    EVENT_SECURITY *copy;
    DWORD level = 0, bytes;
    HRESULT answer;
    if (!GetTokenInformation(token, TOKEN_LEVEL_CLASS, &level, sizeof(level), &bytes) || level < SECURITY_IMPERSONATION_) {
        if (!GetTokenInformation(token, TOKEN_USER_CLASS, &user, sizeof(user), &bytes)) return WBEM_E_ACCESS_DENIED_;
        CoRevertToSelf();
        return provider->Methods->AccessCheck(provider, language, query, (LONG)GetLengthSid(user.Sid), (const BYTE *)user.Sid);
    }
    answer = CoCopyProxy(provider, (PVOID *)&copy);
    if (EXWMI_FAILED(answer)) return answer;
    answer = CoSetProxyBlanket(copy, RPC_C_AUTHN_WINNT_, RPC_C_AUTHZ_NONE_, NULL, RPC_C_AUTHN_LEVEL_CONNECT_, RPC_C_IMP_LEVEL_IMPERSONATE_,
                               NULL, EOAC_STATIC_CLOAKING_);
    if (EXWMI_SUCCEEDED(answer)) answer = copy->Methods->AccessCheck(copy, language, query, 0, NULL);
    copy->Methods->Release(copy);
    return answer;
}

/* The listener's call, without a reference: it lasts longer than the question. */
static PVOID CallOfListener(void)
{
    COM_UNKNOWN *call;
    if (EXWMI_FAILED(CoGetCallContext(&kIidServerSecurity, (PVOID *)&call))) return NULL;
    call->Methods->Release(call);
    return call;
}

HRESULT ExwbemMayListen(EVENT_SECURITY *provider, BOOL isInPrograms, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid)
{
    PVOID filter = sidBytes == 0 ? ExwbemFilterInQuestion() : NULL, call = NULL;
    BYTE maker[SID_BYTES_AT_MOST];
    HANDLE token = NULL;
    HRESULT answer;
    if (filter != NULL) {
        sidBytes = ExwbemMakerOf(filter, maker);
        if (sidBytes != 0) sid = maker;
    }
    if (sidBytes == 0) call = CallOfListener();
    if (call == NULL || !IsInAnotherProcess(provider)) answer = provider->Methods->AccessCheck(provider, language, query, sidBytes, sid);
    else {
        answer = CoImpersonateClient();
        if (EXWMI_SUCCEEDED(answer)) {
            if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &token)) token = NULL;
            answer = token != NULL ? AskInHisName(provider, token, language, query) : WBEM_E_ACCESS_DENIED_;
            CoRevertToSelf();
            if (token != NULL) CloseHandle(token);
        }
    }
    if (answer == WBEM_E_PROVIDER_NOT_CAPABLE_) answer = S_OK_;
    ExwbemNoteAdmission(query, call, sidBytes != 0 ? sid : NULL, answer);
    if (EXWMI_FAILED(answer) && isInPrograms && filter != NULL) ExwbemRefuseListener(filter, answer);
    return answer;
}

HRESULT ExwbemTellQuery(WBEM_QUERY_SINK *provider, BOOL isAsked, DWORD id, LPWSTR language, LPWSTR query)
{
    HRESULT result;
    if (!isAsked) ExwbemNoteUnaskedProvider(query);
    result = provider->Methods->NewQuery(provider, id, language, query);
    return result == WBEM_E_PROVIDER_NOT_CAPABLE_ ? S_OK_ : result;
}
