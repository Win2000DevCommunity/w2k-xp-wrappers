/*===========================================================================
  exwmiprv_requester.c -- who asks, told to a program that has a WMI provider of
                          its own ("decoupled", exwmiprv_clients.c).

  WHY
  ---
  A provider can find out who has sent it a request (CoImpersonateClient) and decide
  by that what it answers. In a program of its own it gets the request from the
  provider host. With the requester's identity on the call, COM in the program would
  turn away everyone but the program's own user; with the host's, the program would
  be called by the system and could act with that.

  WHAT WINDOWS XP DOES (wmiprvsd.dll and wmidcprv.dll 5.1.2600.5512, read with their
  symbols)
  ------------------------------------------------------------------------------
  The service makes a copy of the requester's token in the program's process
  (ConstructToken_SvcHost), one the program's user may look at, and sends its handle
  along with the request. The object in front of the provider puts it into the call
  (CoSwitchCallContext) before it hands the request on. The copy says who asks and no
  more (SecurityIdentification), unless the provider's registration has
  "FoldIdentity(FALSE)": then the program can act for him.

  HOW IT IS DONE HERE
  -------------------
  The same. The handle goes in the request's context, under a name of ExWrapper's
  (include/exwmidecoupled.h); modules/exwbem/exwbem_requester.c is the other side. The
  copy is the host's: it takes it away when the program has answered. A context comes
  from the one who asks, who could put a handle under that name himself; so every
  request gets a copy of its context, where the name has the host's handle or is not.
===========================================================================*/
#include "exwmiprv.h"
#include "exwmidecoupled.h"

typedef struct { DWORD Length; PVOID Descriptor; BOOL IsInherited; } SECURITY_ATTRIBUTES_;
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE fromProcess, HANDLE handle, HANDLE toProcess, HANDLE *copy, DWORD access,
                                                     BOOL inherit, DWORD options);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) BOOL    WINAPI DuplicateTokenEx(HANDLE token, DWORD access, const SECURITY_ATTRIBUTES_ *attributes, DWORD level,
                                                      DWORD type, HANDLE *copy);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD length,
                                                         PDWORD returned);
__declspec(dllimport) BOOL    WINAPI ConvertSidToStringSidW(PVOID sid, LPWSTR *text);
__declspec(dllimport) BOOL    WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR text, DWORD revision, PVOID *descriptor,
                                                                                          PDWORD bytes);
__declspec(dllimport) HRESULT WINAPI CoImpersonateClient(void);
__declspec(dllimport) HRESULT WINAPI CoRevertToSelf(void);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);

#define CLSCTX_INPROC_SERVER_           1u
#define DUPLICATE_CLOSE_SOURCE_         1u
#define DUPLICATE_SAME_ACCESS_          2u
#define TOKEN_DUPLICATE_                0x0002u
#define TOKEN_FOR_PROGRAM               0x0002001Eu     /* to ask it, put it on a thread, copy it (kDescriptorBeginning) */
#define TOKEN_USER_CLASS                1u
#define SECURITY_IDENTIFICATION_        1u
#define SECURITY_IMPERSONATION_         2u
#define TOKEN_TYPE_IMPERSONATION_       2u
#define SDDL_REVISION_1_                1u
#define DESCRIPTOR_CHARACTERS           256
#define SID_BYTES_AT_MOST               68

static const EXWMI_GUID kContextClass = EXWMI_CLSID_WBEM_CONTEXT, kIidContext = EXWMI_IID_WBEM_CONTEXT;

/*---------------------------------------------------------------------------
  The copy of the requester's token.
---------------------------------------------------------------------------*/
/* The rights to it: everything for the system, and what is above for the program's user,
   whose SID and ")" follow. */
static const WCHAR kDescriptorBeginning[] = L"D:(A;;GA;;;SY)(A;;0x2001E;;;";

/* A security descriptor for the tokens a program gets, the caller's to free (LocalFree);
   NULL when it cannot be made. */
static PVOID MakeDescriptorFor(const CLIENT *client)
{
    struct { PVOID Sid; DWORD Attributes; BYTE Room[SID_BYTES_AT_MOST]; } user;
    WCHAR text[DESCRIPTOR_CHARACTERS];
    PVOID descriptor = NULL;
    LPWSTR sid = NULL;
    DWORD length = 0, index, bytes;
    if (!GetTokenInformation(client->Identity, TOKEN_USER_CLASS, &user, sizeof(user), &bytes) || !ConvertSidToStringSidW(user.Sid, &sid)) return NULL;
    for (index = 0; kDescriptorBeginning[index] != 0; index++) text[length++] = kDescriptorBeginning[index];
    for (index = 0; sid[index] != 0 && length < DESCRIPTOR_CHARACTERS - 2; index++) text[length++] = sid[index];
    text[length++] = ')';
    text[length] = 0;
    LocalFree(sid);
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1_, &descriptor, NULL) ? descriptor : NULL;
}

/* The token of the one whose request this thread works on. */
static HANDLE TakeRequestersToken(void)
{
    HANDLE token;
    BOOL isOpen;
    if (EXWMI_FAILED(CoImpersonateClient())) return NULL;
    isOpen = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_ | TOKEN_DUPLICATE_, TRUE, &token);
    CoRevertToSelf();
    return isOpen ? token : NULL;
}

/* A handle in the program to a copy of that token; NULL when he lets nobody know who he
   is, or the program has ended. */
static HANDLE HandOverToken(const CLIENT *client)
{
    SECURITY_ATTRIBUTES_ attributes = { sizeof(attributes), NULL, FALSE };
    DWORD level = client->Requests == REQUESTER_TO_ACT_FOR ? SECURITY_IMPERSONATION_ : SECURITY_IDENTIFICATION_;
    HANDLE token = TakeRequestersToken(), copy = NULL, there = NULL;
    BOOL isMade;
    if (token == NULL) return NULL;
    attributes.Descriptor = MakeDescriptorFor(client);
    isMade = attributes.Descriptor != NULL &&
             (DuplicateTokenEx(token, TOKEN_FOR_PROGRAM, &attributes, level, TOKEN_TYPE_IMPERSONATION_, &copy) ||
              /* he may himself allow no more than to be known */
              DuplicateTokenEx(token, TOKEN_FOR_PROGRAM, &attributes, SECURITY_IDENTIFICATION_, TOKEN_TYPE_IMPERSONATION_, &copy));
    if (isMade && !DuplicateHandle(GetCurrentProcess(), copy, client->Process, &there, 0, FALSE, DUPLICATE_SAME_ACCESS_ | DUPLICATE_CLOSE_SOURCE_))
        there = NULL;
    LocalFree(attributes.Descriptor);
    CloseHandle(token);
    return there;
}

/*---------------------------------------------------------------------------
  The request's context.
---------------------------------------------------------------------------*/
static HRESULT CopyContext(PVOID context, WBEM_CONTEXT **copy)
{
    WBEM_CONTEXT *original = (WBEM_CONTEXT *)context;
    *copy = NULL;
    if (original != NULL) return original->Methods->Clone(original, copy);
    return CoCreateInstance(&kContextClass, NULL, CLSCTX_INPROC_SERVER_, &kIidContext, (PVOID *)copy);
}

HRESULT TellWhoAsks(const CLIENT *client, PVOID context, TOLD_REQUEST *told)
{
    HRESULT result = CopyContext(context, &told->Context);
    told->Token = NULL;
    if (EXWMI_FAILED(result)) {
        told->Context = NULL;
        return result;
    }
    if (client->Requests == PROGRAM_ITSELF) {
        told->Context->Methods->DeleteValue(told->Context, DECOUPLED_REQUESTER, 0);
        return S_OK_;
    }
    told->Token = HandOverToken(client);
    result = WBEM_E_ACCESS_DENIED_;                             /* as on Windows XP: nobody's request is no request */
    if (told->Token != NULL) {
        WMI_VALUE value;
        value.Kind = VT_I4_;
        value.Number = (LONG)(ULONG_PTR)told->Token;
        result = told->Context->Methods->SetValue(told->Context, DECOUPLED_REQUESTER, 0, &value);
    }
    if (EXWMI_FAILED(result)) EndTelling(client, told);
    return result;
}

void EndTelling(const CLIENT *client, TOLD_REQUEST *told)
{
    HANDLE copy;
    if (told->Context != NULL) told->Context->Methods->Release(told->Context);
    told->Context = NULL;
    /* the handle is closed there with a copy of it, which is closed here */
    if (told->Token != NULL && DuplicateHandle(client->Process, told->Token, GetCurrentProcess(), &copy, 0, FALSE,
                                               DUPLICATE_SAME_ACCESS_ | DUPLICATE_CLOSE_SOURCE_)) CloseHandle(copy);
    told->Token = NULL;
}
