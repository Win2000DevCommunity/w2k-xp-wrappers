/*===========================================================================
  exwmiprv_clients.c -- the programs that have a WMI provider of their own.

  WHY
  ---
  A provider is mostly a DLL that is loaded when somebody asks. Windows XP knows
  another kind: a provider that is a part of the program whose data it gives. The
  program registers it when it starts and takes it back before it ends
  (IWbemDecoupledRegistrar); the .NET Framework's System.Management.Instrumentation
  and WCF show their objects and events in this way. "Decoupled" is what WMI calls
  such a provider.

  WHAT WINDOWS XP DOES (wmidcprv.dll 5.1.2600.5512, read with its symbols)
  -----------------------------------------------------------------------
      * The registrar, in the program, hands a reference to the provider's object to
        the WMI service, with the namespace and the name of the provider's
        registration there (__Win32Provider).
      * The service looks -- as the program's user -- whether the registration's
        property SecurityDescriptor lets the program do this. Without one it is for
        the administrators, the system and the two service accounts.
      * It notes the program in the registry, in a key that does not outlive the
        system's run (Wbem\Transports\Decoupled\Client\{number}), and gives the
        provider its start (IWbemProviderInit::Initialize) and, when somebody
        listens, the sink for its events.
      * What it is asked for the provider goes to all programs that have registered
        it (exwmiprv_decoupled.c).

  HOW IT IS DONE HERE
  -------------------
  The same, with the host in the place of the service: this file is the provider of
  the class through which a program registers (include/exwmidecoupled.h). The notes
  are in HKLM\SOFTWARE\ExWrapper\DecoupledProviders: the host comes and goes, the
  programs stay. A program that has ended without taking its provider back is found
  out by its process (number and time of birth) and forgotten.

  WITH WHOSE IDENTITY
  -------------------
  The host is the system, and a program could act with the identity a call to it has.
  So a call has the program's own: the thread takes a copy of its process's token
  before (BeginCallTo). For this to hold, a program can only register for a process of
  its own user, and the reference must be an ordinary one: COM would load a DLL that a
  custom one names.
  As on Windows XP, the program can find out who asks, but not act for him -- unless the
  provider's registration says "Decoupled:Com:FoldIdentity(FALSE)" (exwmiprv_requester.c).
  Windows 2000's service tells the host who asks only when the registration's
  ImpersonationLevel is 1, which it is for those of a class file
  (modules/excompat/exc_mofrender.c).
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiclient.h"
#include "exwmidecoupled.h"

__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) BOOL    WINAPI GetProcessTimes(HANDLE process, PVOID created, PVOID ended, PVOID kernel, PVOID user);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI GlobalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) LPVOID  WINAPI GlobalLock(HANDLE memory);
__declspec(dllimport) BOOL    WINAPI GlobalUnlock(HANDLE memory);
__declspec(dllimport) HANDLE  WINAPI GlobalFree(HANDLE memory);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI DuplicateTokenEx(HANDLE token, DWORD access, PVOID attributes, DWORD level, DWORD type, HANDLE *copy);
__declspec(dllimport) BOOL    WINAPI SetThreadToken(HANDLE *thread, HANDLE token);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD length,
                                                         PDWORD returned);
__declspec(dllimport) BOOL    WINAPI EqualSid(PVOID one, PVOID other);
__declspec(dllimport) BOOL    WINAPI AccessCheck(PVOID descriptor, HANDLE token, DWORD access, PVOID mapping, PVOID privileges,
                                                 PDWORD privilegesLength, PDWORD granted, BOOL *isAllowed);
__declspec(dllimport) BOOL    WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR text, DWORD revision, PVOID *descriptor,
                                                                                          PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className, DWORD options,
                                                     DWORD access, PVOID security, HKEY *opened, PDWORD disposition);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HKEY key, LPCWSTR subKey);
__declspec(dllimport) LONG    WINAPI RegEnumKeyExW(HKEY key, DWORD index, LPWSTR name, PDWORD nameLength, PDWORD reserved,
                                                   LPWSTR className, PDWORD classLength, PVOID lastWrite);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data, PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) HRESULT WINAPI CoImpersonateClient(void);
__declspec(dllimport) HRESULT WINAPI CoRevertToSelf(void);
__declspec(dllimport) HRESULT WINAPI CoCreateGuid(EXWMI_GUID *guid);
__declspec(dllimport) INT     WINAPI StringFromGUID2(const EXWMI_GUID *guid, LPWSTR text, INT characters);
__declspec(dllimport) HRESULT WINAPI CreateStreamOnHGlobal(HANDLE memory, BOOL freeAtRelease, PVOID *stream);
__declspec(dllimport) HRESULT WINAPI CoUnmarshalInterface(PVOID stream, const EXWMI_GUID *interfaceId, PVOID *object);

#define PROCESS_DUP_HANDLE_             0x0040u
#define PROCESS_QUERY_INFORMATION_      0x0400u
#define SYNCHRONIZE_                    0x00100000u
#define TOKEN_DUPLICATE_                0x0002u
#define TOKEN_USER_CLASS                1u
#define SECURITY_IMPERSONATION_LEVEL_   2u              /* SecurityImpersonation  */
#define TOKEN_TYPE_IMPERSONATION_       2u              /* TokenImpersonation     */
#define SDDL_REVISION_1_                1u
#define GMEM_MOVEABLE_                  0x0002u
#define KEY_READ_                       0x00020019UL
#define KEY_WRITE_                      0x00020006UL
#define REG_OPTION_VOLATILE_            1u
#define REG_SZ_                         1u
#define REG_BINARY_                     3u
#define REG_DWORD_                      4u
#define WAIT_OBJECT_0_                  0u

#define ID_CHARACTERS                   40              /* "{...}" and the NUL    */
#define NAME_CHARACTERS                 520
#define REFERENCE_BYTES_AT_MOST         4096u
#define MAY_PROVIDE                     1u              /* the right the descriptor gives (WBEM_ENABLE) */

static const WCHAR kClientsKey[] =      L"SOFTWARE\\ExWrapper\\DecoupledProviders";
static const WCHAR kScopeValue[] =      L"Scope";
static const WCHAR kProviderValue[] =   L"Provider";
static const WCHAR kProcessValue[] =    L"ProcessId";
static const WCHAR kBornValue[] =       L"ProcessBorn";
static const WCHAR kReferenceValue[] =  L"Reference";
static const WCHAR kRequestsValue[] =   L"IdentityOfRequests";      /* REQUEST_IDENTITY */
/* Windows XP's for a registration without one: administrators, the system, LocalService
   and NetworkService. */
static const WCHAR kUsualDescriptor[] = L"O:BAG:BAD:(A;;0x1;;;BA)(A;;0x1;;;SY)(A;;0x1;;;S-1-5-19)(A;;0x1;;;S-1-5-20)";

static const EXWMI_GUID kIidProviderInit = EXWMI_IID_PROVIDER_INIT;
static const EXWMI_GUID kIidServices =     EXWMI_IID_WBEM_SERVICES;

/*---------------------------------------------------------------------------
  Processes.
---------------------------------------------------------------------------*/
typedef struct { DWORD Low, High; } MOMENT;             /* FILETIME */

/* The process, when it is still the one that was born then (`born` NULL: any). */
static HANDLE OpenClientProcess(DWORD processId, const MOMENT *born, MOMENT *itsBirth)
{
    MOMENT created, ended, kernel, user;
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION_ | PROCESS_DUP_HANDLE_ | SYNCHRONIZE_, FALSE, processId);
    if (process == NULL) return NULL;
    if (GetProcessTimes(process, &created, &ended, &kernel, &user) && WaitForSingleObject(process, 0) != WAIT_OBJECT_0_ &&
        (born == NULL || (born->Low == created.Low && born->High == created.High))) {
        if (itsBirth != NULL) *itsBirth = created;
        return process;
    }
    CloseHandle(process);
    return NULL;
}

/* The process's identity for a thread that calls it. */
static HANDLE IdentityOf(HANDLE process)
{
    HANDLE token = NULL, copy = NULL;
    if (!OpenProcessToken(process, TOKEN_DUPLICATE_ | TOKEN_QUERY_, &token)) return NULL;
    if (!DuplicateTokenEx(token, TOKEN_IMPERSONATE_ | TOKEN_QUERY_, NULL, SECURITY_IMPERSONATION_LEVEL_, TOKEN_TYPE_IMPERSONATION_, &copy))
        copy = NULL;
    CloseHandle(token);
    return copy;
}

static BOOL AreOfOneUser(HANDLE one, HANDLE other)
{
    struct { PVOID Sid; DWORD Attributes; BYTE Room[80]; } user, otherUser;     /* TOKEN_USER; a SID has 68 bytes at most */
    DWORD bytes;
    return GetTokenInformation(one, TOKEN_USER_CLASS, &user, sizeof(user), &bytes) &&
           GetTokenInformation(other, TOKEN_USER_CLASS, &otherUser, sizeof(otherUser), &bytes) && EqualSid(user.Sid, otherUser.Sid);
}

/*---------------------------------------------------------------------------
  A program with a provider.
---------------------------------------------------------------------------*/
static void ReleaseUnknown(PVOID object)
{
    if (object != NULL) ((COM_UNKNOWN *)object)->Methods->Release((COM_UNKNOWN *)object);
}

/* A thread of the host's that already has an identity puts it down for the time of the
   call. */
void BeginCallTo(const CLIENT *client, CLIENT_CALL *call)
{
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_ | TOKEN_IMPERSONATE_, TRUE, &call->PutDown)) call->PutDown = NULL;
    SetThreadToken(NULL, client->Identity);
}

void EndCallTo(CLIENT_CALL *call)
{
    SetThreadToken(NULL, call->PutDown);
    if (call->PutDown != NULL) CloseHandle(call->PutDown);
}

void HoldClient(CLIENT *client) { InterlockedIncrement(&client->References); }

void ReleaseClient(CLIENT *client)
{
    CLIENT_CALL call;
    if (InterlockedDecrement(&client->References) != 0) return;
    if (client->Provider != NULL) {
        BeginCallTo(client, &call);
        ReleaseUnknown(client->Services);
        ReleaseUnknown(client->Provider);
        EndCallTo(&call);
    }
    if (client->Identity != NULL) CloseHandle(client->Identity);
    if (client->Process != NULL) CloseHandle(client->Process);
    HeapFree(GetProcessHeap(), 0, client);
}

BOOL IsClientGone(const CLIENT *client) { return WaitForSingleObject(client->Process, 0) == WAIT_OBJECT_0_; }

HRESULT ClientInterface(CLIENT *client, const EXWMI_GUID *interfaceId, PVOID *object)
{
    CLIENT_CALL call;
    HRESULT result;
    *object = NULL;
    BeginCallTo(client, &call);
    result = client->Provider->Methods->QueryInterface(client->Provider, interfaceId, object);
    EndCallTo(&call);
    return result;
}

/* An ordinary reference to an IUnknown (OBJREF, OBJREF_STANDARD), nothing COM would
   have to load something for. */
static BOOL IsPlainReference(const BYTE *reference, DWORD bytes)
{
    static const DWORD beginning[6] = { 0x574F454DUL, 1, 0, 0, 0x000000C0UL, 0x46000000UL };    /* "MEOW", its kind, IID_IUnknown */
    const DWORD *words = (const DWORD *)reference;
    DWORD index;
    if (bytes < 0x44 || bytes > REFERENCE_BYTES_AT_MOST) return FALSE;
    for (index = 0; index < sizeof(beginning) / sizeof(beginning[0]); index++) if (words[index] != beginning[index]) return FALSE;
    return TRUE;
}

/* The object a reference leads to. */
static HRESULT FollowReference(CLIENT *client, const BYTE *reference, DWORD bytes)
{
    HANDLE memory = GlobalAlloc(GMEM_MOVEABLE_, bytes);
    PVOID stream = NULL, place;
    CLIENT_CALL call;
    HRESULT result;
    if (memory == NULL) return E_OUTOFMEMORY_;
    place = GlobalLock(memory);
    if (place != NULL) ExWmiCopyBytes(place, reference, bytes);
    GlobalUnlock(memory);
    result = place != NULL ? CreateStreamOnHGlobal(memory, TRUE, &stream) : E_OUTOFMEMORY_;
    if (EXWMI_FAILED(result)) {
        GlobalFree(memory);
        return result;
    }
    BeginCallTo(client, &call);
    result = CoUnmarshalInterface(stream, &kIidUnknown, (PVOID *)&client->Provider);
    EndCallTo(&call);
    if (EXWMI_FAILED(result)) client->Provider = NULL;
    ReleaseUnknown(stream);
    return result;
}

/* What takes requests: a provider may have events only. */
static HRESULT TakeServices(CLIENT *client)
{
    HRESULT result = ClientInterface(client, &kIidServices, (PVOID *)&client->Services);
    if (EXWMI_FAILED(result)) client->Services = NULL;
    return result == E_NOINTERFACE_ ? S_OK_ : result;
}

/* The program behind a reference; takes `process` over. */
static HRESULT MakeClient(LPCWSTR id, DWORD processId, HANDLE process, REQUEST_IDENTITY requests, const BYTE *reference, DWORD bytes,
                          CLIENT **made)
{
    CLIENT *client = (CLIENT *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*client));
    HRESULT result;
    DWORD index;
    *made = NULL;
    if (client == NULL) {
        CloseHandle(process);
        return E_OUTOFMEMORY_;
    }
    client->References = 1;
    client->Process = process;
    client->IsHere = processId == GetCurrentProcessId();
    client->Identity = IdentityOf(process);
    client->Requests = requests;
    for (index = 0; index < CLIENT_ID_CHARACTERS - 1 && id[index] != 0; index++) client->Id[index] = id[index];
    result = client->Identity != NULL ? FollowReference(client, reference, bytes) : WBEM_E_ACCESS_DENIED_;
    if (EXWMI_SUCCEEDED(result)) result = TakeServices(client);
    if (EXWMI_FAILED(result)) ReleaseClient(client);
    else *made = client;
    return result;
}

/*---------------------------------------------------------------------------
  The notes.
---------------------------------------------------------------------------*/
static BOOL ReadValue(HKEY key, LPCWSTR name, DWORD kind, PVOID data, DWORD capacity, DWORD *bytes)
{
    DWORD type;
    *bytes = capacity;
    return RegQueryValueExW(key, name, NULL, &type, (BYTE *)data, bytes) == 0 && type == kind;
}

static BOOL IsValueText(HKEY key, LPCWSTR name, LPCWSTR text)
{
    WCHAR held[NAME_CHARACTERS];
    DWORD bytes;
    if (!ReadValue(key, name, REG_SZ_, held, sizeof(held) - sizeof(WCHAR), &bytes)) return FALSE;
    held[bytes / sizeof(WCHAR)] = 0;
    return ExWmiSameName(held, text);
}

static DWORD TextBytes(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return (length + 1) * sizeof(WCHAR);
}

void ForgetClient(LPCWSTR id)
{
    HKEY notes;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kClientsKey, 0, KEY_WRITE_, &notes) != 0) return;
    RegDeleteKeyW(notes, id);
    RegCloseKey(notes);
}

BOOL IsClientRegistered(const CLIENT *client)
{
    HKEY notes, note;
    BOOL isNoted;
    if (IsClientGone(client)) {
        ForgetClient(client->Id);
        return FALSE;
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kClientsKey, 0, KEY_READ_, &notes) != 0) return FALSE;
    isNoted = RegOpenKeyExW(notes, client->Id, 0, KEY_READ_, &note) == 0;
    if (isNoted) RegCloseKey(note);
    RegCloseKey(notes);
    return isNoted;
}

static HRESULT NoteClient(LPCWSTR id, LPCWSTR scope, LPCWSTR provider, DWORD processId, const MOMENT *born, REQUEST_IDENTITY requests,
                          const BYTE *reference, DWORD bytes)
{
    DWORD identityOfRequests = (DWORD)requests;
    HKEY notes, note;
    LONG error = RegCreateKeyExW(HKEY_LOCAL_MACHINE_, kClientsKey, 0, NULL, REG_OPTION_VOLATILE_, KEY_WRITE_, NULL, &notes, NULL);
    if (error != 0) return HRESULT_OF_ERROR((DWORD)error);
    error = RegCreateKeyExW(notes, id, 0, NULL, REG_OPTION_VOLATILE_, KEY_WRITE_, NULL, &note, NULL);
    if (error == 0) {
        error = RegSetValueExW(note, kScopeValue, 0, REG_SZ_, (const BYTE *)scope, TextBytes(scope));
        if (error == 0) error = RegSetValueExW(note, kProviderValue, 0, REG_SZ_, (const BYTE *)provider, TextBytes(provider));
        if (error == 0) error = RegSetValueExW(note, kProcessValue, 0, REG_DWORD_, (const BYTE *)&processId, sizeof(processId));
        if (error == 0) error = RegSetValueExW(note, kBornValue, 0, REG_BINARY_, (const BYTE *)born, sizeof(*born));
        if (error == 0) error = RegSetValueExW(note, kRequestsValue, 0, REG_DWORD_, (const BYTE *)&identityOfRequests, sizeof(identityOfRequests));
        if (error == 0) error = RegSetValueExW(note, kReferenceValue, 0, REG_BINARY_, reference, bytes);        /* last: the note is whole */
        RegCloseKey(note);
        if (error != 0) RegDeleteKeyW(notes, id);
    }
    RegCloseKey(notes);
    return error == 0 ? S_OK_ : HRESULT_OF_ERROR((DWORD)error);
}

/* The program of a note, or NULL: it is gone (`isStale`), or cannot be reached now. */
static CLIENT *ClientOfNote(HKEY note, LPCWSTR id, BOOL *isStale)
{
    BYTE *reference = (BYTE *)HeapAlloc(GetProcessHeap(), 0, REFERENCE_BYTES_AT_MOST);
    DWORD processId, identityOfRequests, bytes, referenceBytes;
    CLIENT *client = NULL;
    HANDLE process;
    MOMENT born;
    *isStale = FALSE;
    if (reference == NULL) return NULL;
    /* the reference is written last: without it the note is not whole yet */
    if (ReadValue(note, kProcessValue, REG_DWORD_, &processId, sizeof(processId), &bytes) &&
        ReadValue(note, kBornValue, REG_BINARY_, &born, sizeof(born), &bytes) && bytes == sizeof(born) &&
        ReadValue(note, kRequestsValue, REG_DWORD_, &identityOfRequests, sizeof(identityOfRequests), &bytes) &&
        ReadValue(note, kReferenceValue, REG_BINARY_, reference, REFERENCE_BYTES_AT_MOST, &referenceBytes)) {
        process = OpenClientProcess(processId, &born, NULL);
        if (process == NULL) *isStale = TRUE;
        else MakeClient(id, processId, process, (REQUEST_IDENTITY)identityOfRequests, reference, referenceBytes, &client);
    }
    HeapFree(GetProcessHeap(), 0, reference);
    return client;
}

static BOOL IsAmong(CLIENT *const *clients, DWORD count, LPCWSTR id)
{
    while (count-- != 0) if (ExWmiSameName(clients[count]->Id, id)) return TRUE;
    return FALSE;
}

/* The programs that have registered the provider and are not among `clients` yet are
   put behind them. */
DWORD AddNewClients(LPCWSTR scope, LPCWSTR provider, CLIENT **clients, DWORD count)
{
    WCHAR id[CLIENT_ID_CHARACTERS];
    DWORD index = 0, length;
    HKEY notes, note;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kClientsKey, 0, KEY_READ_, &notes) != 0) return count;
    while (count < CLIENTS_AT_MOST) {
        BOOL isStale = FALSE;
        length = CLIENT_ID_CHARACTERS;
        if (RegEnumKeyExW(notes, index, id, &length, NULL, NULL, NULL, NULL) != 0) break;
        index++;
        if (IsAmong(clients, count, id) || RegOpenKeyExW(notes, id, 0, KEY_READ_, &note) != 0) continue;
        if (IsValueText(note, kScopeValue, scope) && IsValueText(note, kProviderValue, provider)) {
            clients[count] = ClientOfNote(note, id, &isStale);
            if (clients[count] != NULL) count++;
        }
        RegCloseKey(note);
        if (isStale) {
            ForgetClient(id);
            index--;                                            /* the next has its place now */
        }
    }
    RegCloseKey(notes);
    return count;
}

/*---------------------------------------------------------------------------
  Registering.
---------------------------------------------------------------------------*/
/* The one whose call the thread works on, for questions about him; NULL: he does not say it. */
static HANDLE TokenOfCaller(void)
{
    HANDLE caller = NULL;
    if (EXWMI_FAILED(CoImpersonateClient())) return NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &caller)) caller = NULL;
    CoRevertToSelf();
    return caller;
}

BOOL IsCallOf(const CLIENT *client)
{
    HANDLE caller;
    BOOL isIt;
    if (client->IsHere) return TRUE;
    caller = TokenOfCaller();
    if (caller == NULL) return FALSE;
    isIt = AreOfOneUser(client->Identity, caller);
    CloseHandle(caller);
    return isIt;
}

/* Whether the provider's registration lets the caller have the provider. */
HRESULT CheckRightToProvide(WBEM_OBJECT *registration, HANDLE caller)
{
    static const DWORD noGenericRights[4];
    struct { DWORD Count, Control, Privilege[3]; } privileges;
    DWORD privilegesLength = sizeof(privileges), granted;
    BSTR text = ExWmiText(registration, L"SecurityDescriptor");
    HRESULT result = WBEM_E_ACCESS_DENIED_;
    PVOID descriptor = NULL;
    BOOL isAllowed = FALSE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(text != NULL && text[0] != 0 ? text : kUsualDescriptor, SDDL_REVISION_1_,
                                                              &descriptor, NULL)) result = HRESULT_OF_ERROR(GetLastError());
    else if (AccessCheck(descriptor, caller, MAY_PROVIDE, (PVOID)noGenericRights, &privileges, &privilegesLength, &granted, &isAllowed) &&
             isAllowed) result = S_OK_;
    LocalFree(descriptor);
    SysFreeString(text);
    return result;
}

/* Whether the text goes on with the word, in any letters and behind any blanks; then `at`
   is behind it. */
static BOOL PassWord(LPCWSTR *at, LPCWSTR word)
{
    LPCWSTR place = *at;
    while (*place == ' ') place++;
    for (; *word != 0; word++, place++) {
        WCHAR letter = *place >= 'A' && *place <= 'Z' ? (WCHAR)(*place + ('a' - 'A')) : *place;
        if (letter != *word) return FALSE;
    }
    *at = place;
    return TRUE;
}

/* Whose identity the requests have. Windows XP's words: "fold" it, that is reduce it to what
   the program may know, which goes without saying. */
static REQUEST_IDENTITY IdentityOfRequests(WBEM_OBJECT *registration)
{
    BSTR model = ExWmiText(registration, L"HostingModel");
    LPCWSTR at = model;
    BOOL mayAct = at != NULL && PassWord(&at, L"decoupled:com:") && PassWord(&at, L"foldidentity") && PassWord(&at, L"(") &&
                  PassWord(&at, L"false") && PassWord(&at, L")");
    SysFreeString(model);
    if (ExWmiNumber(registration, L"ImpersonationLevel", 0) != 1) return PROGRAM_ITSELF;
    return mayAct ? REQUESTER_TO_ACT_FOR : REQUESTER_TO_BE_KNOWN;
}

/* The registration of the provider in its namespace, and what it says. */
static HRESULT LookAtRegistration(LPCWSTR scope, LPCWSTR provider, HANDLE caller, REQUEST_IDENTITY *requests)
{
    WBEM_SERVICES *services;
    WBEM_OBJECT *registration;
    HRESULT result = ExWmiConnect(scope, &services);
    if (EXWMI_FAILED(result)) return result;
    registration = ExWmiFindProvider(services, provider);
    if (registration == NULL) {
        result = WBEM_E_PROVIDER_NOT_FOUND_;
    } else {
        result = CheckRightToProvide(registration, caller);
        *requests = IdentityOfRequests(registration);
        registration->Methods->Release(registration);
    }
    services->Methods->Release(services);
    return result;
}

/* The provider's start. The namespace it works for is a matter of its own program,
   which has a connection to it; it answers when the provider has said that it is
   ready. */
static HRESULT StartProvider(CLIENT *client, LPWSTR user, LPWSTR scope, LPWSTR locale)
{
    PROVIDER_INIT *init;
    CLIENT_CALL call;
    HRESULT result = ClientInterface(client, &kIidProviderInit, (PVOID *)&init);
    if (EXWMI_FAILED(result)) return result;
    BeginCallTo(client, &call);
    result = init->Methods->Initialize(init, user, 0, scope, locale, NULL, NULL, NULL);
    init->Methods->Release(init);
    EndCallTo(&call);
    return result;
}

/* What the program says about itself and its provider. */
typedef struct { BSTR Scope, Provider, User, Locale; DWORD ProcessId, ReferenceBytes; BYTE *Reference; } APPLICATION;

static HRESULT RegisterFor(const APPLICATION *applied, HANDLE caller, WCHAR *id)
{
    REQUEST_IDENTITY requests = PROGRAM_ITSELF;
    CLIENT *client = NULL;
    HANDLE process, identity;
    EXWMI_GUID number;
    HRESULT result;
    MOMENT born;

    process = OpenClientProcess(applied->ProcessId, NULL, &born);
    if (process == NULL) return WBEM_E_INVALID_PARAMETER_;
    identity = IdentityOf(process);
    result = identity != NULL && AreOfOneUser(identity, caller) ? S_OK_ : WBEM_E_ACCESS_DENIED_;
    if (identity != NULL) CloseHandle(identity);
    if (EXWMI_SUCCEEDED(result)) result = LookAtRegistration(applied->Scope, applied->Provider, caller, &requests);
    if (EXWMI_SUCCEEDED(result)) result = CoCreateGuid(&number);
    if (EXWMI_FAILED(result)) {
        CloseHandle(process);
        return result;
    }
    StringFromGUID2(&number, id, CLIENT_ID_CHARACTERS);
    result = MakeClient(id, applied->ProcessId, process, requests, applied->Reference, applied->ReferenceBytes, &client);
    if (EXWMI_FAILED(result)) return result;
    result = StartProvider(client, applied->User, applied->Scope, applied->Locale);
    if (EXWMI_SUCCEEDED(result))
        result = NoteClient(id, applied->Scope, applied->Provider, applied->ProcessId, &born, requests, applied->Reference,
                            applied->ReferenceBytes);
    ReleaseClient(client);
    if (EXWMI_SUCCEEDED(result)) TellListeners(applied->Scope, applied->Provider);
    return result;
}

static HRESULT GiveId(OWN_PROVIDER *provider, LPCWSTR id, WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT *definition = NULL, *outputDefinition = NULL, *output = NULL;
    BSTR name = SysAllocString(DECOUPLED_CLASS);
    HRESULT result = name != NULL ? provider->Namespace->Methods->GetObject(provider->Namespace, name, 0, NULL, (PVOID *)&definition, NULL)
                                  : E_OUTOFMEMORY_;
    SysFreeString(name);
    if (EXWMI_SUCCEEDED(result)) result = definition->Methods->GetMethod(definition, DECOUPLED_REGISTER, 0, NULL, &outputDefinition);
    if (EXWMI_SUCCEEDED(result)) result = outputDefinition->Methods->SpawnInstance(outputDefinition, 0, &output);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiPutText(output, L"Id", id);
    if (EXWMI_SUCCEEDED(result)) result = sink->Methods->Indicate(sink, 1, &output);
    ReleaseUnknown(output);
    ReleaseUnknown(outputDefinition);
    ReleaseUnknown(definition);
    return result;
}

static HRESULT Register(OWN_PROVIDER *provider, WBEM_OBJECT *input, HANDLE caller, WBEM_OBJECT_SINK *sink)
{
    WCHAR id[CLIENT_ID_CHARACTERS];
    APPLICATION applied;
    BSTR scope = ExWmiText(input, L"Scope");
    HRESULT result = WBEM_E_INVALID_PARAMETER_;
    applied.Scope = scope != NULL ? ExWmiNamespaceOf(scope) : NULL;
    applied.Provider = ExWmiText(input, L"Provider");
    applied.User = ExWmiText(input, L"User");
    applied.Locale = ExWmiText(input, L"Locale");
    applied.ProcessId = ExWmiNumber(input, L"ProcessId", 0);
    applied.Reference = ExWmiBytes(input, L"Reference", &applied.ReferenceBytes);
    if (applied.Scope != NULL && applied.Provider != NULL && TextBytes(applied.Scope) < NAME_CHARACTERS * sizeof(WCHAR) &&
        TextBytes(applied.Provider) < NAME_CHARACTERS * sizeof(WCHAR) && applied.Reference != NULL &&
        IsPlainReference(applied.Reference, applied.ReferenceBytes)) {
        result = RegisterFor(&applied, caller, id);
        if (EXWMI_SUCCEEDED(result)) {
            result = GiveId(provider, id, sink);
            if (EXWMI_FAILED(result)) ForgetClient(id);
        }
    }
    HeapFree(GetProcessHeap(), 0, applied.Reference);
    SysFreeString(applied.Locale);
    SysFreeString(applied.User);
    SysFreeString(applied.Provider);
    SysFreeString(applied.Scope);
    SysFreeString(scope);
    return result;
}

/* The user whose program it is may take it back. */
static HRESULT Unregister(WBEM_OBJECT *input, HANDLE caller)
{
    BSTR id = ExWmiText(input, L"Id");
    HRESULT result = WBEM_E_NOT_REGISTERED_;
    HKEY notes, note;
    if (id == NULL) return WBEM_E_INVALID_PARAMETER_;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kClientsKey, 0, KEY_READ_, &notes) == 0) {
        if (id[0] == '{' && RegOpenKeyExW(notes, id, 0, KEY_READ_, &note) == 0) {
            DWORD processId = 0, bytes;
            HANDLE process, identity = NULL;
            MOMENT born = { 0, 0 };
            ReadValue(note, kProcessValue, REG_DWORD_, &processId, sizeof(processId), &bytes);
            ReadValue(note, kBornValue, REG_BINARY_, &born, sizeof(born), &bytes);
            process = OpenClientProcess(processId, &born, NULL);
            if (process != NULL) identity = IdentityOf(process);
            result = process == NULL || (identity != NULL && AreOfOneUser(identity, caller)) ? S_OK_ : WBEM_E_ACCESS_DENIED_;
            if (identity != NULL) CloseHandle(identity);
            if (process != NULL) CloseHandle(process);
            RegCloseKey(note);
        }
        RegCloseKey(notes);
    }
    if (EXWMI_SUCCEEDED(result)) {
        ForgetClient(id);
        TellListenersOfEnd(id);
    }
    SysFreeString(id);
    return result;
}

static HRESULT CallRegistryMethod(OWN_PROVIDER *provider, BSTR path, BSTR method, PVOID context, WBEM_OBJECT *input, WBEM_OBJECT_SINK *sink)
{
    HANDLE caller;
    HRESULT result;
    (void)path; (void)context;
    if (input == NULL) return WBEM_E_INVALID_PARAMETER_;
    caller = TokenOfCaller();
    if (caller == NULL) return WBEM_E_ACCESS_DENIED_;
    if (ExWmiSameName(method, DECOUPLED_REGISTER)) result = Register(provider, input, caller, sink);
    else if (ExWmiSameName(method, DECOUPLED_UNREGISTER)) result = Unregister(input, caller);
    else result = WBEM_E_NOT_SUPPORTED_;
    CloseHandle(caller);
    return result;
}

const OWN_PROVIDER_KIND g_clientRegistry = { .CallMethod = CallRegistryMethod };
