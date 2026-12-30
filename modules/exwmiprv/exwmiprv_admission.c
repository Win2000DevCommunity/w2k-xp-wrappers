/*===========================================================================
  exwmiprv_admission.c -- whether somebody may listen to the events of a provider that
                          runs in programs (IWbemEventProviderSecurity::AccessCheck).

  WHAT WINDOWS XP DOES (wbemess.dll, wmiprvsd.dll and ncprov.dll 5.1.2600.5512, read with
  their symbols, and its answers to test/xpwmiclassestest_guard.c)
  -----------------------------------------------------------------------
  Before a provider is told of a query it is asked whether the one who wants to listen may.
  Its answer is
      S_OK                      he may have every event, whatever that says about who may;
      WBEM_S_SUBJECT_TO_SDS     he may listen, and each event says it itself. The same is
                                true of a provider that does not have the interface;
      an error                  he may not, and learns that error.
  With several programs one that refuses is enough, and only when all of them say S_OK the
  events are not asked. Who it is says the SID of the maker of a permanent subscription; a
  program that listens is the client of the call.
  A program that comes later is asked about those who listen already. When it refuses one,
  he does not listen any more, to no program. Any other answer changes nothing for him.
  When no program has the provider while he begins, Windows XP's service says S_OK by
  itself, and he gets every event of a later program, also those that are not for him.
  That is not done here: nobody has said that he may, so each event is asked.

  HOW IT IS DONE HERE
  -------------------
  The service's call comes with the listener as its client (modules/exwbem/
  exwbem_loaded.c). Each program is asked by the thread that works with it
  (exwmiprv_listeners.c, exwmiprv_pipes.c), all of them at the same time. One that does not
  answer keeps nobody waiting for ever: he may not listen then, for nobody has said that he
  may. (Windows XP waits for a program without COM as long as here, five seconds, and refuses
  him with the same error; for one with COM it waits as long as that hangs.) The next one is
  not kept waiting for such a program at all, until it answers again.
  Who listens is kept with his query, and so a program that comes later can be asked, too.
  Only the service can take somebody's query away. So when such a program refuses, its
  events go to nobody, and the registration of the provider is written once more as it is:
  the service lets go what it had of the provider, loads it and asks about each query anew
  (as in exwmiprv_revive.c).
===========================================================================*/
#include "exwmiprv_listeners.h"
#include "exwmiclient.h"
#include "exwmidecoupled.h"

__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE fromProcess, HANDLE handle, HANDLE toProcess, HANDLE *copy, DWORD access,
                                                     BOOL inherit, DWORD options);

#define WAIT_OBJECT_0_                  0u
#define DUPLICATE_SAME_ACCESS_          2u
#define ANSWER_WAIT_MS                  10000u          /* the longest the service waits for a program with COM, ... */
#define PIPE_ANSWER_WAIT_MS             5000u           /* ... and for one without */

static PVOID Take(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, bytes); }
static void  Give(PVOID memory) { HeapFree(GetProcessHeap(), 0, memory); }

/*---------------------------------------------------------------------------
  Who listens.
---------------------------------------------------------------------------*/
/* The token itself stays the same one, and with it what others may do in his name. */
BOOL CopyUser(LISTENING_USER *copy, const LISTENING_USER *user)
{
    *copy = *user;
    copy->Token = NULL;
    return user->Token == NULL ||
           DuplicateHandle(GetCurrentProcess(), user->Token, GetCurrentProcess(), &copy->Token, 0, FALSE, DUPLICATE_SAME_ACCESS_);
}

void ForgetUser(LISTENING_USER *user)
{
    if (user->Token != NULL) CloseHandle(user->Token);
    user->Token = NULL;
    user->SidBytes = 0;
}

/* The one the service asks about: with a SID, or the client of its call; with a SID that is the
   service. */
static void LearnUser(LISTENING_USER *user, LONG sidBytes, const BYTE *sid)
{
    user->Token = TokenOfRequester();
    user->SidBytes = sidBytes;
    if (sidBytes != 0) ExWmiCopyBytes(user->Sid, sid, (DWORD)sidBytes);
}

void TakeAskedUser(LISTENERS *listeners, LISTENED_QUERY *query)
{
    query->Asked = 0;                                           /* nobody has asked anybody */
    if (listeners->AskedText == NULL || !ExWmiSameName(listeners->AskedText, query->Text)) return;
    query->Asked = listeners->AskedMoment;
    query->User = listeners->AskedUser;                         /* the token is the query's now */
    listeners->AskedUser.Token = NULL;
    SysFreeString(listeners->AskedText);
    listeners->AskedText = NULL;
}

/* The query comes next: whose it is. */
static void NoteUser(LISTENERS *listeners, LPCWSTR text, const LISTENING_USER *user, DWORD moment)
{
    LISTENING_USER former, copy;
    BSTR formerText, copiedText = SysAllocString(text);
    if (!CopyUser(&copy, user)) copy.Token = NULL;
    EnterCriticalSection(listeners->Lock);
    formerText = listeners->AskedText;
    former = listeners->AskedUser;
    listeners->AskedText = copiedText;
    listeners->AskedUser = copy;
    listeners->AskedMoment = moment;
    LeaveCriticalSection(listeners->Lock);
    SysFreeString(formerText);
    ForgetUser(&former);
}

/*---------------------------------------------------------------------------
  A question to one program.
---------------------------------------------------------------------------*/
static void ReleaseQuestion(QUESTION *question)
{
    if (InterlockedDecrement(&question->References) != 0) return;
    SysFreeString(question->Language);
    SysFreeString(question->Text);
    ForgetUser(&question->User);
    if (question->IsAnswered != NULL) CloseHandle(question->IsAnswered);
    Give(question);
}

static QUESTION *MakeQuestion(LPCWSTR language, LPCWSTR text, const LISTENING_USER *user)
{
    QUESTION *question = (QUESTION *)Take(sizeof(*question));
    if (question == NULL) return NULL;
    question->References = 1;
    question->Language = SysAllocString(language);
    question->Text = SysAllocString(text);
    question->IsAnswered = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (CopyUser(&question->User, user) && question->Language != NULL && question->Text != NULL && question->IsAnswered != NULL) return question;
    ReleaseQuestion(question);
    return NULL;
}

QUESTION *TakeQuestion(EVENT_LINK *link)
{
    LISTENERS *listeners = link->Listeners;
    QUESTION *question;
    EnterCriticalSection(listeners->Lock);
    question = link->Questions;
    if (question != NULL) link->Questions = question->Next;
    LeaveCriticalSection(listeners->Lock);
    return question;
}

void AnswerQuestion(QUESTION *question, HRESULT answer)
{
    question->Answer = answer == WBEM_E_PROVIDER_NOT_CAPABLE_ ? S_OK_ : answer;         /* as Windows XP takes it: it does not mind */
    SetEvent(question->IsAnswered);
    ReleaseQuestion(question);
}

/* The program's own object in front of its provider makes the one with the token the client of
   the call. The service, which comes with a SID, nobody may act for. */
HRESULT AskProgram(CLIENT *client, EVENT_SECURITY *security, LPCWSTR language, LPCWSTR text, const LISTENING_USER *user)
{
    DECOUPLED_LISTENER listener;
    CLIENT_CALL call;
    HANDLE there;
    HRESULT answer;
    if (security == NULL) return WBEM_S_SUBJECT_TO_SDS_;
    there = HandOverToken(client, user->Token, client->Requests == REQUESTER_TO_ACT_FOR && user->SidBytes == 0);
    listener.Signature = DECOUPLED_LISTENER_SIGNATURE;
    listener.Token = (DWORD)(ULONG_PTR)there;
    ExWmiCopyBytes(listener.Sid, user->Sid, (DWORD)user->SidBytes);
    BeginCallTo(client, &call);
    answer = security->Methods->AccessCheck(security, language, text, DECOUPLED_LISTENER_BYTES(user->SidBytes), (const BYTE *)&listener);
    EndCallTo(&call);
    TakeTokenBack(client, there);
    return ExWmiIsProcessGone(answer) ? PROGRAM_IS_GONE : answer;
}

BOOL IsRefusal(HRESULT answer) { return EXWMI_FAILED(answer) && answer != PROGRAM_IS_GONE && answer != WBEM_E_PROVIDER_NOT_CAPABLE_; }

/*---------------------------------------------------------------------------
  The service's question to all of them.
---------------------------------------------------------------------------*/
/* The answers together, as Windows XP puts them. */
static void Combine(HRESULT *together, HRESULT answer)
{
    if (!IsRefusal(*together) && answer != PROGRAM_IS_GONE && answer != S_OK_) *together = answer;
}

/* The program with this question hangs. It may have gone meanwhile. */
static void NoteLate(LISTENERS *listeners, const QUESTION *question)
{
    EVENT_LINK *link;
    EnterCriticalSection(listeners->Lock);
    for (link = listeners->Links; link != NULL; link = link->Next) if (link == question->Link) link->IsLate = TRUE;
    LeaveCriticalSection(listeners->Lock);
}

HRESULT MayListen(LISTENERS *listeners, LPCWSTR language, LPCWSTR text, LONG sidBytes, const BYTE *sid)
{
    LISTENING_USER user;
    QUESTION *asked = NULL, *question;
    EVENT_LINK *link;
    HRESULT together = S_OK_;
    DWORD programs = 0, moment, begun;
    if (language == NULL || text == NULL || sidBytes < 0 || sidBytes > (LONG)SID_BYTES_AT_MOST || (sidBytes != 0 && sid == NULL))
        return WBEM_E_INVALID_PARAMETER_;
    LearnUser(&user, sidBytes, sid);
    MeetPrograms(listeners);
    AwaitConnections(listeners);
    EnterCriticalSection(listeners->Lock);
    moment = ++listeners->Moment;
    for (link = listeners->Links; link != NULL; link = link->Next) {
        QUESTION **last;
        if (link->IsOver) continue;
        programs++;
        question = link->IsLate ? NULL : MakeQuestion(language, text, &user);
        if (question == NULL) {
            Combine(&together, link->IsLate ? WBEM_E_FAILED_ : WBEM_E_OUT_OF_MEMORY_);
            continue;
        }
        question->Link = link;
        question->LongestWait = link->Client != NULL ? ANSWER_WAIT_MS : PIPE_ANSWER_WAIT_MS;
        InterlockedIncrement(&question->References);                    /* the link's */
        for (last = &link->Questions; *last != NULL; last = &(*last)->Next) { }
        *last = question;
        question->NextAsked = asked;
        asked = question;
        SetEvent(link->Changed);
    }
    LeaveCriticalSection(listeners->Lock);
    begun = GetTickCount();
    while ((question = asked) != NULL) {
        DWORD waited = GetTickCount() - begun, longest = question->LongestWait;
        BOOL isAnswered = WaitForSingleObject(question->IsAnswered, waited < longest ? longest - waited : 0) == WAIT_OBJECT_0_;
        asked = question->NextAsked;
        if (!isAnswered) NoteLate(listeners, question);
        Combine(&together, isAnswered ? question->Answer : WBEM_E_FAILED_);
        ReleaseQuestion(question);
    }
    if (!IsRefusal(together)) NoteUser(listeners, text, &user, moment);
    ForgetUser(&user);
    return programs == 0 && together == S_OK_ ? WBEM_S_SUBJECT_TO_SDS_ : together;
}

/*---------------------------------------------------------------------------
  A program that has come later.
---------------------------------------------------------------------------*/
void HaveServiceAskAnew(LISTENERS *listeners)
{
    WBEM_SERVICES *services;
    if (EXWMI_FAILED(ExWmiConnect(listeners->Scope, &services))) return;
    ReviveProvider(services, listeners->Provider);
    services->Methods->Release(services);
}
