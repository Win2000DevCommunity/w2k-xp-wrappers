/*===========================================================================
  exsvcauth_sessions_hostdriver.c -- many logons of LocalService and NetworkService at
  once (modules/exsvcauth/exsvcauth.c) in a model of Windows 2000's LSA, with real
  threads, on the build host; exsvcauth_sessions_hosttest.py builds it with the
  sanitizers and runs it.

  The package's own source is part of this file. Around it stand
      * the LSA's table of logon sessions, as lsasrv.dll 5.0.2195.6695 keeps it: a
        second record for an identifier is refused, and the first one counted up; the
        names go into a record without a lock, the ones before them are freed;
      * the kernel's sessions: one lives as long as a token belongs to it, and the LSA
        hears later that it has gone;
      * what LsapAuApiDispatchLogonUser does with the package's answer: the check of the
        account's rights, the token, the names;
      * the service controller, which makes its logons one after the other, and programs,
        which call LogonUser whenever they like;
      * Windows' clock, faster than the real one.

  Threads are the services: each logs on, runs for a while and ends. No logon may fail,
  unless there was no memory or the account had no right, and one after it has to work
  again; the record has to be there each time, with the right names, and no two threads
  may put names into one at the same time; everything the package has taken from the LSA's
  memory has to be given back.

  Output: "FAIL ..." for a check that fails, "RESULT checks failures" at the end.
  Usage: exsvcauth_sessions_hostdriver ROUNDS SEED
===========================================================================*/
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../../modules/exsvcauth/exsvcauth.c"

#define THREADS                 8
#define MICROSECONDS_PER_TICK   100     /* a millisecond of the model's clock */

static int g_checks, g_failures;
static void Check(int isGood, const char *what, long value)
{
    __sync_add_and_fetch(&g_checks, 1);
    if (isGood) return;
    if (__sync_add_and_fetch(&g_failures, 1) <= 40) printf("FAIL %s (0x%lx)\n", what, value);
    fflush(stdout);
}

static __thread unsigned g_random;
static unsigned Chance(unsigned limit)
{
    g_random = g_random * 1103515245u + 12345u;
    return (g_random >> 8) % limit;
}

/*---------------------------------------------------------------------------
  kernel32: the locks and the clock.
---------------------------------------------------------------------------*/
static struct { EXS_CRITICAL_SECTION *Section; pthread_mutex_t Mutex; } g_locks[2] = { { NULL, PTHREAD_MUTEX_INITIALIZER }, { NULL, PTHREAD_MUTEX_INITIALIZER } };
static pthread_mutex_t *LockOf(EXS_CRITICAL_SECTION *section)
{
    int index;
    for (index = 0; index < 2; index++) if (g_locks[index].Section == section) return &g_locks[index].Mutex;
    abort();                                            /* one that was not made ready */
}
VOID InitializeCriticalSection(EXS_CRITICAL_SECTION *section) { g_locks[g_locks[0].Section != NULL].Section = section; }
VOID EnterCriticalSection(EXS_CRITICAL_SECTION *section) { pthread_mutex_lock(LockOf(section)); }
VOID LeaveCriticalSection(EXS_CRITICAL_SECTION *section) { pthread_mutex_unlock(LockOf(section)); }

DWORD GetTickCount(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (DWORD)(((unsigned long long)now.tv_sec * 1000000u + (unsigned long long)now.tv_nsec / 1000u) / MICROSECONDS_PER_TICK);
}
VOID Sleep(DWORD milliseconds) { usleep((milliseconds + 1) * MICROSECONDS_PER_TICK); }

/*---------------------------------------------------------------------------
  The LSA's memory.
---------------------------------------------------------------------------*/
static int g_blocks, g_memoryFails;
static PVOID AllocateLsaHeapModel(ULONG bytes)
{
    if (__atomic_load_n(&g_memoryFails, __ATOMIC_RELAXED) && Chance(12) == 0) return NULL;
    __sync_add_and_fetch(&g_blocks, 1);
    return malloc(bytes);
}
static VOID FreeLsaHeapModel(PVOID block) { if (block == NULL) return; __sync_sub_and_fetch(&g_blocks, 1); free(block); }

/*---------------------------------------------------------------------------
  The logon sessions: the LSA's records, and the kernel's.
---------------------------------------------------------------------------*/
typedef struct { int Counts, References, IsInKernel, Refused, NamesUnderWay; WCHAR *Account, *Authority; } MODEL_SESSION;
static MODEL_SESSION   g_model[2];                      /* 0x3E5: LocalService, 0x3E4: NetworkService */
static pthread_mutex_t g_recordsLock = PTHREAD_MUTEX_INITIALIZER, g_kernelLock = PTHREAD_MUTEX_INITIALIZER;
static int             g_tokensFail;                    /* the next ones that cannot be made */

static MODEL_SESSION *SessionOf(const EXS_LUID *logonId)
{
    if (logonId->HighPart != 0 || (logonId->LowPart != 0x3E5 && logonId->LowPart != 0x3E4)) abort();
    return &g_model[logonId->LowPart == 0x3E4];
}

static void CountRecordDown(MODEL_SESSION *session)     /* ShtDeleteHandle, LsapLogonSessionDelete */
{
    WCHAR *account = NULL, *authority = NULL;
    pthread_mutex_lock(&g_recordsLock);
    if (session->Counts > 0 && --session->Counts == 0) {
        account = __atomic_exchange_n(&session->Account, NULL, __ATOMIC_SEQ_CST);
        authority = __atomic_exchange_n(&session->Authority, NULL, __ATOMIC_SEQ_CST);
    }
    pthread_mutex_unlock(&g_recordsLock);
    FreeLsaHeapModel(account);
    FreeLsaHeapModel(authority);
}

static NTSTATUS CreateLogonSessionModel(EXS_LUID *logonId)
{
    MODEL_SESSION *session = SessionOf(logonId);
    int isThere;
    pthread_mutex_lock(&g_recordsLock);                 /* LsapCreateLsaLogonSession, ShtAddHandle */
    isThere = session->Counts++ != 0;
    if (isThere) session->Refused++;
    pthread_mutex_unlock(&g_recordsLock);
    if (isThere) return EXS_STATUS_UNSUCCESSFUL;
    if (Chance(4) == 0) usleep(Chance(50));
    pthread_mutex_lock(&g_kernelLock);                  /* SepCreateLogonSessionTrack */
    isThere = session->IsInKernel;
    if (!isThere) { session->IsInKernel = 1; session->References = 0; }
    pthread_mutex_unlock(&g_kernelLock);
    if (!isThere) return EXS_STATUS_SUCCESS;
    CountRecordDown(session);
    return EXS_STATUS_LOGON_SESSION_EXISTS;
}

static NTSTATUS DeleteLogonSessionModel(EXS_LUID *logonId)      /* LsapDeleteLogonSession, whatever the kernel says */
{
    MODEL_SESSION *session = SessionOf(logonId);
    pthread_mutex_lock(&g_kernelLock);
    if (session->IsInKernel && session->References == 0) session->IsInKernel = 0;
    pthread_mutex_unlock(&g_kernelLock);
    CountRecordDown(session);
    return EXS_STATUS_SUCCESS;
}

/* LsapSetLogonSessionAccountInfo: the new names for the old ones, without a lock. */
static WCHAR *TextOf(EXS_UNICODE_STRING *string)
{
    WCHAR *text = string != NULL ? string->Buffer : NULL;
    FreeLsaHeapModel(string);
    return text;
}

static void PutNames(MODEL_SESSION *session, EXS_UNICODE_STRING *account, EXS_UNICODE_STRING *authority)
{
    WCHAR *newAccount = TextOf(account), *newAuthority = TextOf(authority);
    int hasRecord;
    pthread_mutex_lock(&g_recordsLock);
    hasRecord = session->Counts != 0;
    pthread_mutex_unlock(&g_recordsLock);
    Check(hasRecord, "the record for the account's names is there", session->Counts);
    Check(__sync_add_and_fetch(&session->NamesUnderWay, 1) == 1, "no two logons put names into one record at the same time", 0);
    FreeLsaHeapModel(__atomic_load_n(&session->Account, __ATOMIC_SEQ_CST));
    FreeLsaHeapModel(__atomic_load_n(&session->Authority, __ATOMIC_SEQ_CST));
    if (Chance(2) == 0) usleep(Chance(300));
    __atomic_store_n(&session->Account, newAccount, __ATOMIC_SEQ_CST);
    __atomic_store_n(&session->Authority, newAuthority, __ATOMIC_SEQ_CST);
    __sync_sub_and_fetch(&session->NamesUnderWay, 1);
}

/*---------------------------------------------------------------------------
  The kernel's tokens.
---------------------------------------------------------------------------*/
typedef struct { MODEL_SESSION *Session; ULONG User; } MODEL_TOKEN;
static NTSTATUS NtCreateTokenModel(HANDLE *token, ULONG access, PVOID attributes, ULONG type, EXS_LUID *logonId, EXS_LARGE_INTEGER *expires, EXS_TOKEN_USER *user,
                                   EXS_TOKEN_GROUPS *groups, EXS_TOKEN_PRIVILEGES *privileges, EXS_TOKEN_OWNER *owner, EXS_TOKEN_PRIMARY_GROUP *primaryGroup,
                                   EXS_TOKEN_DEFAULT_DACL *dacl, EXS_TOKEN_SOURCE *source)
{
    MODEL_SESSION *session = SessionOf(logonId);
    MODEL_TOKEN *made;
    int isThere;
    if (attributes != NULL || access == 0 || type != 1 || expires->HighPart != 0x7FFFFFFF || groups->GroupCount != 6 || privileges->PrivilegeCount != 4 ||
        owner->Owner == NULL || primaryGroup->PrimaryGroup == NULL || dacl->DefaultDacl == NULL || source->SourceName[0] == 0) abort();
    if (__sync_fetch_and_sub(&g_tokensFail, 1) > 0) return (NTSTATUS)0xC000009A;                /* insufficient resources */
    __sync_fetch_and_add(&g_tokensFail, 1);
    pthread_mutex_lock(&g_kernelLock);
    isThere = session->IsInKernel;
    if (isThere) session->References++;
    pthread_mutex_unlock(&g_kernelLock);
    if (!isThere) return (NTSTATUS)0xC000005F;          /* no such logon session */
    made = (MODEL_TOKEN *)malloc(sizeof(*made));
    made->Session = session;
    made->User = ((const unsigned char *)user->User.Sid)[8];
    *token = made;
    return EXS_STATUS_SUCCESS;
}

static void CloseToken(MODEL_TOKEN *token)              /* SepDeReferenceLogonSession, SepInformLsaOfDeletedLogon */
{
    MODEL_SESSION *session = token->Session;
    int isLast;
    pthread_mutex_lock(&g_kernelLock);
    isLast = --session->References == 0;
    if (isLast) session->IsInKernel = 0;
    pthread_mutex_unlock(&g_kernelLock);
    free(token);
    if (!isLast) return;
    if (Chance(2) == 0) usleep(Chance(100));
    CountRecordDown(session);
}

/*---------------------------------------------------------------------------
  lsasrv.dll's functions for names.
---------------------------------------------------------------------------*/
static const WCHAR kAuthority[] = { 'N', 'T', '-', 'A', 'U', 'T', 'O', 'R', 'I', 'T', 0xC4, 'T', 0 };
static int g_policies, g_lookupsFail;
static NTSTATUS OpenPolicyModel(PVOID *policy) { __sync_add_and_fetch(&g_policies, 1); *policy = &g_policies; return EXS_STATUS_SUCCESS; }
static NTSTATUS CloseModel(PVOID *policy) { if (*policy != &g_policies) abort(); *policy = NULL; __sync_sub_and_fetch(&g_policies, 1); return EXS_STATUS_SUCCESS; }
static NTSTATUS LookupSidsModel(PVOID policy, EXS_LSAPR_SIDS *sids, EXS_LSAPR_DOMAINS **domains, EXS_LSAPR_NAMES *names, ULONG level, ULONG *found)
{
    static const unsigned char kLocalSystem[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
    if (policy != &g_policies || sids->Entries != 1 || memcmp(sids->Sids[0], kLocalSystem, 12) != 0 || level != 1) abort();
    *found = 0;
    if (__sync_fetch_and_sub(&g_lookupsFail, 1) > 0) return (NTSTATUS)0xC0000073;               /* none mapped */
    __sync_fetch_and_add(&g_lookupsFail, 1);
    *domains = (EXS_LSAPR_DOMAINS *)calloc(1, sizeof(**domains));
    (*domains)->Entries = (*domains)->MaximumEntries = 1;
    (*domains)->Domains = calloc(1, sizeof(*(*domains)->Domains));
    (*domains)->Domains[0].Name.Buffer = (WCHAR *)malloc(sizeof(kAuthority) - sizeof(WCHAR));   /* without its zero */
    memcpy((*domains)->Domains[0].Name.Buffer, kAuthority, sizeof(kAuthority) - sizeof(WCHAR));
    (*domains)->Domains[0].Name.Length = (*domains)->Domains[0].Name.MaximumLength = sizeof(kAuthority) - sizeof(WCHAR);
    names->Entries = 1;
    names->Names = malloc(16);
    *found = 1;
    return EXS_STATUS_SUCCESS;
}
static VOID FreeDomainsModel(PVOID memory)
{
    EXS_LSAPR_DOMAINS *domains = (EXS_LSAPR_DOMAINS *)memory;
    if (domains == NULL) return;
    free(domains->Domains[0].Name.Buffer);
    free(domains->Domains);
    free(domains);
}
static VOID FreeNamesModel(PVOID memory) { free(((EXS_LSAPR_NAMES *)memory)->Names); }

HMODULE GetModuleHandleW(LPCWSTR name) { return (HMODULE)(ULONG_PTR)name[0]; }
static BOOL GetComputerNameModel(WCHAR *name, DWORD *characters)
{
    static const WCHAR kName[] = { 'W', '2', 'K', 0 };
    if (*characters < 4) abort();
    memcpy(name, kName, sizeof(kName));
    *characters = 3;
    return TRUE;
}
FARPROC GetProcAddress(HMODULE module, LPCSTR name)
{
    static const struct { WCHAR Module; const char *Name; PVOID Function; } kFunctions[] = {
        { 'n', "NtCreateToken", (PVOID)(ULONG_PTR)NtCreateTokenModel },
        { 'k', "GetComputerNameW", (PVOID)(ULONG_PTR)GetComputerNameModel },
        { 'l', "LsaIOpenPolicyTrusted", (PVOID)(ULONG_PTR)OpenPolicyModel },
        { 'l', "LsarLookupSids", (PVOID)(ULONG_PTR)LookupSidsModel },
        { 'l', "LsarClose", (PVOID)(ULONG_PTR)CloseModel },
        { 'l', "LsaIFree_LSAPR_REFERENCED_DOMAIN_LIST", (PVOID)(ULONG_PTR)FreeDomainsModel },
        { 'l', "LsaIFree_LSAPR_TRANSLATED_NAMES", (PVOID)(ULONG_PTR)FreeNamesModel },
    };
    size_t index;
    for (index = 0; index < sizeof(kFunctions) / sizeof(kFunctions[0]); index++)
        if (module == (HMODULE)(ULONG_PTR)kFunctions[index].Module && strcmp(name, kFunctions[index].Name) == 0) return (FARPROC)(ULONG_PTR)kFunctions[index].Function;
    abort();
}

/* The caller's memory: the profile of a service's logon. */
static NTSTATUS AllocateClientBufferModel(PVOID request, ULONG bytes, PVOID *address) { (void)request; *address = AllocateLsaHeapModel(bytes); return *address != NULL ? 0 : (NTSTATUS)0xC0000017; }
static NTSTATUS FreeClientBufferModel(PVOID request, PVOID address) { (void)request; FreeLsaHeapModel(address); return 0; }
static NTSTATUS CopyToClientBufferModel(PVOID request, ULONG bytes, PVOID address, PVOID from) { (void)request; memcpy(address, from, bytes); return 0; }

/*---------------------------------------------------------------------------
  LsapAuApiDispatchLogonUser: a program's logon through this package (LogonUser), or the
  service controller's, which comes through msv1_0.dll. The token, or NULL with the error.
---------------------------------------------------------------------------*/
typedef struct { NTSTATUS Status; EXS_LSA_TOKEN_INFORMATION_V1 *Information; EXS_UNICODE_STRING *Account, *Authority; EXS_LUID LogonId; } ANSWER;

static void AskForController(int isNetworkService, ANSWER *answer)
{
#if __SIZEOF_POINTER__ == 4
    static const char *const kDomains[] = { "NT AUTHORITY", ".", "w2k" };
    struct { ULONG Message; EXS_UNICODE_STRING Domain, User, Password; WCHAR Texts[40]; } submit;
    const char *texts[2] = { kDomains[Chance(3)], isNetworkService ? "NetworkService" : "localservice" };
    EXS_UNICODE_STRING *strings[2] = { &submit.Domain, &submit.User }, *machine = NULL;
    NTSTATUS subStatus = 0;
    PVOID supplemental = NULL, profile = NULL;
    ULONG type = 0, profileBytes = 0;
    WCHAR *at = submit.Texts;
    int which, index;
    memset(&submit, 0, sizeof(submit));
    submit.Message = 2;
    for (which = 0; which < 2; which++) {
        strings[which]->Buffer = at;
        strings[which]->Length = strings[which]->MaximumLength = (USHORT)(strlen(texts[which]) * 2);
        for (index = 0; texts[which][index] != 0; index++) *at++ = (WCHAR)texts[which][index];
    }
    answer->Status = ExMsvLogonUserEx2(NULL, 5, &submit, &submit, sizeof(submit), &profile, &profileBytes, &answer->LogonId, &subStatus, &type,
                                       (PVOID *)&answer->Information, &answer->Account, &answer->Authority, &machine, NULL, &supplemental);
    if (EXS_NT_SUCCESS(answer->Status)) Check(profile != NULL && profileBytes == sizeof(EXS_MSV1_0_INTERACTIVE_PROFILE), "the service controller has its profile", (long)profileBytes);
    FreeLsaHeapModel(profile);
    if (machine != NULL) FreeLsaHeapModel(machine->Buffer);
    FreeLsaHeapModel(machine);
#else
    /* msv1_0.dll's structures are those of a 32-bit process: only what is behind them. */
    ULONG userRid = isNetworkService ? 20 : 19;
    answer->LogonId.LowPart = isNetworkService ? 0x3E4 : 0x3E5;
    answer->Status = ExsBuildTokenInfo(userRid, answer->LogonId.LowPart, &answer->Information);
    if (!EXS_NT_SUCCESS(answer->Status)) return;
    answer->Status = ExsEnterSession(userRid, &answer->LogonId, answer->Information);
    if (EXS_NT_SUCCESS(answer->Status)) { ExsGiveNames(userRid, &answer->Account, &answer->Authority); return; }
    ExsFreeTokenInfo(answer->Information);
    answer->Information = NULL;
#endif
}

static MODEL_TOKEN *LogOn(int isNetworkService, int isController, int hasRight, NTSTATUS *status)
{
    static pthread_mutex_t startingLock = PTHREAD_MUTEX_INITIALIZER;            /* services.exe's for starting processes */
    ANSWER answer;
    NTSTATUS subStatus = 0;
    HANDLE token = NULL;
    PVOID profile = NULL;
    ULONG type = 0, profileBytes = 0;
    memset(&answer, 0, sizeof(answer));
    if (isController) {
        pthread_mutex_lock(&startingLock);
        AskForController(isNetworkService, &answer);
    } else {
        EXS_LOGON_INFO which = { EXS_LOGON_INFO_SIGNATURE, isNetworkService ? EXS_ACCOUNT_NETWORKSERVICE : EXS_ACCOUNT_LOCALSERVICE };
        answer.Status = LsaApLogonUser(NULL, 5, &which, &which, sizeof(which), &profile, &profileBytes, &answer.LogonId, &subStatus, &type, (PVOID *)&answer.Information,
                                       &answer.Account, &answer.Authority);
    }
    *status = answer.Status;
    if (!EXS_NT_SUCCESS(answer.Status)) {
        Check(answer.Information == NULL && answer.Account == NULL && answer.Authority == NULL, "nothing is given with an error", *status);
    } else if (!hasRight) {                             /* LsapAuUserLogonPolicyFilter */
        if (!isController) LsaApLogonTerminated(&answer.LogonId);               /* the package that has answered: for the other it is msv1_0.dll */
        DeleteLogonSessionModel(&answer.LogonId);
        FreeLsaHeapModel(TextOf(answer.Account));
        FreeLsaHeapModel(TextOf(answer.Authority));
        *status = (NTSTATUS)0xC000015B;
    } else {
        EXS_LSA_TOKEN_INFORMATION_V1 *information = answer.Information;
        *status = NtCreateTokenModel(&token, 8, NULL, 1, &answer.LogonId, &information->ExpirationTime, &information->User, information->Groups, information->Privileges,
                                     &information->Owner, &information->PrimaryGroup, &information->DefaultDacl, &(EXS_TOKEN_SOURCE){ "User32 ", { 0, 0 } });
        Check(EXS_NT_SUCCESS(*status), "the LSA can make the token", *status);
        if (Chance(3) == 0) usleep(Chance(2000));       /* the audit */
        PutNames(SessionOf(&answer.LogonId), answer.Account, answer.Authority);
    }
    if (answer.Information != NULL) ExsFreeTokenInfo(answer.Information);
    if (isController) pthread_mutex_unlock(&startingLock);
    return (MODEL_TOKEN *)token;
}

/*---------------------------------------------------------------------------
  The services, and programs now and then.
---------------------------------------------------------------------------*/
static int g_rounds;
static void *Services(void *parameter)
{
    MODEL_TOKEN *running[4] = { NULL };
    int round, index;
    g_random = (unsigned)(size_t)parameter;
    for (round = 0; round < g_rounds; round++) {
        int slot = (int)Chance(4), isNetworkService = (int)Chance(2), isController = Chance(3) != 0;
        NTSTATUS status;
        if (running[slot] != NULL) { CloseToken(running[slot]); running[slot] = NULL; if (Chance(3) != 0) continue; }
        if (!isController && Chance(4) == 0) {
            Check(LogOn(isNetworkService, 0, 0, &status) == NULL && status == (NTSTATUS)0xC000015B, "a program's logon without the right", status);
            continue;
        }
        running[slot] = LogOn(isNetworkService, isController, 1, &status);
        Check(running[slot] != NULL, "a service of the account starts", status);
        if (running[slot] != NULL) Check(running[slot]->User == (isNetworkService ? 20u : 19u), "it is the account", (long)running[slot]->User);
        if (Chance(8) == 0) usleep(Chance(60));
    }
    for (index = 0; index < 4; index++) if (running[index] != NULL) CloseToken(running[index]);
    return NULL;
}

static int IsText(const WCHAR *text, const WCHAR *expected)
{
    if (text == NULL) return 0;
    while (*text != 0 && *text == *expected) { text++; expected++; }
    return *text == *expected;
}

int main(int count, char **arguments)
{
    static EXS_LSA_DISPATCH_TABLE table = { CreateLogonSessionModel, DeleteLogonSessionModel, NULL, NULL, NULL, AllocateLsaHeapModel, FreeLsaHeapModel,
                                            AllocateClientBufferModel, FreeClientBufferModel, CopyToClientBufferModel, NULL };
    static const WCHAR kAccounts[2][16] = { { 'L', 'O', 'C', 'A', 'L', ' ', 'S', 'E', 'R', 'V', 'I', 'C', 'E' },
                                            { 'N', 'E', 'T', 'W', 'O', 'R', 'K', ' ', 'S', 'E', 'R', 'V', 'I', 'C', 'E' } };
    static const WCHAR kInvariantAuthority[] = { 'N', 'T', ' ', 'A', 'U', 'T', 'H', 'O', 'R', 'I', 'T', 'Y', 0 };
    EXS_LUID other = { 0x12345, 0 };
    EXS_LSA_STRING *name = NULL;
    pthread_t threads[THREADS];
    MODEL_TOKEN *token;
    NTSTATUS status;
    int index, failures;
    g_rounds = count > 1 ? atoi(arguments[1]) : 2000;
    g_random = count > 2 ? (unsigned)atoi(arguments[2]) : 1;
    DllEntry(NULL, 1, NULL);
    Check(LogOn(0, 0, 1, &status) == NULL && status == EXS_STATUS_UNSUCCESSFUL, "no logon before the LSA has made the package ready", status);
    LsaApInitializePackage(5, &table, NULL, NULL, &name);
    FreeLsaHeapModel(name->Buffer);
    FreeLsaHeapModel(name);

    /* The token that holds the session cannot be made: an error, nothing stays, and the next one works. */
    for (index = 0; index < 2; index++) {
        g_tokensFail = 1;
        Check(LogOn(index, index, 1, &status) == NULL && status == (NTSTATUS)0xC000009A, "no resources for the token: the error", status);
        Check(g_model[index].Counts == 0 && !g_model[index].IsInKernel, "... and no session", g_model[index].Counts);
    }
    /* The authority's name cannot be asked for: the one every Windows understands, and asked again the next time. */
    g_authorityName[0] = 0;
    g_lookupsFail = 1;
    token = LogOn(0, 1, 1, &status);
    Check(token != NULL && IsText(g_model[0].Authority, kInvariantAuthority), "without lsasrv.dll's answer", status);
    if (token != NULL) CloseToken(token);

    __atomic_store_n(&g_memoryFails, 1, __ATOMIC_RELAXED);
    for (index = failures = 0; index < 300; index++) {
        token = LogOn(index & 1, 1, 1, &status);
        if (token != NULL) CloseToken(token);
        else { Check(status == EXS_STATUS_NO_MEMORY, "no memory: the error", status); failures++; }
    }
    __atomic_store_n(&g_memoryFails, 0, __ATOMIC_RELAXED);
    Check(failures > 40, "memory did fail", failures);

    for (index = 0; index < THREADS; index++) pthread_create(&threads[index], NULL, Services, (void *)(size_t)(g_random + (unsigned)index * 7919u));
    for (index = 0; index < THREADS; index++) pthread_join(threads[index], NULL);

    /* Without the right for the logon: the LSA deletes the session, which the others need. */
    for (index = 0; index < 60; index++) Check(LogOn(1, 1, 0, &status) == NULL && status == (NTSTATUS)0xC000015B, "no right: the error", status);
    LsaApLogonTerminated(NULL);
    LsaApLogonTerminated(&other);                       /* somebody else's session */
    for (index = 0; index < 2; index++) {
        token = LogOn(index, 1, 1, &status);
        Check(token != NULL, "with the right again", status);
        if (token != NULL) CloseToken(token);
        Check(g_model[index].IsInKernel && g_model[index].References == 1, "the session stays, held by one token", g_model[index].References);
        Check(IsText(g_model[index].Account, kAccounts[index]), "... with the account's name", g_model[index].Counts);
        Check(IsText(g_model[index].Authority, kAuthority), "... and what this Windows calls the authority", g_model[index].Counts);
        Check(g_model[index].Refused >= EXS_RECORD_SPARES && g_model[index].Refused < EXS_RECORD_SPARES + g_rounds, "the LSA has not been asked more often than need be",
              g_model[index].Refused);
        FreeLsaHeapModel(g_model[index].Account);
        FreeLsaHeapModel(g_model[index].Authority);
        free(g_sessions[index].Holder);
    }
    Check(g_blocks == 0, "all of the LSA's memory is given back", g_blocks);
    Check(g_policies == 0, "... and its policy closed", g_policies);
    printf("RESULT %d %d\n", g_checks, g_failures);
    return 0;
}
