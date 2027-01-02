/*===========================================================================
  xpcredentialtest.c -- XPCRED.EXE: Windows XP's stored credentials: what a target
                        and a user may be called, how long a credential stays, and
                        the store under load.

  WHAT
  ----
    names       netapi32's CredpValidateTargetName for some fifty names, each as
                the target of every type, as a user's own name, as none, or as
                either: 600 answers, compared with Windows XP SP3's as a whole;
    types       CredGetSessionTypes: how long each type can stay; CredProfileLoaded;
    write       what CredWrite takes and refuses;
    kept        a credential as it was written, by every way to read it; one that is
                written again without its secret keeps the old one; one under
                another name;
    session     a credential that stays as long as the logon session, next to one
                that stays on the computer, under one name;
    stress      for some time: threads that write, read, rename and delete
                credentials of their own, and one that lists all of them.

  The same answers on Windows XP SP3 and on Windows 2000 with ExWrapper. Only its
  own credentials (ExWrapperTest...) are touched.

  Usage:  XPCRED [SECONDS]     SECONDS: how long the stress lasts (20)
          XPCRED /names        every answer about a name, one a line
  Output: see testkit.h.
===========================================================================*/
#define TEST_NAME "XPCRED"
#include "testkit.h"

/* wincred.h */
typedef struct { LPWSTR Keyword; DWORD Flags, ValueSize; BYTE *Value; } CREDENTIAL_ATTRIBUTE;
typedef struct {
    DWORD                 Flags, Type;
    LPWSTR                TargetName, Comment;
    DWORD                 LastWritten[2];
    DWORD                 CredentialBlobSize;
    BYTE                 *CredentialBlob;
    DWORD                 Persist, AttributeCount;
    CREDENTIAL_ATTRIBUTE *Attributes;
    LPWSTR                TargetAlias, UserName;
} CREDENTIAL;

typedef struct { USHORT Length, MaximumLength; LPWSTR Buffer; } COUNTED_TEXT;

typedef BOOL (WINAPI *CRED_WRITE)(const CREDENTIAL *credential, DWORD flags);
typedef BOOL (WINAPI *CRED_READ)(LPCWSTR target, DWORD type, DWORD flags, CREDENTIAL **credential);
typedef BOOL (WINAPI *CRED_ENUMERATE)(LPCWSTR filter, DWORD flags, DWORD *count, CREDENTIAL ***credentials);
typedef BOOL (WINAPI *CRED_DELETE)(LPCWSTR target, DWORD type, DWORD flags);
typedef BOOL (WINAPI *CRED_RENAME)(LPCWSTR oldTarget, LPCWSTR newTarget, DWORD type, DWORD flags);
typedef VOID (WINAPI *CRED_FREE)(PVOID buffer);
typedef BOOL (WINAPI *CRED_GET_SESSION_TYPES)(DWORD count, DWORD *maximumPersist);
typedef BOOL (WINAPI *CRED_PROFILE_LOADED)(void);
typedef LONG (WINAPI *CREDP_VALIDATE_TARGET_NAME)(LPWSTR target, ULONG type, ULONG targetNameType, LPWSTR *userName,
                                                  const ULONG *persist, ULONG *targetNameBytes, ULONG *targetKind,
                                                  COUNTED_TEXT *nameWithoutWildcard);

__declspec(dllimport) PVOID WINAPI LocalFree(PVOID);

static CRED_WRITE                 g_write;
static CRED_READ                  g_read;
static CRED_ENUMERATE             g_enumerate;
static CRED_DELETE                g_delete;
static CRED_RENAME                g_rename;
static CRED_FREE                  g_free;
static CRED_GET_SESSION_TYPES     g_getSessionTypes;
static CRED_PROFILE_LOADED        g_profileLoaded;
static CREDP_VALIDATE_TARGET_NAME g_validateTargetName;

#define GENERIC                     1u
#define DOMAIN_PASSWORD             2u
#define DOMAIN_CERTIFICATE          3u
#define DOMAIN_VISIBLE_PASSWORD     4u
#define FOR_SESSION                 1u
#define FOR_COMPUTER                2u
#define FOR_ENTERPRISE              3u
#define PRESERVE_SECRET             1u      /* CRED_PRESERVE_CREDENTIAL_BLOB                  */
#define PROMPT_NOW                  2u      /* CRED_FLAGS_PROMPT_NOW                          */
#define USER_NAME_IS_TARGET         4u      /* CRED_FLAGS_USERNAME_TARGET                     */

#define ERROR_INVALID_PARAMETER_    87u
#define ERROR_ALREADY_EXISTS_       183u
#define ERROR_INVALID_FLAGS_        1004u
#define ERROR_NOT_FOUND_            1168u
#define ERROR_BAD_USERNAME_         2202u

/*--------------------------------------------------------------------------- names -------------*/
static const LPCWSTR kNames[] = {
    L"", L"a", L"server", L"SERVER", L"server.", L"server.contoso.com", L"server.contoso.com.", L"server..com", L"-server",
    L"ser_ver", L"server name", L"ser/ver", L"1.2.3.4", L"123", L"server:80", L"\\\\server", L"server\\share",
    L"server.contoso.com.\\share", L"server\\", L"server\\sh are", L"server\\sh:re", L"server\\share\\more",
    L"*.contoso.com", L"*.contoso.com.", L"*.", L"*", L"**", L"s*r", L"*server", L"*Session", L"*sESSION", L"*Session ", L"CONTOSO\\*",
    L"contoso.com.\\*", L"\\*", L"a\\*", L"*\\*", L"CONTOSO\\user", L"contoso.com.\\user", L"CONTOSO\\us er", L"CONTOSO\\us?er",
    L"user@contoso.com", L"user@contoso.com.", L"us@er@contoso.com", L"user@", L"@contoso.com", L"user@*", L"\x00E9\x0448.contoso.com",
    L"CONTOSO\\\x00E9\x0448", L"abcdefghijklmnopqrstuvwxyz",
};
#define NAMES                       (sizeof(kNames) / sizeof(kNames[0]))
#define WINDOWS_XPS_ANSWERS         0xA5B13C22u     /* the checksum of Windows XP SP3's */

static DWORD g_checksum = 2166136261u;      /* FNV-1a */
static BOOL  g_areAnswersShown;

static void AddAnswer(const char *line)
{
    const char *at;
    for (at = line; *at != 0; at++) g_checksum = (g_checksum ^ (BYTE)*at) * 16777619u;
    if (g_areAnswersShown) Say(line);
}

static void AskAboutName(LPCWSTR name, DWORD type, DWORD targetNameType, LPWSTR user, const ULONG *persist)
{
    WCHAR target[1200];
    COUNTED_TEXT bare = { 0, 0, NULL };
    ULONG bytes = 0xDEAD, kind = 0xDEAD;
    char line[1200], *at;
    LONG status;

    target[0] = 0;
    AppendWide(target, name);
    status = g_validateTargetName(target, type, targetNameType, user != NULL ? &user : NULL, persist, &bytes, &kind, &bare);
    at = PutNumber(PutText(line, "NAME type="), type, 10);
    at = PutNumber(PutText(at, " as="), targetNameType, 10);
    if (persist != NULL) at = PutNumber(PutText(at, " persist="), *persist, 10);
    at = PutWide(PutText(at, " \""), name, 200);
    if (user != NULL) at = PutWide(PutText(at, "\" of \""), user, 100);
    at = PutNumber(PutText(at, "\": "), (DWORD)status, 16);
    if (status >= 0) {
        at = PutNumber(PutText(at, " kind="), kind, 10);
        at = PutNumber(PutText(at, " bytes="), bytes, 10);
        at = PutWide(PutText(at, " \""), target, 200);
        at = PutWide(PutText(at, "\" bare \""), bare.Buffer != NULL ? bare.Buffer : L"", 200);
        at = PutNumber(PutText(at, "\" "), bare.Length, 10);
        at = PutNumber(PutText(at, "/"), bare.MaximumLength, 10);
        if (bare.Buffer != NULL) LocalFree(bare.Buffer);
    }
    PutText(at, "\r\n");
    AddAnswer(line);
}

static void TestNames(void)
{
    static const ULONG persists[] = { 0, FOR_SESSION, FOR_COMPUTER, FOR_ENTERPRISE };
    static WCHAR longName[40000];
    static const DWORD lengths[] = { 255, 256, 337, 338, 513, 514 };
    DWORD name, type, as, index, asked = 0;

    for (name = 0; name < NAMES; name++)
        for (type = 1; type <= 4; type++)
            for (as = 0; as <= 2; as++, asked++) AskAboutName(kNames[name], type, as, NULL, NULL);
    for (type = 0; type <= 6; type++) { AskAboutName(L"server", type, 1, NULL, NULL); AskAboutName(L"server", type, 3, NULL, NULL); }
    for (index = 0; index < 4; index++)
        for (type = 1; type <= 4; type++) AskAboutName(L"*Session", type, 1, NULL, &persists[index]);
    for (as = 0; as <= 2; as++) {
        AskAboutName(L"CONTOSO\\user", DOMAIN_PASSWORD, as, L"contoso\\USER", NULL);
        AskAboutName(L"CONTOSO\\user", DOMAIN_PASSWORD, as, L"CONTOSO\\other", NULL);
        AskAboutName(L"user@contoso.com.", DOMAIN_PASSWORD, as, L"user@contoso.com", NULL);
        AskAboutName(L"CONTOSO\\user", DOMAIN_PASSWORD, as, L"user", NULL);
        AskAboutName(L"server", DOMAIN_PASSWORD, as, L"CONTOSO\\user", NULL);
    }
    for (index = 0; index < 6; index++) {
        for (name = 0; name < lengths[index]; name++) longName[name] = (name % 51) == 50 ? '.' : (WCHAR)('a' + name % 26);
        longName[lengths[index]] = 0;
        for (type = 1; type <= 2; type++)
            for (as = 1; as <= 2; as++) AskAboutName(longName, type, as, NULL, NULL);
    }
    Info("names", "asked about", asked);
    CheckValue(g_checksum, WINDOWS_XPS_ANSWERS, "names", "the checksum of all answers, Windows XP's");
}

/*--------------------------------------------------------------------------- types -------------*/
static void TestTypes(void)
{
    DWORD persist[8], index;
    static const DWORD expected[8] = { 0, FOR_ENTERPRISE, FOR_ENTERPRISE, FOR_ENTERPRISE, FOR_ENTERPRISE, 0, 0, 0xDEAD };

    for (index = 0; index < 8; index++) persist[index] = 0xDEAD;
    Check(g_getSessionTypes(7, persist), "types", "CredGetSessionTypes, last error", GetLastError());
    for (index = 0; index < 8; index++) CheckValue(persist[index], expected[index], "types", "how long a type can stay:");
    for (index = 0; index < 8; index++) persist[index] = 0xDEAD;
    Check(g_getSessionTypes(2, persist) && persist[1] == FOR_ENTERPRISE && persist[2] == 0xDEAD, "types", "no more than asked for", persist[2]);
    Check(g_profileLoaded(), "types", "CredProfileLoaded, last error", GetLastError());
}

/*--------------------------------------------------------------------------- write -------------*/
static void Fill(CREDENTIAL *credential, DWORD type, LPCWSTR target, LPCWSTR user, DWORD persist)
{
    memset(credential, 0, sizeof(*credential));
    credential->Type = type;
    credential->TargetName = (LPWSTR)target;
    credential->UserName = (LPWSTR)user;
    credential->Persist = persist;
}

typedef struct { const char *What; DWORD Type; LPCWSTR Target, User; DWORD Persist, Flags, WriteFlags, Error; } WRITE_CASE;

static const WRITE_CASE kWrites[] = {
    { "a generic one without a user",                GENERIC,            L"ExWrapperTest", NULL,               FOR_COMPUTER, 0, 0, 0 },
    { "a generic one, any name for a user",          GENERIC,            L"ExWrapperTest", L"a b?c",           FOR_COMPUTER, 0, 0, 0 },
    { "one for a server",                            DOMAIN_PASSWORD,    L"ExWrapperTest", L"CONTOSO\\user",   FOR_COMPUTER, 0, 0, 0 },
    { "one for a server, a user's short name",       DOMAIN_PASSWORD,    L"ExWrapperTest", L"user",            FOR_COMPUTER, 0, 0, ERROR_BAD_USERNAME_ },
    { "one for a server, no user",                   DOMAIN_PASSWORD,    L"ExWrapperTest", NULL,               FOR_COMPUTER, 0, 0, ERROR_BAD_USERNAME_ },
    { "one for a server, a visible password",        DOMAIN_VISIBLE_PASSWORD, L"ExWrapperTest", L"user@contoso.com", FOR_COMPUTER, 0, 0, 0 },
    { "one for a server, a name that is none",       DOMAIN_PASSWORD,    L"Ex Wrapper?",   L"CONTOSO\\user",   FOR_COMPUTER, 0, 0, ERROR_INVALID_PARAMETER_ },
    { "no target",                                   GENERIC,            NULL,             NULL,               FOR_COMPUTER, 0, 0, ERROR_INVALID_PARAMETER_ },
    { "an empty target",                             GENERIC,            L"",              NULL,               FOR_COMPUTER, 0, 0, ERROR_INVALID_PARAMETER_ },
    { "a type there is not",                         0,                  L"ExWrapperTest", NULL,               FOR_COMPUTER, 0, 0, ERROR_INVALID_PARAMETER_ },
    { "it stays for no time",                        GENERIC,            L"ExWrapperTest", NULL,               0,            0, 0, ERROR_INVALID_PARAMETER_ },
    { "it stays for a time there is not",            GENERIC,            L"ExWrapperTest", NULL,               4,            0, 0, ERROR_INVALID_PARAMETER_ },
    { "flags CredWrite does not have",               GENERIC,            L"ExWrapperTest", NULL,               FOR_COMPUTER, 0, 2, ERROR_INVALID_FLAGS_ },
    { "flags a credential does not have",            GENERIC,            L"ExWrapperTest", NULL,               FOR_COMPUTER, 0x80, 0, ERROR_INVALID_PARAMETER_ },
    { "a flag for a server's, in a generic one",     GENERIC,            L"ExWrapperTest", NULL,               FOR_COMPUTER, PROMPT_NOW, 0, 0 },
    { "*Session, for the computer",                  DOMAIN_PASSWORD,    L"*Session",      L"CONTOSO\\user",   FOR_COMPUTER, 0, 0, ERROR_INVALID_PARAMETER_ },
    { "the user's own name without the flag for it", DOMAIN_PASSWORD,    L"CONTOSO\\us?er", L"CONTOSO\\us?er", FOR_COMPUTER, 0, 0, ERROR_INVALID_PARAMETER_ },
    { "another user's name with the flag",           DOMAIN_PASSWORD,    L"CONTOSO\\user", L"CONTOSO\\other",  FOR_COMPUTER, USER_NAME_IS_TARGET, 0, ERROR_INVALID_PARAMETER_ },
    { "a certificate's with a plain user",           DOMAIN_CERTIFICATE, L"ExWrapperTest", L"CONTOSO\\user",   FOR_COMPUTER, 0, 0, ERROR_BAD_USERNAME_ },
    { "the secret is to be kept, and there is none", GENERIC,            L"ExWrapperTestNew", NULL,            FOR_COMPUTER, 0, PRESERVE_SECRET, ERROR_NOT_FOUND_ },
};

static void TestWrite(void)
{
    DWORD index, error;
    CREDENTIAL credential;

    for (index = 0; index < sizeof(kWrites) / sizeof(kWrites[0]); index++) {
        const WRITE_CASE *one = &kWrites[index];
        Fill(&credential, one->Type, one->Target, one->User, one->Persist);
        credential.Flags = one->Flags;
        SetLastError(0);
        error = g_write(&credential, one->WriteFlags) ? 0 : GetLastError();
        CheckValue(error, one->Error, "write", one->What);
        if (error == 0) {
            SetLastError(0);
            Check(g_delete(one->Target, one->Type, 0), "write", "and it is deleted, last error", GetLastError());
        }
    }
    SetLastError(0);
    Check(!g_delete(L"ExWrapperTest", GENERIC, 0) && GetLastError() == ERROR_NOT_FOUND_, "write", "nothing is left to delete, last error",
          GetLastError());
}

/*--------------------------------------------------------------------------- kept --------------*/
static BOOL IsSameBytes(const BYTE *first, const BYTE *second, DWORD bytes)
{
    while (bytes-- != 0) if (*first++ != *second++) return FALSE;
    return TRUE;
}

static BOOL IsAsWritten(const CREDENTIAL *written, const CREDENTIAL *read)
{
    return read->Type == written->Type && read->Persist == written->Persist && IsSameWide(read->TargetName, written->TargetName) &&
           read->UserName != NULL && IsSameWide(read->UserName, written->UserName) &&
           read->Comment != NULL && IsSameWide(read->Comment, written->Comment) &&
           read->CredentialBlobSize == written->CredentialBlobSize &&
           IsSameBytes(read->CredentialBlob, written->CredentialBlob, written->CredentialBlobSize) &&
           read->AttributeCount == written->AttributeCount &&
           (written->AttributeCount == 0 ||
            (IsSameWide(read->Attributes[0].Keyword, written->Attributes[0].Keyword) &&
             read->Attributes[0].ValueSize == written->Attributes[0].ValueSize &&
             IsSameBytes(read->Attributes[0].Value, written->Attributes[0].Value, written->Attributes[0].ValueSize))) &&
           (read->LastWritten[0] | read->LastWritten[1]) != 0;
}

static void TestKept(void)
{
    BYTE secret[] = { 1, 0, 2, 0, 0xFF, 7 }, otherSecret[] = { 9, 9 }, value[] = { 3, 1, 4, 1, 5 };
    CREDENTIAL_ATTRIBUTE attribute = { L"ExWrapperTest_Attribute", 0, sizeof(value), value };
    CREDENTIAL written, *read, **all;
    DWORD count = 0, index, found = 0;

    Fill(&written, GENERIC, L"ExWrapperTestKept", L"somebody", FOR_COMPUTER);
    written.Comment = L"A comment";
    written.CredentialBlob = secret;
    written.CredentialBlobSize = sizeof(secret);
    written.AttributeCount = 1;
    written.Attributes = &attribute;
    Check(g_write(&written, 0), "kept", "written, last error", GetLastError());
    if (Check(g_read(written.TargetName, GENERIC, 0, &read), "kept", "read, last error", GetLastError())) {
        Check(IsAsWritten(&written, read), "kept", "as it was written", read->CredentialBlobSize);
        g_free(read);
    }
    if (Check(g_enumerate(L"ExWrapperTestK*", 0, &count, &all), "kept", "listed by the beginning of its name, last error", GetLastError())) {
        Check(count == 1 && IsAsWritten(&written, all[0]), "kept", "only this one, as it was written", count);
        g_free(all);
    }
    if (Check(g_enumerate(NULL, 0, &count, &all), "kept", "among all, last error", GetLastError())) {
        for (index = 0; index < count; index++) if (IsSameWide(all[index]->TargetName, written.TargetName)) found++;
        CheckValue(found, 1, "kept", "once");
        g_free(all);
    }
    SetLastError(0);
    Check(!g_enumerate(L"ExWrapperTestNobody*", 0, &count, &all) && GetLastError() == ERROR_NOT_FOUND_, "kept", "a name nobody has, last error",
          GetLastError());

    /* Written again, without a secret: the old one stays when that is asked for. */
    written.Comment = L"Another comment";
    written.CredentialBlob = NULL;
    written.CredentialBlobSize = 0;
    Check(g_write(&written, PRESERVE_SECRET), "kept", "written again without the secret, last error", GetLastError());
    written.CredentialBlob = secret;
    written.CredentialBlobSize = sizeof(secret);
    if (g_read(written.TargetName, GENERIC, 0, &read)) {
        Check(IsAsWritten(&written, read), "kept", "the secret is there, and the new comment", read->CredentialBlobSize);
        g_free(read);
    }
    written.CredentialBlob = otherSecret;
    written.CredentialBlobSize = sizeof(otherSecret);
    SetLastError(0);
    Check(!g_write(&written, PRESERVE_SECRET) && GetLastError() == ERROR_INVALID_PARAMETER_, "kept",
          "to keep the secret with another one in it, last error", GetLastError());

    /* Another name. */
    written.CredentialBlob = secret;
    written.CredentialBlobSize = sizeof(secret);
    Check(g_rename(L"ExWrapperTestKept", L"ExWrapperTestRenamed", GENERIC, 0), "kept", "renamed, last error", GetLastError());
    SetLastError(0);
    Check(!g_read(L"ExWrapperTestKept", GENERIC, 0, &read) && GetLastError() == ERROR_NOT_FOUND_, "kept", "its old name is free, last error",
          GetLastError());
    written.TargetName = L"ExWrapperTestRenamed";
    if (Check(g_read(written.TargetName, GENERIC, 0, &read), "kept", "it has the new one, last error", GetLastError())) {
        Check(IsAsWritten(&written, read), "kept", "and is the same otherwise", read->CredentialBlobSize);
        g_free(read);
    }
    written.TargetName = L"ExWrapperTestKept";
    g_write(&written, 0);
    SetLastError(0);
    Check(!g_rename(L"ExWrapperTestRenamed", L"ExWrapperTestKept", GENERIC, 0) && GetLastError() == ERROR_ALREADY_EXISTS_, "kept",
          "to the name of another one, last error", GetLastError());
    g_delete(L"ExWrapperTestKept", GENERIC, 0);
    g_delete(L"ExWrapperTestRenamed", GENERIC, 0);
}

/*--------------------------------------------------------------------------- session -----------*/
static void TestSession(void)
{
    BYTE forSession[] = { 1 }, forComputer[] = { 2, 2 };
    CREDENTIAL credential, *read;
    DWORD deleted = 0;

    Fill(&credential, GENERIC, L"ExWrapperTestStay", L"somebody", FOR_SESSION);
    credential.CredentialBlob = forSession;
    credential.CredentialBlobSize = sizeof(forSession);
    Check(g_write(&credential, 0), "session", "one for the session, last error", GetLastError());
    if (Check(g_read(credential.TargetName, GENERIC, 0, &read), "session", "read, last error", GetLastError())) {
        Check(read->Persist == FOR_SESSION && read->CredentialBlobSize == 1, "session", "it stays as long as the session", read->Persist);
        g_free(read);
    }
    credential.Persist = FOR_COMPUTER;
    credential.CredentialBlob = forComputer;
    credential.CredentialBlobSize = sizeof(forComputer);
    Check(g_write(&credential, 0), "session", "one of that name for the computer, last error", GetLastError());
    if (g_read(credential.TargetName, GENERIC, 0, &read)) {
        Check(read->Persist == FOR_COMPUTER && read->CredentialBlobSize == 2, "session", "the last one written is there", read->Persist);
        g_free(read);
    }
    while (deleted < 4 && g_delete(credential.TargetName, GENERIC, 0)) deleted++;
    CheckValue(deleted, 1, "session", "there was one of them");

    Fill(&credential, DOMAIN_PASSWORD, L"*Session", L"CONTOSO\\user", FOR_SESSION);
    Check(g_write(&credential, 0), "session", "the one for everything this session reaches, last error", GetLastError());
    if (Check(g_read(L"*Session", DOMAIN_PASSWORD, 0, &read), "session", "read, last error", GetLastError())) {
        Check(IsSameWide(read->UserName, L"CONTOSO\\user") && read->CredentialBlobSize == 0, "session", "whose user is right", read->Persist);
        g_free(read);
    }
    Check(g_delete(L"*Session", DOMAIN_PASSWORD, 0), "session", "deleted, last error", GetLastError());
}

/*--------------------------------------------------------------------------- stress ------------*/
#define STRESS_THREADS  5
static LONG volatile g_isOver, g_rounds, g_lists, g_wrong;
static LONG volatile g_firstError;

static void Wrong(void)
{
    DWORD error = GetLastError();
    if (InterlockedIncrement(&g_wrong) == 1) InterlockedExchangeAdd(&g_firstError, (LONG)error);
}

static DWORD WINAPI WriterThread(PVOID which)
{
    BYTE secret[200];
    WCHAR target[64], other[64];
    CREDENTIAL written, *read;
    DWORD round, index;

    for (round = 0; !g_isOver; round++) {
        DWORD persist = round % 3 == 0 ? FOR_SESSION : FOR_COMPUTER;
        target[0] = other[0] = 0;
        AppendWide(target, L"ExWrapperTestStress");
        AppendWideNumber(target, (DWORD)(ULONG_PTR)which);
        AppendWide(other, target);
        AppendWide(other, L"Renamed");
        for (index = 0; index < sizeof(secret); index++) secret[index] = (BYTE)(round + index);
        Fill(&written, GENERIC, target, L"somebody", persist);
        written.Comment = L"Under load";
        written.CredentialBlob = secret;
        written.CredentialBlobSize = 1 + round % sizeof(secret);
        if (!g_write(&written, 0)) { Wrong(); continue; }
        if (!g_read(target, GENERIC, 0, &read)) Wrong();
        else {
            if (!IsAsWritten(&written, read)) Wrong();
            g_free(read);
        }
        if (round % 4 == 0) {
            if (!g_rename(target, other, GENERIC, 0)) Wrong();
            else if (!g_delete(other, GENERIC, 0)) Wrong();
        } else if (!g_delete(target, GENERIC, 0)) Wrong();
        InterlockedIncrement(&g_rounds);
    }
    return 0;
}

static DWORD WINAPI ListThread(PVOID unused)
{
    CREDENTIAL **all;
    DWORD count, index;
    (void)unused;
    while (!g_isOver) {
        count = 0;
        if (g_enumerate(L"ExWrapperTestStress*", 0, &count, &all)) {
            for (index = 0; index < count; index++)
                if (all[index]->TargetName == NULL || all[index]->UserName == NULL || !IsSameWide(all[index]->UserName, L"somebody")) Wrong();
            g_free(all);
        } else if (GetLastError() != ERROR_NOT_FOUND_) Wrong();
        InterlockedIncrement(&g_lists);
    }
    return 0;
}

static void TestStress(DWORD seconds)
{
    HANDLE threads[STRESS_THREADS + 1];
    CREDENTIAL **all;
    DWORD index, count = 0;

    for (index = 0; index < STRESS_THREADS; index++) threads[index] = CreateThread(NULL, 0, WriterThread, (PVOID)(ULONG_PTR)index, 0, NULL);
    threads[STRESS_THREADS] = CreateThread(NULL, 0, ListThread, NULL, 0, NULL);
    Sleep(seconds * 1000);
    g_isOver = 1;
    Check(WaitForMultipleObjects(STRESS_THREADS + 1, threads, TRUE, 120000) == WAIT_OBJECT_0_, "stress", "all threads end", STRESS_THREADS + 1);
    for (index = 0; index <= STRESS_THREADS; index++) CloseHandle(threads[index]);
    Check(g_rounds > 0, "stress", "credentials written, read and deleted", (DWORD)g_rounds);
    Info("stress", "lists of them meanwhile", (DWORD)g_lists);
    CheckValue((DWORD)g_wrong, 0, "stress", "wrong answers");
    if (g_wrong != 0) Info("stress", "the first one's last error", (DWORD)g_firstError);
    Check(!g_enumerate(L"ExWrapperTestStress*", 0, &count, &all), "stress", "none is left", count);
}

/* The entry: there is no C runtime. */
void __stdcall start(void)
{
    LPCWSTR arguments = TestArguments();

    g_write              = (CRED_WRITE)Routine(L"advapi32.dll", "CredWriteW");
    g_read               = (CRED_READ)Routine(L"advapi32.dll", "CredReadW");
    g_enumerate          = (CRED_ENUMERATE)Routine(L"advapi32.dll", "CredEnumerateW");
    g_delete             = (CRED_DELETE)Routine(L"advapi32.dll", "CredDeleteW");
    g_rename             = (CRED_RENAME)Routine(L"advapi32.dll", "CredRenameW");
    g_free               = (CRED_FREE)Routine(L"advapi32.dll", "CredFree");
    g_getSessionTypes    = (CRED_GET_SESSION_TYPES)Routine(L"advapi32.dll", "CredGetSessionTypes");
    g_profileLoaded      = (CRED_PROFILE_LOADED)Routine(L"advapi32.dll", "CredProfileLoaded");
    g_validateTargetName = (CREDP_VALIDATE_TARGET_NAME)Routine(L"netapi32.dll", "CredpValidateTargetName");
    if (g_testsFailed != 0) ExitProcess(TestResult());
    g_areAnswersShown = arguments[0] == '/';
    TestNames();
    if (!g_areAnswersShown) {
        TestTypes();
        TestWrite();
        TestKept();
        TestSession();
        TestStress(arguments[0] != 0 ? WideToNumber(arguments) : 20);
    }
    ExitProcess(TestResult());
}
