/*===========================================================================
  exadvapi_serviceaccounts_hostdriver.c -- services that run as LocalService and
  NetworkService (modules/exadvapi/exadvapi_serviceaccounts.c) on a model of
  Windows 2000's service controller, on the build host;
  exadvapi_serviceaccounts_hosttest.py builds it 32-bit with the sanitizers.

  The module's own source is part of this file. Under it stands the controller,
  with the rules of services.exe 5.0.2195.6700 for a service's account: how a name
  is put into its form, when a password is needed, which start links Net Logon into
  the service's record for good, and how the answer of QueryServiceConfig lies in
  the program's block. The registry is the controller's own memory, and the same for
  both.

  Beside it, a few lines say what Windows XP does, with accounts instead of names.
  Programs of chance make, change, read, start and remove services through the
  module, and every answer has to be what these lines say.

  Output: "FAIL ..." for a check that fails, "RESULT checks failures" at the end.
  Usage: exadvapi_serviceaccounts_hostdriver ROUNDS SEED
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../modules/exadvapi/exadvapi_serviceaccounts.c"

static int g_checks, g_failures;
static void Check(int isGood, const char *what, long value)
{
    g_checks++;
    if (!isGood && ++g_failures <= 40) printf("FAIL %s (%ld)\n", what, value);
}

static unsigned g_random;
static unsigned Chance(unsigned limit)
{
    g_random = g_random * 1103515245u + 12345u;
    return (g_random >> 8) % limit;
}

/*---------------------------------------------------------------------------
  Texts, memory, errors.
---------------------------------------------------------------------------*/
static DWORD g_lastError;
static int   g_openHandles, g_allocations, g_memoryFails;
DWORD GetLastError(void)        { return g_lastError; }
void  SetLastError(DWORD error) { g_lastError = error; }

static size_t Length(const WCHAR *text) { size_t length = 0; while (text[length] != 0) length++; return length; }
static void Copy(WCHAR *to, const WCHAR *from) { memcpy(to, from, (Length(from) + 1) * sizeof(WCHAR)); }
static int IsEqual(const WCHAR *left, const WCHAR *right)
{
    for (;; left++, right++) {
        WCHAR l = *left >= 'a' && *left <= 'z' ? (WCHAR)(*left - 32) : *left, r = *right >= 'a' && *right <= 'z' ? (WCHAR)(*right - 32) : *right;
        if (l != r) return 0;
        if (l == 0) return 1;
    }
}

PVOID LocalAlloc(UINT flags, SIZE_T bytes)
{
    (void)flags;
    if (g_memoryFails && Chance(4) == 0) return NULL;
    g_allocations++;
    return malloc(bytes);
}
PVOID LocalFree(PVOID memory) { g_allocations--; free(memory); return NULL; }
LONG  InterlockedExchange(LONG volatile *target, LONG value) { LONG old = *target; *target = value; return old; }

/* The ANSI code page of the model is Latin-1. */
int MultiByteToWideChar(UINT codePage, DWORD flags, const char *source, int sourceLength, WCHAR *target, int targetLength)
{
    int index;
    if (codePage != 0 || flags != 0 || sourceLength != -1) abort();
    for (index = 0; index < targetLength; index++) if ((target[index] = (unsigned char)source[index]) == 0) return index + 1;
    return 0;
}

/*---------------------------------------------------------------------------
  The accounts: which one a name means for the LSA, as exadvapi_sid.c answers.
---------------------------------------------------------------------------*/
enum { NOBODY = 0, SYSTEM = 18, LOCAL = 19, NETWORK = 20, ALICE = 1001 };
static const WCHAR kComputer[] = L"W2KDEV";
static const WCHAR *const kAuthorities[] = { L"NT AUTHORITY", L"NT-AUTORIT\x00C4T" };

ULONG ExServiceAccountOfQualifiedName(const WCHAR *accountName)
{
    static const struct { const WCHAR *Name; ULONG Account; } kNames[] = {
        { L"LocalService", LOCAL }, { L"LOCAL SERVICE", LOCAL }, { L"NetworkService", NETWORK }, { L"NETWORK SERVICE", NETWORK } };
    WCHAR whole[100];
    unsigned authority, name;
    for (authority = 0; authority < 2; authority++) for (name = 0; name < 4; name++) {
        Copy(whole, kAuthorities[authority]);
        whole[Length(whole) + 1] = 0;
        whole[Length(whole)] = '\\';
        Copy(whole + Length(whole), kNames[name].Name);
        if (IsEqual(whole, accountName)) return kNames[name].Account;
    }
    return 0;
}

/*---------------------------------------------------------------------------
  Windows 2000's controller.
---------------------------------------------------------------------------*/
#define SERVICES 6
typedef struct {
    int   Exists, IsKeyOnly, HasPassword, WaitsForNetLogon;     /* IsKeyOnly: a key without ObjectName */
    WCHAR Name[40], ObjectName[200], Program[300], Group[60], DisplayName[300], Dependencies[200];
    ULONG DependencyCharacters;                                 /* with every NUL; 0: none */
    DWORD Type, StartType, ErrorControl, Tag;
} MODEL_SERVICE;
static MODEL_SERVICE g_services[SERVICES];

/* ScCanonAccountName: 0, or the error. */
static DWORD PutIntoForm(const WCHAR *name, WCHAR *form)
{
    const WCHAR *backslash = name;
    WCHAR authority[200];
    while (*backslash != 0 && *backslash != '\\') backslash++;
    if (*backslash == 0) {
        if (!IsEqual(name, L"LocalSystem")) return 1057;
        Copy(form, name);
        return 0;
    }
    memcpy(authority, name, (size_t)(backslash - name) * sizeof(WCHAR));
    authority[backslash - name] = 0;
    if (IsEqual(authority, L".") || IsEqual(authority, kComputer)) {
        if (IsEqual(backslash + 1, L"LocalSystem")) { Copy(form, L"LocalSystem"); return 0; }
        form[0] = '.';
        Copy(form + 1, backslash);
        return 0;
    }
    if (IsEqual(backslash + 1, L"LocalSystem")) return 1057;
    Copy(form, name);
    return 0;
}

/* ScLookupAccount: ".\" becomes the computer's name before the LSA is asked, which knows nobody there but its users. */
static int IsKnown(const WCHAR *form)
{
    if (form[0] == '.' && form[1] == '\\') return IsEqual(form + 2, L"alice");
    return ExServiceAccountOfQualifiedName(form) != 0;
}

static MODEL_SERVICE *Find(const WCHAR *name)
{
    int index;
    for (index = 0; index < SERVICES; index++) if (g_services[index].Exists && IsEqual(g_services[index].Name, name)) return &g_services[index];
    return NULL;
}

static HANDLE CreateServiceW(HANDLE manager, const WCHAR *name, const WCHAR *displayName, DWORD access, DWORD type, DWORD startType, DWORD errorControl,
                             const WCHAR *program, const WCHAR *group, DWORD *tag, const WCHAR *dependencies, const WCHAR *account, const WCHAR *password)
{
    MODEL_SERVICE *service = NULL;
    WCHAR form[200] = L"LocalSystem";
    DWORD error;
    int index;
    (void)manager; (void)access; (void)tag;
    if (Find(name) != NULL) { g_lastError = 1073; return NULL; }
    if (account != NULL && (error = PutIntoForm(account, form)) != 0) { g_lastError = error; return NULL; }
    if (!IsEqual(form, L"LocalSystem") && !IsKnown(form)) { g_lastError = 1057; return NULL; }
    for (index = 0; index < SERVICES && service == NULL; index++) if (!g_services[index].Exists) service = &g_services[index];
    if (service == NULL) abort();
    memset(service, 0, sizeof(*service));
    service->Exists = 1;
    service->HasPassword = password != NULL;
    Copy(service->Name, name);
    Copy(service->ObjectName, form);
    Copy(service->Program, program);
    Copy(service->DisplayName, displayName != NULL ? displayName : name);
    if (group != NULL) Copy(service->Group, group);
    if (dependencies != NULL && dependencies[0] != 0) {
        while (dependencies[service->DependencyCharacters] != 0) service->DependencyCharacters += (ULONG)Length(dependencies + service->DependencyCharacters) + 1;
        memcpy(service->Dependencies, dependencies, ++service->DependencyCharacters * sizeof(WCHAR));
    }
    service->Type = type;
    service->StartType = startType;
    service->ErrorControl = errorControl;
    return service;
}

static BOOL ChangeServiceConfigW(HANDLE handle, DWORD type, DWORD startType, DWORD errorControl, const WCHAR *program, const WCHAR *group, DWORD *tag,
                                 const WCHAR *dependencies, const WCHAR *account, const WCHAR *password, const WCHAR *displayName)
{
    MODEL_SERVICE *service = (MODEL_SERVICE *)handle;
    WCHAR form[200];
    DWORD error;
    (void)type; (void)startType; (void)errorControl; (void)program; (void)group; (void)tag; (void)dependencies;
    if (account != NULL) {                                      /* ScValidateAndChangeAccount; before it nothing is kept */
        if ((error = PutIntoForm(account, form)) != 0) { g_lastError = error; return FALSE; }
        if (IsEqual(form, service->ObjectName)) {
            if (password != NULL) service->HasPassword = 1;
        } else {
            if (password == NULL || (!IsEqual(form, L"LocalSystem") && !IsKnown(form))) { g_lastError = 1057; return FALSE; }
            Copy(service->ObjectName, form);
            service->HasPassword = !IsEqual(form, L"LocalSystem");
        }
    }
    if (displayName != NULL) Copy(service->DisplayName, displayName);
    return TRUE;
}

/* RQueryServiceConfigW: the texts lie at the end of what is needed, the first one last; there is a gap before them.
   Which of them is the last is nothing to rely on, so the model begins with any of the five. */
static BYTE *PutBefore(BYTE *end, const WCHAR *text, ULONG characters, ULONG characterBytes)
{
    ULONG index;
    end -= characters * characterBytes;
    for (index = 0; index < characters; index++) {
        if (characterBytes == 1) end[index] = (BYTE)text[index];
        else memcpy(end + index * 2, &text[index], 2);
    }
    return end;
}

static BOOL AnswerConfig(MODEL_SERVICE *service, void *block, DWORD bytes, DWORD *needed, ULONG characterBytes)
{
    SERVICE_CONFIG *config = (SERVICE_CONFIG *)block;
    static const WCHAR kEmptyList[2];
    ULONG listCharacters = service->DependencyCharacters != 0 ? service->DependencyCharacters : 2;
    ULONG characters = (ULONG)(Length(service->Program) + Length(service->Group) + Length(service->ObjectName) + Length(service->DisplayName) + 4) + listCharacters;
    unsigned first = Chance(5), text;
    BYTE *end;
    *needed = (DWORD)((sizeof(*config) + characters * characterBytes + 13 + 1) & ~1u);
    if (bytes < *needed) {
        if (block != NULL && bytes >= sizeof(*config)) config->Program = config->Group = config->Dependencies = config->Account = config->DisplayName = NULL;
        g_lastError = 122;
        return FALSE;
    }
    end = (BYTE *)block + *needed;
    for (text = 0; text < 5; text++) switch ((first + text) % 5) {
    case 0: config->Program = end = PutBefore(end, service->Program, (ULONG)Length(service->Program) + 1, characterBytes); break;
    case 1: config->Group = end = PutBefore(end, service->Group, (ULONG)Length(service->Group) + 1, characterBytes); break;
    case 2: config->Dependencies = end = PutBefore(end, service->DependencyCharacters != 0 ? service->Dependencies : kEmptyList, listCharacters,
                                                   characterBytes); break;
    case 3: config->Account = end = PutBefore(end, service->ObjectName, (ULONG)Length(service->ObjectName) + 1, characterBytes); break;
    default: config->DisplayName = end = PutBefore(end, service->DisplayName, (ULONG)Length(service->DisplayName) + 1, characterBytes);
    }
    config->ServiceType = service->Type;
    config->StartType = service->StartType;
    config->ErrorControl = service->ErrorControl;
    config->Tag = service->Tag;
    return TRUE;
}
static BOOL QueryServiceConfigW(HANDLE service, void *block, DWORD bytes, DWORD *needed) { return AnswerConfig((MODEL_SERVICE *)service, block, bytes, needed, 2); }
static BOOL QueryServiceConfigA(HANDLE service, void *block, DWORD bytes, DWORD *needed) { return AnswerConfig((MODEL_SERVICE *)service, block, bytes, needed, 1); }

/* ScCheckNetLogonDepend, then the logon. Who runs is left in g_ranAs. */
static int g_ranAs;
static BOOL StartService(HANDLE handle, DWORD count, const void *arguments)
{
    MODEL_SERVICE *service = (MODEL_SERVICE *)handle;
    (void)count; (void)arguments;
    if (!IsEqual(service->ObjectName, L"LocalSystem") && !(service->ObjectName[0] == '.' && service->ObjectName[1] == '\\')) service->WaitsForNetLogon = 1;
    if (service->WaitsForNetLogon) { g_lastError = 1068; return FALSE; }
    g_ranAs = IsEqual(service->ObjectName, L"LocalSystem") ? SYSTEM : IsEqual(service->ObjectName, L".\\LocalService") ? LOCAL :
              IsEqual(service->ObjectName, L".\\NetworkService") ? NETWORK : IsEqual(service->ObjectName, L".\\alice") ? ALICE : NOBODY;
    return TRUE;
}

/* The A forms: the controller widens every text. */
static const WCHAR *Widen(const char *text, WCHAR *wide)
{
    size_t index = 0;
    if (text == NULL) return NULL;
    do wide[index] = (unsigned char)text[index]; while (text[index++] != 0);
    return wide;
}

static HANDLE CreateServiceA(HANDLE manager, const char *name, const char *displayName, DWORD access, DWORD type, DWORD startType, DWORD errorControl,
                             const char *program, const char *group, DWORD *tag, const char *dependencies, const char *account, const char *password)
{
    WCHAR texts[6][400], list[400] = { 0 };
    ULONG index = 0;
    while (dependencies != NULL && (dependencies[index] != 0 || (index != 0 && dependencies[index - 1] != 0))) { list[index] = (unsigned char)dependencies[index]; index++; }
    return CreateServiceW(manager, Widen(name, texts[0]), Widen(displayName, texts[1]), access, type, startType, errorControl, Widen(program, texts[2]), Widen(group, texts[3]),
                          tag, dependencies != NULL ? list : NULL, Widen(account, texts[4]), Widen(password, texts[5]));
}
static BOOL ChangeServiceConfigA(HANDLE service, DWORD type, DWORD startType, DWORD errorControl, const char *program, const char *group, DWORD *tag,
                                 const char *dependencies, const char *account, const char *password, const char *displayName)
{
    WCHAR texts[3][400];
    if (program != NULL || group != NULL || dependencies != NULL) abort();
    return ChangeServiceConfigW(service, type, startType, errorControl, NULL, NULL, tag, NULL, Widen(account, texts[0]), Widen(password, texts[1]), Widen(displayName, texts[2]));
}

/* advapi32.dll, with the originals under their ordinals or, as Windows 2000 has it, under their names. */
static int g_isAugmented = 1;
HANDLE GetModuleHandleW(const WCHAR *name) { return IsEqual(name, L"advapi32.dll") ? (HANDLE)&g_isAugmented : NULL; }
FARPROC GetProcAddress(HANDLE module, const char *name)
{
    static const struct { ULONG Ordinal; const char *Name; const void *Routine; } kRoutines[] = {
        { 1163, "CreateServiceW", CreateServiceW }, { 1164, "CreateServiceA", CreateServiceA }, { 1165, "ChangeServiceConfigW", ChangeServiceConfigW },
        { 1166, "ChangeServiceConfigA", ChangeServiceConfigA }, { 1167, "StartServiceW", StartService }, { 1168, "StartServiceA", StartService },
        { 1200, "QueryServiceConfigW", QueryServiceConfigW }, { 1201, "QueryServiceConfigA", QueryServiceConfigA } };
    unsigned index;
    if (module != (HANDLE)&g_isAugmented) abort();
    for (index = 0; index < 8; index++) {
        if ((ULONG_PTR)name < 0x10000) { if (g_isAugmented && (ULONG_PTR)name == kRoutines[index].Ordinal) return (FARPROC)(ULONG_PTR)kRoutines[index].Routine; }
        else if (!g_isAugmented && strcmp(name, kRoutines[index].Name) == 0) return (FARPROC)(ULONG_PTR)kRoutines[index].Routine;
    }
    return NULL;
}

/*---------------------------------------------------------------------------
  The registry.
---------------------------------------------------------------------------*/
static int g_servicesKey, g_eventsLeft, g_hasNoTerminator;
LONG RegOpenKeyExW(HANDLE key, const WCHAR *subKey, DWORD options, DWORD access, HANDLE *result)
{
    (void)options; (void)access;
    if (key == KEY_LOCAL_MACHINE) *result = IsEqual(subKey, L"SYSTEM\\CurrentControlSet\\Services") ? (HANDLE)&g_servicesKey : NULL;
    else if (key == (HANDLE)&g_servicesKey) *result = Find(subKey);
    else abort();
    if (*result == NULL) return 2;
    g_openHandles++;
    return 0;
}
LONG RegCloseKey(HANDLE key) { if (key == NULL) abort(); g_openHandles--; return 0; }
LONG RegEnumKeyExW(HANDLE key, DWORD index, WCHAR *name, DWORD *characters, DWORD *reserved, WCHAR *className, DWORD *classLength, void *lastWrite)
{
    int service;
    if (key != (HANDLE)&g_servicesKey || reserved != NULL || className != NULL || classLength != NULL || lastWrite != NULL || *characters < 257) abort();
    for (service = 0; service < SERVICES; service++) if (g_services[service].Exists && index-- == 0) {
        Copy(name, g_services[service].Name);
        *characters = (DWORD)Length(name);
        return 0;
    }
    return 259;
}
LONG RegQueryValueExW(HANDLE key, const WCHAR *name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes)
{
    MODEL_SERVICE *service = (MODEL_SERVICE *)key;
    DWORD there = (DWORD)(Length(service->ObjectName) + (g_hasNoTerminator ? 0 : 1)) * sizeof(WCHAR), room = *bytes;
    if (!IsEqual(name, L"ObjectName") || reserved != NULL) abort();
    if (service->IsKeyOnly) return 2;
    *type = 1;
    *bytes = there;
    if (there > room) return 234;
    memcpy(data, service->ObjectName, there);
    return 0;
}
LONG RegSetValueExW(HANDLE key, const WCHAR *name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes)
{
    MODEL_SERVICE *service = (MODEL_SERVICE *)key;
    if (!IsEqual(name, L"ObjectName") || reserved != 0 || type != 1 || bytes > sizeof(service->ObjectName)) abort();
    memcpy(service->ObjectName, data, bytes);
    Check(service->ObjectName[bytes / sizeof(WCHAR) - 1] == 0, "the name is written with its end", (long)bytes);
    return 0;
}
LONG RegNotifyChangeKeyValue(HANDLE key, BOOL watchSubtree, DWORD filter, HANDLE event, BOOL asynchronous)
{
    if (key != (HANDLE)&g_servicesKey || !watchSubtree || filter != 5 || event == NULL || !asynchronous) abort();
    return g_eventsLeft > 0 ? 0 : 1018;
}
HANDLE CreateEventW(void *security, BOOL manualReset, BOOL initialState, const WCHAR *name)
{
    if (security != NULL || manualReset || initialState || name != NULL) abort();
    g_openHandles++;
    return (HANDLE)&g_eventsLeft;
}
BOOL  CloseHandle(HANDLE object) { if (object != (HANDLE)&g_eventsLeft) abort(); g_openHandles--; return TRUE; }
DWORD WaitForSingleObject(HANDLE object, DWORD milliseconds)
{
    int index;
    if (object != (HANDLE)&g_eventsLeft || milliseconds != 0xFFFFFFFFu) abort();
    for (index = 0; index < SERVICES; index++)
        Check(!g_services[index].Exists || ExServiceAccountOfQualifiedName(g_services[index].ObjectName) == 0, "the watcher waits, and every name is ready", index);
    g_eventsLeft--;
    Copy(g_services[0].ObjectName, L"NT AUTHORITY\\Network Service");       /* somebody writes a key by himself */
    g_services[0].Exists = 1;
    return 0;
}

/*---------------------------------------------------------------------------
  Windows XP, in terms of accounts, and the programs of chance.
---------------------------------------------------------------------------*/
typedef struct { HANDLE Handle; int Account; WCHAR Name[40], DisplayName[300], Program[300], Group[60], Dependencies[200]; ULONG DependencyCharacters; } EXPECTED;
static EXPECTED g_expected[SERVICES];

static const struct { const WCHAR *Name; int Account; const WCHAR *Exact; } kNames[] = {
    { NULL,                             SYSTEM,  L"LocalSystem" },
    { L"LocalSystem",                   SYSTEM,  L"LocalSystem" },
    { L".\\LocalSystem",                SYSTEM,  L"LocalSystem" },
    { L"NT AUTHORITY\\LocalService",    LOCAL,   L"NT AUTHORITY\\LocalService" },
    { L"nt authority\\localservice",    LOCAL,   L"NT AUTHORITY\\LocalService" },
    { L"NT AUTHORITY\\LOCAL SERVICE",   LOCAL,   L"NT AUTHORITY\\LocalService" },
    { L"NT-AUTORIT\x00C4T\\LOCAL SERVICE", LOCAL, L"NT AUTHORITY\\LocalService" },
    { L".\\LocalService",               LOCAL,   L"NT AUTHORITY\\LocalService" },
    { L"NT AUTHORITY\\NetworkService",  NETWORK, L"NT AUTHORITY\\NetworkService" },
    { L"NT Authority\\NetworkService",  NETWORK, L"NT AUTHORITY\\NetworkService" },
    { L"NT AUTHORITY\\NETWORK SERVICE", NETWORK, L"NT AUTHORITY\\NetworkService" },
    { L"NT-AUTORIT\x00C4T\\NetworkService", NETWORK, L"NT AUTHORITY\\NetworkService" },
    { L".\\networkservice",             NETWORK, L"NT AUTHORITY\\NetworkService" },
    { L".\\alice",                      ALICE,   L".\\alice" },
    { L"w2kdev\\Alice",                 ALICE,   L".\\Alice" },
    { L"NetworkService",                NOBODY,  NULL },
    { L"NT AUTHORITY\\Nobody",          NOBODY,  NULL },
    { L"NT AUTHORITY\\LocalServices",   NOBODY,  NULL },
    { L"\\LocalService",                NOBODY,  NULL },
    { L"NT AUTHORITY",                  NOBODY,  NULL },
    { L"",                              NOBODY,  NULL },
};
#define NAMES (sizeof(kNames) / sizeof(kNames[0]))

static char *Narrow(const WCHAR *wide, char *narrow)
{
    size_t index = 0;
    if (wide == NULL) return NULL;
    do narrow[index] = (char)wide[index]; while (wide[index++] != 0);
    return narrow;
}

static void RandomText(WCHAR *text, unsigned characters)
{
    unsigned index, length = Chance(characters);
    for (index = 0; index < length; index++) text[index] = (WCHAR)(' ' + Chance(200));
    text[length] = 0;
}

/* As a program asks: for the size, then with a block of just that size; and now and then with any other one. */
static void Query(EXPECTED *expected, int isAnsi, const WCHAR *exact)
{
    ULONG characterBytes = isAnsi ? 1 : 2, attempt, index;
    DWORD needed = 0, bytes = Chance(3) == 0 ? Chance(3000) : 0;
    SERVICE_CONFIG *config = NULL;
    BOOL isThere = FALSE;
    WCHAR text[400];
    for (attempt = 0; attempt < 12 && !isThere; attempt++) {
        free(config);
        config = bytes != 0 ? (SERVICE_CONFIG *)malloc(bytes) : NULL;
        if (config != NULL) memset(config, 0xA5, bytes);
        g_lastError = 5;
        isThere = (isAnsi ? ExAdvapiQueryServiceConfigA : ExAdvapiQueryServiceConfigW)(expected->Handle, config, bytes, &needed);
        if (isThere) { Check(needed <= bytes, "what is needed is not more than was there", (long)needed); break; }
        Check(g_lastError == 122, "too small: the error", (long)g_lastError);
        Check(needed > bytes || g_memoryFails, "too small: more is needed", (long)needed);
        bytes = needed > bytes ? needed : bytes + 64;
    }
    if (!g_memoryFails) Check(attempt <= 1, "the size it said is enough", (long)attempt);
    Check(isThere, "the settings can be read", (long)g_lastError);
    if (isThere) {
#define TEXT_IS(field, wanted, what) do { \
            for (index = 0; index < 399 && (text[index] = (WCHAR)CharacterAt(config->field, index, characterBytes)) != 0; index++) { } \
            text[index] = 0; Check(IsEqual(text, wanted), what, (long)index); } while (0)
        TEXT_IS(Account, exact, "the account's name");
        TEXT_IS(Program, expected->Program, "the program");
        TEXT_IS(Group, expected->Group, "the group");
        TEXT_IS(DisplayName, expected->DisplayName, "the display name");
        for (index = 0; index < expected->DependencyCharacters && CharacterAt(config->Dependencies, index, characterBytes) == expected->Dependencies[index]; index++) { }
        Check(index == expected->DependencyCharacters, "the dependencies", (long)index);
        Check(expected->DependencyCharacters != 0 || CharacterAt(config->Dependencies, 0, characterBytes) == 0, "no dependencies", 0);
        Check(config->ServiceType == 16 && config->StartType == 3 && config->ErrorControl == 1, "the numbers", (long)config->StartType);
    }
    free(config);
}

/* As soon as the program has its answer, a start by anybody must find the name in the controller's form. */
static void CheckRegistry(const EXPECTED *expected)
{
    const WCHAR *name = ((MODEL_SERVICE *)expected->Handle)->ObjectName;
    Check(expected->Account == SYSTEM ? IsEqual(name, L"LocalSystem") : name[0] == '.' && name[1] == '\\', "the name is ready for a start", expected->Account);
}

static void Round(void)
{
    static WCHAR names[4][300];
    static char narrow[6][400];
    unsigned slot = Chance(SERVICES - 1) + 1, which = Chance(NAMES), index;
    EXPECTED *expected = &g_expected[slot];
    const WCHAR *name = kNames[which].Name, *password = Chance(2) ? NULL : L"", *exact = kNames[which].Exact;
    int isAnsi = (int)Chance(2), isRight;
    BOOL isDone;
    g_hasNoTerminator = (int)Chance(2);
    g_memoryFails = Chance(8) == 0;
    g_lastError = 0;
    if (expected->Handle == NULL) {
        HANDLE service;
        char list[200];
        for (index = 0; index < 8; index++) expected->Name[index] = (WCHAR)"Service0"[index];
        expected->Name[7] = (WCHAR)('0' + slot);
        expected->Name[8] = 0;
        RandomText(expected->DisplayName, 250);
        RandomText(expected->Program, 250);
        RandomText(expected->Group, 40);
        expected->DependencyCharacters = 0;
        memset(expected->Dependencies, 0, sizeof(expected->Dependencies));
        for (index = Chance(4); index > 0; index--) {
            WCHAR *at = expected->Dependencies + expected->DependencyCharacters;
            RandomText(at, 30);
            at[Length(at) + 1] = 0;
            if (at[0] == 0) Copy(at, L"RpcSs");
            expected->DependencyCharacters += (ULONG)Length(at) + 1;
        }
        if (expected->DependencyCharacters != 0) expected->Dependencies[expected->DependencyCharacters++] = 0;
        for (index = 0; index < 200; index++) list[index] = (char)expected->Dependencies[index];
        service = isAnsi ? ExAdvapiCreateServiceA(NULL, Narrow(expected->Name, narrow[0]), Narrow(expected->DisplayName, narrow[1]), 0, 16, 3, 1,
                                                  Narrow(expected->Program, narrow[2]), Narrow(expected->Group, narrow[3]), NULL, list,
                                                  Narrow(name, narrow[4]), NULL)
                         : ExAdvapiCreateServiceW(NULL, expected->Name, expected->DisplayName, 0, 16, 3, 1, expected->Program, expected->Group, NULL,
                                                  expected->Dependencies, name, NULL);
        Check((service != NULL) == (kNames[which].Account != NOBODY), "made, when there is such an account", (long)which);
        if (service == NULL) { Check(g_lastError == 1057, "not made: the error", (long)g_lastError); return; }
        expected->Handle = service;
        expected->Account = kNames[which].Account;
        CheckRegistry(expected);
        Query(expected, isAnsi, exact);
        return;
    }
    switch (Chance(8)) {
    case 0: case 1: case 2:                                     /* another account, or the same */
        isRight = name == NULL || (kNames[which].Account != NOBODY && (kNames[which].Account == expected->Account || password != NULL));
        isDone = isAnsi ? ExAdvapiChangeServiceConfigA(expected->Handle, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, NULL, NULL, NULL, NULL, Narrow(name, narrow[0]),
                                                       Narrow(password, narrow[1]), NULL)
                        : ExAdvapiChangeServiceConfigW(expected->Handle, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, NULL, NULL, NULL, NULL, name, password, NULL);
        Check(isDone == isRight, "changed, when Windows XP changes it", (long)(which * 100 + expected->Account % 100));
        Check(isDone || g_lastError == 1057, "not changed: the error", (long)g_lastError);
        if (isDone && name != NULL) {
            expected->Account = kNames[which].Account;
            CheckRegistry(expected);
            Query(expected, isAnsi, exact);
        }
        break;
    case 3: case 4:
        g_ranAs = NOBODY;
        isDone = isAnsi ? ExAdvapiStartServiceA(expected->Handle, 0, NULL) : ExAdvapiStartServiceW(expected->Handle, 0, NULL);
        Check(isDone && g_ranAs == expected->Account, "it starts, as its account", (long)g_ranAs);
        break;
    case 5:                                                     /* a program puts the settings back that it has read */
        if (expected->Account == LOCAL || expected->Account == NETWORK) {
            const WCHAR *documented = expected->Account == LOCAL ? L"NT AUTHORITY\\LocalService" : L"NT AUTHORITY\\NetworkService";
            Check(ExAdvapiChangeServiceConfigW(expected->Handle, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, NULL, NULL, NULL, NULL, documented, NULL, NULL),
                  "the same account, no password", (long)g_lastError);
        }
        break;
    case 6:                                                     /* a setup writes the key itself */
        if (expected->Account == LOCAL || expected->Account == NETWORK) {
            Copy(names[0], expected->Account == LOCAL ? L"NT AUTHORITY\\Local Service" : L"NT-AUTORIT\x00C4T\\NetworkService");
            Copy(((MODEL_SERVICE *)expected->Handle)->ObjectName, names[0]);
        }
        break;
    default:
        ((MODEL_SERVICE *)expected->Handle)->Exists = 0;
        expected->Handle = NULL;
    }
}

int main(int count, char **arguments)
{
    int round, rounds = count > 1 ? atoi(arguments[1]) : 20000;
    g_random = count > 2 ? (unsigned)atoi(arguments[2]) : 1;
    for (round = 0; round < rounds; round++) {
        Round();
        Check(g_openHandles == 0 && g_allocations == 0, "nothing stays open", g_openHandles + g_allocations);
    }
    /* A service whose key holds something else, and one with a name too long to be one of these. */
    memset(g_services, 0, sizeof(g_services));
    g_memoryFails = 0;
    g_services[1].Exists = g_services[1].IsKeyOnly = 1;
    Copy(g_services[1].Name, L"KeyOnly");
    g_services[2].Exists = 1;
    Copy(g_services[2].Name, L"LongName");
    for (round = 0; round < 199; round++) g_services[2].ObjectName[round] = 'x';
    Check(ExRewriteAccountServicesToDotForm() == 0, "nothing to rewrite", 0);
    g_eventsLeft = 5;
    ExWatchServiceAccountNames();
    Check(g_eventsLeft == 0 && g_openHandles == 0, "the watcher ends when it cannot watch, and leaves nothing open", g_openHandles);
    /* Windows 2000's advapi32 as it was: the originals are found by their names. */
    memset((void *)g_originals, 0, sizeof(g_originals));
    g_isAugmented = 0;
    Check(Original(CREATE_W) != NULL && Original(QUERY_A) != NULL, "the originals by name", 0);
    printf("RESULT %d %d\n", g_checks, g_failures);
    return 0;
}
