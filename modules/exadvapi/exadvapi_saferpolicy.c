/*===========================================================================
  exadvapi_saferpolicy.c -- ExAdvapi: the administrator's software restriction
                            policy, as Windows XP keeps it in the registry.

  WHERE IT IS (advapi32.dll 5.1.2600.5755, CodeAuthzpOpenPolicyRootKey,
  SaferpGuidIdentsLoadTable, CodeAuthzPol_...)
      {HKEY_LOCAL_MACHINE | the user's hive}\Software\Policies\Microsoft\Windows\
      Safer\CodeIdentifiers
          DefaultLevel        REG_DWORD: the level of everything that no rule names
          PolicyScope         REG_DWORD, for the computer only: 1, administrators are
                              exempt
          LogFileName         REG_SZ, for the computer only: a file for every
                              identification
          <level>\Paths\{identifier}
              ItemData        REG_SZ or REG_EXPAND_SZ: a path, with * and ?
              SaferFlags      REG_DWORD
          <level>\Hashes\{identifier}
              ItemData        REG_BINARY: the hash of a file
              HashAlg         REG_DWORD: its ALG_ID
              ItemSize        REG_DWORD or REG_QWORD: the size of the file
          <level>\UrlZones\{identifier}
              ItemData        REG_DWORD: the zone a file came from
          Every rule may have Description, FriendlyName and LastModified.
  Group policy writes them: a Windows XP or Windows Server 2003 domain's, or its
  editor on this computer. Without the key there is no policy: everything is
  "unrestricted".

  The computer's policy and the user's are both in force. Of the two default
  levels the more restrictive one counts. An identifier that the computer's rules
  have is not looked for in the user's.

  Windows XP keeps the rules in memory and reads them again when the key has
  changed and the program has no level open. Here they are read for each
  identification: a program asks now and then, and there are few rules or none.
===========================================================================*/
#include "exadvapi_safer.h"

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002u)
#define KEY_READ_                       0x00020019u
#define REG_SZ_                         1u
#define REG_EXPAND_SZ_                  2u
#define REG_BINARY_                     3u
#define REG_DWORD_                      4u
#define REG_QWORD_                      11u
#define LPTR_                           0x0040u
#define STATUS_NO_MEMORY_               ((NTSTATUS)0xC0000017L)
#define ERROR_SUCCESS_                  0

#define ALGORITHM_CLASS_MASK            0xE000u         /* GET_ALG_CLASS */
#define ALGORITHM_CLASS_HASH            0x8000u
#define POLICY_SCOPE_NOT_ADMINISTRATORS 1u
#define RULE_FLAG_NOT_KEPT              0x10000u        /* which Windows XP takes off a hash's and a zone's flags */

#define RULE_NAME_CHARACTERS            64              /* "{........-....-....-....-............}" has 38 */
#define PATTERN_MOST_BYTES              (4096 * sizeof(WCHAR))
#define KEY_PATH_CHARACTERS             64

typedef HANDLE HKEY;
typedef struct _SAFER_COUNTED_STRING { USHORT Length, MaximumLength; LPCWSTR Buffer; } SAFER_COUNTED_STRING;

__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HKEY key, LPCWSTR path, DWORD options, DWORD access, HKEY *result);
__declspec(dllimport) LONG  WINAPI RegOpenCurrentUser(DWORD access, HKEY *result);
__declspec(dllimport) LONG  WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG  WINAPI RegEnumKeyExW(HKEY key, DWORD index, LPWSTR name, DWORD *nameCharacters, DWORD *reserved,
                                                 LPWSTR keyClass, DWORD *classCharacters, FILETIME *lastWritten);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID memory);

static const DWORD kLevels[] = { SAFER_LEVELID_DISALLOWED, SAFER_LEVELID_UNTRUSTED, SAFER_LEVELID_CONSTRAINED,
                                 SAFER_LEVELID_NORMALUSER, SAFER_LEVELID_FULLYTRUSTED };
static const char *const kTypeKeys[] = { NULL, "Paths", "Hashes", "UrlZones" };     /* by SAFER_BY_... */

/*---------------------------------------------------------------------------
  The registry.
---------------------------------------------------------------------------*/

static LPWSTR AppendText(LPWSTR end, const char *text)
{
    while (*text != 0) *end++ = (WCHAR)(BYTE)*text++;
    *end = 0;
    return end;
}

static LPWSTR AppendNumber(LPWSTR end, DWORD number)
{
    WCHAR digits[12];
    int count = 0;
    do digits[count++] = (WCHAR)('0' + number % 10); while ((number /= 10) != 0);
    while (count != 0) *end++ = digits[--count];
    *end = 0;
    return end;
}

/* The root of one scope's policy. */
static BOOL OpenPolicy(DWORD scope, HKEY *policy)
{
    WCHAR path[KEY_PATH_CHARACTERS];
    HKEY hive = HKEY_LOCAL_MACHINE_;
    BOOL isOpen;

    AppendText(path, "Software\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers");
    if (scope == SAFER_SCOPEID_USER && RegOpenCurrentUser(KEY_READ_, &hive) != ERROR_SUCCESS_) return FALSE;
    isOpen = RegOpenKeyExW(hive, path, 0, KEY_READ_, policy) == ERROR_SUCCESS_;
    if (scope == SAFER_SCOPEID_USER) RegCloseKey(hive);
    return isOpen;
}

/* "<level>\<type>" below it. */
static BOOL OpenRules(HKEY policy, DWORD level, DWORD type, HKEY *rules)
{
    WCHAR path[KEY_PATH_CHARACTERS];
    AppendText(AppendText(AppendNumber(path, level), "\\"), kTypeKeys[type]);
    return RegOpenKeyExW(policy, path, 0, KEY_READ_, rules) == ERROR_SUCCESS_;
}

/* A value of at most *bytes. */
static BOOL ReadValue(HKEY key, const char *name, DWORD *type, void *data, DWORD *bytes)
{
    WCHAR wideName[KEY_PATH_CHARACTERS];
    AppendText(wideName, name);
    return RegQueryValueExW(key, wideName, NULL, type, (BYTE *)data, bytes) == ERROR_SUCCESS_;
}

static BOOL ReadNumber(HKEY key, const char *name, DWORD *number)
{
    DWORD type = 0, value = 0, bytes = sizeof(value);
    if (!ReadValue(key, name, &type, &value, &bytes) || type != REG_DWORD_ || bytes != sizeof(value)) return FALSE;
    *number = value;
    return TRUE;
}

/* A text of fewer than `characters` characters, ended. */
static BOOL ReadText(HKEY key, const char *name, LPWSTR text, DWORD characters)
{
    DWORD type = 0, bytes = (characters - 1) * sizeof(WCHAR);
    BOOL isRead = ReadValue(key, name, &type, text, &bytes) && type == REG_SZ_;
    text[isRead ? bytes / sizeof(WCHAR) : 0] = 0;
    return isRead;
}

/*---------------------------------------------------------------------------
  The rules.
---------------------------------------------------------------------------*/

static BOOL ReadPathRule(HKEY key, SAFER_RULE *rule)
{
    DWORD type = 0, bytes = 0;

    if (!ReadValue(key, "ItemData", &type, NULL, &bytes) || (type != REG_SZ_ && type != REG_EXPAND_SZ_) ||
        bytes > PATTERN_MOST_BYTES)
        return FALSE;
    rule->Pattern = (LPWSTR)LocalAlloc(LPTR_, bytes + sizeof(WCHAR));
    if (rule->Pattern == NULL || !ReadValue(key, "ItemData", &type, rule->Pattern, &bytes)) return FALSE;
    rule->IsPatternToBeExpanded = type == REG_EXPAND_SZ_;
    return TRUE;
}

static BOOL ReadHashRule(HKEY key, SAFER_RULE *rule)
{
    DWORD type = 0, bytes = sizeof(rule->ImageBytes);

    rule->HashBytes = sizeof(rule->Hash);
    if (!ReadValue(key, "ItemData", &type, rule->Hash, &rule->HashBytes) || type != REG_BINARY_ || rule->HashBytes == 0 ||
        !ReadNumber(key, "HashAlg", &rule->HashAlgorithm) ||
        (rule->HashAlgorithm & ALGORITHM_CLASS_MASK) != ALGORITHM_CLASS_HASH)
        return FALSE;
    rule->ImageBytes = 0;                               /* a REG_DWORD fills its lower half */
    return ReadValue(key, "ItemSize", &type, &rule->ImageBytes, &bytes) &&
           ((type == REG_DWORD_ && bytes == sizeof(DWORD)) || (type == REG_QWORD_ && bytes == sizeof(ULONGLONG)));
}

/* The rule in `key`; FALSE: it is none that Windows XP would take. */
static BOOL ReadRule(HKEY key, SAFER_RULE *rule)
{
    BOOL isRead = rule->Type == SAFER_BY_PATH ? ReadPathRule(key, rule)
                : rule->Type == SAFER_BY_HASH ? ReadHashRule(key, rule)
                :                               ReadNumber(key, "ItemData", &rule->Zone);
    if (!isRead) return FALSE;
    if (!ReadNumber(key, "SaferFlags", &rule->Flags)) rule->Flags = 0;
    if (rule->Type != SAFER_BY_PATH) rule->Flags &= ~RULE_FLAG_NOT_KEPT;
    return TRUE;
}

static void FreeRule(SAFER_RULE *rule)
{
    if (rule->Pattern != NULL) LocalFree(rule->Pattern);
    LocalFree(rule);
}

static int CompareIdentifiers(const SAFER_GUID *first, const SAFER_GUID *second)
{
    const BYTE *firstBytes = (const BYTE *)first, *secondBytes = (const BYTE *)second;
    int index;
    for (index = 0; index < (int)sizeof(*first); index++)
        if (firstBytes[index] != secondBytes[index]) return (int)firstBytes[index] - (int)secondBytes[index];
    return 0;
}

BOOL ExSaferIsSameRule(const SAFER_GUID *first, const SAFER_GUID *second)
{
    return CompareIdentifiers(first, second) == 0;
}

/* Into the list, in its order; FALSE when a rule of that identifier is there already. */
static BOOL InsertRule(SAFER_POLICY *policy, SAFER_RULE *rule)
{
    SAFER_RULE **link = &policy->Rules;
    int difference = -1;
    while (*link != NULL && (difference = CompareIdentifiers(&(*link)->Identifier, &rule->Identifier)) < 0) link = &(*link)->Next;
    if (*link != NULL && difference == 0) return FALSE;
    rule->Next = *link;
    *link = rule;
    return TRUE;
}

/* A rule's key is named by its identifier; an all-zero one is none. */
static BOOL ReadIdentifier(LPCWSTR name, SAFER_GUID *identifier)
{
    typedef NTSTATUS (WINAPI *PFN_RtlGUIDFromString)(const SAFER_COUNTED_STRING *text, SAFER_GUID *guid);
    static const SAFER_GUID kNone;
    PFN_RtlGUIDFromString guidFromString = (PFN_RtlGUIDFromString)ExCoreGetNtRoutine("RtlGUIDFromString");
    SAFER_COUNTED_STRING text;
    DWORD characters = 0;

    while (name[characters] != 0) characters++;
    text.Buffer = name;
    text.Length = text.MaximumLength = (USHORT)(characters * sizeof(WCHAR));
    return guidFromString != NULL && guidFromString(&text, identifier) >= 0 && !ExSaferIsSameRule(identifier, &kNone);
}

/* All rules of one level and one kind. */
static NTSTATUS ReadRules(HKEY policyKey, DWORD scope, DWORD level, DWORD type, SAFER_POLICY *policy)
{
    WCHAR name[RULE_NAME_CHARACTERS];
    NTSTATUS status = 0;
    DWORD index, characters;
    HKEY rules, key;

    if (!OpenRules(policyKey, level, type, &rules)) return 0;
    for (index = 0; status == 0; index++) {
        SAFER_RULE *rule;
        LONG error;
        characters = RULE_NAME_CHARACTERS;
        error = RegEnumKeyExW(rules, index, name, &characters, NULL, NULL, NULL, NULL);
        if (error == 234 /* ERROR_MORE_DATA */) continue;       /* no identifier is that long */
        if (error != ERROR_SUCCESS_) break;
        rule = (SAFER_RULE *)LocalAlloc(LPTR_, sizeof(*rule));
        if (rule == NULL) { status = STATUS_NO_MEMORY_; break; }
        rule->Type = type;
        rule->Scope = scope;
        rule->Level = level;
        if (ReadIdentifier(name, &rule->Identifier) && RegOpenKeyExW(rules, name, 0, KEY_READ_, &key) == ERROR_SUCCESS_) {
            if (!ReadRule(key, rule) || !InsertRule(policy, rule)) FreeRule(rule);
            RegCloseKey(key);
        } else {
            FreeRule(rule);
        }
    }
    RegCloseKey(rules);
    return status;
}

/*---------------------------------------------------------------------------
  The policy.
---------------------------------------------------------------------------*/

NTSTATUS ExSaferReadPolicy(SAFER_POLICY *policy)
{
    DWORD scope, level, type, defaultLevel;
    BOOL hasDefault = FALSE;
    NTSTATUS status = 0;

    policy->Rules = NULL;
    policy->DefaultLevel = SAFER_LEVELID_FULLYTRUSTED;
    policy->DefaultScope = SAFER_SCOPEID_MACHINE;
    for (scope = SAFER_SCOPEID_MACHINE; scope <= SAFER_SCOPEID_USER && status == 0; scope++) {
        HKEY key;
        if (!OpenPolicy(scope, &key)) continue;
        for (level = 0; level < sizeof(kLevels) / sizeof(kLevels[0]) && status == 0; level++)
            for (type = SAFER_BY_PATH; type <= SAFER_BY_ZONE && status == 0; type++)
                status = ReadRules(key, scope, kLevels[level], type, policy);
        /* The user's when both are the same. */
        if (ReadNumber(key, "DefaultLevel", &defaultLevel) && ExSaferIsLevel(defaultLevel) &&
            (!hasDefault || defaultLevel <= policy->DefaultLevel)) {
            policy->DefaultLevel = defaultLevel;
            policy->DefaultScope = scope;
            hasDefault = TRUE;
        }
        RegCloseKey(key);
    }
    if (status != 0) ExSaferReleasePolicy(policy);
    return status;
}

void ExSaferReleasePolicy(SAFER_POLICY *policy)
{
    while (policy->Rules != NULL) {
        SAFER_RULE *rule = policy->Rules;
        policy->Rules = rule->Next;
        FreeRule(rule);
    }
}

BOOL ExSaferAreAdministratorsExempt(void)
{
    DWORD scope = 0;
    HKEY key;
    if (!OpenPolicy(SAFER_SCOPEID_MACHINE, &key)) return FALSE;
    if (!ReadNumber(key, "PolicyScope", &scope)) scope = 0;
    RegCloseKey(key);
    return (scope & POLICY_SCOPE_NOT_ADMINISTRATORS) != 0;
}

BOOL ExSaferLogFileName(LPWSTR name, DWORD characters)
{
    BOOL isNamed;
    HKEY key;
    if (!OpenPolicy(SAFER_SCOPEID_MACHINE, &key)) return FALSE;
    isNamed = ReadText(key, "LogFileName", name, characters) && name[0] != 0;
    RegCloseKey(key);
    return isNamed;
}

void ExSaferReadRuleTexts(const SAFER_RULE *rule, LPWSTR description, LPWSTR friendlyName, FILETIME *lastModified)
{
    typedef NTSTATUS (WINAPI *PFN_RtlStringFromGUID)(const SAFER_GUID *guid, SAFER_COUNTED_STRING *text);
    typedef VOID (WINAPI *PFN_RtlFreeUnicodeString)(SAFER_COUNTED_STRING *text);
    PFN_RtlStringFromGUID stringFromGuid = (PFN_RtlStringFromGUID)ExCoreGetNtRoutine("RtlStringFromGUID");
    PFN_RtlFreeUnicodeString freeString = (PFN_RtlFreeUnicodeString)ExCoreGetNtRoutine("RtlFreeUnicodeString");
    DWORD type = 0, bytes = sizeof(*lastModified);
    SAFER_COUNTED_STRING name;
    HKEY policyKey, rules, key;

    description[0] = friendlyName[0] = 0;
    lastModified->dwLowDateTime = lastModified->dwHighDateTime = 0;
    if (stringFromGuid == NULL || freeString == NULL || stringFromGuid(&rule->Identifier, &name) < 0) return;
    if (OpenPolicy(rule->Scope, &policyKey)) {
        if (OpenRules(policyKey, rule->Level, rule->Type, &rules)) {
            if (RegOpenKeyExW(rules, name.Buffer, 0, KEY_READ_, &key) == ERROR_SUCCESS_) {
                ReadText(key, "Description", description, SAFER_MAX_DESCRIPTION_SIZE);
                ReadText(key, "FriendlyName", friendlyName, SAFER_MAX_DESCRIPTION_SIZE);
                if (!ReadValue(key, "LastModified", &type, lastModified, &bytes) || type != REG_QWORD_ ||
                    bytes != sizeof(*lastModified))
                    lastModified->dwLowDateTime = lastModified->dwHighDateTime = 0;
                RegCloseKey(key);
            }
            RegCloseKey(rules);
        }
        RegCloseKey(policyKey);
    }
    freeString(&name);
}
