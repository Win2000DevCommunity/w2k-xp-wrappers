/*===========================================================================
  exadvapi_saferevent.c -- ExAdvapi: what Windows XP writes down about its
                           software restriction policy.

      SaferRecordEventLogEntry (and SaferiRecordEventLogEntry): a program that
      refuses a file because of its level tells the administrator in the
      application log. The source is "Software Restriction Policies"; the events
      are the statuses a refused program start has on Windows XP:
          0xC0000361  the default level           %1 the file
          0xC0000362  a path rule                 %1 the file, %2 the rule, %3 its path
          0xC0000363  a publisher                 %1 the file
          0xC0000364  a hash or a zone rule       %1 the file, %2 the rule
      Windows XP's texts for them are in its ntdll.dll. Windows 2000's has none, so
      they are in ExAdvapi.dll's message table, in the languages of ExWrapper's own
      windows (exadvapi_messages.txt); Setup registers the source.

      LogFileName, a value of the policy: every answer of SaferIdentifyLevel
      becomes a line in that file (Unicode), for an administrator who wants to know
      why a program starts or does not. The words are the same on every language of
      Windows XP.
===========================================================================*/
#include "exadvapi_safer.h"

#define SAFER_OBJECT_SINGLE_IDENTIFICATION  15u

#define EVENT_BY_DEFAULT                0xC0000361u
#define EVENT_BY_PATH                   0xC0000362u
#define EVENT_BY_PUBLISHER              0xC0000363u
#define EVENT_BY_OTHER_RULE             0xC0000364u
#define EVENTLOG_WARNING_TYPE_          2

#define ERROR_INSUFFICIENT_BUFFER_      122u
#define GENERIC_WRITE_                  0x40000000u
#define OPEN_ALWAYS_                    4u
#define FILE_END_                       2u
#define LOG_NAME_CHARACTERS             260
#define RULE_TEXT_CHARACTERS            40      /* "{........-....-....-....-............}" has 38 */

/* SAFER_PATHNAME_IDENTIFICATION (winsafer.h); the other identifications begin in the same way, and
   SAFER_HASH_IDENTIFICATION is the largest of a fixed size. */
typedef struct _SAFER_IDENTIFICATION {
    DWORD      dwIdentificationType;
    DWORD      cbStructSize;
    SAFER_GUID IdentificationGuid;
    FILETIME   lastModified;
    WCHAR      Description[SAFER_MAX_DESCRIPTION_SIZE];
    LPWSTR     ImageName;
    DWORD      dwSaferFlags;
} SAFER_IDENTIFICATION;
#define IDENTIFICATION_HEADER_BYTES     32u
#define HASH_IDENTIFICATION_BYTES       0x478u

__declspec(dllimport) HANDLE WINAPI RegisterEventSourceW(LPCWSTR server, LPCWSTR source);
__declspec(dllimport) BOOL   WINAPI ReportEventW(HANDLE log, WORD type, WORD category, DWORD eventId, PVOID user, WORD strings,
                                                 DWORD dataBytes, LPCWSTR *texts, PVOID data);
__declspec(dllimport) BOOL   WINAPI DeregisterEventSource(HANDLE log);
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, PVOID attributes, DWORD creation, DWORD flags,
                                                HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE file, const void *data, DWORD bytes, DWORD *written, PVOID overlapped);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE file, LONG low, LONG *high, DWORD method);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) PVOID  WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID  WINAPI LocalFree(PVOID memory);

BOOL WINAPI ExAdvapiSaferGetLevelInformation(HANDLE levelHandle, DWORD informationClass, LPVOID buffer, DWORD bufferBytes,
                                             DWORD *neededBytes);

static void __cdecl FormatText(LPWSTR text, DWORD characters, LPCWSTR format, ...)
{
    __builtin_va_list arguments;
    __builtin_va_start(arguments, format);
    ExCoreFormatW(text, (INT)characters, format, (CHAR *)arguments);
    __builtin_va_end(arguments);
}

/* "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" */
static void RuleText(const SAFER_GUID *rule, LPWSTR text)
{
    FormatText(text, RULE_TEXT_CHARACTERS, L"{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", rule->Data1, rule->Data2,
                  rule->Data3, rule->Data4[0], rule->Data4[1], rule->Data4[2], rule->Data4[3], rule->Data4[4], rule->Data4[5],
                  rule->Data4[6], rule->Data4[7]);
}

/*---------------------------------------------------------------------------
  The event.
---------------------------------------------------------------------------*/

/* What the level was found by; LocalAlloc'ed, NULL and the last error otherwise. */
static SAFER_IDENTIFICATION *IdentificationOf(HANDLE levelHandle)
{
    DWORD bytes = HASH_IDENTIFICATION_BYTES, needed = 0;
    SAFER_IDENTIFICATION *identification;

    for (;;) {
        identification = (SAFER_IDENTIFICATION *)LocalAlloc(0x0040 /* LPTR */, bytes);
        if (identification == NULL) return NULL;
        identification->cbStructSize = IDENTIFICATION_HEADER_BYTES;
        if (ExAdvapiSaferGetLevelInformation(levelHandle, SAFER_OBJECT_SINGLE_IDENTIFICATION, identification, bytes, &needed))
            return identification;
        LocalFree(identification);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER_ || needed <= bytes) return NULL;
        bytes = needed;                                 /* a long path in the rule */
    }
}

/* BOOL SaferRecordEventLogEntry(SAFER_LEVEL_HANDLE hLevel, LPCWSTR szTargetPath, LPVOID lpReserved) */
BOOL WINAPI ExAdvapiSaferRecordEventLogEntry(HANDLE levelHandle, LPCWSTR targetPath, LPVOID reserved)
{
    static const WCHAR kSource[] = L"Software Restriction Policies";
    WCHAR ruleText[RULE_TEXT_CHARACTERS];
    SAFER_IDENTIFICATION *identification;
    LPCWSTR texts[3];
    DWORD eventId;
    WORD count = 1;
    HANDLE log;
    (void)reserved;

    identification = IdentificationOf(levelHandle);
    if (identification == NULL) return FALSE;
    RuleText(&identification->IdentificationGuid, ruleText);
    texts[0] = targetPath;
    texts[1] = ruleText;
    texts[2] = NULL;
    if (ExSaferIsSameRule(&identification->IdentificationGuid, &kSaferPublisherRule)) {
        eventId = EVENT_BY_PUBLISHER;
    } else if (ExSaferIsSameRule(&identification->IdentificationGuid, &kSaferDefaultRule)) {
        eventId = EVENT_BY_DEFAULT;
    } else if (identification->dwIdentificationType == SAFER_BY_PATH) {
        eventId = EVENT_BY_PATH;
        texts[2] = identification->ImageName;
        count = 3;
    } else {
        eventId = EVENT_BY_OTHER_RULE;
        count = 2;
    }
    log = targetPath != NULL ? RegisterEventSourceW(NULL, kSource) : NULL;
    if (log != NULL) {
        /* Whether the log takes it -- it may be full -- is not the caller's concern on Windows XP. */
        ReportEventW(log, EVENTLOG_WARNING_TYPE_, 0, eventId, NULL, count, 0, texts, NULL);
        DeregisterEventSource(log);
    }
    LocalFree(identification);
    return log != NULL;
}

/*---------------------------------------------------------------------------
  The log file.
---------------------------------------------------------------------------*/

static LPCWSTR LevelText(DWORD level)
{
    switch (level) {
    case SAFER_LEVELID_DISALLOWED:   return L"Disallowed";
    case SAFER_LEVELID_UNTRUSTED:    return L"Untrusted";
    case SAFER_LEVELID_CONSTRAINED:  return L"Restricted";
    case SAFER_LEVELID_NORMALUSER:   return L"Basic User";
    default:                         return L"Unrestricted";
    }
}

static LPCWSTR RuleKindText(DWORD foundBy)
{
    switch (foundBy) {
    case SAFER_BY_PATH:        return L"path";
    case SAFER_BY_HASH:        return L"hash";
    case SAFER_BY_ZONE:        return L"zone";
    case SAFER_BY_CERTIFICATE: return L"certificate";
    default:                   return L"default";
    }
}

/* The running program's file, without its folder. */
static void OwnName(LPWSTR name, DWORD room)
{
    DWORD length = 0, first, count = 0;
    LPCWSTR path = ExCoreGetProcessImagePath(&length);
    if (path == NULL) length = 0;
    first = length;
    while (first != 0 && path[first - 1] != '\\') first--;
    while (first < length && count < room - 1) name[count++] = path[first++];
    name[count] = 0;
}

void ExSaferLogVerdict(const SAFER_VERDICT *verdict, LPCWSTR imagePath)
{
    static const WCHAR kFormat[] = L"%s (PID = %lu) identified %s as %s using %s rule, Guid = %s\r\n";
    static const WCHAR kUnicodeMark = 0xFEFF;
    WCHAR logName[LOG_NAME_CHARACTERS], ownName[64], ruleText[RULE_TEXT_CHARACTERS];
    DWORD characters, written;
    LPWSTR line;
    HANDLE log;

    if (!ExSaferLogFileName(logName, LOG_NAME_CHARACTERS)) return;
    if (imagePath == NULL) imagePath = L"Default";
    for (characters = 0; imagePath[characters] != 0; characters++) { }
    characters += 256;                                  /* for everything else in the line */
    line = (LPWSTR)LocalAlloc(0, characters * sizeof(WCHAR));
    if (line == NULL) return;
    OwnName(ownName, sizeof(ownName) / sizeof(ownName[0]));
    RuleText(&verdict->Rule, ruleText);
    FormatText(line, characters, kFormat, ownName, GetCurrentProcessId(), imagePath, LevelText(verdict->Level),
                  RuleKindText(verdict->FoundBy), ruleText);
    log = CreateFileW(logName, GENERIC_WRITE_, 0, NULL, OPEN_ALWAYS_, 0, NULL);
    if (log != INVALID_HANDLE_VALUE) {
        WriteFile(log, &kUnicodeMark, sizeof(kUnicodeMark), &written, NULL);
        SetFilePointer(log, 0, NULL, FILE_END_);
        for (characters = 0; line[characters] != 0; characters++) { }
        WriteFile(log, line, characters * sizeof(WCHAR), &written, NULL);
        CloseHandle(log);
    }
    LocalFree(line);
}
