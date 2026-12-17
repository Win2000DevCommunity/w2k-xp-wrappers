/*===========================================================================
  exadvapi_wtssession_hostdriver.c -- runs ExAdvapi's Terminal Services
  session functions (modules/exadvapi/exadvapi_wtssession.c:
  WTSEnumerateSessionsW / A, WTSQuerySessionInformationW / A) on the build
  host, for test/host/exadvapi_wtssession_hosttest.py.

  What the module asks of Windows is played by this driver:
      SharedUserData's suite mask   g_suiteMask (the module reads it through
                                    EXWTS_SUITE_MASK, defined on the command
                                    line); VER_SUITE_TERMINAL = a terminal
                                    server runs
      LocalAlloc / LocalFree        calloc / free, each block's flags and size
                                    recorded and tracked while live;
                                    "failalloc" makes LocalAlloc fail
      GetModuleHandleW /            wtsapi32.dll, whose ordinals 1100..1103
      GetProcAddress                are Windows 2000's own functions (native
                                    stand-ins that count their calls and
                                    answer FALSE with NATIVE_ERROR);
                                    "noaliases": no such ordinals, and the
                                    names resolve to the module's own entry
                                    points (a wtsapi32 that forwards without
                                    keeping its originals); "nomodule":
                                    wtsapi32 not loaded
      ProcessIdToSessionId          the caller's session (a command argument)
      WideCharToMultiByte           a synthetic ANSI code page (mirrored by
                                    the Python model): single-byte -- a
                                    character below 0x100 is that byte, any
                                    other '?'; double-byte -- a character
                                    below 0x80 is that byte, any other the two
                                    bytes 0x81, (character & 0xFF)
      ExCoreReadSessionUser         the console session's record (a command
                                    argument): none (the logon prompt), or a
                                    state with a user and a domain

  One command per line on stdin, one reply line on stdout:
      enum <W|A> <server> <reserved> <version> <sessions> <count> <suite> <record> <options>
      query <W|A> <server> <session> <class> <buffer> <bytes> <suite> <caller> <record> <codepage> <options>
  <server>, <reserved>, <version>, <session>, <class>, <suite>, <caller>: hex;
  <sessions>, <count>, <buffer>, <bytes>: "ok" or "null" (the output pointer
  passed or not); <record>: "none" or <state>:<user>:<domain> (state hex,
  names as UTF-16LE hex, "-" for empty); <codepage>: sbcs | dbcs; <options>:
  a comma list ("-" for none) of failalloc, noaliases, nomodule.

  Replies:
      enum:  result=<0|1> error=<hex> count=<hex|untouched> sessions=<untouched|null|block>
             entries=<id>:<namehex>:<state>;... allocations=<flags>:<size>;... native=<n> live=<n>
      query: result=<0|1> error=<hex> bytes=<hex|untouched> buffer=<untouched|block|other>
             data=<hex|-> allocations=<flags>:<size>;... native=<n> live=<n>
  The last error is set to MARKER_ERROR before every call, so an error the
  function leaves alone shows as that value. A returned block is checked (the
  names inside it) and freed as WTSFreeMemory frees it (LocalFree); "live"
  counts the blocks still allocated afterwards -- a leak when not 0.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "excore.h"
#include "exsession.h"

/* The module under test. */
typedef struct { DWORD SessionId; LPWSTR pWinStationName; DWORD State; } HOST_SESSION_INFOW;
typedef struct { DWORD SessionId; LPSTR  pWinStationName; DWORD State; } HOST_SESSION_INFOA;
BOOL WINAPI ExAdvapiWTSEnumerateSessionsW(HANDLE, DWORD, DWORD, HOST_SESSION_INFOW **, DWORD *);
BOOL WINAPI ExAdvapiWTSEnumerateSessionsA(HANDLE, DWORD, DWORD, HOST_SESSION_INFOA **, DWORD *);
BOOL WINAPI ExAdvapiWTSQuerySessionInformationW(HANDLE, DWORD, DWORD, LPWSTR *, DWORD *);
BOOL WINAPI ExAdvapiWTSQuerySessionInformationA(HANDLE, DWORD, DWORD, LPSTR *, DWORD *);

#define MARKER_ERROR        0x0BADF00Du    /* set before every call            */
#define NATIVE_ERROR        0x00004E41u    /* what the native stand-ins answer  */
#define UNTOUCHED_POINTER   ((void *)(ULONG_PTR)0x13579BDFu)
#define UNTOUCHED_COUNT     0x2468ACE0u
#define FAKE_WTSAPI32       ((HMODULE)(ULONG_PTR)0x76F50000u)
#define FIRST_ALIAS_ORDINAL 1100
#define MAX_BLOCKS          32

/*---------------------------------------------------------------------------
  The environment one command sets up.
---------------------------------------------------------------------------*/
DWORD g_suiteMask;                         /* EXWTS_SUITE_MASK reads this */
static DWORD g_callerSession;
static int   g_recordPresent;
static EXSESSION_USER g_record;
static int   g_doubleByteCodePage;
static int   g_failAllocation, g_noAliases, g_noModule;
static int   g_nativeCalls;
static DWORD g_lastError;

static struct { void *start; size_t bytes; } g_blocks[MAX_BLOCKS];
static char  g_allocations[512];
static size_t g_allocationsLength;

/*---------------------------------------------------------------------------
  Windows, as the module sees it.
---------------------------------------------------------------------------*/
DWORD WINAPI GetLastError(void) { return g_lastError; }
void  WINAPI SetLastError(DWORD error) { g_lastError = error; }
DWORD WINAPI GetCurrentProcessId(void) { return 0x4D2; }

BOOL WINAPI ProcessIdToSessionId(DWORD processId, DWORD *sessionId)
{
    (void)processId;
    *sessionId = g_callerSession;
    return TRUE;
}

LONG WINAPI InterlockedExchange(LONG volatile *target, LONG value)
{
    LONG previous = *target;
    *target = value;
    return previous;
}

HANDLE WINAPI LocalAlloc(UINT flags, SIZE_T bytes)
{
    int index;
    void *block;
    if (g_failAllocation) return NULL;
    block = calloc(1, bytes ? bytes : 1);
    if (!block) return NULL;
    if (flags != 0x40) memset(block, 0xCD, bytes);       /* only LMEM_ZEROINIT promises zeros */
    for (index = 0; index < MAX_BLOCKS; index++)
        if (g_blocks[index].start == NULL) { g_blocks[index].start = block; g_blocks[index].bytes = bytes; break; }
    g_allocationsLength += (size_t)snprintf(g_allocations + g_allocationsLength,
                                            sizeof(g_allocations) - g_allocationsLength, "%s%x:%lu",
                                            g_allocationsLength ? ";" : "", flags, (unsigned long)bytes);
    return (HANDLE)block;
}

HANDLE WINAPI LocalFree(HANDLE memory)
{
    int index;
    for (index = 0; index < MAX_BLOCKS; index++)
        if (g_blocks[index].start == memory) { g_blocks[index].start = NULL; free(memory); return NULL; }
    fprintf(stderr, "LocalFree of a pointer LocalAlloc never returned\n");
    abort();
}

static int LiveBlocks(void)
{
    int index, live = 0;
    for (index = 0; index < MAX_BLOCKS; index++) if (g_blocks[index].start) live++;
    return live;
}

static size_t BlockBytes(const void *start)
{
    int index;
    for (index = 0; index < MAX_BLOCKS; index++) if (g_blocks[index].start == start) return g_blocks[index].bytes;
    return 0;
}

/* The native stand-ins: Windows 2000's own functions, which here only count
   their calls and refuse. */
static BOOL WINAPI NativeEnumerate(HANDLE s, DWORD r, DWORD v, void **o, DWORD *c)
{ (void)s; (void)r; (void)v; (void)o; (void)c; g_nativeCalls++; g_lastError = NATIVE_ERROR; return FALSE; }
static BOOL WINAPI NativeQuery(HANDLE s, DWORD i, DWORD k, void **o, DWORD *b)
{ (void)s; (void)i; (void)k; (void)o; (void)b; g_nativeCalls++; g_lastError = NATIVE_ERROR; return FALSE; }

static int SameAsciiIgnoringCase(LPCWSTR wide, const char *ascii)
{
    for (; *wide && *ascii; wide++, ascii++) {
        WCHAR a = *wide; char b = *ascii;
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != (WCHAR)b) return 0;
    }
    return *wide == 0 && *ascii == 0;
}

HMODULE WINAPI GetModuleHandleW(LPCWSTR name)
{
    if (g_noModule || name == NULL || !SameAsciiIgnoringCase(name, "wtsapi32.dll")) return NULL;
    return FAKE_WTSAPI32;
}

FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name)
{
    ULONG_PTR value = (ULONG_PTR)name;
    if (module != FAKE_WTSAPI32) return NULL;
    if (value < 0x10000) {                                     /* by ordinal */
        if (g_noAliases) return NULL;
        if (value == FIRST_ALIAS_ORDINAL || value == FIRST_ALIAS_ORDINAL + 1) return (FARPROC)NativeEnumerate;
        if (value == FIRST_ALIAS_ORDINAL + 2 || value == FIRST_ALIAS_ORDINAL + 3) return (FARPROC)NativeQuery;
        return NULL;
    }
    /* By name: a wtsapi32 that forwards the name to ExAdvapi resolves it to
       the module's own entry point. */
    if (!strcmp(name, "WTSEnumerateSessionsW")) return (FARPROC)ExAdvapiWTSEnumerateSessionsW;
    if (!strcmp(name, "WTSEnumerateSessionsA")) return (FARPROC)ExAdvapiWTSEnumerateSessionsA;
    if (!strcmp(name, "WTSQuerySessionInformationW")) return (FARPROC)ExAdvapiWTSQuerySessionInformationW;
    if (!strcmp(name, "WTSQuerySessionInformationA")) return (FARPROC)ExAdvapiWTSQuerySessionInformationA;
    return NULL;
}

int WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide, int wideLength, LPSTR multiByte,
                               int multiByteLength, LPCSTR defaultChar, BOOL *usedDefaultChar)
{
    unsigned char converted[1024];
    int count = 0, index, length = wideLength;
    (void)codePage; (void)flags; (void)defaultChar; (void)usedDefaultChar;
    if (length < 0) { length = 0; while (wide[length]) length++; length++; }      /* the NUL included */
    for (index = 0; index < length && count < (int)sizeof(converted) - 2; index++) {
        WCHAR character = wide[index];
        if (!g_doubleByteCodePage) converted[count++] = character < 0x100 ? (unsigned char)character : '?';
        else if (character < 0x80) converted[count++] = (unsigned char)character;
        else { converted[count++] = 0x81; converted[count++] = (unsigned char)(character & 0xFF); }
    }
    if (multiByteLength == 0) return count;
    if (count > multiByteLength) { g_lastError = 122; return 0; }                /* ERROR_INSUFFICIENT_BUFFER */
    memcpy(multiByte, converted, (size_t)count);
    return count;
}

BOOL WINAPI ExCoreReadSessionUser(DWORD sessionId, struct _EXSESSION_USER *user)
{
    user->ConnectState = WTSConnected_;
    user->UserName[0] = 0;
    user->DomainName[0] = 0;
    if (sessionId == 0 && g_recordPresent) *user = g_record;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Command parsing and replies.
---------------------------------------------------------------------------*/
static unsigned long Hex(const char *token) { return strtoul(token, NULL, 16); }

/* UTF-16LE hex ("-" for empty) into a NUL-terminated wide string. */
static void WideFromHex(const char *hex, WCHAR *out, size_t capacity)
{
    size_t count = 0;
    if (strcmp(hex, "-") != 0) {
        while (hex[0] && hex[1] && hex[2] && hex[3] && count + 1 < capacity) {
            char pair[3] = { 0 };
            unsigned low, high;
            pair[0] = hex[0]; pair[1] = hex[1]; low = (unsigned)strtoul(pair, NULL, 16);
            pair[0] = hex[2]; pair[1] = hex[3]; high = (unsigned)strtoul(pair, NULL, 16);
            out[count++] = (WCHAR)(low | (high << 8));
            hex += 4;
        }
    }
    out[count] = 0;
}

static void ParseRecord(const char *text)
{
    char copy[4096], *state, *user, *domain;
    g_recordPresent = 0;
    if (!strcmp(text, "none")) return;
    snprintf(copy, sizeof(copy), "%s", text);
    state = strtok(copy, ":"); user = strtok(NULL, ":"); domain = strtok(NULL, ":");
    if (!state || !user || !domain) return;
    g_record.ConnectState = (DWORD)Hex(state);
    WideFromHex(user, g_record.UserName, EXSESSION_MAXIMUM_USER_NAME + 1);
    WideFromHex(domain, g_record.DomainName, EXSESSION_MAXIMUM_DOMAIN_NAME + 1);
    g_recordPresent = 1;
}

static void ParseOptions(const char *text)
{
    g_failAllocation = strstr(text, "failalloc") != NULL;
    g_noAliases = strstr(text, "noaliases") != NULL;
    g_noModule = strstr(text, "nomodule") != NULL;
}

static void BeginCommand(void)
{
    g_allocationsLength = 0;
    g_allocations[0] = 0;
    g_nativeCalls = 0;
    g_lastError = MARKER_ERROR;
}

static void PrintHex(const void *data, size_t bytes)
{
    size_t index;
    if (bytes == 0) { printf("-"); return; }
    for (index = 0; index < bytes; index++) printf("%02x", ((const unsigned char *)data)[index]);
}

static void Enumerate(char **tokens)
{
    int wide = tokens[1][0] == 'W';
    HANDLE server = (HANDLE)(ULONG_PTR)Hex(tokens[2]);
    DWORD reserved = (DWORD)Hex(tokens[3]), version = (DWORD)Hex(tokens[4]);
    void *sessions = UNTOUCHED_POINTER;
    DWORD count = UNTOUCHED_COUNT, index;
    BOOL result;

    g_suiteMask = (DWORD)Hex(tokens[7]);
    ParseRecord(tokens[8]);
    ParseOptions(tokens[9]);
    BeginCommand();
    if (wide)
        result = ExAdvapiWTSEnumerateSessionsW(server, reserved, version,
                                               strcmp(tokens[5], "ok") ? NULL : (HOST_SESSION_INFOW **)&sessions,
                                               strcmp(tokens[6], "ok") ? NULL : &count);
    else
        result = ExAdvapiWTSEnumerateSessionsA(server, reserved, version,
                                               strcmp(tokens[5], "ok") ? NULL : (HOST_SESSION_INFOA **)&sessions,
                                               strcmp(tokens[6], "ok") ? NULL : &count);
    printf("result=%d error=%x count=", result ? 1 : 0, (unsigned)g_lastError);
    if (count == UNTOUCHED_COUNT) printf("untouched"); else printf("%x", (unsigned)count);
    printf(" sessions=%s entries=", sessions == UNTOUCHED_POINTER ? "untouched" : sessions == NULL ? "null" : "block");
    if (result && sessions != UNTOUCHED_POINTER && sessions != NULL) {
        size_t blockBytes = BlockBytes(sessions);
        const BYTE *blockEnd = (const BYTE *)sessions + blockBytes;
        for (index = 0; index < count; index++) {
            DWORD id, state;
            const BYTE *name;
            size_t nameBytes = 0;
            if (wide) {
                HOST_SESSION_INFOW *entry = (HOST_SESSION_INFOW *)sessions + index;
                id = entry->SessionId; state = entry->State; name = (const BYTE *)entry->pWinStationName;
                if (name < (const BYTE *)sessions || name >= blockEnd) { printf("outside"); break; }
                while (name + nameBytes + 1 < blockEnd && (name[nameBytes] || name[nameBytes + 1])) nameBytes += 2;
            } else {
                HOST_SESSION_INFOA *entry = (HOST_SESSION_INFOA *)sessions + index;
                id = entry->SessionId; state = entry->State; name = (const BYTE *)entry->pWinStationName;
                if (name < (const BYTE *)sessions || name >= blockEnd) { printf("outside"); break; }
                while (name + nameBytes < blockEnd && name[nameBytes]) nameBytes++;
            }
            printf("%s%x:", index ? ";" : "", (unsigned)id);
            PrintHex(name, nameBytes);
            printf(":%x", (unsigned)state);
        }
        LocalFree(sessions);
    } else {
        printf("-");
    }
    printf(" allocations=%s native=%d live=%d\n", g_allocationsLength ? g_allocations : "-", g_nativeCalls,
           LiveBlocks());
}

static void Query(char **tokens)
{
    int wide = tokens[1][0] == 'W';
    HANDLE server = (HANDLE)(ULONG_PTR)Hex(tokens[2]);
    DWORD session = (DWORD)Hex(tokens[3]), infoClass = (DWORD)Hex(tokens[4]);
    void *buffer = UNTOUCHED_POINTER;
    DWORD bytes = UNTOUCHED_COUNT;
    BOOL result;

    g_suiteMask = (DWORD)Hex(tokens[7]);
    g_callerSession = (DWORD)Hex(tokens[8]);
    ParseRecord(tokens[9]);
    g_doubleByteCodePage = !strcmp(tokens[10], "dbcs");
    ParseOptions(tokens[11]);
    BeginCommand();
    if (wide)
        result = ExAdvapiWTSQuerySessionInformationW(server, session, infoClass,
                                                     strcmp(tokens[5], "ok") ? NULL : (LPWSTR *)&buffer,
                                                     strcmp(tokens[6], "ok") ? NULL : &bytes);
    else
        result = ExAdvapiWTSQuerySessionInformationA(server, session, infoClass,
                                                     strcmp(tokens[5], "ok") ? NULL : (LPSTR *)&buffer,
                                                     strcmp(tokens[6], "ok") ? NULL : &bytes);
    printf("result=%d error=%x bytes=", result ? 1 : 0, (unsigned)g_lastError);
    if (bytes == UNTOUCHED_COUNT) printf("untouched"); else printf("%x", (unsigned)bytes);
    printf(" buffer=%s data=", buffer == UNTOUCHED_POINTER ? "untouched" : BlockBytes(buffer) ? "block" : "other");
    if (result && buffer != UNTOUCHED_POINTER && BlockBytes(buffer)) {
        size_t shown = bytes <= BlockBytes(buffer) ? bytes : BlockBytes(buffer);
        PrintHex(buffer, shown);
        LocalFree(buffer);
    } else {
        printf("-");
    }
    printf(" allocations=%s native=%d live=%d\n", g_allocationsLength ? g_allocations : "-", g_nativeCalls,
           LiveBlocks());
}

int main(void)
{
    char line[8192];
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin)) {
        char *tokens[16];
        int count = 0;
        char *token = strtok(line, " \r\n");
        while (token && count < 16) { tokens[count++] = token; token = strtok(NULL, " \r\n"); }
        if (count == 10 && !strcmp(tokens[0], "enum")) Enumerate(tokens);
        else if (count == 12 && !strcmp(tokens[0], "query")) Query(tokens);
        else printf("bad command\n");
    }
    return 0;
}
