/*===========================================================================
  exmsi_condition_hostdriver.c -- host-side driver for ExMsi's conditions
  (modules/exmsi/exmsi_condition.c) and for the question what Windows a package
  asks for (modules/exmsi/exmsi_analysis.c), used by exmsi_condition_hosttest.py.

  One command per line on stdin, one answer line on stdout; texts are hex of
  their UTF-16LE bytes, "-" is an empty one:
    eval CONDITION [NAME=VALUE ...]
        -> "true", "false" or "unknown". A property that is not named is
           unknown; one with the value "-" is not set.
    ask MAJOR MINOR BUILD SERVICEPACK INSTALLED SAMEPRODUCT ANYWINDOWS [CONDITION ...]
        -> "none" or "MAJOR.MINOR.BUILD.SERVICEPACK" for a package with these
           launch conditions. SAMEPRODUCT 0: the file is another product's;
           2: it is no package. ANYWINDOWS 1: the user has asked for a newer
           Windows. No condition: it has no such table.

  Windows Installer's functions for databases stand below as functions over that
  package; every handle has to be closed at the end. Built with gcc -m32 (the
  i386 data model the module is written for) under AddressSanitizer +
  UndefinedBehaviorSanitizer; a condition is allocated at its exact size.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exmsi_private.h"

#define LINE_CAPACITY   200000
#define MANY            64
static const WCHAR kProduct[] = { '{','5','D','0','C','3','A','7','E','-','4','1','B','6','-','4','F','0','B','-','9','E','5','7','-',
                                  '6','B','2','D','1','C','9','F','8','1','0','1','}', 0 };

static WCHAR *Decode(const char *hex)
{
    size_t length = strcmp(hex, "-") == 0 ? 0 : strlen(hex) / 4, i;
    WCHAR *text = malloc((length + 1) * sizeof(WCHAR));
    for (i = 0; i < length; i++) {
        unsigned low, high;
        sscanf(hex + 4 * i, "%2x%2x", &low, &high);
        text[i] = (WCHAR)(low | (high << 8));
    }
    text[length] = 0;
    return text;
}

static int SameText(const WCHAR *first, const WCHAR *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* Windows' order of texts, as far as these tests need it: by letters, and of
   the same letter the small one first. */
int WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second)
{
    for (;; first++, second++) {
        int a = *first >= 'a' && *first <= 'z' ? *first - 32 : *first, b = *second >= 'a' && *second <= 'z' ? *second - 32 : *second;
        if (a != b) return a < b ? -1 : 1;
        if (a == 0) return 0;
    }
}
int WINAPI lstrcmpW(LPCWSTR first, LPCWSTR second)
{
    int order = lstrcmpiW(first, second);
    if (order != 0) return order;
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second ? 0 : *first > *second ? -1 : 1;
}

/*--------------------------------------------------------------- properties */
static WCHAR *g_names[MANY], *g_values[MANY];
static int    g_count;

static BOOL LookUp(void *context, const WCHAR *name, WCHAR *value, ULONG capacity)
{
    int i;
    ULONG k;
    (void)context;
    for (i = 0; i < g_count; i++) {
        if (!SameText(g_names[i], name)) continue;
        for (k = 0; g_values[i][k] != 0 && k + 1 < capacity; k++) value[k] = g_values[i][k];
        value[k] = 0;
        return TRUE;
    }
    return FALSE;
}

/*------------------------------------- a package, and what reads it */
static WCHAR *g_conditions[MANY];
static int    g_conditionCount, g_product, g_isConditionView, g_nextRow, g_open;
enum { DATABASE = 1, VIEW, RECORD };

static UINT WINAPI OpenDatabase(LPCWSTR path, LPCWSTR persist, DWORD *database)
{
    (void)path;
    if (persist != NULL || g_product == 2) return 110;
    *database = DATABASE;
    g_open++;
    return 0;
}
static UINT WINAPI DatabaseOpenView(DWORD database, LPCWSTR query, DWORD *view)
{
    if (database != DATABASE) return 6;
    g_isConditionView = query[8] == 'C';                  /* SELECT `Condition` ... / SELECT `Value` ... */
    if (g_isConditionView && g_conditionCount == 0) return 1615;
    g_nextRow = 0;
    *view = VIEW;
    g_open++;
    return 0;
}
static UINT WINAPI ViewExecute(DWORD view, DWORD parameters) { return view == VIEW && parameters == 0 ? 0 : 6; }
static UINT WINAPI ViewFetch(DWORD view, DWORD *record)
{
    if (view != VIEW) return 6;
    if (g_nextRow >= (g_isConditionView ? g_conditionCount : 1)) return 259;
    g_nextRow++;
    *record = RECORD;
    g_open++;
    return 0;
}
static UINT WINAPI RecordGetString(DWORD record, UINT field, LPWSTR text, DWORD *characters)
{
    const WCHAR *value = g_isConditionView ? g_conditions[g_nextRow - 1] : kProduct;
    DWORD length = 0, i;
    if (record != RECORD || field != 1) return 6;
    while (value[length] != 0) length++;
    if (length >= *characters) { *characters = length; return 234; }
    for (i = 0; i <= length; i++) text[i] = value[i];
    *characters = length;
    return 0;
}
static UINT WINAPI CloseInstallerHandle(DWORD handle) { (void)handle; g_open--; return 0; }

HMODULE WINAPI GetModuleHandleW(LPCWSTR name) { (void)name; return (HMODULE)1; }
FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name)
{
    static const struct { const char *name; void *function; } functions[] = {
        { "MsiOpenDatabaseW", OpenDatabase }, { "MsiDatabaseOpenViewW", DatabaseOpenView }, { "MsiViewExecute", ViewExecute },
        { "MsiViewFetch", ViewFetch }, { "MsiRecordGetStringW", RecordGetString }, { "MsiCloseHandle", CloseInstallerHandle } };
    size_t i;
    (void)module;
    for (i = 0; i < sizeof(functions) / sizeof(functions[0]); i++)
        if (strcmp(functions[i].name, name) == 0) return (FARPROC)functions[i].function;
    return NULL;
}

int main(void)
{
    static char line[LINE_CAPACITY];

    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *command = strtok(line, " \r\n"), *token;
        int i;
        if (command != NULL && strcmp(command, "eval") == 0) {
            static const char *const answers[] = { "false", "true", "unknown" };
            WCHAR *condition = Decode(strtok(NULL, " \r\n"));
            g_count = 0;
            while ((token = strtok(NULL, " \r\n")) != NULL && g_count < MANY) {
                char *value = strchr(token, '=');
                *value++ = 0;
                g_names[g_count] = Decode(token);
                g_values[g_count++] = Decode(value);
            }
            printf("%s\n", answers[ExmEvaluateCondition(condition, LookUp, NULL)]);
            for (i = 0; i < g_count; i++) { free(g_names[i]); free(g_values[i]); }
            free(condition);
        } else if (command != NULL && strcmp(command, "ask") == 0) {
            static const WCHAR other[] = { '{','5','D','0','C','3','A','7','E','}', 0 }, path[] = { 'p', 0 };
            int numbers[7];
            EXM_VERSION version;
            for (i = 0; i < 7; i++) numbers[i] = atoi(strtok(NULL, " \r\n"));
            g_product = numbers[5];
            g_conditionCount = 0;
            while ((token = strtok(NULL, " \r\n")) != NULL && g_conditionCount < MANY) g_conditions[g_conditionCount++] = Decode(token);
            g_open = 0;
            version = ExmVersionPackageAsksFor(path, g_product == 0 ? other : kProduct,
                                               ExmPackVersion(numbers[0], numbers[1], numbers[2], numbers[3]), numbers[4],
                                               numbers[6]);
            if (g_open != 0) printf("LEAK %d\n", g_open);
            else if (version == EXM_NO_VERSION) printf("none\n");
            else printf("%u.%u.%u.%u\n", (unsigned)ExmMajor(version), (unsigned)ExmMinor(version),
                        (unsigned)ExmBuild(version), (unsigned)ExmServicePack(version));
            for (i = 0; i < g_conditionCount; i++) free(g_conditions[i]);
        } else {
            printf("ERR\n");
        }
    }
    return 0;
}
