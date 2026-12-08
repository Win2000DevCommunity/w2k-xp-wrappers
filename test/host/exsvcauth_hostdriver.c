/*============================================================================
 * exsvcauth_hostdriver.c -- host test driver for the LSA package-list editing
 * in modules/exsvcauth/exsvcauth_client.c:
 *
 *     ExRegisterServiceAuthPackage    add "ExW2kSvc" to lsass's list
 *     ExUnregisterServiceAuthPackage  take it out again (the uninstall)
 *
 * The functions under test are compiled unchanged; this driver supplies the
 * advapi32 registry calls they import, over ONE in-memory value standing for
 *     HKLM\SYSTEM\CurrentControlSet\Control\Lsa  "Authentication Packages"
 * and checks that they open exactly that key and value (any other name is a
 * test failure, reported as "bad-key" / "bad-value"). The loader and process
 * calls the rest of the file imports are present only so it links; nothing
 * under test calls them.
 *
 * Protocol: one command per line on stdin, one reply line on stdout.
 *   set <type> <hex>    the value exists with this registry type and data
 *                       ("-" for no bytes)
 *   clear               the value does not exist
 *   failopen <code>     RegOpenKeyExW returns <code> (0 = succeed again)
 *   failset <code>      RegSetValueExW / RegDeleteValueW return <code>
 *   register            call ExRegisterServiceAuthPackage
 *   unregister          call ExUnregisterServiceAuthPackage
 *   get                 report the value only
 * Reply to register / unregister / get:
 *   "<return code> <type>:<hex>"  or  "<return code> absent"
 * (get reports 0 as its return code). Every opened key must be closed again;
 * a leaked handle is reported as "leak".
 *============================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "excore.h"

LONG WINAPI ExRegisterServiceAuthPackage(void);
LONG WINAPI ExUnregisterServiceAuthPackage(void);

/*---------------------------------------------------------------------------
  The emulated registry value.
---------------------------------------------------------------------------*/
#define FAKE_KEY_HANDLE     ((HANDLE)(ULONG_PTR)0x4C534121u)   /* "LSA!" */
#define FAKE_MAX_DATA       4096u
#define ERROR_FILE_NOT_FOUND_CODE  2L
#define ERROR_MORE_DATA_CODE       234L

static int           g_valueExists;
static DWORD         g_valueType;
static unsigned char g_valueData[FAKE_MAX_DATA];
static DWORD         g_valueBytes;
static LONG          g_openResult;          /* forced RegOpenKeyExW result      */
static LONG          g_setResult;           /* forced RegSetValueExW result     */
static int           g_openHandles;         /* opened and not yet closed        */
static int           g_badKey, g_badValue;  /* the code asked for another name  */

/* Compare a UTF-16 string with an ASCII literal, ignoring case. */
static int WideEqualsAsciiNoCase(const WCHAR *wide, const char *ascii)
{
    for (;; wide++, ascii++) {
        unsigned int a = *wide, b = (unsigned char)*ascii;
        if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
        if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
        if (a != b) return 0;
        if (a == 0) return 1;
    }
}

static int IsTheValue(const WCHAR *name)
{
    if (name != NULL && WideEqualsAsciiNoCase(name, "Authentication Packages")) return 1;
    g_badValue = 1;
    return 0;
}

LONG WINAPI RegOpenKeyExW(HANDLE root, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *result)
{
    (void)options; (void)access;
    if (root != (HANDLE)(ULONG_PTR)0x80000002u ||
        !WideEqualsAsciiNoCase(subKey, "SYSTEM\\CurrentControlSet\\Control\\Lsa")) {
        g_badKey = 1;
        return ERROR_FILE_NOT_FOUND_CODE;
    }
    if (g_openResult != 0) return g_openResult;
    *result = FAKE_KEY_HANDLE;
    g_openHandles++;
    return 0;
}

LONG WINAPI RegQueryValueExW(HANDLE key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data, PDWORD bytes)
{
    (void)reserved;
    if (key != FAKE_KEY_HANDLE) { g_badKey = 1; return 6L; }
    if (!IsTheValue(name) || !g_valueExists) return ERROR_FILE_NOT_FOUND_CODE;
    if (type != NULL) *type = g_valueType;
    if (data == NULL) { *bytes = g_valueBytes; return 0; }
    if (*bytes < g_valueBytes) { *bytes = g_valueBytes; return ERROR_MORE_DATA_CODE; }
    memcpy(data, g_valueData, g_valueBytes);
    *bytes = g_valueBytes;
    return 0;
}

LONG WINAPI RegSetValueExW(HANDLE key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes)
{
    (void)reserved;
    if (key != FAKE_KEY_HANDLE) { g_badKey = 1; return 6L; }
    if (!IsTheValue(name)) return ERROR_FILE_NOT_FOUND_CODE;
    if (g_setResult != 0) return g_setResult;
    if (bytes > FAKE_MAX_DATA) return 1450L;               /* insufficient resources */
    memcpy(g_valueData, data, bytes);
    g_valueBytes = bytes;
    g_valueType = type;
    g_valueExists = 1;
    return 0;
}

LONG WINAPI RegDeleteValueW(HANDLE key, LPCWSTR name)
{
    if (key != FAKE_KEY_HANDLE) { g_badKey = 1; return 6L; }
    if (!IsTheValue(name)) return ERROR_FILE_NOT_FOUND_CODE;
    if (g_setResult != 0) return g_setResult;
    if (!g_valueExists) return ERROR_FILE_NOT_FOUND_CODE;
    g_valueExists = 0;
    g_valueBytes = 0;
    return 0;
}

LONG WINAPI RegCloseKey(HANDLE key)
{
    if (key != FAKE_KEY_HANDLE) { g_badKey = 1; return 6L; }
    g_openHandles--;
    return 0;
}

/* Imported by the rest of exsvcauth_client.c (the logon driver); never
   reached by the functions under test. */
HANDLE  WINAPI LoadLibraryW(LPCWSTR name)          { (void)name; return NULL; }
FARPROC WINAPI GetProcAddress(HANDLE module, LPCSTR name) { (void)module; (void)name; return NULL; }
BOOL    WINAPI FreeLibrary(HANDLE module)          { (void)module; return TRUE; }
BOOL    WINAPI CloseHandle(HANDLE handle)          { (void)handle; return TRUE; }
struct _EXC_STARTUPINFOW;
struct _EXC_PROCESS_INFORMATION;
BOOL WINAPI CreateProcessAsUserW(HANDLE token, LPCWSTR application, LPWSTR commandLine,
                                 void *processAttributes, void *threadAttributes, BOOL inherit,
                                 DWORD flags, void *environment, LPCWSTR directory,
                                 struct _EXC_STARTUPINFOW *startup, struct _EXC_PROCESS_INFORMATION *info)
{
    (void)token; (void)application; (void)commandLine; (void)processAttributes;
    (void)threadAttributes; (void)inherit; (void)flags; (void)environment;
    (void)directory; (void)startup; (void)info;
    return FALSE;
}

/*---------------------------------------------------------------------------
  Protocol.
---------------------------------------------------------------------------*/
static int HexValue(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void Reply(LONG returnCode)
{
    DWORD i;
    if (g_badKey)          { printf("bad-key\n");   g_badKey = 0;   return; }
    if (g_badValue)        { printf("bad-value\n"); g_badValue = 0; return; }
    if (g_openHandles != 0){ printf("leak\n");      g_openHandles = 0; return; }
    if (!g_valueExists)    { printf("%ld absent\n", (long)returnCode); return; }
    printf("%ld %lu:", (long)returnCode, (unsigned long)g_valueType);
    if (g_valueBytes == 0) printf("-");
    for (i = 0; i < g_valueBytes; i++) printf("%02x", g_valueData[i]);
    printf("\n");
}

int main(void)
{
    static char line[2 * FAKE_MAX_DATA + 64];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char command[32];
        line[strcspn(line, "\r\n")] = 0;
        if (sscanf(line, "%31s", command) != 1) continue;

        if (strcmp(command, "set") == 0) {
            unsigned long type = 0;
            char hex[2 * FAKE_MAX_DATA + 2];
            size_t i, n;
            if (sscanf(line + 3, "%lu %8193s", &type, hex) != 2) { printf("syntax\n"); fflush(stdout); continue; }
            n = (strcmp(hex, "-") == 0) ? 0 : strlen(hex);
            for (i = 0; i + 1 < n && i / 2 < FAKE_MAX_DATA; i += 2)
                g_valueData[i / 2] = (unsigned char)(HexValue(hex[i]) * 16 + HexValue(hex[i + 1]));
            g_valueBytes = (DWORD)(n / 2);
            g_valueType = (DWORD)type;
            g_valueExists = 1;
            printf("ok\n");
        } else if (strcmp(command, "clear") == 0) {
            g_valueExists = 0;
            g_valueBytes = 0;
            printf("ok\n");
        } else if (strcmp(command, "failopen") == 0) {
            g_openResult = strtol(line + 8, NULL, 10);
            printf("ok\n");
        } else if (strcmp(command, "failset") == 0) {
            g_setResult = strtol(line + 7, NULL, 10);
            printf("ok\n");
        } else if (strcmp(command, "register") == 0) {
            Reply(ExRegisterServiceAuthPackage());
        } else if (strcmp(command, "unregister") == 0) {
            Reply(ExUnregisterServiceAuthPackage());
        } else if (strcmp(command, "get") == 0) {
            Reply(0);
        } else {
            printf("unknown\n");
        }
        fflush(stdout);
    }
    return 0;
}
