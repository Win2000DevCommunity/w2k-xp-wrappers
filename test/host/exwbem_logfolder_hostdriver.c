/*===========================================================================
  exwbem_logfolder_hostdriver.c -- the folder of WMI's logs in the registry, on the build
  host: exwbem_logfolder_hosttest.py builds this 32-bit, with the address and undefined
  behaviour sanitizers, and talks to it.

  modules/exwbem/exwbem_logfolder.c runs here with the helpers it has from exwbem.c, and
  with a model of the registry that knows one key with one value. Everything else exwbem.c
  refers to is not there: nothing here calls it.

  One command a line, its words divided by blanks, bytes and texts in hexadecimal digits
  ("-": none). One line for an answer:
      VALUE type bytes           what stands in the registry; type 0: no value: "ok"
      KEY 0|1                    whether the key can be opened: "ok"
      FOLDERS windows system     what %SystemRoot% stands for, and the system folder
                                 (without one there is no telling): "ok"
      START                      the service starts: how many times it has written the value,
                                 its type and its bytes, and how many keys are still open
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "exwbem.h"

#define BYTES_AT_MOST           4096
#define CHARACTERS_AT_MOST      1024
#define THE_KEY                 ((HKEY)0x100)
#define ERROR_FILE_NOT_FOUND_   2
#define ERROR_ACCESS_DENIED_    5
#define ERROR_MORE_DATA_        234

static struct { DWORD Type, Length; BYTE Bytes[BYTES_AT_MOST]; } g_value;
static WCHAR g_windowsFolder[CHARACTERS_AT_MOST], g_systemFolder[CHARACTERS_AT_MOST];
static BOOL  g_canBeOpened = TRUE;
static int   g_openKeys, g_written;

INT lstrlenW(LPCWSTR text) { INT length = 0; while (text[length] != 0) length++; return length; }

static BOOL Same(LPCWSTR first, LPCWSTR second)
{
    while (*first != 0 && *first == *second) first++, second++;
    return *first == *second;
}

/*---------------------------------------------------------------------------
  The registry, and what Windows knows about its folders.
---------------------------------------------------------------------------*/
LONG RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *result)
{
    (void)options;
    if (key != HKEY_LOCAL_MACHINE_ || !Same(subKey, L"SOFTWARE\\Microsoft\\WBEM\\CIMOM")) abort();
    if (access != (KEY_QUERY_VALUE_ | KEY_SET_VALUE_)) abort();
    if (!g_canBeOpened) return ERROR_ACCESS_DENIED_;
    g_openKeys++;
    *result = THE_KEY;
    return 0;
}

LONG RegCloseKey(HKEY key)
{
    if (key != THE_KEY) abort();
    g_openKeys--;
    return 0;
}

LONG RegQueryValueExW(HKEY key, LPCWSTR valueName, PDWORD reserved, PDWORD type, BYTE *data, PDWORD bytes)
{
    DWORD room = bytes != NULL ? *bytes : 0;
    if (key != THE_KEY || reserved != NULL || !Same(valueName, L"Logging Directory")) abort();
    if (g_value.Type == 0) return ERROR_FILE_NOT_FOUND_;
    if (type != NULL) *type = g_value.Type;
    if (bytes != NULL) *bytes = g_value.Length;
    if (data == NULL) return 0;
    if (room < g_value.Length) return ERROR_MORE_DATA_;
    memcpy(data, g_value.Bytes, g_value.Length);
    return 0;
}

LONG RegSetValueExW(HKEY key, LPCWSTR valueName, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes)
{
    if (key != THE_KEY || reserved != 0 || !Same(valueName, L"Logging Directory") || bytes > BYTES_AT_MOST) abort();
    g_value.Type = type;
    g_value.Length = bytes;
    memcpy(g_value.Bytes, data, bytes);
    g_written++;
    return 0;
}

UINT GetSystemDirectoryW(LPWSTR buffer, UINT size)
{
    UINT length = (UINT)lstrlenW(g_systemFolder);
    if (length + 1 > size) return length + 1;
    memcpy(buffer, g_systemFolder, (length + 1) * sizeof(WCHAR));
    return length;
}

/* %SystemRoot% is the only variable there is. */
DWORD ExpandEnvironmentStringsW(LPCWSTR source, LPWSTR destination, DWORD size)
{
    static const WCHAR variable[] = L"%SystemRoot%";
    static WCHAR expanded[2 * CHARACTERS_AT_MOST];
    DWORD length = 0, index;
    while (*source != 0) {
        for (index = 0; variable[index] != 0 && source[index] == variable[index]; index++) { }
        if (variable[index] != 0) { expanded[length++] = *source++; continue; }
        source += index;
        for (index = 0; g_windowsFolder[index] != 0; index++) expanded[length++] = g_windowsFolder[index];
    }
    expanded[length++] = 0;
    if (length <= size) memcpy(destination, expanded, length * sizeof(WCHAR));
    return length;
}

/*---------------------------------------------------------------------------
  The commands.
---------------------------------------------------------------------------*/
static DWORD FromDigits(const char *digits, void *bytes, DWORD room)
{
    DWORD length = 0;
    unsigned byte;
    if (*digits == '-') return 0;
    for (; sscanf(digits, "%2x", &byte) == 1; digits += 2) {
        if (length == room) abort();
        ((BYTE *)bytes)[length++] = (BYTE)byte;
    }
    return length;
}

static void TextFromDigits(const char *digits, WCHAR *text)
{
    text[FromDigits(digits, text, (CHARACTERS_AT_MOST - 1) * sizeof(WCHAR)) / sizeof(WCHAR)] = 0;
}

int main(void)
{
    static char line[4 * BYTES_AT_MOST], first[4 * BYTES_AT_MOST], second[4 * BYTES_AT_MOST];
    DWORD index;
    while (fgets(line, sizeof(line), stdin) != NULL) {
        if (sscanf(line, "VALUE %s %s", first, second) == 2) {
            g_value.Type = (DWORD)atoi(first);
            g_value.Length = FromDigits(second, g_value.Bytes, BYTES_AT_MOST);
            puts("ok");
        } else if (sscanf(line, "KEY %s", first) == 1) {
            g_canBeOpened = atoi(first) != 0;
            puts("ok");
        } else if (sscanf(line, "FOLDERS %s %s", first, second) == 2) {
            TextFromDigits(first, g_windowsFolder);
            TextFromDigits(second, g_systemFolder);
            puts("ok");
        } else if (strncmp(line, "START", 5) == 0) {
            g_written = 0;
            ExwbemWriteLogFolder();
            printf("%d %u ", g_written, (unsigned)g_value.Type);
            for (index = 0; index < g_value.Length; index++) printf("%02x", g_value.Bytes[index]);
            printf("%s %d\n", g_value.Length == 0 ? "-" : "", g_openKeys);
        } else {
            puts("?");
        }
        fflush(stdout);
    }
    return 0;
}
