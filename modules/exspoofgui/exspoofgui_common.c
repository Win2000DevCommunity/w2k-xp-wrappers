/*===========================================================================
  exspoofgui_common.c -- what the parts of ExSpoofGui.exe share.
===========================================================================*/
#include "exspoofgui_common.h"

__declspec(dllimport) DWORD WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD capacity);
__declspec(dllimport) DWORD WINAPI GetFileAttributesW(LPCWSTR path);

#define EXG_NO_ATTRIBUTES  0xFFFFFFFFu

ULONG ExgLength(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

void ExgAppend(WCHAR *target, ULONG *position, const WCHAR *text)
{
    while (*text != 0) target[(*position)++] = *text++;
    target[*position] = 0;
}

void ExgAppendAscii(WCHAR *target, ULONG *position, const char *text)
{
    while (*text != 0) target[(*position)++] = (WCHAR)(BYTE)*text++;
    target[*position] = 0;
}

void ExgAppendNumber(WCHAR *target, ULONG *position, unsigned number)
{
    char digits[10];
    int  count = 0;
    do { digits[count++] = (char)('0' + number % 10); number /= 10; } while (number != 0);
    while (count != 0) target[(*position)++] = (WCHAR)digits[--count];
    target[*position] = 0;
}

const WCHAR *ExgBaseName(const WCHAR *path)
{
    const WCHAR *name = path;
    for (; *path != 0; path++) if (*path == '\\' || *path == '/') name = path + 1;
    return name;
}

/*
 * The tools stand in this program's folder, wherever that is; each under the
 * name it is built with, or its short one on a test disc. When neither is
 * there, the first name alone: CreateProcess has its own places to look.
 */
void ExgFindTool(EXG_TOOL tool, WCHAR path[EXG_PATH_CAPACITY])
{
    static const char *const kNames[][2] = {
        { "ExSpoof.exe",     "EXSPOOF.EXE" },
        { "ExCompatCfg.exe", "EXCCFG.EXE" }
    };
    ULONG folderLength, position, i;

    path[0] = 0;
    GetModuleFileNameW(NULL, path, EXG_PATH_CAPACITY - 20);        /* room for the longest name */
    path[EXG_PATH_CAPACITY - 20] = 0;
    folderLength = (ULONG)(ExgBaseName(path) - path);
    for (i = 0; i < 2; i++) {
        position = folderLength;
        ExgAppendAscii(path, &position, kNames[tool][i]);
        if (GetFileAttributesW(path) != EXG_NO_ATTRIBUTES) return;
    }
    position = 0;
    ExgAppendAscii(path, &position, kNames[tool][0]);
}
