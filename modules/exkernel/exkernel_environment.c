/*============================================================================
 * exkernel_environment.c -- SetEnvironmentStringsW / A, which give a program
 *                           a whole new environment, and
 *                           NeedCurrentDirectoryForExePathW / A, which say
 *                           whether a program is looked for in the current
 *                           directory.
 *
 * WHERE THEY COME FROM
 * --------------------
 * Windows Server 2003 and Windows Vista; Windows XP has neither. The rules
 * are those of Windows Vista's kernel32 and ntdll (6.0.6002, read with their
 * symbols).
 *
 *   SetEnvironmentStringsW(strings)
 *       The strings as GetEnvironmentStringsW gives them: "name=value" one
 *       after the other, each with its NUL, and one NUL more at the end. Every
 *       string needs its '=', looked for from the second character on (the
 *       current directories of the drives are kept as "=C:=C:\..."), and
 *       neither the name nor the value may be longer than 32767 characters. No
 *       string at all, or one that is wrong: ERROR_INVALID_PARAMETER, and the
 *       environment stays as it was. Otherwise the strings become the
 *       program's environment as they are, in their order.
 *   SetEnvironmentStringsA(strings)
 *       The same with characters of the OEM code page -- GetEnvironmentStringsA
 *       gives them in it, on every Windows -- and less than 32768 bytes.
 *   NeedCurrentDirectoryForExePathW / A(name)
 *       TRUE for a name with a backslash, and for any other one unless the
 *       variable NoDefaultCurrentDirectoryInExePath is set, whatever its
 *       value: the way to keep command interpreters from starting what
 *       somebody has put into the current directory.
 *
 * ON WINDOWS 2000
 * ---------------
 * The environment is a block of pages of its own (RtlSetEnvironmentVariable
 * asks for its region's size and frees the region when it moves to a larger
 * one), so the new one gets its own pages, too. RtlSetCurrentEnvironment,
 * which Windows 2000's ntdll has, puts it in place under the lock of the
 * process's environment block, and RtlDestroyEnvironment gives the pages of
 * the one before back.
 *============================================================================*/
#include "excore.h"

#define LONGEST_NAME_OR_VALUE       0x7FFFu
#define ANSI_BLOCK_LIMIT            0x8000u
#define STATUS_INVALID_PARAMETER_   ((NTSTATUS)0xC000000D)
#define MEM_COMMIT_                 0x00001000UL
#define PAGE_READWRITE_             0x00000004UL
#define CP_OEMCP_                   1u
#define NT_CURRENT_PROCESS          ((HANDLE)(LONG_PTR)-1)

__declspec(dllimport) NTSTATUS WINAPI NtAllocateVirtualMemory(HANDLE process, PVOID *baseAddress, ULONG_PTR zeroBits,
                                                              SIZE_T *regionSize, ULONG allocationType, ULONG protect);
__declspec(dllimport) NTSTATUS WINAPI RtlSetCurrentEnvironment(PVOID environment, PVOID *previousEnvironment);
__declspec(dllimport) NTSTATUS WINAPI RtlDestroyEnvironment(PVOID environment);

__declspec(dllimport) int    WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR text, int length,
                                                        LPWSTR wideText, int wideLength);
__declspec(dllimport) DWORD  WINAPI GetEnvironmentVariableW(LPCWSTR name, LPWSTR value, DWORD size);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

/* How many characters the block has, its last NUL included; 0 when it is not a
   block of "name=value" strings. */
static SIZE_T CharactersOfBlock(LPCWSTR strings)
{
    LPCWSTR string = strings;

    if (*string == 0) return 0;
    while (*string != 0) {
        SIZE_T length = 0, equalSign = 0;
        while (string[length] != 0) {
            if (equalSign == 0 && length >= 1 && string[length] == '=') equalSign = length;
            length++;
        }
        if (equalSign == 0 || equalSign > LONGEST_NAME_OR_VALUE || length - equalSign - 1 > LONGEST_NAME_OR_VALUE)
            return 0;
        string += length + 1;
    }
    return (SIZE_T)(string - strings) + 1;
}

/* A copy of the block becomes the process's environment. */
static BOOL ReplaceEnvironment(LPCWSTR strings, SIZE_T characters)
{
    PVOID newEnvironment = NULL, previousEnvironment = NULL;
    SIZE_T regionSize = characters * sizeof(WCHAR), index;

    if (NtAllocateVirtualMemory(NT_CURRENT_PROCESS, &newEnvironment, 0, &regionSize, MEM_COMMIT_, PAGE_READWRITE_) < 0)
        return FALSE;
    for (index = 0; index < characters; index++) ((WCHAR *)newEnvironment)[index] = strings[index];
    if (RtlSetCurrentEnvironment(newEnvironment, &previousEnvironment) < 0) {
        RtlDestroyEnvironment(newEnvironment);
        return FALSE;
    }
    if (previousEnvironment != NULL) RtlDestroyEnvironment(previousEnvironment);
    return TRUE;
}

/* Any failure is an invalid parameter, as on Windows Vista. */
static BOOL InvalidParameter(void)
{
    ExCoreSetLastErrorFromNtStatus(STATUS_INVALID_PARAMETER_);
    return FALSE;
}

BOOL WINAPI ExKernelSetEnvironmentStringsW(LPWSTR strings)
{
    SIZE_T characters = CharactersOfBlock(strings);
    if (characters == 0 || !ReplaceEnvironment(strings, characters)) return InvalidParameter();
    return TRUE;
}

BOOL WINAPI ExKernelSetEnvironmentStringsA(LPSTR strings)
{
    LPCSTR string = strings;
    SIZE_T bytes, characters;
    LPWSTR wideStrings;
    BOOL replaced = FALSE;

    /* The '=' is looked for in the bytes, before anything is converted. */
    if (*string == 0) return InvalidParameter();
    while (*string != 0) {
        SIZE_T length = 0, equalSign = 0;
        for (; string[length] != 0; length++)
            if (equalSign == 0 && length >= 1 && string[length] == '=') equalSign = length;
        if (equalSign == 0) return InvalidParameter();
        string += length + 1;
    }
    bytes = (SIZE_T)(string - strings) + 1;
    if (bytes >= ANSI_BLOCK_LIMIT) return InvalidParameter();

    wideStrings = (LPWSTR)HeapAlloc(GetProcessHeap(), 0, bytes * sizeof(WCHAR));
    if (wideStrings == NULL) return InvalidParameter();
    characters = (SIZE_T)MultiByteToWideChar(CP_OEMCP_, 0, strings, (int)bytes, wideStrings, (int)bytes);
    if (characters != 0) replaced = ReplaceEnvironment(wideStrings, characters);
    HeapFree(GetProcessHeap(), 0, wideStrings);
    return replaced ? TRUE : InvalidParameter();
}

/* A program without a path in its name may come from the current directory. */
static BOOL IsCurrentDirectoryAllowed(void)
{
    static const WCHAR kVariableName[] = {
        'N','o','D','e','f','a','u','l','t','C','u','r','r','e','n','t','D','i','r','e','c','t','o','r','y',
        'I','n','E','x','e','P','a','t','h', 0
    };
    DWORD lastError = GetLastError();
    WCHAR value[2];
    BOOL isSet;

    /* An empty value counts, too: its length is 0 then, without an error. */
    SetLastError(0);
    isSet = GetEnvironmentVariableW(kVariableName, value, 2) != 0 || GetLastError() == 0;
    SetLastError(lastError);
    return !isSet;
}

BOOL WINAPI ExKernelNeedCurrentDirectoryForExePathW(LPCWSTR programName)
{
    for (; *programName != 0; programName++)
        if (*programName == '\\') return TRUE;
    return IsCurrentDirectoryAllowed();
}

BOOL WINAPI ExKernelNeedCurrentDirectoryForExePathA(LPCSTR programName)
{
    for (; *programName != 0; programName++)
        if (*programName == '\\') return TRUE;
    return IsCurrentDirectoryAllowed();
}
