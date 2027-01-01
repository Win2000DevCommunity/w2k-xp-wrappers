/*===========================================================================
  exuser_shellicons.c -- icons by number that Windows XP's shell32.dll has and
                         Windows 2000's has not.

  Programs, shell extensions and INF files for Windows XP name icons of the system
  as "%SystemRoot%\system32\shell32.dll,-299": a file, and behind the minus the
  number of the resource. Windows XP's shell32.dll has 130 icons more than Windows
  2000's. For one that is not there the shell shows the blank page of an unknown
  file -- as it did for the media player in My Computer, whose folder
  (audiodev.dll) asks for 299.

  Every way to an icon in a file, the shell's own among them, ends in user32's
  PrivateExtractIconsW and PrivateExtractIconExW, or in their forms for names in the
  system's code page. The augmented user32 leads the four here (the originals at its
  aliases, exuser_native.h). Windows 2000's routine is asked first. When it has found
  nothing, and the question was for a resource by its number in the system's
  shell32.dll, it is asked once more, for the same number in ExShell.dll, which has
  pictures of ExWrapper's own for these numbers (modules/exshell/exshell.rc). A
  number nobody has is answered as before.
===========================================================================*/
#include "exuser_native.h"

__declspec(dllimport) UINT WINAPI GetSystemDirectoryW(LPWSTR buffer, UINT characters);
__declspec(dllimport) int  WINAPI CompareStringW(DWORD locale, DWORD flags, LPCWSTR first, int firstLength, LPCWSTR second,
                                                 int secondLength);

typedef HANDLE HICON;
typedef UINT (WINAPI *PRIVATE_EXTRACT_ICONS)(LPCWSTR file, int index, int width, int height, HICON *icons, UINT *numbers,
                                             UINT count, UINT flags);
typedef UINT (WINAPI *PRIVATE_EXTRACT_ICONS_A)(LPCSTR file, int index, int width, int height, HICON *icons, UINT *numbers,
                                               UINT count, UINT flags);
typedef UINT (WINAPI *PRIVATE_EXTRACT_ICON_EX)(LPCWSTR file, int index, HICON *large, HICON *small, UINT count);
typedef UINT (WINAPI *PRIVATE_EXTRACT_ICON_EX_A)(LPCSTR file, int index, HICON *large, HICON *small, UINT count);

#define LOCALE_SYSTEM_DEFAULT_ 0x0800u
#define NORM_IGNORECASE_       0x00000001u
#define CSTR_EQUAL_            2
#define FILE_NOT_FOUND         0xFFFFFFFFu      /* what the routines answer for a file that is not there */
#define PATH_CAPACITY          280              /* MAX_PATH and a file's name */

static BOOL IsSameName(LPCWSTR one, LPCWSTR other)
{
    return CompareStringW(LOCALE_SYSTEM_DEFAULT_, NORM_IGNORECASE_, one, -1, other, -1) == CSTR_EQUAL_;
}

/* Put "<system directory>\<name>" into path; FALSE when it does not fit. */
static BOOL SystemFile(WCHAR path[PATH_CAPACITY], LPCWSTR name)
{
    UINT length = GetSystemDirectoryW(path, PATH_CAPACITY), i;

    if (length == 0 || length >= PATH_CAPACITY) return FALSE;
    if (path[length - 1] != L'\\') path[length++] = L'\\';
    for (i = 0; length + i < PATH_CAPACITY; i++) {
        path[length + i] = name[i];
        if (name[i] == 0) return TRUE;
    }
    return FALSE;
}

/* Whether the question is for a resource of the system's shell32.dll by its
   number; then the file to look in instead is put into other. (Index -1 asks for
   the number of icons, others that are not negative count them.) */
static BOOL IsForShellIcon(LPCWSTR file, int index, WCHAR other[PATH_CAPACITY])
{
    if (file == NULL || index >= -1) return FALSE;
    if (!IsSameName(file, L"shell32.dll") && (!SystemFile(other, L"shell32.dll") || !IsSameName(file, other))) return FALSE;
    return SystemFile(other, L"ExShell.dll");
}

/* The same for a name in the code page of the system. */
static BOOL IsForShellIconA(LPCSTR file, int index, WCHAR other[PATH_CAPACITY])
{
    WCHAR wide[PATH_CAPACITY];
    return file != NULL && index < -1 && ExCoreAnsiToWide(file, -1, wide, PATH_CAPACITY) > 0 && IsForShellIcon(wide, index, other);
}

/* The second question, put to Windows 2000's own routine; what the first one found
   -- nothing -- when this one finds no file. */
static UINT ExtractFromOther(LPCWSTR other, int index, int width, int height, HICON *icons, UINT *numbers, UINT count, UINT flags,
                             UINT found)
{
    PRIVATE_EXTRACT_ICONS extract = (PRIVATE_EXTRACT_ICONS)ExUserNativeRoutine(ExNativePrivateExtractIconsW);
    UINT foundThere = extract != NULL ? extract(other, index, width, height, icons, numbers, count, flags) : FILE_NOT_FOUND;
    return foundThere != FILE_NOT_FOUND ? foundThere : found;
}

static UINT ExtractExFromOther(LPCWSTR other, int index, HICON *large, HICON *small, UINT count, UINT found)
{
    PRIVATE_EXTRACT_ICON_EX extract = (PRIVATE_EXTRACT_ICON_EX)ExUserNativeRoutine(ExNativePrivateExtractIconExW);
    UINT foundThere = extract != NULL ? extract(other, index, large, small, count) : FILE_NOT_FOUND;
    return foundThere != FILE_NOT_FOUND ? foundThere : found;
}

UINT WINAPI ExUserPrivateExtractIconsW(LPCWSTR file, int index, int width, int height, HICON *icons, UINT *numbers, UINT count,
                                       UINT flags)
{
    PRIVATE_EXTRACT_ICONS extract = (PRIVATE_EXTRACT_ICONS)ExUserNativeRoutine(ExNativePrivateExtractIconsW);
    WCHAR other[PATH_CAPACITY];
    UINT found = extract != NULL ? extract(file, index, width, height, icons, numbers, count, flags) : 0;

    if (found != 0 || !IsForShellIcon(file, index, other)) return found;
    return ExtractFromOther(other, index, width, height, icons, numbers, count, flags, found);
}

UINT WINAPI ExUserPrivateExtractIconsA(LPCSTR file, int index, int width, int height, HICON *icons, UINT *numbers, UINT count,
                                       UINT flags)
{
    PRIVATE_EXTRACT_ICONS_A extract = (PRIVATE_EXTRACT_ICONS_A)ExUserNativeRoutine(ExNativePrivateExtractIconsA);
    WCHAR other[PATH_CAPACITY];
    UINT found = extract != NULL ? extract(file, index, width, height, icons, numbers, count, flags) : 0;

    if (found != 0 || !IsForShellIconA(file, index, other)) return found;
    return ExtractFromOther(other, index, width, height, icons, numbers, count, flags, found);
}

UINT WINAPI ExUserPrivateExtractIconExW(LPCWSTR file, int index, HICON *large, HICON *small, UINT count)
{
    PRIVATE_EXTRACT_ICON_EX extract = (PRIVATE_EXTRACT_ICON_EX)ExUserNativeRoutine(ExNativePrivateExtractIconExW);
    WCHAR other[PATH_CAPACITY];
    UINT found = extract != NULL ? extract(file, index, large, small, count) : 0;

    if (found != 0 || !IsForShellIcon(file, index, other)) return found;
    return ExtractExFromOther(other, index, large, small, count, found);
}

UINT WINAPI ExUserPrivateExtractIconExA(LPCSTR file, int index, HICON *large, HICON *small, UINT count)
{
    PRIVATE_EXTRACT_ICON_EX_A extract = (PRIVATE_EXTRACT_ICON_EX_A)ExUserNativeRoutine(ExNativePrivateExtractIconExA);
    WCHAR other[PATH_CAPACITY];
    UINT found = extract != NULL ? extract(file, index, large, small, count) : 0;

    if (found != 0 || !IsForShellIconA(file, index, other)) return found;
    return ExtractExFromOther(other, index, large, small, count, found);
}
