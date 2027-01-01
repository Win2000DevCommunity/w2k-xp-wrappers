/*============================================================================
 * exntdll_ntpath.c -- RtlNtPathNameToDosPathName: the name of a file as programs
 * write it, made of the name the kernel uses.
 *
 * Programs write C:\Folder\File and \\Server\Share\File; what the kernel opens is
 * \??\C:\Folder\File and \??\UNC\Server\Share\File. RtlDosPathNameToNtPathName_U
 * goes the one way, in every Windows; since Windows XP ntdll has a function for
 * the other. Who keeps names of both kinds uses it: Windows' installer of optional
 * components, msoobci.dll, which Windows Media Player 10's setup brings along.
 *
 *   NTSTATUS RtlNtPathNameToDosPathName(ULONG Flags, RTL_UNICODE_STRING_BUFFER *Path,
 *                                       ULONG *Disposition, WCHAR **FilePart)
 *     Flags        0.
 *     Path         the name, changed where it is; a zero is put behind it.
 *     Disposition  may be NULL; what the name was:
 *                    UNC          \??\UNC\..., now \\...
 *                    DRIVE        \??\..., now without these four characters
 *                    ALREADY_DOS  a complete name as programs write it, left as it is
 *                    AMBIGUOUS    anything else, left as it is: \Folder\File can be one
 *                                 of the kernel's names, and one on the current drive
 *                    0            there was nothing to look at, by mistake
 *     FilePart     may be NULL, or point to NULL; else it points to a place in the
 *                  name, and points to the same character afterwards.
 *     Returns STATUS_SUCCESS, STATUS_INVALID_PARAMETER (flags, no name, a place that is
 *     not in the name), STATUS_NAME_TOO_LONG, STATUS_NO_MEMORY.
 *
 * (Windows XP SP3's ntdll.dll 5.1.2600.5512: 0x7c9243fc.)
 *============================================================================*/
#include "exntdll_strbuf.h"

#define STATUS_SUCCESS_             ((NTSTATUS)0x00000000L)
#define STATUS_INVALID_PARAMETER_   ((NTSTATUS)0xC000000DL)
#define STATUS_NO_MEMORY_           ((NTSTATUS)0xC0000017L)
#define STATUS_NAME_TOO_LONG_       ((NTSTATUS)0xC0000106L)

enum { NAME_IS_AMBIGUOUS = 1, NAME_WAS_UNC = 2, NAME_WAS_DRIVE = 3, NAME_IS_DOS_ALREADY = 4 };

/* How the kernel's names begin, and what programs write instead. */
typedef struct _NAME_BEGINNING {
    const WCHAR *KernelText, *DosText;
    USHORT       KernelCharacters, DosCharacters;
    ULONG        Disposition;
} NAME_BEGINNING;

static const NAME_BEGINNING kBeginnings[] = {
    { L"\\??\\UNC\\", L"\\\\", 8, 2, NAME_WAS_UNC },            /* the longer one first */
    { L"\\??\\",      L"",     4, 0, NAME_WAS_DRIVE }
};
#define BEGINNING_COUNT             (sizeof(kBeginnings) / sizeof(kBeginnings[0]))

/* Without regard to case, as names are compared: the texts have ASCII letters only, and no other
   character is one of them in upper case. */
static BOOL BeginsWith(const UNICODE_STRING *name, const WCHAR *text, USHORT characters)
{
    USHORT i;
    if (name->Length / sizeof(WCHAR) < characters) return FALSE;
    for (i = 0; i < characters; i++) {
        WCHAR c = name->Buffer[i];
        if (c >= 'a' && c <= 'z') c = (WCHAR)(c - ('a' - 'A'));
        if (c != text[i]) return FALSE;
    }
    return TRUE;
}

static BOOL IsSeparator(WCHAR c)
{
    return c == '\\' || c == '/';
}

/* \\Server\Share, \\.\Device, C:\Folder: needs neither a current drive nor a current folder. */
static BOOL IsCompleteDosName(const UNICODE_STRING *name)
{
    const WCHAR *text = name->Buffer;
    USHORT characters = name->Length / sizeof(WCHAR);

    if (characters >= 1 && IsSeparator(text[0])) return characters >= 2 && IsSeparator(text[1]);
    return characters >= 3 && text[0] != 0 && text[1] == ':' && IsSeparator(text[2]);
}

/* Characters that may overlap with the place they go to, which lies before them. */
static void MoveForward(WCHAR *to, const WCHAR *from, ULONG characters)
{
    ULONG i;
    for (i = 0; i < characters; i++) to[i] = from[i];
}

NTSTATUS WINAPI ExNtdllRtlNtPathNameToDosPathName(ULONG flags, RTL_UNICODE_STRING_BUFFER *path, ULONG *disposition,
                                                  WCHAR **filePart)
{
    const NAME_BEGINNING *beginning = NULL;
    ULONG  filePartIndex = 0, rest, characters, bytes, i;
    WCHAR *text;

    if (disposition != NULL) *disposition = 0;
    if (path == NULL || flags != 0) return STATUS_INVALID_PARAMETER_;
    if (filePart != NULL && *filePart != NULL) {
        filePartIndex = (ULONG)(*filePart - path->String.Buffer);       /* before the name: a huge number */
        if (filePartIndex >= path->String.Length / sizeof(WCHAR)) return STATUS_INVALID_PARAMETER_;
    }

    for (i = 0; i < BEGINNING_COUNT && beginning == NULL; i++)
        if (BeginsWith(&path->String, kBeginnings[i].KernelText, kBeginnings[i].KernelCharacters))
            beginning = &kBeginnings[i];
    if (beginning == NULL) {
        if (disposition != NULL) *disposition = IsCompleteDosName(&path->String) ? NAME_IS_DOS_ALREADY : NAME_IS_AMBIGUOUS;
        return STATUS_SUCCESS_;
    }
    if (disposition != NULL) *disposition = beginning->Disposition;

    rest = path->String.Length / sizeof(WCHAR) - beginning->KernelCharacters;
    characters = beginning->DosCharacters + rest;
    bytes = (characters + 1) * sizeof(WCHAR);
    if (bytes > 0xFFFE) return STATUS_NAME_TOO_LONG_;
    if (path->ByteBuffer.Size < bytes && ExNtdllRtlpEnsureBufferSize(0, &path->ByteBuffer, bytes) < 0)
        return STATUS_NO_MEMORY_;

    text = (WCHAR *)path->ByteBuffer.Buffer;
    path->String.Buffer = text;
    path->String.MaximumLength = (USHORT)path->ByteBuffer.Size;
    MoveForward(text + beginning->DosCharacters, text + beginning->KernelCharacters, rest);
    MoveForward(text, beginning->DosText, beginning->DosCharacters);
    text[characters] = 0;
    path->String.Length = (USHORT)(characters * sizeof(WCHAR));
    if (filePartIndex != 0) *filePart = text + filePartIndex + beginning->DosCharacters - beginning->KernelCharacters;
    return STATUS_SUCCESS_;
}
