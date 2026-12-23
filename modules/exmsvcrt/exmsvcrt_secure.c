/*===========================================================================
  exmsvcrt_secure.c -- Windows Vista's bounds-checked string, memory and path
  functions of msvcrt.dll, and its _invalid_parameter.

  Windows Vista's msvcrt.dll (7.0.6002, SP2) has the "secure" functions of
  the Visual C++ 2005 runtime that Windows components link against, and
  programs built with the Windows Driver Kit's C runtime -- or for Windows
  Vista, like Vista's InkBall or the Direct3D shader compiler
  d3dcompiler_47.dll -- import them from msvcrt.dll. Windows 2000's msvcrt
  (6.1) and Windows XP's (7.0) have none of them. These are Vista SP2's,
  ported from its msvcrt.dll (reverse engineered with its symbols) and run on
  the Windows 2000 C runtime's own state: errno is the program's, read
  through the runtime's _errno, so a program sees one C runtime.

    _invalid_parameter (0x708C43B6)   what Vista's msvcrt does with a bad
                                      argument: __invoke_watson (0x708C42D8)
                                      fills a CONTEXT record it never uses,
                                      writes "Invalid parameter passed to C
                                      runtime function." to the debugger and
                                      RETURNS -- Vista's msvcrt has no
                                      invalid-parameter handler and does not
                                      end the program (unlike the Visual C++
                                      2005 runtime msvcr80.dll). Each function
                                      below then returns its error code.
    strnlen (0x7087A0D9)
    memcpy_s (0x7086A55D)
    strcpy_s / wcscpy_s (0x7086C1FE / 0x7086C53D)
    strcat_s / wcscat_s (0x70873019 / 0x7086FA9F)
    strncpy_s / wcsncpy_s (0x7086C6A0 / 0x7086FB9E)
    wcsncat_s (0x708DF7A7)
    _wsplitpath_s (0x70870B43, and its out-of-line paths at 0x708A497C..)
    _wmakepath_s (0x7087D711)

  The errors, as Vista gives them: EINVAL (22) for a NULL pointer or a zero
  size, ERANGE (34) for a destination too small, each with errno set and
  _invalid_parameter called -- except where noted: _wsplitpath_s reports a
  part too small as ERANGE without calling it; and with _TRUNCATE
  ((size_t)-1) as the count the copying functions fill the destination,
  terminate it at its last element and return STRUNCATE (80), leaving errno
  alone. A destination the function refuses is emptied (its first element
  set to 0) when it can be written.

  The formatted-output functions (sprintf_s and the others) are in
  exmsvcrt_secureprintf.c.
===========================================================================*/
#include "excore.h"
#include "exmsvcrt_secure.h"

__declspec(dllimport) VOID WINAPI OutputDebugStringA(const char *text);

/* The Windows 2000 C runtime (msvcrt.dll): errno, and memcpy / memset as
   Vista's functions call their own. */
__declspec(dllimport) int * __cdecl _errno(void);
__declspec(dllimport) void * __cdecl memcpy(void *destination, const void *source, SIZE_T size);
__declspec(dllimport) void * __cdecl memset(void *destination, int value, SIZE_T size);

/* _MAX_DRIVE: "X:" and the terminator. */
#define EX_MAX_DRIVE 3

/*---------------------------------------------------------------------------
  _invalid_parameter: Windows Vista's (see above). The arguments -- the
  expression, function, file and line a debug runtime would pass -- are not
  used, as in Vista's release build.
---------------------------------------------------------------------------*/
void __cdecl ExMsvcrt_invalid_parameter(const WCHAR *expression, const WCHAR *function, const WCHAR *file,
                                        unsigned int line, ULONG_PTR reserved)
{
    (void)expression; (void)function; (void)file; (void)line; (void)reserved;
    OutputDebugStringA("Invalid parameter passed to C runtime function.\n");
}

/* errno set to the error and the invalid parameter reported; returns the
   error -- the ending of every refusal below. */
static int ReportInvalidParameter(int error)
{
    *_errno() = error;
    ExMsvcrt_invalid_parameter(NULL, NULL, NULL, 0, 0);
    return error;
}

/*---------------------------------------------------------------------------
  strnlen: the length of the string, at most maxCount.
---------------------------------------------------------------------------*/
SIZE_T __cdecl ExMsvcrt_strnlen(const char *string, SIZE_T maxCount)
{
    SIZE_T length = 0;
    while (length < maxCount && string[length] != 0)
        length++;
    return length;
}

/*---------------------------------------------------------------------------
  memcpy_s: count bytes into a destination of destinationSize bytes. Nothing
  to copy is success whatever the pointers; a refused copy into a destination
  that exists clears all of it first.
---------------------------------------------------------------------------*/
int __cdecl ExMsvcrt_memcpy_s(void *destination, SIZE_T destinationSize, const void *source, SIZE_T count)
{
    if (count == 0)
        return 0;
    if (destination == NULL)
        return ReportInvalidParameter(EX_EINVAL);
    if (source != NULL && count <= destinationSize) {
        memcpy(destination, source, count);
        return 0;
    }
    memset(destination, 0, destinationSize);
    if (source == NULL)
        return ReportInvalidParameter(EX_EINVAL);
    return ReportInvalidParameter(EX_ERANGE);
}

/*---------------------------------------------------------------------------
  The copy and concatenation functions, narrow and wide: one body each,
  written once for the element type (as Vista's are, from one source).
---------------------------------------------------------------------------*/
#define DEFINE_STRING_COPY(functionName, CharType)                                                  \
int __cdecl functionName(CharType *destination, SIZE_T destinationSize, const CharType *source)       \
{                                                                                                     \
    CharType *write;                                                                                  \
    SIZE_T available;                                                                                 \
    if (destination == NULL || destinationSize == 0)                                                  \
        return ReportInvalidParameter(EX_EINVAL);                                                     \
    if (source == NULL) {                                                                             \
        destination[0] = 0;                                                                           \
        return ReportInvalidParameter(EX_EINVAL);                                                     \
    }                                                                                                 \
    write = destination;                                                                              \
    available = destinationSize;                                                                      \
    while ((*write++ = *source++) != 0 && --available > 0) {}                                         \
    if (available == 0) {                                                                             \
        destination[0] = 0;                                                                           \
        return ReportInvalidParameter(EX_ERANGE);                                                     \
    }                                                                                                 \
    return 0;                                                                                         \
}

#define DEFINE_STRING_CONCATENATE(functionName, CharType)                                           \
int __cdecl functionName(CharType *destination, SIZE_T destinationSize, const CharType *source)       \
{                                                                                                     \
    CharType *write;                                                                                  \
    SIZE_T available;                                                                                 \
    if (destination == NULL || destinationSize == 0)                                                  \
        return ReportInvalidParameter(EX_EINVAL);                                                     \
    if (source == NULL) {                                                                             \
        destination[0] = 0;                                                                           \
        return ReportInvalidParameter(EX_EINVAL);                                                     \
    }                                                                                                 \
    write = destination;                                                                              \
    available = destinationSize;                                                                      \
    while (available > 0 && *write != 0) {                                                            \
        write++;                                                                                      \
        available--;                                                                                  \
    }                                                                                                 \
    if (available == 0) {               /* the destination holds no terminated string */             \
        destination[0] = 0;                                                                           \
        return ReportInvalidParameter(EX_EINVAL);                                                     \
    }                                                                                                 \
    while ((*write++ = *source++) != 0 && --available > 0) {}                                         \
    if (available == 0) {                                                                             \
        destination[0] = 0;                                                                           \
        return ReportInvalidParameter(EX_ERANGE);                                                     \
    }                                                                                                 \
    return 0;                                                                                         \
}

/* strncpy_s / wcsncpy_s: at most count elements, always terminated. Nothing
   to copy into nothing (count 0, no destination, size 0) is success. */
#define DEFINE_STRING_COPY_COUNT(functionName, CharType)                                            \
int __cdecl functionName(CharType *destination, SIZE_T destinationSize, const CharType *source,       \
                         SIZE_T count)                                                                \
{                                                                                                     \
    CharType *write;                                                                                  \
    SIZE_T available;                                                                                 \
    if (count == 0 && destination == NULL && destinationSize == 0)                                    \
        return 0;                                                                                     \
    if (destination == NULL || destinationSize == 0)                                                  \
        return ReportInvalidParameter(EX_EINVAL);                                                     \
    if (count == 0) {                                                                                 \
        destination[0] = 0;                                                                           \
        return 0;                                                                                     \
    }                                                                                                 \
    if (source == NULL) {                                                                             \
        destination[0] = 0;                                                                           \
        return ReportInvalidParameter(EX_EINVAL);                                                     \
    }                                                                                                 \
    write = destination;                                                                              \
    available = destinationSize;                                                                      \
    if (count == EX_TRUNCATE) {                                                                       \
        while ((*write++ = *source++) != 0 && --available > 0) {}                                     \
    } else {                                                                                          \
        while ((*write++ = *source++) != 0 && --available > 0 && --count > 0) {}                      \
        if (count == 0)                                                                               \
            *write = 0;                                                                               \
    }                                                                                                 \
    if (available == 0) {                                                                             \
        if (count == EX_TRUNCATE) {                                                                   \
            destination[destinationSize - 1] = 0;                                                     \
            return EX_STRUNCATE;                                                                      \
        }                                                                                             \
        destination[0] = 0;                                                                           \
        return ReportInvalidParameter(EX_ERANGE);                                                     \
    }                                                                                                 \
    return 0;                                                                                         \
}

DEFINE_STRING_COPY(ExMsvcrt_strcpy_s, char)
DEFINE_STRING_COPY(ExMsvcrt_wcscpy_s, WCHAR)
DEFINE_STRING_CONCATENATE(ExMsvcrt_strcat_s, char)
DEFINE_STRING_CONCATENATE(ExMsvcrt_wcscat_s, WCHAR)
DEFINE_STRING_COPY_COUNT(ExMsvcrt_strncpy_s, char)
DEFINE_STRING_COPY_COUNT(ExMsvcrt_wcsncpy_s, WCHAR)

/*---------------------------------------------------------------------------
  wcsncat_s: at most count characters of the source after the destination's
  string, always terminated.
---------------------------------------------------------------------------*/
int __cdecl ExMsvcrt_wcsncat_s(WCHAR *destination, SIZE_T destinationSize, const WCHAR *source, SIZE_T count)
{
    WCHAR *write;
    SIZE_T available;

    if (count == 0 && destination == NULL && destinationSize == 0)
        return 0;
    if (destination == NULL || destinationSize == 0)
        return ReportInvalidParameter(EX_EINVAL);
    if (count != 0 && source == NULL) {
        destination[0] = 0;
        return ReportInvalidParameter(EX_EINVAL);
    }
    write = destination;
    available = destinationSize;
    while (available > 0 && *write != 0) {
        write++;
        available--;
    }
    if (available == 0) {                       /* no terminated string to append to */
        destination[0] = 0;
        return ReportInvalidParameter(EX_EINVAL);
    }
    if (count == EX_TRUNCATE) {
        while ((*write++ = *source++) != 0 && --available > 0) {}
    } else {
        if (count != 0)
            while ((*write++ = *source++) != 0 && --available > 0 && --count > 0) {}
        if (count == 0)
            *write = 0;
    }
    if (available == 0) {
        if (count == EX_TRUNCATE) {
            destination[destinationSize - 1] = 0;
            return EX_STRUNCATE;
        }
        destination[0] = 0;
        return ReportInvalidParameter(EX_ERANGE);
    }
    return 0;
}

/*---------------------------------------------------------------------------
  _wsplitpath_s: a path's drive, directory, file name and extension, each
  into its own buffer (a NULL buffer with size 0 skips that part). A path
  that starts with "\\?\" is read from after it. The drive is the first
  character and a ':' after it; the directory runs to the last '/' or '\'
  (kept); the extension starts at the last '.' after that. Every part that
  does not fit makes the whole call fail: all the given buffers emptied,
  ERANGE (without _invalid_parameter). A buffer and size that do not agree
  (one given, the other NULL / 0), or no path: EINVAL, buffers emptied.
---------------------------------------------------------------------------*/
static void EmptyBuffer(WCHAR *buffer, SIZE_T size)
{
    if (buffer != NULL && size > 0)
        buffer[0] = 0;
}

int __cdecl ExMsvcrt_wsplitpath_s(const WCHAR *path, WCHAR *drive, SIZE_T driveSize, WCHAR *directory,
                                  SIZE_T directorySize, WCHAR *fileName, SIZE_T fileNameSize,
                                  WCHAR *extension, SIZE_T extensionSize)
{
    const WCHAR *scan, *lastSlash = NULL, *lastDot = NULL;
    SIZE_T length, skip;
    BOOL invalidArgument = FALSE;

    if (path == NULL)
        goto refuse;
    if ((drive == NULL) != (driveSize == 0) || (directory == NULL) != (directorySize == 0) ||
        (fileName == NULL) != (fileNameSize == 0) || (extension == NULL) != (extensionSize == 0)) {
        invalidArgument = TRUE;
        goto refuse;
    }

    if (path[0] == L'\\' && path[1] == L'\\' && path[2] == L'?' && path[3] == L'\\')
        path += 4;

    /* The drive: a ':' after at most one character. */
    for (scan = path, skip = EX_MAX_DRIVE - 2; skip > 0 && *scan != 0; skip--)
        scan++;
    if (*scan == L':') {
        if (drive != NULL) {
            if (driveSize < EX_MAX_DRIVE)
                goto refuse;
            ExMsvcrt_wcsncpy_s(drive, driveSize, path, EX_MAX_DRIVE - 1);
        }
        path = scan + 1;
    } else if (drive != NULL) {
        drive[0] = 0;
    }

    /* The last separator (one past it) and the last dot. */
    for (scan = path; *scan != 0; scan++) {
        if (*scan == L'/' || *scan == L'\\')
            lastSlash = scan + 1;
        else if (*scan == L'.')
            lastDot = scan;
    }

    if (lastSlash != NULL) {
        if (directory != NULL) {
            length = (SIZE_T)(lastSlash - path);
            if (directorySize <= length)
                goto refuse;
            ExMsvcrt_wcsncpy_s(directory, directorySize, path, length);
        }
        path = lastSlash;
    } else if (directory != NULL) {
        directory[0] = 0;
    }

    if (lastDot != NULL && lastDot >= path) {
        if (fileName != NULL) {
            length = (SIZE_T)(lastDot - path);
            if (fileNameSize <= length)
                goto refuse;
            ExMsvcrt_wcsncpy_s(fileName, fileNameSize, path, length);
        }
        if (extension != NULL) {
            length = (SIZE_T)(scan - lastDot);
            if (extensionSize <= length)
                goto refuse;
            ExMsvcrt_wcsncpy_s(extension, extensionSize, lastDot, length);
        }
    } else {
        if (fileName != NULL) {
            length = (SIZE_T)(scan - path);
            if (fileNameSize <= length)
                goto refuse;
            ExMsvcrt_wcsncpy_s(fileName, fileNameSize, path, length);
        }
        if (extension != NULL)
            extension[0] = 0;
    }
    return 0;

refuse:
    EmptyBuffer(drive, driveSize);
    EmptyBuffer(directory, directorySize);
    EmptyBuffer(fileName, fileNameSize);
    EmptyBuffer(extension, extensionSize);
    if (path == NULL || invalidArgument)
        return ReportInvalidParameter(EX_EINVAL);
    *_errno() = EX_ERANGE;
    return EX_ERANGE;
}

/*---------------------------------------------------------------------------
  _wmakepath_s: "<drive>:<directory>\<file name>.<extension>" into a buffer
  of size characters: the ':' after the drive's first character, a '\' after
  a directory that does not end in '/' or '\', a '.' before an extension
  that does not start with one; empty or NULL parts left out. A result that
  does not fit leaves the buffer empty: ERANGE.
---------------------------------------------------------------------------*/
int __cdecl ExMsvcrt_wmakepath_s(WCHAR *result, SIZE_T size, const WCHAR *drive, const WCHAR *directory,
                                 const WCHAR *fileName, const WCHAR *extension)
{
    WCHAR *write;
    SIZE_T written = 0;

    if (result == NULL || size == 0)
        return ReportInvalidParameter(EX_EINVAL);
    write = result;

    if (drive != NULL && *drive != 0) {
        written += 2;
        if (written >= size)
            goto too_small;
        *write++ = *drive;
        *write++ = L':';
    }
    if (directory != NULL && *directory != 0) {
        do {
            if (++written >= size)
                goto too_small;
            *write++ = *directory++;
        } while (*directory != 0);
        if (directory[-1] != L'/' && directory[-1] != L'\\') {
            if (++written >= size)
                goto too_small;
            *write++ = L'\\';
        }
    }
    if (fileName != NULL) {
        while (*fileName != 0) {
            if (++written >= size)
                goto too_small;
            *write++ = *fileName++;
        }
    }
    if (extension != NULL && *extension != 0) {
        if (*extension != L'.') {
            if (++written >= size)
                goto too_small;
            *write++ = L'.';
        }
        while (*extension != 0) {
            if (++written >= size)
                goto too_small;
            *write++ = *extension++;
        }
    }
    if (written + 1 <= size) {
        *write = 0;
        return 0;
    }

too_small:
    result[0] = 0;
    return ReportInvalidParameter(EX_ERANGE);
}
