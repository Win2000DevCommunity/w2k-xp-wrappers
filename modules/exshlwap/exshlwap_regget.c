/*===========================================================================
  exshlwap_regget.c -- SHRegGetValueW and SHRegGetValueA, the one-call
  registry readers shlwapi.dll gained in Windows XP, exactly as Windows XP
  SP3's shlwapi.dll (6.0.2900.5512) implements them: SHRegGetValueW at
  0x77f6431f and SHRegGetValueA at 0x77f7002a, reverse engineered together
  with the routines they call (each routine below names its XP counterpart).

  WHAT ONE CALL DOES
      SHRegGetValue(key, subKey, valueName, flags, type, data, size)
    1. checks its arguments (CheckArguments);
    2. opens `subKey` under `key` for the duration of the call, when given;
    3. honours an SRRF_RM_* boot-mode restriction (CheckBootMode);
    4. reads the value with ONE RegQueryValueEx, straight into the caller's
       buffer;
    5. fixes up string data (FixUpValue): a REG_SZ gets the terminator it
       may lack, a REG_EXPAND_SZ is expanded (only terminated with
       SRRF_NOEXPAND), a REG_MULTI_SZ gets its double terminator -- and the
       size returned counts the terminator(s);
    6. refuses a value whose type the SRRF_RT_* bits exclude (CheckType);
    7. zeroes the caller's buffer on any failure when asked to
       (SRRF_ZEROONFAILURE).

  ONE ALGORITHM, TWO CHARACTER SETS. SHRegGetValueW reads strings as UTF-16
  (RegQueryValueExW), SHRegGetValueA in the system code page
  (RegQueryValueExA); XP's two implementations are the same steps in units
  of two bytes and of one. Here the steps are written once, over a
  REGGET_CHARSET naming the unit and the three functions that differ.

  WHY THE DETAILS MATTER. Office 2010 reads much of its configuration
  through SHRegGetValueW, and ExUrlmon reads Internet Explorer's feature
  control through it exactly as XP's urlmon.dll does. What a caller can see
  is kept: a size query (no buffer) counts room for the terminator(s) even
  when the stored string has them; a string read into a buffer without room
  for a missing terminator is ERROR_MORE_DATA; an expanded string is only
  ever returned in a buffer that could hold the unexpanded one; the type is
  checked after the read (refused data is still in the buffer); the type a
  caller passes in is what a failed read is post-processed as.

  ONE CORRECTION. For a REG_MULTI_SZ whose data ends in "\0x" (its last
  string and the list both unterminated) XP adds one terminator where two
  are missing, so the list it returns is not double-terminated and a caller
  walking it reads past the data XP reported. Here it gets both
  (TerminateMultiString).

  Verified on the build host against XP's own shlwapi.dll, the two run side
  by side in an emulator over one registry: test/host/exshlwap_hosttest.py.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Windows 2000 functions used here.
---------------------------------------------------------------------------*/
__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access,
                                                 HANDLE *result);
__declspec(dllimport) LONG  WINAPI RegOpenKeyExA(HANDLE key, LPCSTR subKey, DWORD options, DWORD access,
                                                 HANDLE *result);
__declspec(dllimport) LONG  WINAPI RegQueryValueExW(HANDLE key, LPCWSTR valueName, DWORD *reserved, DWORD *type,
                                                    BYTE *data, DWORD *size);
__declspec(dllimport) LONG  WINAPI RegQueryValueExA(HANDLE key, LPCSTR valueName, DWORD *reserved, DWORD *type,
                                                    BYTE *data, DWORD *size);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) DWORD WINAPI ExpandEnvironmentStringsW(LPCWSTR source, LPWSTR destination, DWORD size);
__declspec(dllimport) DWORD WINAPI ExpandEnvironmentStringsA(LPCSTR source, LPSTR destination, DWORD size);
__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID block);
__declspec(dllimport) DWORD WINAPI GetLastError(void);
__declspec(dllimport) INT   WINAPI GetSystemMetrics(INT index);

/*---------------------------------------------------------------------------
  Constants (winreg.h, winerror.h, winuser.h, shlwapi.h).
---------------------------------------------------------------------------*/
#define REGGET_KEY_QUERY_VALUE          0x0001u
#define REGGET_LMEM_ZEROINIT            0x0040u
#define REGGET_SM_CLEANBOOT             67        /* 0 normal, 1 safe mode, 2 safe mode with networking */

#define REGGET_REG_NONE                 0u
#define REGGET_REG_SZ                   1u
#define REGGET_REG_EXPAND_SZ            2u
#define REGGET_REG_BINARY               3u
#define REGGET_REG_DWORD                4u
#define REGGET_REG_MULTI_SZ             7u
#define REGGET_REG_QWORD                11u

#define REGGET_ERROR_SUCCESS            0L
#define REGGET_ERROR_OUTOFMEMORY        14L
#define REGGET_ERROR_GEN_FAILURE        31L
#define REGGET_ERROR_INVALID_PARAMETER  87L
#define REGGET_ERROR_MORE_DATA          234L
#define REGGET_ERROR_CAN_NOT_COMPLETE   1003L
#define REGGET_ERROR_DATATYPE_MISMATCH  1629L
#define REGGET_ERROR_UNSUPPORTED_TYPE   1630L

/* The SRRF_* flags. The low sixteen bits restrict the accepted types. */
#define SRRF_RT_REG_NONE                0x00000001u
#define SRRF_RT_REG_SZ                  0x00000002u
#define SRRF_RT_REG_EXPAND_SZ           0x00000004u
#define SRRF_RT_REG_BINARY              0x00000008u
#define SRRF_RT_REG_DWORD               0x00000010u
#define SRRF_RT_REG_MULTI_SZ            0x00000020u
#define SRRF_RT_REG_QWORD               0x00000040u
#define SRRF_RT_DWORD                   (SRRF_RT_REG_BINARY | SRRF_RT_REG_DWORD)     /* 0x18 */
#define SRRF_RT_QWORD                   (SRRF_RT_REG_BINARY | SRRF_RT_REG_QWORD)     /* 0x48 */
#define SRRF_RT_ANY                     0x0000FFFFu
#define SRRF_RM_NORMAL                  0x00010000u
#define SRRF_RM_SAFE                    0x00020000u
#define SRRF_RM_SAFENETWORK             0x00040000u
#define SRRF_RM_ANY_RESTRICTION         (SRRF_RM_NORMAL | SRRF_RM_SAFE | SRRF_RM_SAFENETWORK)
#define SRRF_NOEXPAND                   0x10000000u
#define SRRF_ZEROONFAILURE              0x20000000u

/*---------------------------------------------------------------------------
  The character set one call works in.
---------------------------------------------------------------------------*/
typedef struct _REGGET_CHARSET {
    DWORD characterSize;                                   /* bytes per character */
    LONG  (*openKey)(HANDLE key, const void *subKey, HANDLE *opened);
    LONG  (*queryValue)(HANDLE key, const void *valueName, DWORD *type, BYTE *data, DWORD *size);
    DWORD (*expandEnvironmentStrings)(const void *source, void *destination, DWORD capacityCharacters);
} REGGET_CHARSET;

static LONG OpenKeyWide(HANDLE key, const void *subKey, HANDLE *opened)
{
    return RegOpenKeyExW(key, (LPCWSTR)subKey, 0, REGGET_KEY_QUERY_VALUE, opened);
}

static LONG OpenKeyAnsi(HANDLE key, const void *subKey, HANDLE *opened)
{
    return RegOpenKeyExA(key, (LPCSTR)subKey, 0, REGGET_KEY_QUERY_VALUE, opened);
}

static LONG QueryValueWide(HANDLE key, const void *valueName, DWORD *type, BYTE *data, DWORD *size)
{
    return RegQueryValueExW(key, (LPCWSTR)valueName, NULL, type, data, size);
}

static LONG QueryValueAnsi(HANDLE key, const void *valueName, DWORD *type, BYTE *data, DWORD *size)
{
    return RegQueryValueExA(key, (LPCSTR)valueName, NULL, type, data, size);
}

static DWORD ExpandWide(const void *source, void *destination, DWORD capacityCharacters)
{
    return ExpandEnvironmentStringsW((LPCWSTR)source, (LPWSTR)destination, capacityCharacters);
}

static DWORD ExpandAnsi(const void *source, void *destination, DWORD capacityCharacters)
{
    return ExpandEnvironmentStringsA((LPCSTR)source, (LPSTR)destination, capacityCharacters);
}

static const REGGET_CHARSET kWideCharset = { sizeof(WCHAR), OpenKeyWide, QueryValueWide, ExpandWide };
static const REGGET_CHARSET kAnsiCharset = { sizeof(CHAR),  OpenKeyAnsi, QueryValueAnsi, ExpandAnsi };

/* The character at `index` of `text`, in the character set's units (read
   byte by byte: registry data need not be aligned). */
static DWORD CharacterAt(const REGGET_CHARSET *charset, const BYTE *text, DWORD index)
{
    if (charset->characterSize == sizeof(WCHAR))
        return (DWORD)text[2 * index] | ((DWORD)text[2 * index + 1] << 8);
    return text[index];
}

/* `count` zero characters written at character `index` of `text`. */
static void ZeroCharacters(const REGGET_CHARSET *charset, BYTE *text, DWORD index, DWORD count)
{
    BYTE *at = text + index * charset->characterSize;
    DWORD bytes = count * charset->characterSize;
    while (bytes--) *at++ = 0;
}

static void CopyBytes(BYTE *destination, const BYTE *source, DWORD bytes)
{
    while (bytes--) *destination++ = *source++;
}

static void ZeroBytes(BYTE *destination, DWORD bytes)
{
    while (bytes--) *destination++ = 0;
}

/*---------------------------------------------------------------------------
  CheckArguments (XP 0x77f64203). ERROR_INVALID_PARAMETER for: no key; no
  type restriction at all; REG_EXPAND_SZ among the accepted types while
  expansion is on (expanded data is REG_SZ, so the restriction could never
  be met) unless every type is accepted (SRRF_RT_ANY); a buffer without a
  size.
---------------------------------------------------------------------------*/
static LONG CheckArguments(HANDLE key, DWORD flags, const void *data, const DWORD *size)
{
    DWORD restriction = flags & SRRF_RT_ANY;
    if (key == NULL || restriction == 0) return REGGET_ERROR_INVALID_PARAMETER;
    if (restriction != SRRF_RT_ANY && (flags & SRRF_RT_REG_EXPAND_SZ) && !(flags & SRRF_NOEXPAND))
        return REGGET_ERROR_INVALID_PARAMETER;
    if (data != NULL && size == NULL) return REGGET_ERROR_INVALID_PARAMETER;
    return REGGET_ERROR_SUCCESS;
}

/*---------------------------------------------------------------------------
  CheckBootMode (XP 0x77f642cb). With any SRRF_RM_* bit, the value is read
  only in a boot mode the bits name: ERROR_GEN_FAILURE in another,
  ERROR_CAN_NOT_COMPLETE when the boot mode is none of the three.
---------------------------------------------------------------------------*/
static LONG CheckBootMode(DWORD flags)
{
    DWORD permitting;
    if ((flags & SRRF_RM_ANY_RESTRICTION) == 0) return REGGET_ERROR_SUCCESS;
    switch (GetSystemMetrics(REGGET_SM_CLEANBOOT)) {
    case 0:  permitting = SRRF_RM_NORMAL;      break;
    case 1:  permitting = SRRF_RM_SAFE;        break;
    case 2:  permitting = SRRF_RM_SAFENETWORK; break;
    default: return REGGET_ERROR_CAN_NOT_COMPLETE;
    }
    return (flags & permitting) ? REGGET_ERROR_SUCCESS : REGGET_ERROR_GEN_FAILURE;
}

/*---------------------------------------------------------------------------
  TerminateString (XP 0x77f66af9; ANSI 0x77f81c99) -- a string value gets
  the terminator it may lack.

    data      the caller's buffer, NULL for a size query;
    size      in: the bytes read (or needed); out: the bytes the terminated
              string takes (or needs);
    capacity  the buffer's size in bytes before the read;
    status    what the read returned; any status but success and
              ERROR_MORE_DATA passes through untouched.

  A size query, and a read that did not fit, count one more character for
  the terminator. A string read whole that ends in a terminator is left as
  it is (an odd trailing byte of UTF-16 data is dropped from the count); one
  that does not gets a terminator after its last whole character when the
  buffer has room for it, else the result is ERROR_MORE_DATA with the size
  that would be needed.
---------------------------------------------------------------------------*/
static LONG TerminateString(const REGGET_CHARSET *charset, BYTE *data, DWORD *size, DWORD capacity, LONG status)
{
    DWORD unit = charset->characterSize, characters, room;

    if (status == REGGET_ERROR_MORE_DATA || (status == REGGET_ERROR_SUCCESS && data == NULL)) {
        *size += unit;
        return status;
    }
    if (status != REGGET_ERROR_SUCCESS) return status;

    characters = *size / unit;
    room = capacity / unit;
    if (characters >= 1 && CharacterAt(charset, data, characters - 1) == 0) {
        *size = characters * unit;
        return REGGET_ERROR_SUCCESS;
    }
    if (characters + 1 <= room)
        ZeroCharacters(charset, data, characters, 1);
    else
        status = REGGET_ERROR_MORE_DATA;
    *size = (characters + 1) * unit;
    return status;
}

/*---------------------------------------------------------------------------
  TerminateMultiString (XP 0x77f738f3; ANSI 0x77fa6a46) -- a list of strings
  gets the terminators it may lack: its last string's and the empty string
  that ends the list. Arguments and results as TerminateString; a size query
  and a read that did not fit count two more characters.

  How many are missing, from the last two characters read:
      ...x x   two         ...x \0   one        ...\0 \0   none
      ...\0 x  two -- XP adds one here and returns a list that is not
               double-terminated (see the file header);
  one character: "\0" lacks one, anything else two; nothing read: two.
---------------------------------------------------------------------------*/
static LONG TerminateMultiString(const REGGET_CHARSET *charset, BYTE *data, DWORD *size, DWORD capacity,
                                 LONG status)
{
    DWORD unit = charset->characterSize, characters, room, missing;

    if (status == REGGET_ERROR_MORE_DATA || (status == REGGET_ERROR_SUCCESS && data == NULL)) {
        *size += 2 * unit;
        return status;
    }
    if (status != REGGET_ERROR_SUCCESS) return status;

    characters = *size / unit;
    room = capacity / unit;
    if (characters == 0)
        missing = 2;
    else if (characters == 1)
        missing = CharacterAt(charset, data, 0) == 0 ? 1 : 2;
    else if (CharacterAt(charset, data, characters - 1) != 0)
        missing = 2;
    else
        missing = CharacterAt(charset, data, characters - 2) != 0 ? 1 : 0;

    if (characters + missing > room)
        status = REGGET_ERROR_MORE_DATA;
    else
        ZeroCharacters(charset, data, characters, missing);
    *size = (characters + missing) * unit;
    return status;
}

/*---------------------------------------------------------------------------
  ExpandInPlace (XP 0x77f68695; ANSI 0x77fa6881) -- expand the environment
  variables of the terminated string in `text`, within `text` itself, which
  holds `capacity` characters; a copy of the string is the source.
  *needed receives the characters the expansion takes, its terminator
  included (left alone when no copy can be made -- XP then reports an
  unrelated stack value). ERROR_MORE_DATA when that is more than
  `capacity`; the expansion function's own error when it fails.
---------------------------------------------------------------------------*/
static LONG ExpandInPlace(const REGGET_CHARSET *charset, BYTE *text, DWORD capacity, DWORD *needed)
{
    DWORD unit = charset->characterSize, length = 0, expanded;
    BYTE *source;
    LONG status;

    while (CharacterAt(charset, text, length) != 0) length++;
    source = (BYTE *)LocalAlloc(REGGET_LMEM_ZEROINIT, (length + 1) * unit);
    if (source == NULL) return REGGET_ERROR_OUTOFMEMORY;
    CopyBytes(source, text, (length + 1) * unit);

    expanded = charset->expandEnvironmentStrings(source, text, capacity);
    *needed = expanded;
    if (expanded == 0)
        status = (LONG)GetLastError();
    else
        status = (capacity < expanded) ? REGGET_ERROR_MORE_DATA : REGGET_ERROR_SUCCESS;
    LocalFree(source);
    return status;
}

/*---------------------------------------------------------------------------
  ExpandValue (XP 0x77f685fb; ANSI 0x77fa68d8) -- a REG_EXPAND_SZ value,
  expanded. Arguments as TerminateString, plus the key and value name (to
  read the value again) and the type it was stored with.

  When the value was read whole into the caller's buffer and is terminated
  there, it is expanded in that buffer, whose capacity bounds the result.
  Otherwise -- a size query, a value larger than the buffer, a value with no
  room for its terminator -- the expansion is made in a private copy (the
  string as read, or read again into a buffer one character larger) only to
  learn its size: the caller is told how large a buffer to bring, and the
  data comes with the next call. The size reported is the larger of the
  stored string's and the expansion's.
---------------------------------------------------------------------------*/
static LONG ExpandValue(const REGGET_CHARSET *charset, HANDLE key, const void *valueName, DWORD storedType,
                        BYTE *data, DWORD *size, DWORD capacity, LONG status)
{
    DWORD unit = charset->characterSize;
    BYTE *work = data;              /* where the expansion is made             */
    DWORD workCapacity = 0;         /* its size in bytes; 0: a copy is needed  */
    DWORD bytes = 0;                /* the size to report, at least            */
    DWORD needed = 0;               /* characters the expansion takes          */

    if (status == REGGET_ERROR_SUCCESS && data != NULL) {
        status = TerminateString(charset, data, size, capacity, REGGET_ERROR_SUCCESS);
        if (status == REGGET_ERROR_SUCCESS) {
            workCapacity = capacity;
            bytes = *size;
        } else if (status == REGGET_ERROR_MORE_DATA) {
            bytes = *size;                       /* no room for the terminator */
        }
    } else {
        work = NULL;
        if (status == REGGET_ERROR_SUCCESS || status == REGGET_ERROR_MORE_DATA)
            bytes = *size + unit;
    }

    if (workCapacity == 0) {
        BYTE *copy;
        DWORD copySize = bytes;
        if (bytes == 0) return status;
        copy = (BYTE *)LocalAlloc(REGGET_LMEM_ZEROINIT, bytes);
        if (copy == NULL) return (LONG)GetLastError();
        if (work != NULL) {
            /* The string as read; the zeroed copy supplies its terminator. */
            CopyBytes(copy, work, bytes - unit);
        } else {
            DWORD copyType = REGGET_REG_NONE;
            if (charset->queryValue(key, valueName, &copyType, copy, &copySize) != REGGET_ERROR_SUCCESS ||
                copyType != storedType ||
                TerminateString(charset, copy, &copySize, bytes, REGGET_ERROR_SUCCESS) != REGGET_ERROR_SUCCESS) {
                /* The value changed between the two reads. */
                LocalFree(copy);
                return REGGET_ERROR_CAN_NOT_COMPLETE;
            }
        }
        work = copy;
        workCapacity = bytes;
        bytes = copySize;
    }

    status = ExpandInPlace(charset, work, workCapacity / unit, &needed);
    if (needed * unit > bytes) bytes = needed * unit;
    *size = bytes;
    if (status == REGGET_ERROR_SUCCESS) {
        if (bytes > capacity && data != NULL) status = REGGET_ERROR_MORE_DATA;
    } else if (status == REGGET_ERROR_MORE_DATA && data == NULL) {
        status = REGGET_ERROR_SUCCESS;           /* a size query learned its size */
    }
    if (work != data) LocalFree(work);
    return status;
}

/*---------------------------------------------------------------------------
  FixUpValue (XP 0x77f642f0; ANSI 0x77f7016e) -- string data as the caller
  receives it, by the type in *type: the type the value was stored with
  after a read (or, after a failed one, whatever the caller's variable
  held). `size` is NULL when the caller passed no size. A REG_EXPAND_SZ is
  reported as REG_SZ unless SRRF_NOEXPAND keeps it as stored.
---------------------------------------------------------------------------*/
static LONG FixUpValue(const REGGET_CHARSET *charset, HANDLE key, const void *valueName, DWORD flags,
                       DWORD *type, BYTE *data, DWORD *size, DWORD capacity, LONG status)
{
    switch (*type) {
    case REGGET_REG_SZ:
        if (size != NULL) status = TerminateString(charset, data, size, capacity, status);
        break;
    case REGGET_REG_EXPAND_SZ:
        if (size != NULL) {
            if (flags & SRRF_NOEXPAND)
                status = TerminateString(charset, data, size, capacity, status);
            else
                status = ExpandValue(charset, key, valueName, *type, data, size, capacity, status);
        }
        if (!(flags & SRRF_NOEXPAND)) *type = REGGET_REG_SZ;
        break;
    case REGGET_REG_MULTI_SZ:
        if (size != NULL) status = TerminateMultiString(charset, data, size, capacity, status);
        break;
    }
    return status;
}

/*---------------------------------------------------------------------------
  CheckType (XP 0x77f644d8) -- the type restriction, applied after the read
  to the type the caller receives: ERROR_UNSUPPORTED_TYPE when the type's
  SRRF_RT_* bit is not set (a type with no bit passes only SRRF_RT_ANY).
  REG_BINARY data also passes SRRF_RT_DWORD / SRRF_RT_QWORD, but must then
  be no longer than a DWORD / QWORD (ERROR_DATATYPE_MISMATCH otherwise).
  Only a successful read, or one that did not fit, is checked.
---------------------------------------------------------------------------*/
static LONG CheckType(DWORD flags, DWORD type, DWORD size, LONG status)
{
    DWORD restriction = flags & SRRF_RT_ANY, permitting;

    if (status != REGGET_ERROR_SUCCESS && status != REGGET_ERROR_MORE_DATA) return status;
    switch (type) {
    case REGGET_REG_NONE:      permitting = SRRF_RT_REG_NONE;      break;
    case REGGET_REG_SZ:        permitting = SRRF_RT_REG_SZ;        break;
    case REGGET_REG_EXPAND_SZ: permitting = SRRF_RT_REG_EXPAND_SZ; break;
    case REGGET_REG_DWORD:     permitting = SRRF_RT_REG_DWORD;     break;
    case REGGET_REG_MULTI_SZ:  permitting = SRRF_RT_REG_MULTI_SZ;  break;
    case REGGET_REG_QWORD:     permitting = SRRF_RT_REG_QWORD;     break;
    case REGGET_REG_BINARY:
        if (!(flags & SRRF_RT_REG_BINARY)) return REGGET_ERROR_UNSUPPORTED_TYPE;
        if (restriction == SRRF_RT_QWORD) return size <= 8 ? status : REGGET_ERROR_DATATYPE_MISMATCH;
        if (restriction == SRRF_RT_DWORD) return size <= 4 ? status : REGGET_ERROR_DATATYPE_MISMATCH;
        return status;
    default:
        return restriction == SRRF_RT_ANY ? status : REGGET_ERROR_UNSUPPORTED_TYPE;
    }
    return (flags & permitting) ? status : REGGET_ERROR_UNSUPPORTED_TYPE;
}

/*---------------------------------------------------------------------------
  QueryValue (XP 0x77f64407; ANSI 0x77f700ed) -- one value of an open key:
  the boot-mode restriction, the read, the fix-up, the type check. A caller
  that passes no type or no size gets a private variable in its place (XP's
  W form leaves that variable uninitialised; its A form, like this one,
  starts it at zero).
---------------------------------------------------------------------------*/
static LONG QueryValue(const REGGET_CHARSET *charset, HANDLE key, const void *valueName, DWORD flags,
                       DWORD *type, void *data, DWORD *size)
{
    DWORD privateType = REGGET_REG_NONE, privateSize = 0, capacity;
    DWORD *typeSlot = (type != NULL) ? type : &privateType;
    DWORD *sizeSlot = (size != NULL) ? size : &privateSize;
    LONG status = CheckBootMode(flags);
    if (status != REGGET_ERROR_SUCCESS) return status;

    capacity = (data != NULL) ? *size : 0;          /* a buffer always comes with a size */
    status = charset->queryValue(key, valueName, typeSlot, (BYTE *)data, sizeSlot);
    status = FixUpValue(charset, key, valueName, flags, typeSlot, (BYTE *)data, size, capacity, status);
    return CheckType(flags, *typeSlot, *sizeSlot, status);
}

/*---------------------------------------------------------------------------
  RegGetValue -- the whole call, in either character set.
---------------------------------------------------------------------------*/
static LONG RegGetValue(const REGGET_CHARSET *charset, HANDLE key, const void *subKey, const void *valueName,
                        DWORD flags, DWORD *type, void *data, DWORD *size)
{
    DWORD originalSize = (data != NULL && size != NULL) ? *size : 0;
    LONG status = CheckArguments(key, flags, data, size);

    if (status == REGGET_ERROR_SUCCESS) {
        if (subKey == NULL || CharacterAt(charset, (const BYTE *)subKey, 0) == 0) {
            status = QueryValue(charset, key, valueName, flags, type, data, size);
        } else {
            HANDLE opened;
            status = charset->openKey(key, subKey, &opened);
            if (status == REGGET_ERROR_SUCCESS) {
                status = QueryValue(charset, opened, valueName, flags, type, data, size);
                RegCloseKey(opened);
            }
        }
    }
    if (status != REGGET_ERROR_SUCCESS && (flags & SRRF_ZEROONFAILURE) && data != NULL)
        ZeroBytes((BYTE *)data, originalSize);
    return status;
}

/*===========================================================================
  SHRegGetValueW / SHRegGetValueA

    key        an open key (a predefined root or any other);
    subKey     optional: a subkey of `key` to read from (NULL or "": `key`);
    valueName  optional: the value (NULL or "": the key's default value);
    flags      SRRF_RT_* (at least one: the types accepted), SRRF_RM_*
               (the boot modes to read in), SRRF_NOEXPAND, SRRF_ZEROONFAILURE;
    type       optional: receives the type (REG_SZ for an expanded
               REG_EXPAND_SZ);
    data       optional: the buffer; NULL asks for the size only;
    size       in: the buffer's size in bytes; out: the bytes returned, or
               the bytes needed.

  Returns a Win32 error code: ERROR_SUCCESS, ERROR_MORE_DATA (*size then
  says how much is needed), ERROR_UNSUPPORTED_TYPE / ERROR_DATATYPE_MISMATCH
  (the restriction refused the value), ERROR_INVALID_PARAMETER, or the
  registry's own error (ERROR_FILE_NOT_FOUND for a missing key or value).
  The A form returns string data in the system code page, as
  RegQueryValueExA converts it.
===========================================================================*/
LONG WINAPI ExShlwapRegGetValueW(HANDLE key, LPCWSTR subKey, LPCWSTR valueName, DWORD flags, DWORD *type,
                                 void *data, DWORD *size)
{
    return RegGetValue(&kWideCharset, key, subKey, valueName, flags, type, data, size);
}

LONG WINAPI ExShlwapRegGetValueA(HANDLE key, LPCSTR subKey, LPCSTR valueName, DWORD flags, DWORD *type,
                                 void *data, DWORD *size)
{
    return RegGetValue(&kAnsiCharset, key, subKey, valueName, flags, type, data, size);
}
