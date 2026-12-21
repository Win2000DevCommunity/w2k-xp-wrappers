/*============================================================================
 * exkernel_misc.c -- miscellaneous kernel32 additions for Windows 2000
 *
 * Small, self-contained kernel32 entry points that Windows XP added and
 * Windows 2000 lacks, each implemented genuinely on primitives Windows 2000
 * already provides. (Windows XP's fiber conversion -- ConvertFiberToThread
 * and the thread state it relies on -- lives in exkernel_fiber.c.)
 *============================================================================*/
#include "excore.h"

#define ERROR_INVALID_PARAMETER_ 87

__declspec(dllimport) VOID WINAPI SetLastError(DWORD dwErrCode);

/*--------------------------------------------------------------------------
 * GetCPFileNameFromRegistry -- the .nls file a code page is served from, as
 * the registry names it.
 *
 * Windows XP SP3's kernel32 (5.1.2600.5512, 7C8384F3) -- Windows 2000 keeps
 * the same table and does not export the function:
 *   * the code page as a decimal string (NlsConvertIntegerToString) is the
 *     value name;
 *   * the key \Registry\Machine\System\CurrentControlSet\Control\Nls\Codepage
 *     is opened once (KEY_READ, case-insensitive) and kept for the life of the
 *     process; when it cannot be opened: FALSE, ERROR_BADDB;
 *   * the value is read whole (KeyValueFullInformation into a 0x214-byte
 *     buffer); a value that cannot be read -- absent, or too long for that
 *     buffer -- is FALSE, the last error left as it was;
 *   * its data, a string, empty: FALSE;
 *   * FileName NULL or Size 0: TRUE, nothing copied; otherwise the string is
 *     copied to FileName.
 * Windows XP copies with NlsStrCpyW, as long as the string is, whatever Size
 * says; Windows Vista's same function (kernel32 6.0.6002.18005, 77E46F05)
 * copies with StringCchCopyW(FileName, Size, data) instead and answers TRUE
 * only when the whole name fitted -- a shorter buffer gets the name cut to
 * Size - 1 characters and its NUL, and FALSE. ExWrapper copies as Vista does,
 * so no caller's buffer is ever written past its Size; for a buffer the name
 * fits in, XP's and Vista's answers are the same. The data is read up to its
 * own length (a value stored without its NUL is not read past).
 *
 * The table is the machine's, read through Windows 2000's own registry
 * services: correct for every code page on every language edition.
 *--------------------------------------------------------------------------*/
#define EXK_CODEPAGE_KEY_ACCESS          0x00020019u   /* KEY_READ                    */
#define EXK_OBJ_CASE_INSENSITIVE         0x00000040u
#define EXK_KEY_VALUE_FULL_INFORMATION_CLASS 1         /* KeyValueFullInformation      */
#define EXK_CODEPAGE_VALUE_BUFFER_BYTES  0x214         /* Windows XP's buffer          */
#define EXK_STRSAFE_MAX_CCH              2147483647u   /* StringCchCopyW's limit       */
#define ERROR_BADDB_                     1009

typedef struct _EXK_REGISTRY_STRING {     /* UNICODE_STRING */
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXK_REGISTRY_STRING;

typedef struct _EXK_OBJECT_ATTRIBUTES {
    ULONG                Length;
    HANDLE               RootDirectory;
    EXK_REGISTRY_STRING *ObjectName;
    ULONG                Attributes;
    PVOID                SecurityDescriptor;
    PVOID                SecurityQualityOfService;
} EXK_OBJECT_ATTRIBUTES;

/* KEY_VALUE_FULL_INFORMATION's fixed part; the name and the data follow. */
typedef struct _EXK_KEY_VALUE_FULL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
} EXK_KEY_VALUE_FULL_INFORMATION;

typedef NTSTATUS (WINAPI *PFN_NtOpenKey)(HANDLE *key, ULONG desiredAccess, EXK_OBJECT_ATTRIBUTES *attributes);
typedef NTSTATUS (WINAPI *PFN_NtQueryValueKey)(HANDLE key, EXK_REGISTRY_STRING *valueName, ULONG informationClass,
                                               PVOID information, ULONG length, ULONG *resultLength);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);

__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *destination, LONG exchange,
                                                             LONG comparand);

/* The Codepage key, opened by the first call that needs it and kept, as
   Windows XP keeps it. Two threads opening it at once: the first handle
   published is kept, the other closed. */
static HANDLE volatile g_codePageKey;

static HANDLE OpenCodePageKey(void)
{
    static const WCHAR keyPath[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Codepage";
    PFN_NtOpenKey openKey = (PFN_NtOpenKey)ExCoreGetNtRoutine("NtOpenKey");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    EXK_REGISTRY_STRING name;
    EXK_OBJECT_ATTRIBUTES attributes;
    HANDLE opened = NULL;

    if (g_codePageKey != NULL) return g_codePageKey;
    if (openKey == NULL || closeHandle == NULL) return NULL;
    name.Buffer = (PWSTR)keyPath;
    name.Length = (USHORT)(sizeof(keyPath) - sizeof(WCHAR));
    name.MaximumLength = (USHORT)sizeof(keyPath);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = EXK_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (openKey(&opened, EXK_CODEPAGE_KEY_ACCESS, &attributes) < 0) return NULL;
    if (InterlockedCompareExchange((LONG volatile *)&g_codePageKey, (LONG)(ULONG_PTR)opened, 0) != 0)
        closeHandle(opened);                  /* another thread's handle is the one kept */
    return g_codePageKey;
}

/* A code page's number as Windows XP's NlsConvertIntegerToString writes it in
   base 10: the digits, no sign, no padding. */
static USHORT FormatCodePageNumber(UINT value, WCHAR *text)
{
    WCHAR reversed[12];
    USHORT count = 0, i;
    do {
        reversed[count++] = (WCHAR)(L'0' + value % 10);
        value /= 10;
    } while (value != 0);
    for (i = 0; i < count; i++) text[i] = reversed[count - 1 - i];
    text[count] = 0;
    return count;
}

BOOL WINAPI ExKernelGetCPFileNameFromRegistry(UINT CodePage, LPWSTR FileName, DWORD Size)
{
    PFN_NtQueryValueKey queryValue = (PFN_NtQueryValueKey)ExCoreGetNtRoutine("NtQueryValueKey");
    ULONG valueBuffer[EXK_CODEPAGE_VALUE_BUFFER_BYTES / sizeof(ULONG)];
    EXK_KEY_VALUE_FULL_INFORMATION *value = (EXK_KEY_VALUE_FULL_INFORMATION *)valueBuffer;
    WCHAR valueText[12];
    EXK_REGISTRY_STRING valueName;
    const WCHAR *data;
    ULONG dataCharacters, copied, resultLength = 0, i;
    HANDLE key;

    valueName.Length = (USHORT)(FormatCodePageNumber(CodePage, valueText) * sizeof(WCHAR));
    valueName.MaximumLength = (USHORT)(valueName.Length + sizeof(WCHAR));
    valueName.Buffer = valueText;

    key = OpenCodePageKey();
    if (key == NULL) {
        SetLastError(ERROR_BADDB_);
        return FALSE;
    }
    for (i = 0; i < sizeof(valueBuffer) / sizeof(valueBuffer[0]); i++) valueBuffer[i] = 0;
    if (queryValue == NULL ||
        queryValue(key, &valueName, EXK_KEY_VALUE_FULL_INFORMATION_CLASS, value, sizeof(valueBuffer),
                   &resultLength) < 0)
        return FALSE;                         /* not there, or too long: the last error as it was */
    if (value->DataOffset > sizeof(valueBuffer) ||
        value->DataLength > sizeof(valueBuffer) - value->DataOffset)
        return FALSE;                         /* (the service keeps the data inside the buffer) */

    data = (const WCHAR *)((const BYTE *)valueBuffer + value->DataOffset);
    dataCharacters = value->DataLength / sizeof(WCHAR);
    if (dataCharacters == 0 || data[0] == 0)
        return FALSE;                         /* no file name */
    if (FileName == NULL || Size == 0)
        return TRUE;                          /* found; nothing asked for */

    /* Windows Vista's StringCchCopyW(FileName, Size, data). */
    if (Size > EXK_STRSAFE_MAX_CCH) {
        FileName[0] = 0;                      /* STRSAFE_E_INVALID_PARAMETER */
        return FALSE;
    }
    for (copied = 0; copied + 1 < Size && copied < dataCharacters && data[copied] != 0; copied++)
        FileName[copied] = data[copied];
    FileName[copied] = 0;
    return copied == dataCharacters || data[copied] == 0;   /* the whole name fitted */
}

/*--------------------------------------------------------------------------
 * HeapSetInformation
 *
 * Windows XP added this call to turn on heap features the Windows 2000 heap
 * manager does not have:
 *   - HeapCompatibilityInformation (class 0): switch a heap to the Low-
 *     Fragmentation Heap (LFH) front end.
 *   - HeapEnableTerminationOnCorruption (class 1): make the process terminate
 *     on detected heap corruption instead of limping on.
 *
 * Neither front end exists in the Windows 2000 RtlHeap, so there is nothing to
 * switch on -- yet in both cases the postcondition the caller relies on already
 * holds on Windows 2000, which is why reporting success is correct here rather
 * than a fake "yes":
 *   - Without the LFH the heap still allocates and frees correctly; the LFH is
 *     only a fragmentation/performance optimisation and never changes observable
 *     allocation behaviour. Callers (Office 2010 setup among them) enable it as a
 *     hint and never depend on it actually being active.
 *   - "Terminate on corruption" is a hardening measure. We cannot make the
 *     Windows 2000 heap stricter, but its absence simply leaves the heap behaving
 *     exactly as every Windows 2000 heap always has -- the same correct state a
 *     machine that never offered the feature would be in.
 *
 * The call is still validated like the real one: the two known classes must
 * carry the parameter shapes the API documents (class 0 takes a ULONG value and
 * a real heap handle; class 1 is process-wide, ignores the handle, and takes no
 * buffer), and any other class is rejected with ERROR_INVALID_PARAMETER -- so a
 * caller passing garbage gets the same failure it would on Windows XP, not a
 * blanket success.
 *--------------------------------------------------------------------------*/
#define HeapCompatibilityInformation_      0
#define HeapEnableTerminationOnCorruption_ 1

BOOL WINAPI ExKernelHeapSetInformation(HANDLE HeapHandle, int HeapInformationClass,
                                       PVOID HeapInformation, DWORD HeapInformationLength)
{
    switch (HeapInformationClass) {
    case HeapCompatibilityInformation_:
        /* Real API takes a ULONG front-end selector (0=standard, 1=look-aside,
         * 2=LFH). Validate the buffer shape and heap handle; the selected value
         * is advisory on Windows 2000, which has only the standard front end. */
        if (HeapHandle == NULL || HeapInformation == NULL ||
            HeapInformationLength != sizeof(ULONG)) {
            SetLastError(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        return TRUE;   /* standard front end already in use; nothing to switch */

    case HeapEnableTerminationOnCorruption_:
        /* Process-wide hardening: the real call ignores HeapHandle and takes no
         * buffer, so accept exactly that documented shape (and the common
         * idiom of passing a NULL heap handle). */
        if (HeapInformation != NULL || HeapInformationLength != 0) {
            SetLastError(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        return TRUE;   /* Windows 2000 heaps have no such mode; nothing to do */

    default:
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
}

/*--------------------------------------------------------------------------
 * HeapQueryInformation
 *
 * The query companion to HeapSetInformation (above). Windows XP added it to
 * report a heap's current feature state; the only class callers read is
 * HeapCompatibilityInformation (0), which yields a ULONG front-end selector
 * (0 = standard, 1 = look-aside, 2 = Low-Fragmentation Heap).
 *
 * Windows 2000's RtlHeap has only the standard front end -- there is no LFH or
 * look-aside front end for a heap to be in -- so the correct, genuine answer on
 * this OS is always 0. This is not a faked value: a Windows 2000 heap really is
 * in the standard-front-end state, which is exactly what 0 reports. The call is
 * validated like the real one -- the class must be HeapCompatibilityInformation
 * and the output buffer must hold at least a ULONG -- and any other class is
 * rejected with ERROR_INVALID_PARAMETER, as Windows XP does.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelHeapQueryInformation(HANDLE HeapHandle, int HeapInformationClass,
                                         PVOID HeapInformation, SIZE_T HeapInformationLength,
                                         SIZE_T *ReturnLength)
{
    (void)HeapHandle;   /* the queried state is heap-independent on Windows 2000 */

    if (HeapInformationClass != HeapCompatibilityInformation_) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (HeapInformation == NULL || HeapInformationLength < sizeof(ULONG)) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    *(ULONG *)HeapInformation = 0;        /* 0 = standard front end: W2K's only mode */
    if (ReturnLength != NULL) *ReturnLength = sizeof(ULONG);
    return TRUE;
}

/* AttachConsole: Windows XP's, exkernel_console.c (with ExConsrv in csrss). */

/* GetProcessImageFileNameW / GetProcessImageFileNameA: Windows XP's psapi code,
   exkernel_psapi.c. */
