/*============================================================================
 * exkernel_firmware.c -- Windows XP's GetFirmwareEnvironmentVariableW / A and
 *                        SetFirmwareEnvironmentVariableW / A for Windows 2000
 *
 * WHAT WINDOWS XP DOES (kernel32 5.1.2600.5512, read with its symbols:
 * GetFirmwareEnvironmentVariableW 7C85F325, SetFirmwareEnvironmentVariableW
 * 7C85F3B4, GetFirmwareEnvironmentVariableA 7C85F43C,
 * SetFirmwareEnvironmentVariableA 7C85F4CF):
 *
 *   W forms
 *     * lpName NULL: ERROR_INVALID_PARAMETER;
 *     * the name and the GUID string become counted strings
 *       (RtlInitUnicodeString -- a NULL GUID string is an empty one) and the
 *       GUID string is parsed by ntdll's RtlGUIDFromString ("{xxxxxxxx-xxxx-
 *       xxxx-xxxx-xxxxxxxxxxxx}"); a GUID it refuses is its status's error;
 *     * Get: NtQuerySystemEnvironmentValueEx(&name, &guid, pBuffer, &length
 *       = nSize, NULL) -- the answer is the length the service gives back;
 *       Set: NtSetSystemEnvironmentValueEx(&name, &guid, pValue, nSize,
 *       attributes 1 = EFI_VARIABLE_NON_VOLATILE) -- TRUE;
 *     * any failure: the status's Win32 error, 0 / FALSE.
 *   A forms
 *     * the name, then the GUID string, through the ANSI code page into
 *       new Unicode strings (RtlInitString + RtlAnsiStringToUnicodeString,
 *       allocating); a conversion that fails is its status's error (the name's
 *       string freed when the GUID's fails); then the W form, both strings
 *       freed after it. (A NULL name thus reaches the W form as an empty one.)
 *
 * The services are ntdll's. Windows XP's x86 kernel answers both with
 * STATUS_NOT_IMPLEMENTED, whatever the arguments (ntoskrnl 00571AC0) -- an x86
 * machine has no EFI firmware variables for it -- so on every x86 machine the
 * functions end with ERROR_INVALID_FUNCTION once the arguments pass the checks
 * above. Windows 2000's ntdll has neither service; the augmented ntdll's are
 * Windows XP's x86 kernel's answer (modules/exntdll/exntdll_sysenv.c), and
 * RtlGUIDFromString, RtlInitUnicodeString, RtlInitString and
 * RtlAnsiStringToUnicodeString are Windows 2000's own ntdll functions -- the
 * GUID syntax and the ANSI conversion are the machine's, in every language.
 *============================================================================*/
#include "excore.h"

__declspec(dllimport) VOID WINAPI SetLastError(DWORD dwErrCode);

#define EXK_STATUS_PROCEDURE_NOT_FOUND   ((NTSTATUS)0xC000007AL)
#define EFI_VARIABLE_NON_VOLATILE_       0x00000001u   /* the attributes XP's Set passes */

typedef struct _EXK_FIRMWARE_STRING {    /* UNICODE_STRING / ANSI_STRING */
    USHORT Length;
    USHORT MaximumLength;
    PVOID  Buffer;
} EXK_FIRMWARE_STRING;

typedef struct _EXK_FIRMWARE_GUID {      /* GUID */
    ULONG  Data1;
    USHORT Data2;
    USHORT Data3;
    UCHAR  Data4[8];
} EXK_FIRMWARE_GUID;

typedef VOID     (WINAPI *PFN_RtlInitString)(EXK_FIRMWARE_STRING *destination, LPCVOID source);
typedef NTSTATUS (WINAPI *PFN_RtlGUIDFromString)(EXK_FIRMWARE_STRING *guidString, EXK_FIRMWARE_GUID *guid);
typedef NTSTATUS (WINAPI *PFN_RtlAnsiStringToUnicodeString)(EXK_FIRMWARE_STRING *destination,
                                                            EXK_FIRMWARE_STRING *source, BOOLEAN allocate);
typedef VOID     (WINAPI *PFN_RtlFreeUnicodeString)(EXK_FIRMWARE_STRING *string);
typedef NTSTATUS (WINAPI *PFN_NtQuerySystemEnvironmentValueEx)(EXK_FIRMWARE_STRING *variableName,
                                                               EXK_FIRMWARE_GUID *vendorGuid, PVOID value,
                                                               ULONG *valueLength, ULONG *attributes);
typedef NTSTATUS (WINAPI *PFN_NtSetSystemEnvironmentValueEx)(EXK_FIRMWARE_STRING *variableName,
                                                             EXK_FIRMWARE_GUID *vendorGuid, PVOID value,
                                                             ULONG valueLength, ULONG attributes);

/* The name and the vendor GUID of a W call, as Windows XP prepares them:
   counted strings, the GUID string parsed. A status below 0 is the call's
   failure. */
static NTSTATUS PrepareVariable(LPCWSTR name, LPCWSTR guidText, EXK_FIRMWARE_STRING *variableName,
                                EXK_FIRMWARE_GUID *vendorGuid)
{
    PFN_RtlInitString initUnicode = (PFN_RtlInitString)ExCoreGetNtRoutine("RtlInitUnicodeString");
    PFN_RtlGUIDFromString guidFromString = (PFN_RtlGUIDFromString)ExCoreGetNtRoutine("RtlGUIDFromString");
    EXK_FIRMWARE_STRING guidString;

    if (initUnicode == NULL || guidFromString == NULL)
        return EXK_STATUS_PROCEDURE_NOT_FOUND;
    initUnicode(variableName, name);
    initUnicode(&guidString, guidText);
    return guidFromString(&guidString, vendorGuid);
}

DWORD WINAPI ExKernelGetFirmwareEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpGuid,
                                                     PVOID pBuffer, DWORD nSize)
{
    PFN_NtQuerySystemEnvironmentValueEx queryValue =
        (PFN_NtQuerySystemEnvironmentValueEx)ExCoreGetNtRoutine("NtQuerySystemEnvironmentValueEx");
    EXK_FIRMWARE_STRING variableName;
    EXK_FIRMWARE_GUID vendorGuid;
    ULONG valueLength;
    NTSTATUS status;

    if (lpName == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    status = PrepareVariable(lpName, lpGuid, &variableName, &vendorGuid);
    if (status >= 0) {
        valueLength = nSize;
        status = (queryValue != NULL)
                 ? queryValue(&variableName, &vendorGuid, pBuffer, &valueLength, NULL)
                 : EXK_STATUS_PROCEDURE_NOT_FOUND;
        if (status >= 0) return valueLength;
    }
    ExCoreSetLastErrorFromNtStatus(status);
    return 0;
}

BOOL WINAPI ExKernelSetFirmwareEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpGuid,
                                                    PVOID pValue, DWORD nSize)
{
    PFN_NtSetSystemEnvironmentValueEx setValue =
        (PFN_NtSetSystemEnvironmentValueEx)ExCoreGetNtRoutine("NtSetSystemEnvironmentValueEx");
    EXK_FIRMWARE_STRING variableName;
    EXK_FIRMWARE_GUID vendorGuid;
    NTSTATUS status;

    if (lpName == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    status = PrepareVariable(lpName, lpGuid, &variableName, &vendorGuid);
    if (status >= 0) {
        status = (setValue != NULL)
                 ? setValue(&variableName, &vendorGuid, pValue, nSize, EFI_VARIABLE_NON_VOLATILE_)
                 : EXK_STATUS_PROCEDURE_NOT_FOUND;
        if (status >= 0) return TRUE;
    }
    ExCoreSetLastErrorFromNtStatus(status);
    return FALSE;
}

/* The A forms' strings: the name and the GUID string through the ANSI code
   page into new Unicode strings, as Windows XP converts them. FALSE (the
   last error set, nothing left allocated) when either conversion fails. */
static BOOL ConvertVariableStrings(LPCSTR name, LPCSTR guidText, EXK_FIRMWARE_STRING *unicodeName,
                                   EXK_FIRMWARE_STRING *unicodeGuid)
{
    PFN_RtlInitString initString = (PFN_RtlInitString)ExCoreGetNtRoutine("RtlInitString");
    PFN_RtlAnsiStringToUnicodeString toUnicode =
        (PFN_RtlAnsiStringToUnicodeString)ExCoreGetNtRoutine("RtlAnsiStringToUnicodeString");
    PFN_RtlFreeUnicodeString freeUnicode = (PFN_RtlFreeUnicodeString)ExCoreGetNtRoutine("RtlFreeUnicodeString");
    EXK_FIRMWARE_STRING ansi;
    NTSTATUS status;

    if (initString == NULL || toUnicode == NULL || freeUnicode == NULL) {
        ExCoreSetLastErrorFromNtStatus(EXK_STATUS_PROCEDURE_NOT_FOUND);
        return FALSE;
    }
    initString(&ansi, name);
    status = toUnicode(unicodeName, &ansi, TRUE);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    initString(&ansi, guidText);
    status = toUnicode(unicodeGuid, &ansi, TRUE);
    if (status < 0) {
        freeUnicode(unicodeName);
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    return TRUE;
}

static void FreeVariableStrings(EXK_FIRMWARE_STRING *unicodeName, EXK_FIRMWARE_STRING *unicodeGuid)
{
    PFN_RtlFreeUnicodeString freeUnicode = (PFN_RtlFreeUnicodeString)ExCoreGetNtRoutine("RtlFreeUnicodeString");
    freeUnicode(unicodeName);
    freeUnicode(unicodeGuid);
}

DWORD WINAPI ExKernelGetFirmwareEnvironmentVariableA(LPCSTR lpName, LPCSTR lpGuid,
                                                     PVOID pBuffer, DWORD nSize)
{
    EXK_FIRMWARE_STRING unicodeName, unicodeGuid;
    DWORD answer;

    if (!ConvertVariableStrings(lpName, lpGuid, &unicodeName, &unicodeGuid)) return 0;
    answer = ExKernelGetFirmwareEnvironmentVariableW((LPCWSTR)unicodeName.Buffer, (LPCWSTR)unicodeGuid.Buffer,
                                                     pBuffer, nSize);
    FreeVariableStrings(&unicodeName, &unicodeGuid);   /* RtlFreeUnicodeString keeps the last error */
    return answer;
}

BOOL WINAPI ExKernelSetFirmwareEnvironmentVariableA(LPCSTR lpName, LPCSTR lpGuid,
                                                    PVOID pValue, DWORD nSize)
{
    EXK_FIRMWARE_STRING unicodeName, unicodeGuid;
    BOOL answer;

    if (!ConvertVariableStrings(lpName, lpGuid, &unicodeName, &unicodeGuid)) return FALSE;
    answer = ExKernelSetFirmwareEnvironmentVariableW((LPCWSTR)unicodeName.Buffer, (LPCWSTR)unicodeGuid.Buffer,
                                                     pValue, nSize);
    FreeVariableStrings(&unicodeName, &unicodeGuid);
    return answer;
}
