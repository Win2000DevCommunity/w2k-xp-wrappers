/*============================================================================
 * exntos_xprtl.c -- Windows XP's kernel-only run-time library routines for
 *                   drivers built for Windows XP: RtlGetVersion (the
 *                   kernel's own) and the single-bit routines RtlSetBit,
 *                   RtlClearBit and RtlTestBit.
 *
 * (The rtl routines ntdll exports as well -- the AVL tables, RtlRandomEx,
 * RtlHashUnicodeString, _vsnwprintf -- are one code with ntdll's, in
 * modules/exntdll/, built into this driver too.)
 *
 * RtlGetVersion
 * -------------
 * Windows XP's kernel answers drivers' version questions from its own
 * variables (ntoskrnl 5.1.2600.5512, RtlGetVersion):
 *     dwMajorVersion, dwMinorVersion   NtMajorVersion, NtMinorVersion
 *     dwBuildNumber                    NtBuildNumber & 0x3FFF (without the
 *                                      checked-build flags)
 *     dwPlatformId                     VER_PLATFORM_WIN32_NT (2)
 *   and, when dwOSVersionInfoSize is that of OSVERSIONINFOEXW (0x11C):
 *     wServicePackMajor / Minor        the two bytes of CmNtCSDVersion
 *     wSuiteMask                       SharedUserData->SuiteMask
 *     wProductType                     the product type when it is known
 *                                      (RtlGetNtProductType), else 0
 *     wReserved                        0
 *   szCSDVersion is left as the caller had it, and the status is always
 *   STATUS_SUCCESS.
 * Windows 2000's kernel has the same variables: PsGetVersion returns the
 * three numbers (the build without its flags), CmNtCSDVersion is the
 * registry value it was read from at boot (HKLM\SYSTEM\CurrentControlSet\
 * Control\Windows, CSDVersion, read again here when the driver starts -- the
 * kernel reads it once, at boot, as this driver does), and SharedUserData
 * holds the suite mask and the product type at Windows XP's offsets. Drivers
 * built for Windows XP choose their code by the answer: Windows 2000 is told
 * it is Windows 2000 (5.0.2195, its own service pack), and they take their
 * Windows 2000 paths.
 *
 * RtlSetBit, RtlClearBit, RtlTestBit
 * ----------------------------------
 * One bit of an RTL_BITMAP (SizeOfBitMap, Buffer), as Windows XP's routines
 * address it: the byte BitNumber / 8 of the buffer, the bit BitNumber % 8 in
 * it. Like Windows XP's, they do not check BitNumber against the size.
 *
 * RtlMapSecurityErrorToNtStatus
 * -----------------------------
 * The status a security package's SECURITY_STATUS (SEC_E_xxx, from the SSPI
 * kernel interface ksecdd.sys) stands for, as Windows XP's table gives it --
 * SEC_E_INSUFFICIENT_MEMORY -> STATUS_INSUFFICIENT_RESOURCES,
 * SEC_E_INVALID_HANDLE -> STATUS_INVALID_HANDLE, SEC_E_LOGON_DENIED ->
 * STATUS_LOGON_FAILURE, and so on; any other value is returned as it is.
 * Pure arithmetic: the same on Windows 2000.
 *============================================================================*/
#include "exntos.h"

/* OSVERSIONINFOEXW (winnt.h), x86. */
typedef struct _EXN_OSVERSIONINFOEXW {
    ULONG  dwOSVersionInfoSize;
    ULONG  dwMajorVersion;
    ULONG  dwMinorVersion;
    ULONG  dwBuildNumber;
    ULONG  dwPlatformId;
    WCHAR  szCSDVersion[128];
    USHORT wServicePackMajor;
    USHORT wServicePackMinor;
    USHORT wSuiteMask;
    UCHAR  wProductType;
    UCHAR  wReserved;
} EXN_OSVERSIONINFOEXW;

#define VER_PLATFORM_WIN32_NT               2
#define OSVERSIONINFOEXW_SIZE               0x11C
#define NT_BUILD_NUMBER_MASK                0x3FFF

/* KUSER_SHARED_DATA, as the kernel sees it (Windows 2000 and XP alike). */
#define KERNEL_SHARED_USER_DATA             0xFFDF0000UL
#define SHARED_DATA_NT_PRODUCT_TYPE         0x264   /* NT_PRODUCT_TYPE           */
#define SHARED_DATA_PRODUCT_TYPE_IS_VALID   0x268   /* BOOLEAN                   */
#define SHARED_DATA_SUITE_MASK              0x2D0   /* ULONG                     */

/* An RTL_BITMAP (ntddk.h). */
typedef struct _EXN_RTL_BITMAP {
    ULONG  SizeOfBitMap;
    UCHAR *Buffer;
} EXN_RTL_BITMAP;

/* CmNtCSDVersion as the kernel read it at boot. */
static ULONG g_ntCsdVersion;

/*----------------------------------------------------------------------------
 * The start, from DriverEntry: the registry value the kernel's
 * CmNtCSDVersion came from.
 *--------------------------------------------------------------------------*/
void ExnLearnServicePackVersion(void)
{
    static const WCHAR kWindowsKey[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Windows";
    static const WCHAR kCsdVersion[] = L"CSDVersion";
    UNICODE_STRING keyName, valueName;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;
    struct {
        ULONG TitleIndex;
        ULONG Type;
        ULONG DataLength;
        ULONG Data;
    } answer;
    ULONG answerLength = 0;

    RtlInitUnicodeString(&keyName, kWindowsKey);
    RtlInitUnicodeString(&valueName, kCsdVersion);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &keyName;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_QUERY_VALUE_ACCESS, &attributes))) return;
    if (NT_SUCCESS(ZwQueryValueKey(key, &valueName, KEY_VALUE_PARTIAL_INFORMATION_CLASS, &answer,
                                   sizeof(answer), &answerLength)) &&
        answer.Type == REG_DWORD_TYPE && answer.DataLength == sizeof(ULONG))
        g_ntCsdVersion = answer.Data;
    ZwClose(key);
}

/*============================================================================
 * The exports.
 *==========================================================================*/

NTSTATUS __stdcall ExnRtlGetVersion(EXN_OSVERSIONINFOEXW *versionInformation)
{
    const volatile UCHAR *sharedData = (const volatile UCHAR *)KERNEL_SHARED_USER_DATA;
    ULONG major = 0, minor = 0, build = 0;

    PsGetVersion(&major, &minor, &build, NULL);
    versionInformation->dwMajorVersion = major;
    versionInformation->dwMinorVersion = minor;
    versionInformation->dwBuildNumber  = build & NT_BUILD_NUMBER_MASK;
    versionInformation->dwPlatformId   = VER_PLATFORM_WIN32_NT;
    if (versionInformation->dwOSVersionInfoSize == OSVERSIONINFOEXW_SIZE) {
        BOOLEAN productTypeKnown = sharedData[SHARED_DATA_PRODUCT_TYPE_IS_VALID] != 0;
        versionInformation->wServicePackMajor = (USHORT)((g_ntCsdVersion >> 8) & 0xFF);
        versionInformation->wServicePackMinor = (USHORT)(g_ntCsdVersion & 0xFF);
        versionInformation->wSuiteMask = (USHORT)*(const volatile ULONG *)(sharedData + SHARED_DATA_SUITE_MASK);
        versionInformation->wProductType =
            productTypeKnown ? (UCHAR)*(const volatile ULONG *)(sharedData + SHARED_DATA_NT_PRODUCT_TYPE) : 0;
        versionInformation->wReserved = 0;
    }
    return STATUS_SUCCESS;
}

void __stdcall ExnRtlSetBit(EXN_RTL_BITMAP *bitMapHeader, ULONG bitNumber)
{
    bitMapHeader->Buffer[bitNumber >> 3] |= (UCHAR)(1u << (bitNumber & 7));
}

void __stdcall ExnRtlClearBit(EXN_RTL_BITMAP *bitMapHeader, ULONG bitNumber)
{
    bitMapHeader->Buffer[bitNumber >> 3] &= (UCHAR)~(1u << (bitNumber & 7));
}

BOOLEAN __stdcall ExnRtlTestBit(EXN_RTL_BITMAP *bitMapHeader, ULONG bitNumber)
{
    return (BOOLEAN)((bitMapHeader->Buffer[bitNumber >> 3] >> (bitNumber & 7)) & 1);
}

/*----------------------------------------------------------------------------
 * RtlMapSecurityErrorToNtStatus: Windows XP's table (ntoskrnl 5.1.2600.5512).
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnRtlMapSecurityErrorToNtStatus(ULONG securityError)
{
    switch (securityError) {
    case 0x80090300UL: return (NTSTATUS)0xC000009AL;  /* SEC_E_INSUFFICIENT_MEMORY -> STATUS_INSUFFICIENT_RESOURCES */
    case 0x80090301UL: return (NTSTATUS)0xC0000008L;  /* SEC_E_INVALID_HANDLE      -> STATUS_INVALID_HANDLE         */
    case 0x80090302UL:                                /* SEC_E_UNSUPPORTED_FUNCTION                                */
    case 0x8009030AUL: return (NTSTATUS)0xC00000BBL;  /* SEC_E_QOP_NOT_SUPPORTED   -> STATUS_NOT_SUPPORTED          */
    case 0x80090303UL: return (NTSTATUS)0xC00000BEL;  /* SEC_E_TARGET_UNKNOWN      -> STATUS_BAD_NETWORK_PATH       */
    case 0x80090304UL: return (NTSTATUS)0xC00000E5L;  /* SEC_E_INTERNAL_ERROR      -> STATUS_INTERNAL_ERROR         */
    case 0x80090305UL:                                /* SEC_E_SECPKG_NOT_FOUND                                    */
    case 0x80090307UL:                                /* SEC_E_CANNOT_INSTALL                                      */
    case 0x80090316UL: return (NTSTATUS)0xC00000FEL;  /* SEC_E_BAD_PKGID           -> STATUS_NO_SUCH_PACKAGE        */
    case 0x80090306UL: return (NTSTATUS)0xC0000061L;  /* SEC_E_NOT_OWNER           -> STATUS_PRIVILEGE_NOT_HELD     */
    case 0x80090308UL:                                /* SEC_E_INVALID_TOKEN                                       */
    case 0x80090309UL: return (NTSTATUS)0xC000000DL;  /* SEC_E_CANNOT_PACK         -> STATUS_INVALID_PARAMETER      */
    case 0x8009030BUL: return (NTSTATUS)0xC000010DL;  /* SEC_E_NO_IMPERSONATION    -> STATUS_CANNOT_IMPERSONATE     */
    case 0x8009030CUL: return (NTSTATUS)0xC000006DL;  /* SEC_E_LOGON_DENIED        -> STATUS_LOGON_FAILURE          */
    case 0x8009030DUL:                                /* SEC_E_UNKNOWN_CREDENTIALS                                 */
    case 0x8009030EUL: return (NTSTATUS)0xC000005FL;  /* SEC_E_NO_CREDENTIALS      -> STATUS_NO_SUCH_LOGON_SESSION  */
    case 0x8009030FUL:                                /* SEC_E_MESSAGE_ALTERED                                     */
    case 0x80090310UL: return (NTSTATUS)0xC0000022L;  /* SEC_E_OUT_OF_SEQUENCE     -> STATUS_ACCESS_DENIED          */
    case 0x80090311UL: return (NTSTATUS)0xC000005EL;  /* SEC_E_NO_AUTHENTICATING_AUTHORITY -> STATUS_NO_LOGON_SERVERS */
    case 0x80090324UL: return (NTSTATUS)0xC0000133L;  /* SEC_E_TIME_SKEW           -> STATUS_TIME_DIFFERENCE_AT_DC  */
    default:           return (NTSTATUS)securityError;
    }
}
