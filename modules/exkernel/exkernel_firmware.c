/*============================================================================
 * exkernel_firmware.c -- firmware-environment variable functions for W2K
 *
 * Windows XP added Get/SetFirmwareEnvironmentVariable to kernel32. Each parses
 * its GUID argument and then calls Nt{Query,Set}SystemEnvironmentValueEx -- the
 * XP-era system calls that read and write UEFI-style firmware environment
 * variables (confirmed by RE). Windows 2000's kernel implements neither system
 * call.
 *
 * It does not matter for the hardware in question. Every machine Windows 2000
 * runs on uses legacy BIOS firmware, which exposes no UEFI firmware environment
 * variables, so the operation genuinely cannot succeed -- and Windows XP itself,
 * on a legacy-BIOS machine (such as both test VMs), fails these calls with
 * ERROR_INVALID_FUNCTION. This module reproduces that exact, correct behaviour:
 * a NULL variable name is rejected with ERROR_INVALID_PARAMETER (the native
 * argument check), and any other call reports ERROR_INVALID_FUNCTION, the
 * native result on BIOS firmware. This is the faithful contract for the
 * platform, not a placeholder that pretends to work; it is locale-independent.
 *
 * (A UEFI machine could carry real firmware variables, but Windows 2000 cannot
 * run on UEFI, so that case cannot arise and is correctly out of scope.)
 *============================================================================*/
#include "excore.h"

#define ERROR_INVALID_FUNCTION_    1u
#define ERROR_INVALID_PARAMETER_   87u

__declspec(dllimport) VOID WINAPI SetLastError(DWORD dwErrCode);

/*--------------------------------------------------------------------------
 * GetFirmwareEnvironmentVariableW / ...A -- read a firmware variable. On BIOS
 * firmware there are none, so these report failure (0 bytes) exactly as the
 * native functions do: ERROR_INVALID_PARAMETER for a NULL name, otherwise
 * ERROR_INVALID_FUNCTION.
 *--------------------------------------------------------------------------*/
DWORD WINAPI ExKernelGetFirmwareEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpGuid,
                                                     PVOID pBuffer, DWORD nSize)
{
    (void)lpGuid; (void)pBuffer; (void)nSize;
    if (lpName == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    SetLastError(ERROR_INVALID_FUNCTION_);          /* no firmware env on BIOS */
    return 0;
}

DWORD WINAPI ExKernelGetFirmwareEnvironmentVariableA(LPCSTR lpName, LPCSTR lpGuid,
                                                     PVOID pBuffer, DWORD nSize)
{
    (void)lpGuid; (void)pBuffer; (void)nSize;
    if (lpName == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    SetLastError(ERROR_INVALID_FUNCTION_);
    return 0;
}

/*--------------------------------------------------------------------------
 * SetFirmwareEnvironmentVariableW / ...A -- write a firmware variable. Same
 * story: FALSE with ERROR_INVALID_PARAMETER for a NULL name, otherwise FALSE
 * with ERROR_INVALID_FUNCTION.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelSetFirmwareEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpGuid,
                                                    PVOID pValue, DWORD nSize)
{
    (void)lpGuid; (void)pValue; (void)nSize;
    if (lpName == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    SetLastError(ERROR_INVALID_FUNCTION_);
    return FALSE;
}

BOOL WINAPI ExKernelSetFirmwareEnvironmentVariableA(LPCSTR lpName, LPCSTR lpGuid,
                                                    PVOID pValue, DWORD nSize)
{
    (void)lpGuid; (void)pValue; (void)nSize;
    if (lpName == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    SetLastError(ERROR_INVALID_FUNCTION_);
    return FALSE;
}
