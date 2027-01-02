/*===========================================================================
  exkernel_modulehandle.c -- GetModuleHandleExW and GetModuleHandleExA: a
                             module of the program, and a reference to it.

  The C runtime of Visual C++ 2015 and later calls it for every thread that a
  program starts: the thread keeps the module its first routine is in.

  As Windows XP SP3's kernel32 has it (5.1.2600.5512: GetModuleHandleExW
  7C81FCA9, its checks 7C81FCE7, the work 7C80E549, GetModuleHandleExA 7C85FEEE):

    WHICH MODULE    no name                            the program itself,
                                                       without a reference
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                                                       the one that the address
                                                       lies in; an address in no
                                                       module is an error
                    a name                             as GetModuleHandle has it
    THE REFERENCE   by default one more, for FreeLibrary to take away;
                    GET_MODULE_HANDLE_EX_FLAG_PIN: the module stays as long as
                    the program runs; GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT:
                    none (ntdll's LdrAddRefDll, modules/exntdll/exntdll_addrefdll.c)

  To find a module and to take the reference is one step: the loader lock is
  held, so that no other thread can let go of the module's last reference in
  between, and the handle given to the caller be one of a module that is gone.

  Not as on Windows XP: a name is not led through the activation context of the
  thread, because Windows 2000's GetModuleHandle does not do it, either.
===========================================================================*/
#include "excore.h"
#include "exkernel_filename.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);

/* ntdll's: Windows 2000's own, and Windows XP's in ExNtdll. */
__declspec(dllimport) PVOID    WINAPI RtlPcToFileHeader(PVOID address, PVOID *moduleBase);
__declspec(dllimport) NTSTATUS WINAPI LdrAddRefDll(ULONG flags, PVOID module);
__declspec(dllimport) NTSTATUS WINAPI LdrLockLoaderLock(ULONG flags, ULONG *disposition, ULONG *cookie);
__declspec(dllimport) NTSTATUS WINAPI LdrUnlockLoaderLock(ULONG flags, ULONG cookie);

#define GET_MODULE_HANDLE_EX_FLAG_PIN                 0x00000001u
#define GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT  0x00000002u
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS        0x00000004u
#define EVERY_FLAG                                    0x00000007u

#define LDR_ADDREF_DLL_PIN_                           0x00000001u

#define ERROR_INVALID_PARAMETER_                      87u
#define ERROR_MOD_NOT_FOUND_                          126u

static HMODULE ThisProgram(void)
{
    const BYTE *processBlock;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(processBlock));
    return *(HMODULE const *)(processBlock + 0x08);                     /* PEB.ImageBaseAddress */
}

/* The checks both forms begin with. */
typedef enum _QUESTION { IS_WRONG, IS_ANSWERED, IS_TO_BE_ANSWERED } QUESTION;

static QUESTION LookAtQuestion(DWORD flags, LPCVOID nameOrAddress, HMODULE *module)
{
    BOOL isWrong = (flags & ~EVERY_FLAG) != 0 || module == NULL ||
                   ((flags & GET_MODULE_HANDLE_EX_FLAG_PIN) && (flags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)) ||
                   ((flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) && nameOrAddress == NULL);

    if (module != NULL) *module = NULL;
    if (isWrong) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return IS_WRONG;
    }
    if (nameOrAddress != NULL) return IS_TO_BE_ANSWERED;
    *module = ThisProgram();
    return IS_ANSWERED;
}

static BOOL FindModule(DWORD flags, LPCVOID nameOrAddress, HMODULE *module)
{
    HMODULE  found = NULL;
    NTSTATUS status;
    ULONG    cookie;

    status = LdrLockLoaderLock(0, NULL, &cookie);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    if (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) {
        if (RtlPcToFileHeader((PVOID)nameOrAddress, (PVOID *)&found) == NULL) {
            found = NULL;
            SetLastError(ERROR_MOD_NOT_FOUND_);
        }
    } else {
        found = GetModuleHandleW((LPCWSTR)nameOrAddress);               /* the error is its own */
    }
    if (found != NULL && !(flags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT))
        status = LdrAddRefDll((flags & GET_MODULE_HANDLE_EX_FLAG_PIN) ? LDR_ADDREF_DLL_PIN_ : 0, found);
    LdrUnlockLoaderLock(0, cookie);

    *module = found;
    if (status < 0) ExCoreSetLastErrorFromNtStatus(status);
    return found != NULL && status >= 0;
}

BOOL WINAPI ExKernelGetModuleHandleExW(DWORD flags, LPCWSTR nameOrAddress, HMODULE *module)
{
    QUESTION question = LookAtQuestion(flags, nameOrAddress, module);
    return question == IS_TO_BE_ANSWERED ? FindModule(flags, nameOrAddress, module) : question == IS_ANSWERED;
}

/* The name as every file name of the ANSI functions: in the code page of the
   file functions, which is the system's in every language. */
BOOL WINAPI ExKernelGetModuleHandleExA(DWORD flags, LPCSTR nameOrAddress, HMODULE *module)
{
    QUESTION question = LookAtQuestion(flags, nameOrAddress, module);
    LPCVOID  wideNameOrAddress = nameOrAddress;

    if (question != IS_TO_BE_ANSWERED) return question == IS_ANSWERED;
    if (!(flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)) {
        wideNameOrAddress = ExKernelWideFileName(nameOrAddress);
        if (wideNameOrAddress == NULL) return FALSE;                    /* the error is set */
    }
    return FindModule(flags, wideNameOrAddress, module);
}
