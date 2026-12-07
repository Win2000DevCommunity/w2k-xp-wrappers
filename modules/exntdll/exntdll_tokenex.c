/*============================================================================
 * exntdll_tokenex.c -- NtOpenProcessTokenEx / NtOpenThreadTokenEx for W2K
 *
 * WHAT THIS IS
 * ------------
 * Windows XP added the "Ex" forms of the two token-open system services:
 *
 *     NtOpenProcessTokenEx / ZwOpenProcessTokenEx
 *     NtOpenThreadTokenEx  / ZwOpenThreadTokenEx
 *
 * They are exactly their Windows 2000 predecessors (NtOpenProcessToken /
 * NtOpenThreadToken) with one extra parameter, HandleAttributes, inserted just
 * before the output handle. It lets the caller open the token handle with
 * object attributes such as OBJ_INHERIT in a single call. Windows 2000 exports
 * only the non-Ex forms, so an XP binary importing the Ex names fails to load.
 *
 * On XP each Ex form is its own kernel system call; Windows 2000's kernel does
 * not have those service numbers, so the shim cannot simply thunk to a W2K
 * syscall of the same name. Instead it honours the identical observable
 * contract on the services Windows 2000 DOES provide:
 *
 *     1. Open the token with the Windows 2000 base service (same object, same
 *        access, same NTSTATUS).
 *     2. If HandleAttributes requests inheritance, stamp that onto the returned
 *        handle with NtSetInformationObject(ObjectHandleFlagInformation) -- the
 *        same handle-flag the kernel would have set during the open.
 *
 * The result is indistinguishable from the native Ex call: the caller receives
 * a token handle granting the requested access and carrying the requested
 * inheritance flag. There is no emulation of the token itself -- it is the real
 * token the Windows 2000 kernel returns.
 *============================================================================*/
#include "excore.h"

typedef ULONG ACCESS_MASK;

/* Object attribute carried by HandleAttributes that affects an opened handle. */
#define OBJ_INHERIT                     0x00000002u
/* NtSetInformationObject class + payload for setting a handle's inherit flag. */
#define OBJECT_HANDLE_FLAG_INFORMATION  4

/* OBJECT_HANDLE_FLAG_INFORMATION: two one-byte flags. */
typedef struct _EX_OBJECT_HANDLE_FLAGS {
    BOOLEAN Inherit;
    BOOLEAN ProtectFromClose;
} EX_OBJECT_HANDLE_FLAGS;

/* The Windows 2000 base services this module builds on (resolved at run time
 * from the live ntdll via ExCore). */
typedef NTSTATUS (WINAPI *PFN_NtOpenProcessToken)(HANDLE ProcessHandle,
                                                  ACCESS_MASK DesiredAccess,
                                                  PVOID TokenHandle);
typedef NTSTATUS (WINAPI *PFN_NtOpenThreadToken)(HANDLE ThreadHandle,
                                                 ACCESS_MASK DesiredAccess,
                                                 BOOLEAN OpenAsSelf,
                                                 PVOID TokenHandle);
typedef NTSTATUS (WINAPI *PFN_NtSetInformationObject)(HANDLE Handle,
                                                      ULONG ObjectInformationClass,
                                                      PVOID ObjectInformation,
                                                      ULONG Length);

/*
 * Apply the inheritance bit of HandleAttributes to a freshly opened handle, so
 * the handle ends up exactly as a native Ex open with the same attributes would
 * leave it. Failure to stamp the flag is non-fatal to the open itself (the
 * handle is still valid), mirroring that the open has already succeeded.
 */
static void ExApplyHandleAttributes(HANDLE handle, ULONG handleAttributes)
{
    if (handleAttributes & OBJ_INHERIT) {
        PFN_NtSetInformationObject setInfo =
            (PFN_NtSetInformationObject)ExCoreGetNtRoutine("NtSetInformationObject");
        if (setInfo != NULL) {
            EX_OBJECT_HANDLE_FLAGS flags;
            flags.Inherit = 1;
            flags.ProtectFromClose = 0;
            setInfo(handle, OBJECT_HANDLE_FLAG_INFORMATION, &flags, sizeof(flags));
        }
    }
}

/*--------------------------------------------------------------------------
 * NtOpenProcessTokenEx: open a process's access token, applying any requested
 * handle attributes. Parameter order matches XP: (process, access, attrs, out).
 *--------------------------------------------------------------------------*/
NTSTATUS WINAPI ExNtdllNtOpenProcessTokenEx(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
                                            ULONG HandleAttributes, PVOID TokenHandle)
{
    PFN_NtOpenProcessToken openToken =
        (PFN_NtOpenProcessToken)ExCoreGetNtRoutine("NtOpenProcessToken");
    NTSTATUS status;

    if (openToken == NULL)
        return (NTSTATUS)0xC0000002;   /* STATUS_NOT_IMPLEMENTED */

    status = openToken(ProcessHandle, DesiredAccess, TokenHandle);
    if (status >= 0 && TokenHandle != NULL)
        ExApplyHandleAttributes(*(HANDLE *)TokenHandle, HandleAttributes);
    return status;
}

/*--------------------------------------------------------------------------
 * NtOpenThreadTokenEx: open a thread's (impersonation) token, applying any
 * requested handle attributes. XP order: (thread, access, openAsSelf, attrs, out).
 *--------------------------------------------------------------------------*/
NTSTATUS WINAPI ExNtdllNtOpenThreadTokenEx(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess,
                                           BOOLEAN OpenAsSelf, ULONG HandleAttributes,
                                           PVOID TokenHandle)
{
    PFN_NtOpenThreadToken openToken =
        (PFN_NtOpenThreadToken)ExCoreGetNtRoutine("NtOpenThreadToken");
    NTSTATUS status;

    if (openToken == NULL)
        return (NTSTATUS)0xC0000002;   /* STATUS_NOT_IMPLEMENTED */

    status = openToken(ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle);
    if (status >= 0 && TokenHandle != NULL)
        ExApplyHandleAttributes(*(HANDLE *)TokenHandle, HandleAttributes);
    return status;
}
