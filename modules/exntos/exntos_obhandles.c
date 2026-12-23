/*============================================================================
 * exntos_obhandles.c -- Windows XP's ObCloseHandle and ObSetHandleAttributes
 *                       for drivers built for Windows XP.
 *
 * WHY
 * ---
 * Windows XP gave drivers two object-manager routines that take the caller's
 * processor mode explicitly instead of the thread's previous mode: closing a
 * handle (ObCloseHandle) and changing its inherit and protect-from-close
 * attributes (ObSetHandleAttributes). A driver that works on handles a user
 * program passed it says UserMode, so that a value that names a kernel
 * handle is not taken for one; for its own handles it says KernelMode.
 * Kaspersky Anti-Virus's file system filter (klif) imports both.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 *   ObCloseHandle(Handle, PreviousMode)
 *       ObpCloseHandle(Handle, PreviousMode, CanNotRaise = TRUE) -- what
 *       NtClose does for a caller of that mode, except that it never raises
 *       a user-mode exception for a bad or protected handle (NtClose does
 *       for a process that has a debugger or with FLG_ENABLE_CLOSE_EXCEPTIONS)
 *   ObSetHandleAttributes(Handle, HandleFlags, PreviousMode)
 *       for KernelMode and a kernel handle (the high bit set, not -1 / -2):
 *       the handle decoded, in the kernel handle table, attached to the
 *       system process; otherwise the current process's handle table.
 *       ExChangeHandle with ObpSetHandleAttributes (Inherit -- refused for a
 *       type that does not allow it -- and ProtectFromClose);
 *       STATUS_SUCCESS, or STATUS_ACCESS_DENIED when the handle cannot be
 *       changed.
 *
 * ON WINDOWS 2000
 * ---------------
 * Windows 2000's kernel has both operations as system services -- its
 * NtClose and its NtSetInformationObject (ObjectHandleFlagInformation) are,
 * instruction for instruction, what Windows XP later moved into
 * ObpCloseHandle and ObSetHandleAttributes: the same kernel-handle decoding
 * for a kernel-mode caller, the same attach to the system process, the same
 * ExChangeHandle with ObpSetHandleAttributes, the same statuses. A kernel
 * caller enters them through ZwClose and ZwSetInformationObject, which
 * Windows 2000 exports, with the previous mode KernelMode.
 *
 * One difference between the two kernels' closes remains for a kernel-mode
 * caller: a handle protected from close is, for Windows XP, a programming
 * error that stops the system (INVALID_KERNEL_HANDLE, 0x93, its second
 * parameter 0: "a protected handle was closed"), while Windows 2000's NtClose
 * returns STATUS_HANDLE_NOT_CLOSABLE. ObCloseHandle is Windows XP's routine:
 * for a kernel-mode caller it asks the handle's attributes first
 * (ZwQueryObject, ObjectHandleFlagInformation) and stops as Windows XP stops.
 *
 * KernelMode is otherwise exactly ZwClose / ZwSetInformationObject. For
 * UserMode the one difference XP makes is that a kernel-handle value is not
 * decoded: it names no handle of the process (no process handle table
 * reaches the high bit), so XP answers STATUS_INVALID_HANDLE for the close
 * and STATUS_ACCESS_DENIED for the attributes -- and so does this file,
 * without asking the kernel. Any other value is closed or changed in the
 * current process's table as Windows XP does; a close of a value that is no
 * handle is answered by the object manager's own handle lookup
 * (ObReferenceObjectByHandle, UserMode) before ZwClose is called, as XP's
 * user-mode close answers it (STATUS_INVALID_HANDLE, never the
 * INVALID_KERNEL_HANDLE stop a kernel-mode close of a bad handle can cause
 * under a kernel debugger).
 *============================================================================*/
#include "exntos.h"

#define STATUS_INVALID_HANDLE_VALUE     ((NTSTATUS)0xC0000008L)

#define KERNEL_HANDLE_FLAG              0x80000000UL      /* the kernel handle table's values */
#define CURRENT_PROCESS_HANDLE          ((HANDLE)(LONG)-1)
#define CURRENT_THREAD_HANDLE           ((HANDLE)(LONG)-2)
#define OBJECT_HANDLE_FLAG_INFORMATION_CLASS 4            /* OBJECT_INFORMATION_CLASS */

/* OBJECT_HANDLE_FLAG_INFORMATION (ntddk.h). */
typedef struct _EXN_OBJECT_HANDLE_FLAG_INFORMATION {
    BOOLEAN Inherit;
    BOOLEAN ProtectFromClose;
} EXN_OBJECT_HANDLE_FLAG_INFORMATION;

__declspec(dllimport) NTSTATUS __stdcall ZwSetInformationObject(HANDLE handle, ULONG objectInformationClass,
                                                                PVOID objectInformation, ULONG length);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryObject(HANDLE handle, ULONG objectInformationClass,
                                                       PVOID objectInformation, ULONG length, ULONG *returnLength);
__declspec(dllimport) void     __stdcall KeBugCheckEx(ULONG bugCheckCode, ULONG_PTR parameter1, ULONG_PTR parameter2,
                                                      ULONG_PTR parameter3, ULONG_PTR parameter4);

#define INVALID_KERNEL_HANDLE_BUGCHECK  0x93
#define PROTECTED_HANDLE_CLOSED         0       /* its second parameter */

/* A value that would name a kernel handle for a kernel-mode caller. */
static BOOLEAN IsKernelHandleValue(HANDLE handle)
{
    return ((ULONG_PTR)handle & KERNEL_HANDLE_FLAG) != 0 && handle != CURRENT_PROCESS_HANDLE &&
           handle != CURRENT_THREAD_HANDLE;
}

NTSTATUS __stdcall ExnObCloseHandle(HANDLE handle, CHAR previousMode)
{
    if (previousMode != KERNEL_MODE) {
        PVOID object = NULL;
        NTSTATUS status;
        if (IsKernelHandleValue(handle)) return STATUS_INVALID_HANDLE_VALUE;
        /* Is it a handle of this process at all? */
        status = ObReferenceObjectByHandle(handle, 0, NULL, USER_MODE, &object, NULL);
        if (!NT_SUCCESS(status)) return status;
        ObfDereferenceObject(object);
    } else {
        EXN_OBJECT_HANDLE_FLAG_INFORMATION flags;
        ULONG returned = 0;
        if (NT_SUCCESS(ZwQueryObject(handle, OBJECT_HANDLE_FLAG_INFORMATION_CLASS, &flags, sizeof(flags), &returned)) &&
            flags.ProtectFromClose)
            KeBugCheckEx(INVALID_KERNEL_HANDLE_BUGCHECK, (ULONG_PTR)handle, PROTECTED_HANDLE_CLOSED, 0, 0);
    }
    return ZwClose(handle);
}

NTSTATUS __stdcall ExnObSetHandleAttributes(HANDLE handle, EXN_OBJECT_HANDLE_FLAG_INFORMATION *handleFlags,
                                            CHAR previousMode)
{
    EXN_OBJECT_HANDLE_FLAG_INFORMATION flags = *handleFlags;
    if (previousMode != KERNEL_MODE && IsKernelHandleValue(handle)) return STATUS_ACCESS_DENIED;
    return ZwSetInformationObject(handle, OBJECT_HANDLE_FLAG_INFORMATION_CLASS, &flags, sizeof(flags));
}
