/*============================================================================
 * exntdll_tokenex.c -- NtOpenProcessTokenEx / NtOpenThreadTokenEx for
 *                      Windows 2000, as Windows XP's kernel serves them
 *
 * Windows XP added the "Ex" forms of the two token-opening system services
 * (and their Zw names):
 *
 *     NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, HandleAttributes, TokenHandle)
 *     NtOpenThreadTokenEx(ThreadHandle, DesiredAccess, OpenAsSelf, HandleAttributes, TokenHandle)
 *
 * Windows 2000 has only NtOpenProcessToken and NtOpenThreadToken. Chromium's
 * sandbox (in Steam's web helper, among others) looks the Ex forms up in
 * ntdll at run time.
 *
 * Where the services live now: the augmented ntdll carries them as its OWN
 * code -- the routines OpenProcessTokenEx / OpenThreadTokenEx of
 * tools/sysdll_routines.py, the same rules in a few instructions -- because
 * Chromium's sandbox, when it runs on Windows XP (Google Chrome 49), patches
 * them in place in every sandboxed process, and a forwarder into this module
 * cannot be patched (the sandbox then starts no renderer at all). These two
 * functions stay exported for a machine whose ntdll an earlier ExWrapper
 * augmented with forwarders to them: such a machine runs those until the
 * restart that completes the upgrade installs the new ntdll. Keep the two in
 * step: test/xplookupstest.c checks the rules on the machine through ntdll,
 * test/host/sysdll_routines_hosttest.py the routines in the emulator.
 *
 * What Windows XP's kernel does (ntoskrnl 5.1.2600.5512, with its symbols):
 * the Ex form is the service; the old one calls it with HandleAttributes 0.
 *   - HandleAttributes may hold OBJ_KERNEL_HANDLE and nothing else; any other
 *     bit -- OBJ_INHERIT included -- gives STATUS_INVALID_PARAMETER, before
 *     anything else is looked at;
 *   - for a caller in user mode the attributes are then dropped (a kernel
 *     handle is for kernel-mode callers) and TokenHandle is probed for
 *     writing;
 *   - the token is opened as the old service opens it (PsOpenTokenOfProcess,
 *     SepOpenTokenOfThread, ObOpenObjectByPointer with the caller's access).
 * So from user mode the Ex form is exactly the old one once its attributes
 * have passed that check -- and here it is that: the check, then Windows
 * 2000's own NtOpenProcessToken / NtOpenThreadToken, which probe the handle's
 * address and open the token the same way. (An earlier version applied
 * OBJ_INHERIT to the handle; Windows XP refuses it.)
 *============================================================================*/
#include "excore.h"

typedef ULONG ACCESS_MASK;

#define STATUS_INVALID_PARAMETER_  ((NTSTATUS)0xC000000D)
#define STATUS_NOT_IMPLEMENTED_    ((NTSTATUS)0xC0000002)
#define OBJ_KERNEL_HANDLE_         0x00000200u     /* the one attribute the services accept */

typedef NTSTATUS (WINAPI *PFN_NtOpenProcessToken)(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
                                                  PVOID TokenHandle);
typedef NTSTATUS (WINAPI *PFN_NtOpenThreadToken)(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess,
                                                 BOOLEAN OpenAsSelf, PVOID TokenHandle);

NTSTATUS WINAPI ExNtdllNtOpenProcessTokenEx(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
                                            ULONG HandleAttributes, PVOID TokenHandle)
{
    PFN_NtOpenProcessToken openProcessToken;

    if ((HandleAttributes & ~OBJ_KERNEL_HANDLE_) != 0) return STATUS_INVALID_PARAMETER_;
    openProcessToken = (PFN_NtOpenProcessToken)ExCoreGetNtRoutine("NtOpenProcessToken");
    if (openProcessToken == NULL) return STATUS_NOT_IMPLEMENTED_;     /* every Windows 2000 ntdll has it */
    return openProcessToken(ProcessHandle, DesiredAccess, TokenHandle);
}

NTSTATUS WINAPI ExNtdllNtOpenThreadTokenEx(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess,
                                           BOOLEAN OpenAsSelf, ULONG HandleAttributes,
                                           PVOID TokenHandle)
{
    PFN_NtOpenThreadToken openThreadToken;

    if ((HandleAttributes & ~OBJ_KERNEL_HANDLE_) != 0) return STATUS_INVALID_PARAMETER_;
    openThreadToken = (PFN_NtOpenThreadToken)ExCoreGetNtRoutine("NtOpenThreadToken");
    if (openThreadToken == NULL) return STATUS_NOT_IMPLEMENTED_;
    return openThreadToken(ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle);
}
