/*===========================================================================
  exntdll_sysenv.c -- Windows XP's NtQuerySystemEnvironmentValueEx and
                      NtSetSystemEnvironmentValueEx (and their Zw names): the
                      firmware variables of a vendor GUID, as Windows XP's x86
                      kernel answers them.

  WHAT WINDOWS XP DOES. Both are system services, added with Windows XP for
  the EFI firmware of Itanium machines:
      NtQuerySystemEnvironmentValueEx(VariableName, VendorGuid, Value,
                                      ValueLength, Attributes)
      NtSetSystemEnvironmentValueEx(VariableName, VendorGuid, Value,
                                    ValueLength, Attributes)
  Windows XP's x86 kernel (ntoskrnl 5.1.2600.5512, read with its symbols)
  implements both with ONE body, at 00571AC0:
      mov eax, 0C0000002h        ; STATUS_NOT_IMPLEMENTED
      ret 14h
  -- no argument is looked at, no privilege is checked: an x86 machine has no
  EFI firmware variables to read or write for Windows XP. Windows XP's
  kernel32 builds GetFirmwareEnvironmentVariable / SetFirmwareEnvironment-
  Variable on them (ExKernel's exkernel_firmware.c ports that code), which so
  fail with ERROR_INVALID_FUNCTION on every x86 machine -- the answer programs
  test for to tell a BIOS machine from an EFI one.

  WHAT WINDOWS 2000 DOES: it has neither service and its ntdll neither name;
  a program that imports them does not start.

  WHAT EXWRAPPER DOES: the augmented ntdll forwards the four names here, and
  each gives Windows XP's x86 kernel's answer. Windows 2000 runs only on x86
  machines with BIOS firmware, so this is the whole of what Windows XP does on
  the same machine -- the service's answer, not a substitute for one.
===========================================================================*/
#include "excore.h"

#define EXNT_STATUS_NOT_IMPLEMENTED  ((NTSTATUS)0xC0000002L)

/* UNICODE_STRING and GUID are only passed through; their layout is not
   needed here. */
NTSTATUS WINAPI ExNtdllNtQuerySystemEnvironmentValueEx(PVOID VariableName, PVOID VendorGuid, PVOID Value,
                                                       ULONG *ValueLength, ULONG *Attributes)
{
    (void)VariableName; (void)VendorGuid; (void)Value; (void)ValueLength; (void)Attributes;
    return EXNT_STATUS_NOT_IMPLEMENTED;       /* Windows XP's x86 kernel, 00571AC0 */
}

NTSTATUS WINAPI ExNtdllNtSetSystemEnvironmentValueEx(PVOID VariableName, PVOID VendorGuid, PVOID Value,
                                                     ULONG ValueLength, ULONG Attributes)
{
    (void)VariableName; (void)VendorGuid; (void)Value; (void)ValueLength; (void)Attributes;
    return EXNT_STATUS_NOT_IMPLEMENTED;       /* the same body in Windows XP's x86 kernel */
}
