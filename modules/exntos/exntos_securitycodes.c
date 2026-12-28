/*============================================================================
 * exntos_securitycodes.c -- the numbers under which Windows XP's programs ask
 *                           the kernel's security support driver (ksecdd.sys)
 *                           to encrypt memory.
 *
 * WHO CALLS THEM
 * --------------
 * RtlEncryptMemory and RtlDecryptMemory (advapi32's SystemFunction040 and 041,
 * CryptProtectMemory), which keep a password in memory unreadable: for the same
 * process, for every process, or for the processes of the same logon. A program
 * that asks the driver itself does it with Windows XP's numbers.
 *
 * WHAT WINDOWS XP DOES (ksecdd.sys 5.1.2600.5512, read with its public symbols)
 * ---------------------------------------------------------------------------
 * The data is encrypted where it stands: the request's transfer method is
 * METHOD_OUT_DIRECT, and the driver works on the caller's own memory, a
 * multiple of eight bytes. When the caller says that its input is shorter than
 * its output, what lies between is set to zero first.
 *
 * ON WINDOWS 2000
 * ---------------
 * Service Pack 4's driver knows the six requests under other numbers, with
 * METHOD_BUFFERED: it gets the data as input and gives it back as output. The
 * key, the same rules for who can decrypt and the errors are its own. So a
 * program's memory goes through the driver once and back.
 *============================================================================*/
#include "exntos.h"
#include "exntos_ctlcodes.h"

/* Windows XP's number and Windows 2000's: they differ in the transfer method,
   the two lowest bits. */
#define METHOD_BITS                                 0x3UL
#define IOCTL_KSEC_ENCRYPT_MEMORY                   0x0039000EUL    /* for this process               */
#define IOCTL_KSEC_DECRYPT_MEMORY                   0x00390012UL
#define IOCTL_KSEC_ENCRYPT_MEMORY_CROSS_PROCESS     0x00390016UL    /* for every process              */
#define IOCTL_KSEC_DECRYPT_MEMORY_CROSS_PROCESS     0x0039001AUL
#define IOCTL_KSEC_ENCRYPT_MEMORY_SAME_LOGON        0x0039001EUL    /* for the same logon's processes */
#define IOCTL_KSEC_DECRYPT_MEMORY_SAME_LOGON        0x00390022UL

static NTSTATUS ProtectMemory(EXN_CONTROL_REQUEST *request)
{
    ULONG length = request->OutputLength;
    UCHAR *memory;
    NTSTATUS status;

    /* No memory to work on: Windows XP's driver encrypts the nothing it is
       given when there is an input at least. */
    if (length == 0) return request->Buffer != NULL ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    memory = (UCHAR *)ExnDirectBuffer(request);
    if (memory == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    if (request->InputLength < length) memset(memory + request->InputLength, 0, length - request->InputLength);
    status = ExnAskDevice(request, request->IoControlCode & ~METHOD_BITS, memory, length, memory, length, NULL);
    if (NT_SUCCESS(status)) request->Returned = length;
    return status;
}

const EXN_CONTROL_CODE g_exnSecurityCodes[] = {
    { IOCTL_KSEC_ENCRYPT_MEMORY,               ProtectMemory },
    { IOCTL_KSEC_DECRYPT_MEMORY,               ProtectMemory },
    { IOCTL_KSEC_ENCRYPT_MEMORY_CROSS_PROCESS, ProtectMemory },
    { IOCTL_KSEC_DECRYPT_MEMORY_CROSS_PROCESS, ProtectMemory },
    { IOCTL_KSEC_ENCRYPT_MEMORY_SAME_LOGON,    ProtectMemory },
    { IOCTL_KSEC_DECRYPT_MEMORY_SAME_LOGON,    ProtectMemory },
    { 0, NULL },
};
