/*============================================================================
 * exadvapi_securityclient.c -- secur32's connection to the LSA is made
 *                              whoever the thread acts for that needs it first.
 *
 * A process has one connection to the LSA's port. secur32 makes it when a
 * function first needs it -- GetUserNameEx, AcquireCredentialsHandle,
 * EnumerateSecurityPackages and the rest of SSPI --, in whatever thread that
 * is. A thread that acts for a client at "identification", the level COM
 * clients allow when they say nothing, can open nothing (exidentity.h).
 *
 * WHAT WINDOWS XP DOES (secur32.dll 5.1.2600.5512, IsOkayToExec, read with its
 * symbols)
 * --------------------
 * First it looks at the event that says whether the LSA is ready. When that
 * cannot be opened because of the thread's level, secur32 puts the client's identity
 * down, makes the connection, and takes the identity on again. Each question then
 * goes to the LSA with the identity the thread has.
 *
 * ON WINDOWS 2000 (secur32.dll 5.0.2195.6695, 7C3413F3)
 * ---------------
 * The same, without that step: the function fails with SEC_E_INTERNAL_ERROR
 * (GetUserNameEx: ERROR_INTERNAL_ERROR), and goes on failing until some thread
 * of the process has needed the connection without a client. A server works or
 * does not, by who comes first.
 *
 * HOW IT IS DONE HERE
 * -------------------
 * In memory, two of secur32's imports are pointed at the routines below: they
 * ask the kernel again as the process itself when it has refused for the
 * thread's level. LsaConnectUntrusted and LsaRegisterLogonProcess make
 * connections of the caller's own and wait for the same event; those fail at
 * that level on Windows XP, too, and do so here: they open the event to wait
 * for it, and only who opens it to look at it is helped.
 *
 * ExKernel calls ExAdvapiSecurityClientStartup in the programs that load
 * secur32.dll, if they have user32.dll, as every COM server has
 * (modules/exkernel/exkernel_moduleparts.c).
 *============================================================================*/
#include "exidentity.h"

typedef NTSTATUS (WINAPI *OPEN_EVENT)(HANDLE *event, ULONG access, PVOID objectAttributes);
typedef NTSTATUS (WINAPI *CONNECT_PORT)(HANDLE *port, PVOID portName, PVOID qualityOfService, PVOID clientView, PVOID serverView,
                                        ULONG *longestMessage, PVOID connectionInformation, ULONG *informationBytes);

#define STATUS_BAD_IMPERSONATION_LEVEL_ ((NTSTATUS)0xC00000A5L)
#define EVENT_QUERY_STATE_              0x0001u

void WINAPI ExAdvapiSecurityClientStartup(HMODULE securityClient);

static OPEN_EVENT   g_openEvent;            /* ntdll's */
static CONNECT_PORT g_connectPort;

static NTSTATUS WINAPI OpenReadyEvent(HANDLE *event, ULONG access, PVOID objectAttributes)
{
    NTSTATUS status = g_openEvent(event, access, objectAttributes);
    HANDLE client;
    if (status != STATUS_BAD_IMPERSONATION_LEVEL_ || access != EVENT_QUERY_STATE_) return status;
    if (ExBecomeSelf(&client) < 0) return status;
    status = g_openEvent(event, access, objectAttributes);
    ExBecomeClientAgain(client);
    return status;
}

static NTSTATUS WINAPI ConnectToLsaPort(HANDLE *port, PVOID portName, PVOID qualityOfService, PVOID clientView, PVOID serverView,
                                        ULONG *longestMessage, PVOID connectionInformation, ULONG *informationBytes)
{
    NTSTATUS status = g_connectPort(port, portName, qualityOfService, clientView, serverView, longestMessage, connectionInformation,
                                    informationBytes);
    HANDLE client;
    if (status != STATUS_BAD_IMPERSONATION_LEVEL_) return status;
    if (ExBecomeSelf(&client) < 0) return status;
    status = g_connectPort(port, portName, qualityOfService, clientView, serverView, longestMessage, connectionInformation,
                           informationBytes);
    ExBecomeClientAgain(client);
    return status;
}

/* `securityClient`: secur32.dll, just loaded or looked at again. */
void WINAPI ExAdvapiSecurityClientStartup(HMODULE securityClient)
{
    PVOID *slot = ExCoreFindImportSlot(securityClient, "ntdll.dll", "NtOpenEvent");
    if (slot == NULL || *slot == (PVOID)OpenReadyEvent) return;             /* not Windows 2000's, or done before */
    ExCoreRedirectImport(securityClient, "ntdll.dll", "ZwConnectPort", (PVOID)ConnectToLsaPort, (PVOID *)&g_connectPort);
    ExCoreRedirectImport(securityClient, "ntdll.dll", "NtOpenEvent", (PVOID)OpenReadyEvent, (PVOID *)&g_openEvent);
}
