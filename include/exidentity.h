/*============================================================================
 * exidentity.h -- a thread that acts for a client is its own process again,
 *                 for a moment.
 *
 * A server's thread takes on its client's identity at the level the client
 * allows. At "identification" and below, the kernel opens nothing for such a
 * thread: no file, no key, no pipe. What belongs to the process and not to the
 * client -- a DLL of its own, a connection that all its threads share -- is
 * opened with the process's identity, whoever the thread acts for just then:
 *
 *     HANDLE client;
 *     if (ExBecomeSelf(&client) < 0) return ...;
 *     ... open it ...
 *     ExBecomeClientAgain(client);
 *
 * Nothing that comes from the client may be used in between.
 *
 * With ntdll's functions, as ExKernel cannot use advapi32's; a module that
 * includes this is linked with ntdll.lib.
 *============================================================================*/
#ifndef EXWRAPPER_EXIDENTITY_H
#define EXWRAPPER_EXIDENTITY_H

#include "excore.h"

__declspec(dllimport) NTSTATUS WINAPI NtOpenThreadToken(HANDLE thread, ULONG access, BYTE openAsSelf, HANDLE *token);
__declspec(dllimport) NTSTATUS WINAPI NtSetInformationThread(HANDLE thread, ULONG informationClass, PVOID information,
                                                             ULONG bytes);
__declspec(dllimport) NTSTATUS WINAPI NtClose(HANDLE handle);

#define EX_THIS_THREAD                  ((HANDLE)(LONG_PTR)-2)          /* NtCurrentThread() */
#define EX_THREAD_IMPERSONATION_TOKEN   5u                              /* THREADINFOCLASS   */
#define EX_TOKEN_IMPERSONATE            0x0004u
#define EX_TOKEN_QUERY                  0x0008u
#define EX_STATUS_NO_TOKEN              ((NTSTATUS)0xC000007CL)

/* *client gets the identity the thread had, NULL when it had none of its own.
   When that identity could not be taken on again afterwards -- nobody can open
   the token of a thread at "anonymous" --, the thread keeps it, *client is NULL
   and the status says why. */
static __inline NTSTATUS ExBecomeSelf(HANDLE *client)
{
    HANDLE   nobody = NULL;
    NTSTATUS status = NtOpenThreadToken(EX_THIS_THREAD, EX_TOKEN_QUERY | EX_TOKEN_IMPERSONATE, TRUE, client);
    if (status < 0) {
        *client = NULL;
        return status == EX_STATUS_NO_TOKEN ? 0 : status;
    }
    status = NtSetInformationThread(EX_THIS_THREAD, EX_THREAD_IMPERSONATION_TOKEN, &nobody, sizeof(nobody));
    if (status < 0) {
        NtClose(*client);
        *client = NULL;
    }
    return status;
}

static __inline void ExBecomeClientAgain(HANDLE client)
{
    if (client == NULL) return;
    NtSetInformationThread(EX_THIS_THREAD, EX_THREAD_IMPERSONATION_TOKEN, &client, sizeof(client));
    NtClose(client);
}

#endif /* EXWRAPPER_EXIDENTITY_H */
