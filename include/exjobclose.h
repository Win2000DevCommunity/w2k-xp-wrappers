/*============================================================================
 * exjobclose.h -- Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, as
 *                 ExWrapper provides it on Windows 2000.
 *
 * WHAT WINDOWS XP DOES
 * --------------------
 * A job object's extended limits (SetInformationJobObject with
 * JobObjectExtendedLimitInformation) may include
 * JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000): when the last handle to the
 * job is closed -- by CloseHandle, or because the process holding it ended or
 * crashed -- every process in the job is ended. Reverse-engineered from
 * Windows XP SP3's ntoskrnl 5.1.2600.5512:
 *   NtSetInformationJobObject  accepts the flag for the extended class only
 *                              (valid extended flags 0x3FFF, basic 0x00FF);
 *                              a basic-class set keeps the extended flags, an
 *                              extended-class set replaces all of them;
 *   NtQueryInformationJobObject reports the job's LimitFlags, the flag
 *                              included, for the basic and the extended class;
 *   PspJobClose                (the job type's close procedure) on the LAST
 *                              handle: if the flag is set,
 *                              PspTerminateAllProcessesInJob(job,
 *                              STATUS_SUCCESS) -- every member ends with exit
 *                              code 0 -- before the completion port is let go.
 * Chromium's sandbox (Steam's web helper, every Chromium-based browser for
 * XP) puts each sandboxed process in such a job, so that the processes end
 * with the browser that started them.
 *
 * WHAT WINDOWS 2000 LACKS
 * -----------------------
 * Windows 2000's kernel validates the extended limit flags against 0x1FFF
 * (NtSetInformationJobObject, 5.0.2195, reverse-engineered): the flag fails
 * the whole call with STATUS_INVALID_PARAMETER, and its PspJobClose has no
 * such step. Chromium then cannot create a sandboxed process at all ("Failed
 * to launch child process"; Steam's browser stays black).
 *
 * HOW EXWRAPPER PROVIDES IT
 * -------------------------
 * The augmented kernel32 forwards SetInformationJobObject and
 * QueryInformationJobObject to ExKernel (modules/exkernel/exkernel_jobclose.c).
 * Windows 2000's kernel keeps every other limit; the one XP behaviour the
 * kernel cannot keep -- ending the job's processes when its last handle is
 * closed -- is kept by the ExSvcHost service, the ExWrapper component that runs
 * for the life of the system (modules/exsvchost/exsvchost_jobclose.c), as it
 * already keeps XP's memory-resource condition events:
 *   * ExKernel asks the service, over the named pipe below, to GUARD a job
 *     (the flag is set), to stop guarding it (an extended-class set without
 *     the flag), or whether it guards it (a basic or extended limit query, so
 *     that the flag is reported as XP reports it);
 *   * the service takes its own handle to each guarded job and watches the
 *     job's handle count; when its own handle is the only one left, the last
 *     handle of the program's has been closed, and it ends every process in
 *     the job with exit code 0, as XP's PspJobClose does, then lets the job go.
 *     It looks at once when a process that guarded a job ends (the usual
 *     case: the browser ended or crashed), and every
 *     EXJOBCLOSE_POLL_MILLISECONDS otherwise (a handle closed while its
 *     process goes on).
 * Both modules include this header, so the protocol is written down once.
 *
 * SECURITY
 * --------
 * A request names the requesting process and a handle value in it. The
 * service opens that process while impersonating the pipe client -- so a
 * client can only name a process it could open with PROCESS_DUP_HANDLE
 * itself -- and takes the job handle from it, requiring the same access the
 * kernel requires: JOB_OBJECT_SET_ATTRIBUTES to guard or stop guarding a job,
 * JOB_OBJECT_QUERY to ask. Network clients are refused (an access-denied
 * entry for NETWORK leads the pipe's DACL).
 *============================================================================*/
#ifndef EXJOBCLOSE_H
#define EXJOBCLOSE_H

/* Named pipes live in one system-wide namespace: every session reaches it. */
#define EXJOBCLOSE_PIPE_NAME        L"\\\\.\\pipe\\ExWrapperJobObjects"

/* Bumped whenever the request or reply layout changes. */
#define EXJOBCLOSE_PROTOCOL_VERSION 1u

/* Request operations. */
#define EXJOBCLOSE_GUARD            1u  /* end the job's processes when its last handle is closed */
#define EXJOBCLOSE_UNGUARD          2u  /* stop doing that (extended limits set without the flag) */
#define EXJOBCLOSE_QUERY            3u  /* is the job guarded?                                   */

/* How often the service looks at the handle counts of the jobs it guards
   while none of the processes that guarded them has ended. */
#define EXJOBCLOSE_POLL_MILLISECONDS 200u

/* How long a client waits for a free pipe instance, and how long the service
   waits for a connected client to send its request or to read its reply.
   The service then drops the client, so that one slow client cannot hold the
   single pipe instance; a client dropped before its request reached the pipe
   sends it again on a new connection (ExKernel, ExkAskJobGuardian). */
#define EXJOBCLOSE_CLIENT_WAIT_MILLISECONDS 5000u
#define EXJOBCLOSE_SERVER_IO_MILLISECONDS   2000u

/* The job flag itself (winnt.h). */
#define EXJOBCLOSE_KILL_ON_JOB_CLOSE 0x00002000u

/* One request, one message. Handle values and process ids travel as 32-bit
   numbers (Windows 2000 is a 32-bit system). */
typedef struct _EXJOBCLOSE_REQUEST {
    unsigned long Version;     /* EXJOBCLOSE_PROTOCOL_VERSION                         */
    unsigned long Operation;   /* EXJOBCLOSE_GUARD / _UNGUARD / _QUERY                */
    unsigned long ProcessId;   /* the requesting process (the handle's owner)         */
    unsigned long JobHandle;   /* the job handle in that process; 0 with QUERY: the
                                  job the requesting process itself belongs to         */
} EXJOBCLOSE_REQUEST;

/* One reply, one message. */
typedef struct _EXJOBCLOSE_REPLY {
    unsigned long Version;     /* EXJOBCLOSE_PROTOCOL_VERSION                         */
    unsigned long Error;       /* Win32 error code; 0 (ERROR_SUCCESS) when done       */
    unsigned long WasGuarded;  /* GUARD / UNGUARD: was the job guarded before?        */
    unsigned long IsGuarded;   /* QUERY: is the job guarded?                          */
} EXJOBCLOSE_REPLY;

#endif /* EXJOBCLOSE_H */
