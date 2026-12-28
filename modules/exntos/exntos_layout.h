/*============================================================================
 * exntos_layout.h -- Windows 2000's kernel objects (ntoskrnl 5.0.2195), at
 *                    the offsets its own code uses, for the parts of
 *                    ExNtos.sys that read them.
 *
 * Every offset below was read from Windows 2000's own code -- the routine
 * named beside it, in the SP4 kernel (5.0.2195.6717) and the Update Rollup 1
 * kernel (5.0.2195.7045), which share one layout -- and is checked again at
 * run time before any part relies on it (exntos_procinfo.c,
 * ExnKernelLayoutVerified; exntos_psaccess.c for the fields only its
 * accessors read). On a kernel where a check fails, the parts that need the
 * layout stay off and Windows 2000's own behaviour is kept.
 *============================================================================*/
#ifndef EXNTOS_LAYOUT_H
#define EXNTOS_LAYOUT_H

#define WINDOWS_2000_MAJOR                  5
#define WINDOWS_2000_MINOR                  0
#define WINDOWS_2000_BUILD                  2195

/*----------------------------------------------------------------------------
 * KTHREAD (the first part of ETHREAD).
 *--------------------------------------------------------------------------*/
#define KTHREAD_INITIAL_STACK               0x018   /* KeInitializeThread               */
#define KTHREAD_STACK_LIMIT                 0x01C   /* KeInitializeThread               */
#define KTHREAD_TEB                         0x020   /* IoIsSystemThread, NtQueryInformationThread */
#define KTHREAD_APC_STATE_PROCESS           0x044   /* ApcState.Process: KeAttachProcess */
#define KTHREAD_KERNEL_APC_DISABLE          0x0D0   /* KeEnterCriticalRegion (ULONG)    */
#define KTHREAD_WIN32_THREAD                0x124   /* PspExitThread                    */
#define KTHREAD_TRAP_FRAME                  0x128   /* KiSystemService, KeRaiseUserException */
#define KTHREAD_APC_STATE_INDEX             0x159   /* PspExitThread (UCHAR)            */
#define KTHREAD_STACK_BASE                  0x15C   /* KeInitializeThread               */

/* KAPC_ENVIRONMENT: the thread's ApcStateIndex while attached to another
   process. */
#define ATTACHED_APC_ENVIRONMENT            1

/*----------------------------------------------------------------------------
 * ETHREAD.
 *--------------------------------------------------------------------------*/
#define ETHREAD_CREATE_TIME                 0x1B0   /* LARGE_INTEGER << 3: the low three
                                                       bits are flags                   */
#define ETHREAD_CREATE_TIME_SHIFT           3
#define ETHREAD_CID_PROCESS                 0x1E0   /* Cid.UniqueProcess                */
#define ETHREAD_CID_THREAD                  0x1E4   /* Cid.UniqueThread                 */
#define ETHREAD_THREADS_PROCESS             0x22C   /* IoThreadToProcess                */
#define ETHREAD_START_ADDRESS               0x230   /* PspCreateThread                  */
#define ETHREAD_WIN32_START_ADDRESS         0x234   /* or LpcReceivedMessageId          */
#define ETHREAD_LPC_RECEIVED_MSGID_VALID    0x23A
#define ETHREAD_THREAD_LIST_ENTRY           0x240   /* PspCreateThread                  */

/*----------------------------------------------------------------------------
 * KPROCESS and EPROCESS.
 *--------------------------------------------------------------------------*/
#define KPROCESS_DIRECTORY_TABLE_BASE       0x018
#define EPROCESS_EXIT_STATUS                0x06C   /* NtQueryInformationProcess, class 0 */
#define EPROCESS_CREATE_TIME                0x088   /* NtQueryInformationProcess, class 4 */
#define EPROCESS_UNIQUE_PROCESS_ID          0x09C
#define EPROCESS_OBJECT_TABLE               0x128   /* ObFindHandleForObject            */
#define EPROCESS_TOKEN                      0x12C   /* PsReferencePrimaryToken          */
#define EPROCESS_SECTION_HANDLE             0x1AC   /* in the process's own table       */
#define EPROCESS_PEB                        0x1B0   /* NtQueryInformationProcess, class 0 */
#define EPROCESS_SECTION_BASE_ADDRESS       0x1B4   /* MmCreatePeb                      */
#define EPROCESS_INHERITED_FROM_PROCESS_ID  0x1C8   /* NtQueryInformationProcess, class 0 */
#define EPROCESS_SESSION_ID                 0x1E4   /* NtQueryInformationProcess, class 24 */
#define EPROCESS_IMAGE_FILE_NAME            0x1FC   /* UCHAR[16]                        */
#define EPROCESS_WIN32_PROCESS              0x214   /* PspExitThread                    */
#define EPROCESS_SECURITY_PORT              0x22C   /* PspExitProcess: dereferenced and
                                                       cleared when the process exits  */
#define EPROCESS_THREAD_LIST_HEAD           0x270   /* PspCreateThread: a new thread is
                                                       the last entry                  */

#define IMAGE_FILE_NAME_BYTES               16
#define IMAGE_FILE_NAME_CHARACTERS          15      /* what Windows 2000 copies into it */

/*----------------------------------------------------------------------------
 * The processor control region.
 *--------------------------------------------------------------------------*/
#define KPCR_PRCB                           0x020   /* fs:[0x20] in kernel mode         */
#define KPRCB_IDLE_THREAD                   0x00C

#endif /* EXNTOS_LAYOUT_H */
