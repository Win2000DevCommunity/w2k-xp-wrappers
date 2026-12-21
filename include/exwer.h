/*===========================================================================
  exwer.h -- Windows Vista's application recovery and restart registration
             block (the "WER PEB store"), as ExKernel keeps it in a process
             and ExWerFault reads it from a crashed process.

  WHAT IT IS
  ----------
  Windows Vista keeps what a program registered with
  RegisterApplicationRecoveryCallback and RegisterApplicationRestart in a
  block of its own memory that the PEB points to (PEB.WerRegistrationData,
  offset 0x230). The block is the interface between the program and Windows
  Error Reporting: WER, in another process, reads it with ReadProcessMemory
  when the program has crashed -- to learn whether and how to start the
  recovery callback, and with which command line to restart the program.

  Layout read from Windows Vista SP2's kernel32.dll 6.0.6002.18005 with
  Microsoft's symbols (WerpInitPEBStore 77E0B7AC, WerpRegisterRestart
  77E0BD88, WerpRegisterRecovery 77EAF45C, WerpGetHeaderFromProcess
  77EAF9C2, WerpRecoveryInProgress 77EAFF49, WerpRecoveryFinished
  77EAFFFF, WerpGetFlags 77EB0048) and wer.dll's readers (WerpDoRecovery,
  DuplicateRecoveryHandles). Handles are stored as 64-bit fields, as Vista
  stores them for its 64-bit readers; a 32-bit process uses the low half.

  ON WINDOWS 2000
  ---------------
  The PEB of Windows 2000 is 0x1E8 bytes long, but the kernel commits it as a
  whole zero-filled page (MmCreatePeb), so offset 0x230 exists, is zero, and
  no part of Windows 2000 reads or writes it: ExKernel uses the same field,
  so the block is found exactly where Vista's readers look for it.
===========================================================================*/
#ifndef EXWRAPPER_EXWER_H
#define EXWRAPPER_EXWER_H

/* PEB.WerRegistrationData (Windows Vista x86). */
#define EXWER_PEB_REGISTRATION_DATA         0x230
/* What Vista's readers copy of another process's PEB: through
   WerShipAssertPtr (0x234), 0x238 bytes. */
#define EXWER_PEB_READ_SIZE                 0x238

/* The block's own marker: WerpValidatePebHeader compares the first
   EXWER_SIGNATURE_CHARACTERS characters of Signature with it. */
#define EXWER_SIGNATURE_TEXT                L"PEB_SIGNATURE"
#define EXWER_SIGNATURE_CHARACTERS          14            /* the text and its terminator */

/* RegisterApplicationRestart: a command line shorter than this many
   characters (Vista SP2's WerpRegisterRestart; the SDK's
   RESTART_MAX_CMD_LINE is 1024, Vista SP2's code allows 2047). */
#define EXWER_RESTART_COMMAND_LINE_CHARACTERS 0x800

/* RegisterApplicationRecoveryCallback's ping interval, in milliseconds
   (winbase.h RECOVERY_DEFAULT_PING_INTERVAL / RECOVERY_MAX_PING_INTERVAL). */
#define EXWER_DEFAULT_PING_INTERVAL         5000UL
#define EXWER_MAX_PING_INTERVAL             300000UL

/* RegisterApplicationRestart's flags (winbase.h). */
#define EXWER_RESTART_NO_CRASH              0x00000001UL
#define EXWER_RESTART_NO_HANG               0x00000002UL
#define EXWER_RESTART_NO_PATCH              0x00000004UL
#define EXWER_RESTART_NO_REBOOT             0x00000008UL
/* The flag wer.dll's UtilCheckProcessExecutionTimeForRestart reads as
   "restart even if the program ran for less than the minimum time". */
#define EXWER_RESTART_ALWAYS_PRIVATE        0x80000000UL

/* What WER_RECOVERY_INFO.Length holds once a callback was registered. */
#define EXWER_RECOVERY_INFO_LENGTH          0x40

/* The results the functions give, as Vista SP2's code returns them
   (winerror.h values; HRESULT_FROM_WIN32 of a Win32 error is 0x8007xxxx). */
#define EXWER_S_OK                          ((LONG)0x00000000L)
#define EXWER_S_FALSE                       ((LONG)0x00000001L)
#define EXWER_E_FAIL                        ((LONG)0x80004005L)
#define EXWER_E_HANDLE                      ((LONG)0x80070006L)   /* ERROR_INVALID_HANDLE      */
#define EXWER_E_OUTOFMEMORY                 ((LONG)0x8007000EL)   /* ERROR_OUTOFMEMORY         */
#define EXWER_E_INVALIDARG                  ((LONG)0x80070057L)   /* ERROR_INVALID_PARAMETER   */
#define EXWER_E_INSUFFICIENT_BUFFER         ((LONG)0x8007007AL)   /* ERROR_INSUFFICIENT_BUFFER */
#define EXWER_E_NOT_FOUND                   ((LONG)0x80070490L)   /* ERROR_NOT_FOUND           */
#define EXWER_E_CANCELLED                   ((LONG)0x800704C7L)   /* ERROR_CANCELLED           */
#define EXWER_E_TIMEOUT                     ((LONG)0x800705B4L)   /* ERROR_TIMEOUT             */
#define EXWER_E_INVALID_STATE               ((LONG)0x8007139FL)   /* ERROR_INVALID_STATE       */

/*---------------------------------------------------------------------------
  WER_RECOVERY_INFO -- 0x40 bytes at offset 0x1028 of the block.
---------------------------------------------------------------------------*/
typedef struct _EXWER_RECOVERY_INFO {
    ULONG     Length;               /* +0x00 0x40 once registered                          */
    ULONG     Reserved04;           /* +0x04 never written by Vista SP2's code              */
    ULONGLONG EncodedCallback;      /* +0x08 RtlEncodeSystemPointer(callback), low half     */
    ULONGLONG Parameter;            /* +0x10 the callback's parameter                       */
    ULONGLONG AliveEvent;           /* +0x18 auto-reset: ApplicationRecoveryInProgress sets
                                             it to tell WER the callback is still working   */
    ULONGLONG FinishedEvent;        /* +0x20 manual-reset: ApplicationRecoveryFinished      */
    ULONGLONG CancelEvent;          /* +0x28 manual-reset: WER asks the callback to stop    */
    ULONG     InRecovery;           /* +0x30 1 while the callback runs                      */
    ULONG     RecoverySucceeded;    /* +0x34 ApplicationRecoveryFinished's bSuccess         */
    ULONG     PingInterval;         /* +0x38 milliseconds                                   */
    ULONG     Flags;                /* +0x3C the registration's flags                       */
} EXWER_RECOVERY_INFO;

/*---------------------------------------------------------------------------
  The block -- 0x10C8 bytes, VirtualAlloc'ed by the first registration.
---------------------------------------------------------------------------*/
typedef struct _EXWER_PEB_HEADER_BLOCK {
    ULONG     Length;                                  /* +0x0000 0x10C8                  */
    WCHAR     Signature[EXWER_SIGNATURE_CHARACTERS];   /* +0x0004 L"PEB_SIGNATURE"        */
    ULONG     RestartFlags;                            /* +0x0020                         */
    ULONG     RestartRegistered;                       /* +0x0024 the command line is set */
    WCHAR     RestartCommandLine[EXWER_RESTART_COMMAND_LINE_CHARACTERS]; /* +0x0028       */
    EXWER_RECOVERY_INFO Recovery;                      /* +0x1028                         */
    /* +0x1068: Vista's lists of the files and memory blocks registered with
       WerRegisterFile / WerRegisterMemoryBlock for an error report, and at
       +0x107C the report flags of WerSetFlags; +0x1080 the header of the
       heap those registrations live in (WerpHeapCreate: "HEAP_SIGNATURE" and
       a mutex). Windows 2000 has no error report to add them to, and those
       functions are not part of this port: the bytes stay zero. */
    BYTE      ErrorReportRegistrations[0x14];          /* +0x1068                         */
    ULONG     ErrorReportFlags;                        /* +0x107C                         */
    BYTE      RegistrationHeap[0x48];                  /* +0x1080                         */
} EXWER_PEB_HEADER_BLOCK;                              /* 0x10C8                          */

#define EXWER_PEB_HEADER_BLOCK_SIZE         0x10C8

/*---------------------------------------------------------------------------
  ExKernel's interface to ExWerFault (not a kernel32 function).

  ExKernelWerpGetRecoveryRoutine -- Windows Vista's WerpGetRecoveryRoutine
  (kernel32 77EAFD7B; wer.dll links its own copy): the recovery registration
  of another process, read from its block. S_OK and the 0x40 bytes when a
  callback was registered; S_FALSE and zeros when the block holds none;
  E_INVALIDARG for a NULL argument; HRESULT_FROM_WIN32(ERROR_NOT_FOUND) when
  the process has no block; another failure as reading the process failed.
---------------------------------------------------------------------------*/
typedef LONG (WINAPI *PFN_ExKernelWerpGetRecoveryRoutine)(HANDLE process, EXWER_RECOVERY_INFO *recovery);

#endif /* EXWRAPPER_EXWER_H */
