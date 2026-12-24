/*============================================================================
 * exntos_xpexports.h -- the routines exntos_exports.c publishes as Windows
 *                       XP's kernel exports, declared for the export table.
 *
 * Only exntos_exports.c includes this header: it takes the routines'
 * addresses. Each part declares its own structures (an RTL_AVL_TABLE, an
 * IO_CSQ, an MDL ...) where it defines the routines; here every pointer is a
 * PVOID, which gives each routine the same calling convention and the same
 * argument bytes -- the same decorated name -- as its definition.
 *============================================================================*/
#ifndef EXNTOS_XPEXPORTS_H
#define EXNTOS_XPEXPORTS_H

/* modules/exntdll/exntdll_avltable.c, exntdll_rtlshared.c and
   exntdll_crtprint.c, built into this driver too: the rtl routines ntdll and
   the kernel both export, one code for both, as on Windows XP. */
void      __stdcall ExNtdllRtlInitializeGenericTableAvl(PVOID table, PVOID compareRoutine, PVOID allocateRoutine,
                                                        PVOID freeRoutine, PVOID tableContext);
PVOID     __stdcall ExNtdllRtlInsertElementGenericTableAvl(PVOID table, PVOID buffer, ULONG bufferSize,
                                                           BOOLEAN *newElement);
PVOID     __stdcall ExNtdllRtlInsertElementGenericTableFullAvl(PVOID table, PVOID buffer, ULONG bufferSize,
                                                               BOOLEAN *newElement, PVOID nodeOrParent,
                                                               ULONG searchResult);
BOOLEAN   __stdcall ExNtdllRtlDeleteElementGenericTableAvl(PVOID table, PVOID buffer);
PVOID     __stdcall ExNtdllRtlLookupElementGenericTableAvl(PVOID table, PVOID buffer);
PVOID     __stdcall ExNtdllRtlLookupElementGenericTableFullAvl(PVOID table, PVOID buffer, PVOID *nodeOrParent,
                                                               ULONG *searchResult);
PVOID     __stdcall ExNtdllRtlEnumerateGenericTableAvl(PVOID table, BOOLEAN restart);
PVOID     __stdcall ExNtdllRtlEnumerateGenericTableWithoutSplayingAvl(PVOID table, PVOID *restartKey);
PVOID     __stdcall ExNtdllRtlGetElementGenericTableAvl(PVOID table, ULONG index);
ULONG     __stdcall ExNtdllRtlNumberGenericTableElementsAvl(PVOID table);
BOOLEAN   __stdcall ExNtdllRtlIsGenericTableEmptyAvl(PVOID table);
ULONG     __stdcall ExNtdllRtlRandomEx(ULONG *seed);
NTSTATUS  __stdcall ExNtdllRtlHashUnicodeString(const UNICODE_STRING *string, BOOLEAN caseInSensitive,
                                                ULONG hashAlgorithm, ULONG *hashValue);
int       __cdecl   ExNtdll_vsnwprintf(WCHAR *buffer, unsigned int count, const WCHAR *format, char *arguments);

/* exntos_xprtl.c */
NTSTATUS  __stdcall ExnRtlGetVersion(PVOID versionInformation);
void      __stdcall ExnRtlSetBit(PVOID bitMapHeader, ULONG bitNumber);
void      __stdcall ExnRtlClearBit(PVOID bitMapHeader, ULONG bitNumber);
BOOLEAN   __stdcall ExnRtlTestBit(PVOID bitMapHeader, ULONG bitNumber);

/* exntos_dbgprint.c: the debug print with a component and a level (the
   arguments block is the i386 va_list, a pointer into the caller's stack). */
ULONG     __cdecl   ExnDbgPrintEx(ULONG componentId, ULONG level, const char *format, ...);
ULONG     __stdcall ExnVDbgPrintEx(ULONG componentId, ULONG level, const char *format, char *arguments);
ULONG     __stdcall ExnVDbgPrintExWithPrefix(const char *prefix, ULONG componentId, ULONG level,
                                             const char *format, char *arguments);
NTSTATUS  __stdcall ExnDbgQueryDebugFilterState(ULONG componentId, ULONG level);
NTSTATUS  __stdcall ExnDbgSetDebugFilterState(ULONG componentId, ULONG level, ULONG state);

/* exntos_rundown.c (FASTCALL, as on Windows XP): declared in exntos.h, as
   the registry callbacks use them too. */

/* exntos_prefetch.c */
NTSTATUS  __stdcall ExnMmPrefetchPages(ULONG numberOfLists, PVOID readLists);

/* exntos_ks.c */
PVOID     __stdcall ExnKsGetObjectFromFileObject(PVOID fileObject);

/* exntos_regcallback.c */
NTSTATUS  __stdcall ExnCmRegisterCallback(PVOID function, PVOID context, LONGLONG *cookie);
NTSTATUS  __stdcall ExnCmUnRegisterCallback(LONGLONG cookie);

/* exntos_psaccess.c */
PVOID     __stdcall ExnPsGetProcessPeb(PVOID process);
PVOID     __stdcall ExnPsGetProcessSectionBaseAddress(PVOID process);
PVOID     __stdcall ExnPsGetProcessWin32Process(PVOID process);
LONGLONG  __stdcall ExnPsGetProcessCreateTimeQuadPart(PVOID process);
HANDLE    __stdcall ExnPsGetProcessInheritedFromUniqueProcessId(PVOID process);
NTSTATUS  __stdcall ExnPsGetProcessExitStatus(PVOID process);
ULONG     __stdcall ExnPsGetProcessSessionId(PVOID process);
ULONG     __stdcall ExnPsGetCurrentProcessSessionId(void);
HANDLE    __stdcall ExnPsGetThreadId(PVOID thread);
HANDLE    __stdcall ExnPsGetThreadProcessId(PVOID thread);
PVOID     __stdcall ExnPsGetThreadTeb(PVOID thread);
PVOID     __stdcall ExnPsGetThreadWin32Thread(PVOID thread);
ULONG     __stdcall ExnPsGetThreadSessionId(PVOID thread);
PVOID     __stdcall ExnPsGetCurrentThreadStackBase(void);
PVOID     __stdcall ExnPsGetCurrentThreadStackLimit(void);
BOOLEAN   __stdcall ExnKeIsAttachedProcess(void);
BOOLEAN   __stdcall ExnKeAreApcsDisabled(void);
void      __stdcall ExnPsDereferencePrimaryToken(PVOID primaryToken);
void      __stdcall ExnPsDereferenceImpersonationToken(PVOID impersonationToken);
NTSTATUS  __stdcall ExnPsRemoveLoadImageNotifyRoutine(PVOID notifyRoutine);
NTSTATUS  __stdcall ExnPsRemoveCreateThreadNotifyRoutine(PVOID notifyRoutine);

/* exntos_obhandles.c, exntos_services.c and exntos_threadctx.c */
NTSTATUS  __stdcall ExnObCloseHandle(HANDLE handle, CHAR previousMode);
NTSTATUS  __stdcall ExnObSetHandleAttributes(HANDLE handle, PVOID handleFlags, CHAR previousMode);
NTSTATUS  __stdcall ExnZwQueryInformationThread(HANDLE threadHandle, ULONG threadInformationClass,
                                                PVOID threadInformation, ULONG threadInformationLength,
                                                ULONG *returnLength);
NTSTATUS  __stdcall ExnPsGetContextThread(PVOID thread, PVOID threadContext, CHAR previousMode);
NTSTATUS  __stdcall ExnPsSetContextThread(PVOID thread, PVOID threadContext, CHAR previousMode);

/* exntos_xpmemory.c */
NTSTATUS  __stdcall ExnMmProtectMdlSystemAddress(PVOID mdl, ULONG newProtect);
NTSTATUS  __stdcall ExnMmAdvanceMdl(PVOID mdl, ULONG numberOfBytes);

/* exntos_csq.c */
NTSTATUS  __stdcall ExnIoCsqInitialize(PVOID csq, PVOID insertIrp, PVOID removeIrp, PVOID peekNextIrp,
                                       PVOID acquireLock, PVOID releaseLock, PVOID completeCanceledIrp);
void      __stdcall ExnIoCsqInsertIrp(PVOID csq, PVOID irp, PVOID context);
PVOID     __stdcall ExnIoCsqRemoveIrp(PVOID csq, PVOID context);
PVOID     __stdcall ExnIoCsqRemoveNextIrp(PVOID csq, PVOID peekContext);

#endif /* EXNTOS_XPEXPORTS_H */
