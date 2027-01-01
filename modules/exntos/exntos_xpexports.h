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

/* exntos_xprtl.c (ExnRtlGetVersion is in exntos.h) */
void      __stdcall ExnRtlSetBit(PVOID bitMapHeader, ULONG bitNumber);
void      __stdcall ExnRtlClearBit(PVOID bitMapHeader, ULONG bitNumber);
BOOLEAN   __stdcall ExnRtlTestBit(PVOID bitMapHeader, ULONG bitNumber);

/* exntos_xpversion.c */
NTSTATUS  __stdcall ExnRtlVerifyVersionInfo(const EXN_OSVERSIONINFOEXW *versionInformation, ULONG typeMask,
                                            ULONGLONG conditionMask);
ULONGLONG __stdcall ExnVerSetConditionMask(ULONGLONG conditionMask, ULONG typeMask, UCHAR condition);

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

/*----------------------------------------------------------------------------
 * The names BlackWingCat's extended kernel (Windows2000-KB979683, v16e2) adds
 * to Windows 2000's kernel that the parts above did not have yet -- each with
 * Windows XP's code (or, for the Nt names Windows XP does not export, the
 * kernel's own routine), none of his.
 *--------------------------------------------------------------------------*/
/* exntos_partition.c (FASTCALL through the HAL dispatch table) */
void      __fastcall ExnHalExamineMBR(PVOID deviceObject, ULONG sectorSize, ULONG mbrTypeIdentifier, PVOID *buffer);
void      __fastcall ExnIoAssignDriveLetters(PVOID loaderBlock, PVOID ntDeviceName, UCHAR *ntSystemPath,
                                             PVOID ntSystemPathString);
NTSTATUS  __fastcall ExnIoReadPartitionTable(PVOID deviceObject, ULONG sectorSize, BOOLEAN returnRecognizedPartitions,
                                             PVOID *partitionBuffer);
NTSTATUS  __fastcall ExnIoSetPartitionInformation(PVOID deviceObject, ULONG sectorSize, ULONG partitionNumber,
                                                  ULONG partitionType);
NTSTATUS  __fastcall ExnIoWritePartitionTable(PVOID deviceObject, ULONG sectorSize, ULONG sectorsPerTrack,
                                              ULONG numberOfHeads, PVOID partitionBuffer);

/* exntos_partitionex.c (the structures: exntos_disk.h) */
struct _EXN_DRIVE_LAYOUT_EX;
struct _EXN_SET_PARTITION_INFORMATION_EX;
struct _EXN_CREATE_DISK;
struct _EXN_DISK_SIGNATURE;
NTSTATUS  __stdcall ExnIoReadPartitionTableEx(PVOID deviceObject, struct _EXN_DRIVE_LAYOUT_EX **driveLayout);
NTSTATUS  __stdcall ExnIoWritePartitionTableEx(PVOID deviceObject, const struct _EXN_DRIVE_LAYOUT_EX *driveLayout);
NTSTATUS  __stdcall ExnIoSetPartitionInformationEx(PVOID deviceObject, ULONG partitionNumber,
                                                   const struct _EXN_SET_PARTITION_INFORMATION_EX *partitionInfo);
NTSTATUS  __stdcall ExnIoVerifyPartitionTable(PVOID deviceObject, BOOLEAN fixErrors);
NTSTATUS  __stdcall ExnIoCreateDisk(PVOID deviceObject, const struct _EXN_CREATE_DISK *disk);
NTSTATUS  __stdcall ExnIoReadDiskSignature(PVOID deviceObject, ULONG bytesPerSector, struct _EXN_DISK_SIGNATURE *signature);

/* exntos_xpio.c */
NTSTATUS  __stdcall ExnIoSetCompletionRoutineEx(PVOID deviceObject, PVOID irp, PVOID completionRoutine, PVOID context,
                                                BOOLEAN invokeOnSuccess, BOOLEAN invokeOnError,
                                                BOOLEAN invokeOnCancel);
void      __stdcall ExnIoFreeErrorLogEntry(PVOID elEntry);
NTSTATUS  __stdcall ExnIoQueryFileDosDeviceName(PVOID fileObject, PVOID *objectNameInformation);

/* exntos_startio.c */
void      __stdcall ExnIoSetStartIoAttributes(PVOID deviceObject, BOOLEAN deferredStartIo, BOOLEAN nonCancelable);

/* exntos_bugcheckreason.c */
BOOLEAN   __stdcall ExnKeRegisterBugCheckReasonCallback(PVOID record, PVOID callbackRoutine, ULONG reason,
                                                        UCHAR *component);
BOOLEAN   __stdcall ExnKeDeregisterBugCheckReasonCallback(PVOID record);

/* exntos_cachemdl.c */
void      __stdcall ExnCcMdlWriteAbort(PVOID fileObject, PVOID mdlChain);

/* exntos_xpkernel.c */
void      __stdcall ExnExGetCurrentProcessorCpuUsage(ULONG *cpuUsage);
void      __stdcall ExnExGetCurrentProcessorCounts(ULONG *idleCount, ULONG *kernelAndUser, ULONG *index);
void                ExnSignedDivideWithRemainder64(void);   /* _alldvrm: its own convention */
void                ExnAllocaProbe(void);                   /* _alloca_probe: EAX in, its own convention */

/* exntos_xprtl.c and exntos_psaccess.c */
NTSTATUS  __stdcall ExnRtlMapSecurityErrorToNtStatus(ULONG securityError);
PVOID     __stdcall ExnPsGetProcessSecurityPort(PVOID process);
NTSTATUS  __stdcall ExnPsSetProcessSecurityPort(PVOID process, PVOID port);
PVOID     __stdcall ExNtdllRtlEnumerateGenericTableLikeADirectory(PVOID table, PVOID matchFunction, PVOID matchData,
                                                                  ULONG nextFlag, PVOID *restartKey, ULONG *deleteCount,
                                                                  PVOID buffer);

/* exntos_services.c and exntos_xpservices.c */
NTSTATUS  __stdcall ExnNtQueryInformationThread(HANDLE threadHandle, ULONG threadInformationClass,
                                                PVOID threadInformation, ULONG threadInformationLength,
                                                ULONG *returnLength);
NTSTATUS  __stdcall ExnZwCreateJobObject(HANDLE *jobHandle, ULONG desiredAccess, PVOID objectAttributes);
NTSTATUS  __stdcall ExnZwOpenJobObject(HANDLE *jobHandle, ULONG desiredAccess, PVOID objectAttributes);
NTSTATUS  __stdcall ExnZwAssignProcessToJobObject(HANDLE jobHandle, HANDLE processHandle);
NTSTATUS  __stdcall ExnZwQueryInformationJobObject(HANDLE jobHandle, ULONG informationClass, PVOID information,
                                                   ULONG informationLength, ULONG *returnLength);
NTSTATUS  __stdcall ExnZwSetInformationJobObject(HANDLE jobHandle, ULONG informationClass, PVOID information,
                                                 ULONG informationLength);
NTSTATUS  __stdcall ExnZwTerminateJobObject(HANDLE jobHandle, NTSTATUS exitStatus);
NTSTATUS  __stdcall ExnZwQueryFullAttributesFile(PVOID objectAttributes, PVOID fileInformation);
NTSTATUS  __stdcall ExnNtCreateJobObject(HANDLE *jobHandle, ULONG desiredAccess, PVOID objectAttributes);
NTSTATUS  __stdcall ExnNtOpenJobObject(HANDLE *jobHandle, ULONG desiredAccess, PVOID objectAttributes);
NTSTATUS  __stdcall ExnNtAssignProcessToJobObject(HANDLE jobHandle, HANDLE processHandle);
NTSTATUS  __stdcall ExnNtQueryInformationJobObject(HANDLE jobHandle, ULONG informationClass, PVOID information,
                                                   ULONG informationLength, ULONG *returnLength);
NTSTATUS  __stdcall ExnNtSetInformationJobObject(HANDLE jobHandle, ULONG informationClass, PVOID information,
                                                 ULONG informationLength);
NTSTATUS  __stdcall ExnNtTerminateJobObject(HANDLE jobHandle, NTSTATUS exitStatus);
NTSTATUS  __stdcall ExnNtQueryFullAttributesFile(PVOID objectAttributes, PVOID fileInformation);
NTSTATUS  __stdcall ExnNtOpenThread(HANDLE *threadHandle, ULONG desiredAccess, PVOID objectAttributes, PVOID clientId);
NTSTATUS  __stdcall ExnNtOpenThreadToken(HANDLE threadHandle, ULONG desiredAccess, BOOLEAN openAsSelf,
                                         HANDLE *tokenHandle);
NTSTATUS  __stdcall ExnNtOpenProcessTokenEx(HANDLE processHandle, ULONG desiredAccess, ULONG handleAttributes,
                                            HANDLE *tokenHandle);
NTSTATUS  __stdcall ExnZwOpenProcessTokenEx(HANDLE processHandle, ULONG desiredAccess, ULONG handleAttributes,
                                            HANDLE *tokenHandle);
NTSTATUS  __stdcall ExnNtOpenThreadTokenEx(HANDLE threadHandle, ULONG desiredAccess, BOOLEAN openAsSelf,
                                           ULONG handleAttributes, HANDLE *tokenHandle);
NTSTATUS  __stdcall ExnZwOpenThreadTokenEx(HANDLE threadHandle, ULONG desiredAccess, BOOLEAN openAsSelf,
                                           ULONG handleAttributes, HANDLE *tokenHandle);
NTSTATUS  __stdcall ExnSeFilterToken(PVOID existingToken, ULONG flags, PVOID sidsToDisable, PVOID privilegesToDelete,
                                     PVOID restrictedSids, PVOID *filteredToken);
NTSTATUS  __stdcall ExnObSetSecurityObjectByPointer(PVOID object, ULONG securityInformation, PVOID securityDescriptor);

/* exntos_ndis.c: ndis.sys's names. */
void      __stdcall ExnNdisSetTimerEx(PVOID ndisTimer, ULONG millisecondsToDelay, PVOID functionContext);
ULONG     __stdcall ExnNdisPacketSize(ULONG protocolReservedSize);
ULONG     __stdcall ExnNdisMGetDmaAlignment(PVOID miniportAdapterHandle);
NTSTATUS  __stdcall ExnNdisQueryPendingIOCount(PVOID ndisBindingHandle, ULONG *ioCount);
void      __stdcall ExnNdisDeregisterTdiCallBack(void);

/* exntos_hidclass.c */
NTSTATUS  __stdcall ExnHidNotifyPresence(PVOID deviceObject, BOOLEAN isPresent);
NTSTATUS  __stdcall ExnHidDllInitialize(UNICODE_STRING *registryPath);
NTSTATUS  __stdcall ExnHidDllUnload(void);

/* exntos_videoprt.c: videoprt.sys's names. */
PVOID     __stdcall ExnVideoPortAllocatePool(PVOID hwDeviceExtension, int poolType, ULONG numberOfBytes, ULONG tag);
void      __stdcall ExnVideoPortFreePool(PVOID hwDeviceExtension, PVOID pointer);
ULONG     __stdcall ExnVideoPortCreateSpinLock(PVOID hwDeviceExtension, PVOID *spinLock);
ULONG     __stdcall ExnVideoPortDeleteSpinLock(PVOID hwDeviceExtension, PVOID spinLock);
void      __stdcall ExnVideoPortAcquireSpinLock(PVOID hwDeviceExtension, PVOID spinLock, UCHAR *oldIrql);
void      __stdcall ExnVideoPortAcquireSpinLockAtDpcLevel(PVOID hwDeviceExtension, PVOID spinLock);
void      __stdcall ExnVideoPortReleaseSpinLock(PVOID hwDeviceExtension, PVOID spinLock, UCHAR newIrql);
void      __stdcall ExnVideoPortReleaseSpinLockFromDpcLevel(PVOID hwDeviceExtension, PVOID spinLock);
ULONG     __stdcall ExnVideoPortCreateEvent(PVOID hwDeviceExtension, ULONG eventFlag, PVOID unused, PVOID *event);
ULONG     __stdcall ExnVideoPortDeleteEvent(PVOID hwDeviceExtension, PVOID event);
LONG      __stdcall ExnVideoPortSetEvent(PVOID hwDeviceExtension, PVOID event);
void      __stdcall ExnVideoPortClearEvent(PVOID hwDeviceExtension, PVOID event);
LONG      __stdcall ExnVideoPortReadStateEvent(PVOID hwDeviceExtension, PVOID event);
ULONG     __stdcall ExnVideoPortWaitForSingleObject(PVOID hwDeviceExtension, PVOID object, PVOID timeout);
LONGLONG  __stdcall ExnVideoPortQueryPerformanceCounter(PVOID hwDeviceExtension, PVOID performanceFrequency);
PVOID     __stdcall ExnVideoPortLockBuffer(PVOID hwDeviceExtension, PVOID baseAddress, ULONG length, int operation);
void      __stdcall ExnVideoPortUnlockBuffer(PVOID hwDeviceExtension, PVOID mdl);
PVOID     __stdcall ExnVideoPortAllocateCommonBuffer(PVOID hwDeviceExtension, PVOID vpDmaAdapter, ULONG desiredLength,
                                                     PVOID logicalAddress, BOOLEAN cacheEnabled, PVOID reserved);
void      __stdcall ExnVideoPortReleaseCommonBuffer(PVOID hwDeviceExtension, PVOID vpDmaAdapter, ULONG length,
                                                    LONGLONG logicalAddress, PVOID virtualAddress, BOOLEAN cacheEnabled);
PVOID     __stdcall ExnVideoPortGetDmaAdapter(PVOID hwDeviceExtension, PVOID description);
void      __stdcall ExnVideoPortPutDmaAdapter(PVOID hwDeviceExtension, PVOID vpDmaAdapter);
ULONG     __stdcall ExnVideoPortFlushRegistry(PVOID hwDeviceExtension);
ULONG     __stdcall ExnVideoPortStartDma(PVOID hwDeviceExtension, PVOID vpDmaAdapter, PVOID mdl, ULONG offset,
                                         ULONG *length, PVOID executeDma, PVOID context, BOOLEAN writeToDevice);
void      __stdcall ExnVideoPortGetVersion(PVOID hwDeviceExtension, PVOID versionInformation);
ULONG     __stdcall ExnVideoPortGetAssociatedDeviceID(PVOID deviceObject);
BOOLEAN   __stdcall ExnVideoPortCheckForDeviceExistence(PVOID hwDeviceExtension, USHORT vendorId, USHORT deviceId,
                                                        UCHAR revisionId, USHORT subVendorId, USHORT subSystemId,
                                                        ULONG flags);
NTSTATUS  __stdcall ExnVideoPortRegisterBugcheckCallback(PVOID hwDeviceExtension, ULONG bugcheckCode, PVOID callback,
                                                         ULONG bugcheckDataSize);

/* exntos_dualview.c */
ULONG     __stdcall ExnVideoPortCreateSecondaryDisplay(PVOID hwDeviceExtension, PVOID *secondaryDeviceExtension,
                                                       ULONG flags);

#endif /* EXNTOS_XPEXPORTS_H */
