/*===========================================================================
  exspoof_newerfunctions.c -- what of Windows came after Windows XP, and with
                              which Windows (exspoof_needs.c).

  Written by tools/newer_windows_functions.py; change the tool, not this file.
  Names and version numbers only: from Microsoft's documentation of the
  functions, corrected by what the DLLs of Windows XP SP3 and of Windows Vista
  export.
===========================================================================*/
#include "exspoof_needs.h"

/* Libraries that Windows XP does not have. */
const EXS_NEWER_NAMES kExsNewerLibraries[] = {
    { "", 6, 0,                                 /* Windows Vista */
      "avrt.dll bcrypt.dll clfsw32.dll cscapi.dll d3d10.dll d3d10_1.dll d3d10core.dll dhcpcsvc6.dll dwmapi.dll "
      "dxgi.dll dxva2.dll evr.dll firewallapi.dll fwpuclnt.dll fxsutility.dll ktmw32.dll magnification.dll mf.dll "
      "mfplat.dll mmdevapi.dll ncrypt.dll ndfapi.dll nsi.dll qwave.dll rstrtmgr.dll slc.dll slcext.dll slwga.dll "
      "taskschd.dll tbs.dll tdh.dll txfw32.dll wecapi.dll wer.dll wevtapi.dll wlanui.dll wscapi.dll wsdapi.dll " },
    { "", 6, 1,                                 /* Windows 7 */
      "bcryptprimitives.dll cryptxml.dll d2d1.dll d3d11.dll drt.dll dwrite.dll elscore.dll kernelbase.dll mfplay.dll "
      "mfreadwrite.dll peerdist.dll sas.dll sechost.dll sspicli.dll virtdisk.dll webservices.dll winbio.dll "
      "xpsprint.dll " },
    { "", 6, 2,                                 /* Windows 8 */
      "bluetoothapis.dll combase.dll dcomp.dll fhsvcctl.dll mi.dll msajapi.dll ninput.dll wcmapi.dll websocket.dll "
      "xaudio2_8.dll xinput1_4.dll " },
    { "", 6, 3,                                 /* Windows 8.1 */
      "mdmregistration.dll rtworkq.dll shcore.dll " },
    { "", 10, 0,                                /* Windows 10 */
      "amsi.dll cldapi.dll coremessaging.dll d3d12.dll diagnosticdataquery.dll dxcore.dll efswrt.dll gameinput.dll "
      "hrtfapo.dll projectedfslib.dll tokenbinding.dll webauthn.dll winhvplatform.dll wldp.dll " },
    { NULL, 0, 0, NULL }
};

/* Functions that Windows XP's library of that name does not export. */
const EXS_NEWER_NAMES kExsNewerFunctions[] = {
    { "aclui.dll", 6, 0,                        /* Windows Vista */
      "EditSecurityAdvanced " },
    { "advapi32.dll", 6, 0,                     /* Windows Vista */
      "AddMandatoryAce AddUsersToEncryptedFileEx AuditComputeEffectivePolicyBySid AuditComputeEffectivePolicyByToken "
      "AuditEnumerateCategories AuditEnumeratePerUserPolicy AuditEnumerateSubCategories AuditFree "
      "AuditLookupCategoryGuidFromCategoryId AuditLookupCategoryIdFromCategoryGuid AuditLookupCategoryNameA "
      "AuditLookupCategoryNameW AuditLookupSubCategoryNameA AuditLookupSubCategoryNameW AuditQueryPerUserPolicy "
      "AuditQuerySecurity AuditQuerySystemPolicy AuditSetPerUserPolicy AuditSetSecurity AuditSetSystemPolicy "
      "CheckAppInitBlockedServiceIdentity CloseThreadWaitChainSession ControlServiceExA ControlServiceExW "
      "CreateProcessWithTokenW CredBackupCredentials CredEncryptAndMarshalBinaryBlob CredFindBestCredentialA "
      "CredFindBestCredentialW CredIsProtectedA CredIsProtectedW CredProfileUnloaded CredProtectA CredProtectW "
      "CredReadByTokenHandle CredRestoreCredentials CredUnprotectA CredUnprotectW CredpConvertOneCredentialSize "
      "CredpEncodeSecret ElfReportEventAndSourceW EnableTraceEx EnumerateTraceGuidsEx EventAccessControl "
      "EventAccessQuery EventAccessRemove EventActivityIdControl EventEnabled EventProviderEnabled EventRegister "
      "EventUnregister EventWrite EventWriteEndScenario EventWriteStartScenario EventWriteString EventWriteTransfer "
      "FlushEfsCache FreeEncryptedFileMetadata GetEncryptedFileMetadata GetThreadWaitChain I_QueryTagInformation "
      "I_ScQueryServiceConfig I_ScSendPnPMessage I_ScValidatePnPService InitiateShutdownA InitiateShutdownW "
      "IsValidRelativeSecurityDescriptor LogonUserExExW LsaManageSidNameMapping NotifyServiceStatusChange "
      "NotifyServiceStatusChangeA NotifyServiceStatusChangeW OpenThreadWaitChainSession PerfAddCounters "
      "PerfCloseQueryHandle PerfCreateInstance PerfDecrementULongCounterValue PerfDecrementULongLongCounterValue "
      "PerfDeleteCounters PerfDeleteInstance PerfEnumerateCounterSet PerfEnumerateCounterSetInstances "
      "PerfIncrementULongCounterValue PerfIncrementULongLongCounterValue PerfOpenQueryHandle PerfQueryCounterData "
      "PerfQueryCounterInfo PerfQueryCounterSetRegistrationInfo PerfQueryInstance PerfSetCounterRefValue "
      "PerfSetCounterSetInfo PerfSetULongCounterValue PerfSetULongLongCounterValue PerfStartProvider "
      "PerfStartProviderEx PerfStopProvider ProcessIdleTasksW QuerySecurityAccessMask RegConnectRegistryExA "
      "RegConnectRegistryExW RegCopyTreeA RegCopyTreeW RegCreateKeyTransactedA RegCreateKeyTransactedW "
      "RegDeleteKeyExA RegDeleteKeyExW RegDeleteKeyTransactedA RegDeleteKeyTransactedW RegDeleteKeyValueA "
      "RegDeleteKeyValueW RegDeleteTreeA RegDeleteTreeW RegDisableReflectionKey RegEnableReflectionKey RegGetValueA "
      "RegGetValueW RegLoadAppKeyA RegLoadAppKeyW RegLoadMUIStringA RegLoadMUIStringW RegOpenKeyTransactedA "
      "RegOpenKeyTransactedW RegQueryReflectionKey RegRenameKey RegSetKeyValueA RegSetKeyValueW "
      "RegisterWaitChainCOMCallback SetEncryptedFileMetadata SetSecurityAccessMask SetUserFileEncryptionKeyEx "
      "TreeSetNamedSecurityInfoA TreeSetNamedSecurityInfoW UsePinForEncryptedFilesA UsePinForEncryptedFilesW " },
    { "advapi32.dll", 6, 1,                     /* Windows 7 */
      "AddConditionalAce AuditQueryGlobalSaclA AuditQueryGlobalSaclW AuditSetGlobalSaclA AuditSetGlobalSaclW "
      "EnableTraceEx2 EventWriteEx TraceSetInformation " },
    { "advapi32.dll", 6, 2,                     /* Windows 8 */
      "EnumDynamicTimeZoneInformation EventSetInformation GetDynamicTimeZoneInformationEffectiveYears "
      "LsaGetAppliedCAPIDs LsaLookupSids2 LsaQueryCAPs OperationEnd OperationStart QueryServiceDynamicInformation "
      "TraceQueryInformation " },
    { "advapi32.dll", 10, 0,                    /* Windows 10 */
      "CveEventWrite QueryTraceProcessingHandle " },
    { "authz.dll", 6, 0,                        /* Windows Vista */
      "AuthzEvaluateSacl AuthzInitializeObjectAccessAuditEvent2 AuthziCheckContextMembership "
      "AuthziGenerateAdminAlertAuditW AuthziInitializeContextFromSid AuthziModifyAuditEvent2 " },
    { "authz.dll", 6, 1,                        /* Windows 7 */
      "AuthzModifySecurityAttributes " },
    { "authz.dll", 6, 2,                        /* Windows 8 */
      "AuthzFreeCentralAccessPolicyCache AuthzInitializeCompoundContext AuthzInitializeRemoteResourceManager "
      "AuthzInitializeResourceManagerEx AuthzModifyClaims AuthzModifySids AuthzRegisterCapChangeNotification "
      "AuthzSetAppContainerInformation AuthzUnregisterCapChangeNotification " },
    { "cabinet.dll", 6, 2,                      /* Windows 8 */
      "CloseCompressor CloseDecompressor Compress CreateCompressor CreateDecompressor Decompress "
      "QueryCompressorInformation QueryDecompressorInformation ResetCompressor ResetDecompressor "
      "SetCompressorInformation SetDecompressorInformation " },
    { "cfgmgr32.dll", 6, 0,                     /* Windows Vista */
      "CM_Delete_Device_Interface_KeyW CM_Get_Class_PropertyW CM_Get_Class_Property_Keys CM_Get_DevNode_PropertyW "
      "CM_Get_DevNode_Property_Keys CM_Get_Device_Interface_PropertyW CM_Get_Device_Interface_Property_KeysW "
      "CM_Open_Device_Interface_KeyA CM_Open_Device_Interface_KeyW CM_Set_Class_PropertyW CM_Set_DevNode_PropertyW "
      "CM_Set_Device_Interface_PropertyW " },
    { "cfgmgr32.dll", 6, 1,                     /* Windows 7 */
      "CM_MapCrToWin32Err " },
    { "cfgmgr32.dll", 6, 2,                     /* Windows 8 */
      "CM_Register_Notification CM_Unregister_Notification SwDeviceClose SwDeviceCreate SwDeviceInterfacePropertySet "
      "SwDeviceInterfaceRegister SwDeviceInterfaceSetState SwDevicePropertySet SwMemFree " },
    { "cfgmgr32.dll", 6, 3,                     /* Windows 8.1 */
      "SwDeviceGetLifetime SwDeviceSetLifetime " },
    { "cfgmgr32.dll", 10, 0,                    /* Windows 10 */
      "CM_Delete_Device_Interface_Key_ExA CM_Delete_Device_Interface_Key_ExW CM_Get_Class_Property_ExW "
      "CM_Get_Class_Property_Keys_Ex CM_Get_DevNode_Property_ExW CM_Get_DevNode_Property_Keys_Ex "
      "CM_Get_Device_Interface_Property_ExW CM_Get_Device_Interface_Property_Keys_ExW "
      "CM_Open_Device_Interface_Key_ExA CM_Open_Device_Interface_Key_ExW CM_Set_Class_Property_ExW "
      "CM_Set_DevNode_Property_ExW CM_Set_Device_Interface_Property_ExW " },
    { "comctl32.dll", 6, 0,                     /* Windows Vista */
      "DPA_Clone DPA_CreateEx DPA_GetPtrIndex DPA_GetSize DPA_Grow DPA_LoadStream DPA_Merge DPA_SaveStream DSA_Clone "
      "DSA_DeleteItem DSA_EnumCallback DSA_GetItem DSA_GetSize DSA_SetItem DSA_Sort ImageList_CoCreateInstance "
      "LoadIconMetric LoadIconWithScaleDown RegisterClassNameW TaskDialog TaskDialogIndirect " },
    { "credui.dll", 6, 0,                       /* Windows Vista */
      "CredPackAuthenticationBufferA CredPackAuthenticationBufferW CredUIPromptForWindowsCredentialsA "
      "CredUIPromptForWindowsCredentialsW CredUIPromptForWindowsCredentialsWorker CredUnPackAuthenticationBufferA "
      "CredUnPackAuthenticationBufferW " },
    { "credui.dll", 6, 1,                       /* Windows 7 */
      "SspiIsPromptingNeeded SspiPromptForCredentialsA SspiPromptForCredentialsW " },
    { "crypt32.dll", 6, 0,                      /* Windows Vista */
      "CertAddRefServerOcspResponse CertAddRefServerOcspResponseContext CertCloseServerOcspResponse "
      "CertFreeServerOcspResponseContext CertGetServerOcspResponseContext CertOpenServerOcspResponse "
      "CertRetrieveLogoOrBiometricInfo CryptHashCertificate2 CryptImportPublicKeyInfoEx2 CryptProtectMemory "
      "CryptUnprotectMemory CryptUpdateProtectedState I_CertDiagControl PFXExportCertStore2 " },
    { "crypt32.dll", 6, 1,                      /* Windows 7 */
      "CertFreeCertificateChainList CertSelectCertificateChains CryptExportPublicKeyInfoFromBCryptKeyHandle "
      "CryptRetrieveTimeStamp CryptVerifyTimeStampSignature " },
    { "crypt32.dll", 6, 2,                      /* Windows 8 */
      "CertIsStrongHashToSign " },
    { "cryptui.dll", 6, 0,                      /* Windows Vista */
      "CryptUIViewExpiringCerts " },
    { "cryptui.dll", 6, 1,                      /* Windows 7 */
      "CertSelectionGetSerializedBlob " },
    { "dnsapi.dll", 6, 0,                       /* Windows Vista */
      "DnsApiAllocZero DnsDhcpRegisterAddrs DnsDhcpRegisterHostAddrs DnsDhcpRegisterInit DnsDhcpRegisterTerm "
      "DnsDhcpRemoveRegistrations DnsDhcpSrvRegisterHostAddr DnsLogEvent DnsLogIn DnsLogInit DnsLogIt DnsLogOut "
      "DnsLogTime DnsNetworkInfo_CreateFromFAZ DnsNetworkInformation_CreateFromFAZ DnsResolverOp "
      "DnsScreenLocalAddrsForRegistration DnsValidateNameOrIp_TempW DnsValidateServerArray_A "
      "DnsValidateServerArray_W DnsValidateServer_A DnsValidateServer_W Dns_ExtractRecordsFromMessage Dns_FreeMsgBuf "
      "Dns_InitializeMsgBuf Dns_SetRecordsSection Dns_SetRecordsTtl ExtraInfo_Init Faz_AreServerListsInSameNameSpace "
      "HostsFile_Close HostsFile_Open HostsFile_ReadLine IpHelp_IsAddrOnLink Local_GetRecordsForLocalName "
      "Local_GetRecordsForLocalNameEx NetInfo_GetAdapterByAddress NetInfo_GetAdapterByInterfaceIndex "
      "NetInfo_GetAdapterByName NetInfo_IsAddrConfig Reg_FreeUpdateInfo Reg_GetValueEx Reg_ReadUpdateInfo "
      "Security_ContextListTimeout Send_AndRecvUdpWithParam Send_MessagePrivate Send_OpenTcpConnectionAndSend "
      "Socket_CacheCleanup Socket_CacheInit Socket_CleanupWinsock Socket_ClearMessageSockets Socket_CloseEx "
      "Socket_CloseMessageSockets Socket_Create Socket_CreateMulticast Socket_InitWinsock Socket_JoinMulticast "
      "Socket_RecvFrom Socket_SetMulticastInterface Socket_SetMulticastLoopBack Socket_SetTtl Socket_TcpListen "
      "Update_ReplaceAddressRecordsW Util_IsIp6Running " },
    { "dnsapi.dll", 6, 1,                       /* Windows 7 */
      "DnsFreeProxyName DnsGetProxyInformation " },
    { "dnsapi.dll", 6, 2,                       /* Windows 8 */
      "DnsCancelQuery DnsQueryEx " },
    { "dnsapi.dll", 10, 0,                      /* Windows 10 */
      "DnsServiceBrowse DnsServiceBrowseCancel DnsServiceConstructInstance DnsServiceCopyInstance "
      "DnsServiceDeRegister DnsServiceFreeInstance DnsServiceRegister DnsServiceRegisterCancel DnsServiceResolve "
      "DnsServiceResolveCancel DnsStartMulticastQuery DnsStopMulticastQuery " },
    { "httpapi.dll", 6, 0,                      /* Windows Vista */
      "HttpAddUrlToUrlGroup HttpCancelHttpRequest HttpCloseRequestQueue HttpCloseServerSession HttpCloseUrlGroup "
      "HttpControlService HttpCreateRequestQueue HttpCreateServerSession HttpCreateUrlGroup "
      "HttpQueryRequestQueueProperty HttpQueryServerSessionProperty HttpQueryUrlGroupProperty "
      "HttpRemoveUrlFromUrlGroup HttpSetRequestQueueProperty HttpSetServerSessionProperty HttpSetUrlGroupProperty "
      "HttpShutdownRequestQueue HttpWaitForDisconnectEx " },
    { "httpapi.dll", 6, 2,                      /* Windows 8 */
      "HttpPrepareUrl " },
    { "httpapi.dll", 10, 0,                     /* Windows 10 */
      "HttpDeclarePush HttpUpdateServiceConfiguration " },
    { "imm32.dll", 6, 0,                        /* Windows Vista */
      "CtfImmAppCompatEnableIMEonProtectedCode CtfImmGetCompatibleKeyboardLayout CtfImmGetIMEFileName "
      "CtfImmGetTMAEFlags CtfImmNotify CtfImmSetDefaultRemoteKeyboardLayout " },
    { "imm32.dll", 6, 2,                        /* Windows 8 */
      "ImmDisableLegacyIME " },
    { "iphlpapi.dll", 6, 0,                     /* Windows Vista */
      "AllocateAndGetInterfaceInfoFromStack CancelMibChangeNotify2 ConvertGuidToStringA ConvertGuidToStringW "
      "ConvertInterfaceAliasToLuid ConvertInterfaceGuidToLuid ConvertInterfaceIndexToLuid "
      "ConvertInterfaceLuidToAlias ConvertInterfaceLuidToGuid ConvertInterfaceLuidToIndex "
      "ConvertInterfaceLuidToNameA ConvertInterfaceLuidToNameW ConvertInterfaceNameToLuidA "
      "ConvertInterfaceNameToLuidW ConvertInterfacePhysicalAddressToLuid ConvertIpv4MaskToLength "
      "ConvertLengthToIpv4Mask ConvertRemoteInterfaceAliasToLuid ConvertRemoteInterfaceGuidToLuid "
      "ConvertRemoteInterfaceIndexToLuid ConvertRemoteInterfaceLuidToAlias ConvertRemoteInterfaceLuidToGuid "
      "ConvertRemoteInterfaceLuidToIndex ConvertStringToGuidA ConvertStringToGuidW "
      "ConvertStringToInterfacePhysicalAddress CreateAnycastIpAddressEntry CreateIpForwardEntry2 CreateIpNetEntry2 "
      "CreatePersistentTcpPortReservation CreatePersistentUdpPortReservation CreateSortedAddressPairs "
      "CreateUnicastIpAddressEntry DeleteAnycastIpAddressEntry DeleteIpForwardEntry2 DeleteIpNetEntry2 "
      "DeletePersistentTcpPortReservation DeletePersistentUdpPortReservation DeleteUnicastIpAddressEntry "
      "FlushIpNetTable2 FlushIpPathTable FreeMibTable GetAnycastIpAddressEntry GetAnycastIpAddressTable "
      "GetBestRoute2 GetCurrentThreadCompartmentId GetIfEntry2 GetIfStackTable GetIfTable2 GetIfTable2Ex "
      "GetInvertedIfStackTable GetIpForwardEntry2 GetIpForwardTable2 GetIpInterfaceEntry GetIpInterfaceTable "
      "GetIpNetEntry2 GetIpNetTable2 GetIpPathEntry GetIpPathTable GetMulticastIpAddressEntry "
      "GetMulticastIpAddressTable GetNetworkInformation GetOwnerModuleFromPidAndInfo GetPerTcp6ConnectionEStats "
      "GetPerTcp6ConnectionStats GetPerTcpConnectionEStats GetPerTcpConnectionStats GetSessionCompartmentId "
      "GetTcp6Table GetTcp6Table2 GetTcpTable2 GetTeredoPort GetUdp6Table GetUnicastIpAddressEntry "
      "GetUnicastIpAddressTable IcmpSendEcho2Ex InitializeIpForwardEntry InitializeIpInterfaceEntry "
      "InitializeUnicastIpAddressEntry InternalCleanupPersistentStore InternalCreateAnycastIpAddressEntry "
      "InternalCreateIpForwardEntry2 InternalCreateIpNetEntry2 InternalCreateUnicastIpAddressEntry "
      "InternalDeleteAnycastIpAddressEntry InternalDeleteIpForwardEntry2 InternalDeleteIpNetEntry2 "
      "InternalDeleteUnicastIpAddressEntry InternalFindInterfaceByAddress InternalGetAnycastIpAddressEntry "
      "InternalGetAnycastIpAddressTable InternalGetForwardIpTable2 InternalGetIfEntry2 InternalGetIfTable2 "
      "InternalGetIpForwardEntry2 InternalGetIpInterfaceEntry InternalGetIpInterfaceTable InternalGetIpNetEntry2 "
      "InternalGetIpNetTable2 InternalGetMulticastIpAddressEntry InternalGetMulticastIpAddressTable "
      "InternalGetTcp6Table2 InternalGetTcp6TableWithOwnerModule InternalGetTcp6TableWithOwnerPid "
      "InternalGetTcpTable2 InternalGetTcpTableEx InternalGetTcpTableWithOwnerModule InternalGetTcpTableWithOwnerPid "
      "InternalGetTunnelPhysicalAdapter InternalGetUdp6TableWithOwnerModule InternalGetUdp6TableWithOwnerPid "
      "InternalGetUdpTableEx InternalGetUdpTableWithOwnerModule InternalGetUdpTableWithOwnerPid "
      "InternalGetUnicastIpAddressEntry InternalGetUnicastIpAddressTable InternalSetIpForwardEntry2 "
      "InternalSetIpInterfaceEntry InternalSetIpNetEntry2 InternalSetTeredoPort InternalSetUnicastIpAddressEntry "
      "LookupPersistentTcpPortReservation LookupPersistentUdpPortReservation NhGetInterfaceDescriptionFromGuid "
      "NotifyIpInterfaceChange NotifyRouteChange2 NotifyStableUnicastIpAddressTable NotifyTeredoPortChange "
      "NotifyUnicastIpAddressChange ParseNetworkString ResolveIpNetEntry2 ResolveNeighbor "
      "SetCurrentThreadCompartmentId SetIpForwardEntry2 SetIpInterfaceEntry SetIpNetEntry2 SetIpStatisticsEx "
      "SetNetworkInformation SetPerTcp6ConnectionEStats SetPerTcp6ConnectionStats SetPerTcpConnectionEStats "
      "SetPerTcpConnectionStats SetSessionCompartmentId SetUnicastIpAddressEntry if_indextoname if_nametoindex " },
    { "iphlpapi.dll", 6, 2,                     /* Windows 8 */
      "GetIpNetworkConnectionBandwidthEstimates " },
    { "iphlpapi.dll", 10, 0,                    /* Windows 10 */
      "GetDefaultCompartmentId GetIfEntry2Ex GetNetworkConnectivityHint GetNetworkConnectivityHintForInterface "
      "GetTcpStatisticsEx2 GetUdpStatisticsEx2 NotifyNetworkConnectivityHintChange " },
    { "kernel32.dll", 6, 0,                     /* Windows Vista */
      "AcquireSRWLockExclusive AcquireSRWLockShared AddSIDToBoundaryDescriptor AddSecureMemoryCacheCallback "
      "AddVectoredContinueHandler AdjustCalendarDate AllocateUserPhysicalPagesNuma ApplicationRecoveryFinished "
      "ApplicationRecoveryInProgress BaseCheckRunApp BaseGenerateAppCompatData BaseIsAppcompatInfrastructureDisabled "
      "BaseThreadInitThunk BasepCheckBadapp BasepFreeAppCompatData CallbackMayRunLong CancelIoEx CancelSynchronousIo "
      "CancelThreadpoolIo CheckElevation CheckElevationEnabled CheckForReadOnlyResource ClosePrivateNamespace "
      "CloseThreadpool CloseThreadpoolCleanupGroup CloseThreadpoolCleanupGroupMembers CloseThreadpoolIo "
      "CloseThreadpoolTimer CloseThreadpoolWait CloseThreadpoolWork CompareCalendarDates CompareStringEx "
      "CompareStringOrdinal ConvertCalDateTimeToSystemTime ConvertNLSDayOfWeekToWin32DayOfWeek "
      "ConvertSystemTimeToCalDateTime ConvertThreadToFiberEx CopyFileTransactedA CopyFileTransactedW "
      "CreateBoundaryDescriptorA CreateBoundaryDescriptorW CreateDirectoryTransactedA CreateDirectoryTransactedW "
      "CreateEventExA CreateEventExW CreateFileMappingNumaA CreateFileMappingNumaW CreateFileTransactedA "
      "CreateFileTransactedW CreateHardLinkTransactedA CreateHardLinkTransactedW CreateMutexExA CreateMutexExW "
      "CreatePrivateNamespaceA CreatePrivateNamespaceW CreateSemaphoreExA CreateSemaphoreExW CreateSymbolicLinkA "
      "CreateSymbolicLinkTransactedA CreateSymbolicLinkTransactedW CreateSymbolicLinkW CreateThreadpool "
      "CreateThreadpoolCleanupGroup CreateThreadpoolIo CreateThreadpoolTimer CreateThreadpoolWait "
      "CreateThreadpoolWork CreateWaitableTimerExA CreateWaitableTimerExW DeleteBoundaryDescriptor "
      "DeleteFileTransactedA DeleteFileTransactedW DeleteProcThreadAttributeList "
      "DisassociateCurrentThreadFromCallback EnumCalendarInfoExEx EnumDateFormatsExEx EnumResourceLanguagesExA "
      "EnumResourceLanguagesExW EnumResourceNamesExA EnumResourceNamesExW EnumResourceTypesExA EnumResourceTypesExW "
      "EnumSystemFirmwareTables EnumSystemLocalesEx EnumTimeFormatsEx FindFirstFileNameTransactedW "
      "FindFirstFileNameW FindFirstFileTransactedA FindFirstFileTransactedW FindFirstStreamTransactedW "
      "FindFirstStreamW FindNLSString FindNLSStringEx FindNextFileNameW FindNextStreamW FlsAlloc FlsFree FlsGetValue "
      "FlsSetValue FlushProcessWriteBuffers FreeLibraryWhenCallbackReturns GetApplicationRecoveryCallback "
      "GetApplicationRestartSettings GetCalendarDateFormat GetCalendarDateFormatEx GetCalendarDaysInMonth "
      "GetCalendarDifferenceInDays GetCalendarInfoEx GetCalendarMonthsInYear GetCalendarSupportedDateRange "
      "GetCalendarWeekNumber GetCompressedFileSizeTransactedA GetCompressedFileSizeTransactedW GetConsoleHistoryInfo "
      "GetConsoleOriginalTitleA GetConsoleOriginalTitleW GetConsoleScreenBufferInfoEx GetCurrencyFormatEx "
      "GetCurrentConsoleFontEx GetCurrentProcessorNumber GetDateFormatEx GetDurationFormat GetDurationFormatEx "
      "GetDynamicTimeZoneInformation GetErrorMode GetFileAttributesTransactedA GetFileAttributesTransactedW "
      "GetFileBandwidthReservation GetFileInformationByHandleEx GetFileMUIInfo GetFileMUIPath "
      "GetFinalPathNameByHandleA GetFinalPathNameByHandleW GetFullPathNameTransactedA GetFullPathNameTransactedW "
      "GetLargePageMinimum GetLocaleInfoEx GetLongPathNameTransactedA GetLongPathNameTransactedW GetNLSVersion "
      "GetNLSVersionEx GetNamedPipeAttribute GetNamedPipeClientComputerNameA GetNamedPipeClientComputerNameW "
      "GetNamedPipeClientProcessId GetNamedPipeClientSessionId GetNamedPipeServerProcessId "
      "GetNamedPipeServerSessionId GetNumaProximityNode GetNumberFormatEx GetPhysicallyInstalledSystemMemory "
      "GetProcessIdOfThread GetProcessWorkingSetSizeEx GetProductInfo GetQueuedCompletionStatusEx GetStringScripts "
      "GetSystemDefaultLocaleName GetSystemFileCacheSize GetSystemFirmwareTable GetSystemPreferredUILanguages "
      "GetThreadId GetThreadPreferredUILanguages GetThreadUILanguage GetTickCount64 GetTimeFormatEx "
      "GetTimeZoneInformationForYear GetUILanguageInfo GetUserDefaultLocaleName GetUserPreferredUILanguages "
      "GetVolumeInformationByHandleW IdnToAscii IdnToNameprepUnicode IdnToUnicode InitOnceBeginInitialize "
      "InitOnceComplete InitOnceExecuteOnce InitOnceInitialize InitializeConditionVariable "
      "InitializeCriticalSectionEx InitializeProcThreadAttributeList InitializeSRWLock InterlockedCompareExchange64 "
      "InterlockedPushListSList IsCalendarLeapDay IsCalendarLeapMonth IsCalendarLeapYear IsNLSDefinedString "
      "IsNormalizedString IsThreadAFiber IsThreadpoolTimerSet IsTimeZoneRedirectionEnabled IsValidCalDateTime "
      "IsValidLocaleName LCIDToLocaleName LCMapStringEx LeaveCriticalSectionWhenCallbackReturns LoadStringBaseExW "
      "LoadStringBaseW LocaleNameToLCID MapViewOfFileExNuma MoveFileTransactedA MoveFileTransactedW "
      "NeedCurrentDirectoryForExePathA NeedCurrentDirectoryForExePathW NlsCheckPolicy NlsEventDataDescCreate "
      "NlsUpdateLocale NlsUpdateSystemLocale NlsWriteEtwEvent NormalizeString NotifyUILanguageChange OpenFileById "
      "OpenPrivateNamespaceA OpenPrivateNamespaceW QueryActCtxSettingsW QueryFullProcessImageNameA "
      "QueryFullProcessImageNameW QueryIdleProcessorCycleTime QueryProcessAffinityUpdateMode QueryProcessCycleTime "
      "QueryThreadCycleTime ReOpenFile RegisterApplicationRecoveryCallback RegisterApplicationRestart "
      "ReleaseMutexWhenCallbackReturns ReleaseSRWLockExclusive ReleaseSRWLockShared "
      "ReleaseSemaphoreWhenCallbackReturns RemoveDirectoryTransactedA RemoveDirectoryTransactedW "
      "RemoveSecureMemoryCacheCallback RemoveVectoredContinueHandler ReplacePartitionUnit SetConsoleHistoryInfo "
      "SetConsoleScreenBufferInfoEx SetCurrentConsoleFontEx SetDynamicTimeZoneInformation SetEnvironmentStringsA "
      "SetEnvironmentStringsW SetEventWhenCallbackReturns SetFileAttributesTransactedA SetFileAttributesTransactedW "
      "SetFileBandwidthReservation SetFileCompletionNotificationModes SetFileInformationByHandle "
      "SetFileIoOverlappedRange SetNamedPipeAttribute SetProcessAffinityUpdateMode SetProcessWorkingSetSizeEx "
      "SetSearchPathMode SetStdHandleEx SetSystemFileCacheSize SetThreadPreferredUILanguages SetThreadStackGuarantee "
      "SetThreadpoolThreadMaximum SetThreadpoolThreadMinimum SetThreadpoolTimer SetThreadpoolWait "
      "SleepConditionVariableCS SleepConditionVariableSRW StartThreadpoolIo SubmitThreadpoolWork "
      "TrySubmitThreadpoolCallback UnregisterApplicationRecoveryCallback UnregisterApplicationRestart "
      "UpdateCalendarDayOfWeek UpdateProcThreadAttribute VerifyScripts VirtualAllocExNuma "
      "WaitForThreadpoolIoCallbacks WaitForThreadpoolTimerCallbacks WaitForThreadpoolWaitCallbacks "
      "WaitForThreadpoolWorkCallbacks WakeAllConditionVariable WakeConditionVariable WerGetFlags WerRegisterFile "
      "WerRegisterMemoryBlock WerSetFlags WerUnregisterFile WerUnregisterMemoryBlock WerpCleanupMessageMapping "
      "WerpInitiateRemoteRecovery WerpNotifyLoadStringResource WerpNotifyLoadStringResourceEx "
      "WerpNotifyUseStringResource WerpStringLookup Wow64DisableWow64FsRedirection Wow64EnableWow64FsRedirection "
      "Wow64GetThreadContext Wow64RevertWow64FsRedirection Wow64SetThreadContext Wow64SuspendThread " },
    { "kernel32.dll", 6, 1,                     /* Windows 7 */
      "AddIntegrityLabelToBoundaryDescriptor CopyContext CreateRemoteThreadEx CreateUmsCompletionList "
      "CreateUmsThreadContext DeleteUmsCompletionList DeleteUmsThreadContext DequeueUmsCompletionListItems "
      "DisableThreadProfiling EnableThreadProfiling EnterUmsSchedulingMode ExecuteUmsThread FindStringOrdinal "
      "GetActiveProcessorCount GetActiveProcessorGroupCount GetCurrentProcessorNumberEx GetCurrentUmsThread "
      "GetEnabledXStateFeatures GetLogicalProcessorInformationEx GetMaximumProcessorCount "
      "GetMaximumProcessorGroupCount GetNextUmsListItem GetNumaAvailableMemoryNodeEx GetNumaNodeNumberFromHandle "
      "GetNumaNodeProcessorMaskEx GetNumaProcessorNodeEx GetNumaProximityNodeEx GetProcessGroupAffinity "
      "GetProcessPreferredUILanguages GetProcessorSystemCycleTime GetThreadErrorMode GetThreadGroupAffinity "
      "GetThreadIdealProcessorEx GetUmsCompletionListEvent GetUmsSystemThreadInformation GetXStateFeaturesMask "
      "InitializeContext LocateXStateFeature PowerClearRequest PowerCreateRequest PowerSetRequest "
      "QueryIdleProcessorCycleTimeEx QueryThreadProfiling QueryThreadpoolStackInformation QueryUmsThreadInformation "
      "QueryUnbiasedInterruptTime RaiseFailFastException ReadThreadProfilingData ResolveLocaleName "
      "SetProcessPreferredUILanguages SetThreadErrorMode SetThreadGroupAffinity SetThreadIdealProcessorEx "
      "SetThreadpoolStackInformation SetUmsThreadInformation SetWaitableTimerEx SetXStateFeaturesMask "
      "SystemTimeToTzSpecificLocalTimeEx TryAcquireSRWLockExclusive TryAcquireSRWLockShared "
      "TzSpecificLocalTimeToSystemTimeEx UmsThreadYield WerRegisterRuntimeExceptionModule "
      "WerUnregisterRuntimeExceptionModule Wow64GetThreadSelectorEntry " },
    { "kernel32.dll", 6, 2,                     /* Windows 8 */
      "AddDllDirectory AddResourceAttributeAce AddScopedPolicyIDAce CheckTokenCapability CheckTokenMembershipEx "
      "ClosePackageInfo CopyFile2 CreateFile2 CreateFileMappingFromApp DeleteSynchronizationBarrier "
      "EnterSynchronizationBarrier GetAppContainerNamedObjectPath GetCurrentPackageFamilyName "
      "GetCurrentPackageFullName GetCurrentPackageId GetCurrentPackageInfo GetCurrentPackagePath "
      "GetCurrentThreadStackLimits GetFirmwareEnvironmentVariableExA GetFirmwareEnvironmentVariableExW "
      "GetFirmwareType GetMemoryErrorHandlingCapabilities GetOverlappedResultEx GetPackageFamilyName "
      "GetPackageFullName GetPackageId GetPackageInfo GetPackagePath GetPackagesByPackageFamily "
      "GetProcessInformation GetProcessMitigationPolicy GetSystemTimePreciseAsFileTime GetThreadInformation "
      "InitializeSynchronizationBarrier InterlockedPushListSListEx IsNativeVhdBoot IsValidNLSVersion "
      "LoadPackagedLibrary MapViewOfFileFromApp OpenPackageInfoByFullName PackageFamilyNameFromFullName "
      "PackageFamilyNameFromId PackageFullNameFromId PackageIdFromFullName PackageNameAndPublisherIdFromFamilyName "
      "PrefetchVirtualMemory RegisterBadMemoryNotification RemoveDllDirectory SetDefaultDllDirectories "
      "SetFirmwareEnvironmentVariableExA SetFirmwareEnvironmentVariableExW SetProcessInformation "
      "SetProcessMitigationPolicy SetThreadInformation SetThreadpoolTimerEx SetThreadpoolWaitEx UnmapViewOfFileEx "
      "UnregisterBadMemoryNotification " },
    { "kernel32.dll", 6, 3,                     /* Windows 8.1 */
      "CeipIsOptedIn DiscardVirtualMemory FindPackagesByPackageFamily FormatApplicationUserModelId "
      "GetPackageApplicationIds GetPackagePathByFullName GetStagedPackagePathByFullName InstallELAMCertificateInfo "
      "IsProcessCritical OfferVirtualMemory ParseApplicationUserModelId PssCaptureSnapshot PssDuplicateSnapshot "
      "PssFreeSnapshot PssQuerySnapshot PssWalkMarkerCreate PssWalkMarkerFree PssWalkMarkerGetPosition "
      "PssWalkMarkerSeekToBeginning PssWalkMarkerSetPosition PssWalkSnapshot QueryProtectedPolicy "
      "ReclaimVirtualMemory SetProtectedPolicy " },
    { "kernel32.dll", 10, 0,                    /* Windows 10 */
      "CreateEnclave EnumSystemGeoNames FreeMemoryJobObject GetGeoInfoEx GetThreadDescription GetUserDefaultGeoName "
      "InitializeEnclave IsEnclaveTypeSupported IsWow64GuestMachineSupported IsWow64Process2 LoadEnclaveData "
      "QueryIoRateControlInformationJobObject ReadDirectoryChangesExW SetIoRateControlInformationJobObject "
      "SetThreadDescription SetUserGeoName WaitForDebugEventEx WerRegisterAdditionalProcess WerRegisterAppLocalDump "
      "WerRegisterCustomMetadata WerRegisterExcludedMemoryBlock WerUnregisterAdditionalProcess "
      "WerUnregisterAppLocalDump WerUnregisterCustomMetadata WerUnregisterExcludedMemoryBlock " },
    { "mprapi.dll", 6, 0,                       /* Windows Vista */
      "MprAdminConnectionRemoveQuarantine MprAdminIsServiceInitialized MprAdminServerGetInfoEx MprAdminServerSetInfo "
      "MprAdminServerSetInfoEx MprConfigFilterGetInfo MprConfigFilterSetInfo MprConfigServerGetInfoEx "
      "MprConfigServerSetInfo MprConfigServerSetInfoEx " },
    { "mprapi.dll", 6, 1,                       /* Windows 7 */
      "MprAdminConnectionEnumEx MprAdminConnectionGetInfoEx " },
    { "mprapi.dll", 6, 2,                       /* Windows 8 */
      "MprAdminInterfaceGetCustomInfoEx MprAdminInterfaceSetCustomInfoEx MprConfigInterfaceGetCustomInfoEx "
      "MprConfigInterfaceSetCustomInfoEx " },
    { "msvcrt.dll", 6, 0,                       /* Windows Vista */
      "_CrtCheckMemory _CrtDbgBreak _CrtDbgReport _CrtDbgReportV _CrtDbgReportW _CrtDbgReportWV "
      "_CrtDoForAllClientObjects _CrtDumpMemoryLeaks _CrtIsMemoryBlock _CrtIsValidHeapPointer _CrtIsValidPointer "
      "_CrtMemCheckpoint _CrtMemDifference _CrtMemDumpAllObjectsSince _CrtMemDumpStatistics _CrtReportBlockType "
      "_CrtSetAllocHook _CrtSetBreakAlloc _CrtSetDbgBlockType _CrtSetDbgFlag _CrtSetDumpClient _CrtSetReportFile "
      "_CrtSetReportHook _CrtSetReportHook2 _CrtSetReportMode __CppXcptFilter __CxxCallUnwindDelDtor "
      "__CxxCallUnwindVecDtor __CxxFrameHandler2 __CxxFrameHandler3 ___lc_collate_cp_func __daylight __dstbias "
      "__libm_sse2_acos __libm_sse2_acosf __libm_sse2_asin __libm_sse2_asinf __libm_sse2_atan __libm_sse2_atan2 "
      "__libm_sse2_atanf __libm_sse2_cos __libm_sse2_cosf __libm_sse2_exp __libm_sse2_expf __libm_sse2_log "
      "__libm_sse2_log10 __libm_sse2_log10f __libm_sse2_logf __libm_sse2_pow __libm_sse2_powf __libm_sse2_sin "
      "__libm_sse2_sinf __libm_sse2_tan __libm_sse2_tanf __pwctype_func __strncnt __wcserror_s __wcsncnt _abs64 "
      "_access_s _aligned_free_dbg _aligned_malloc_dbg _aligned_offset_malloc_dbg _aligned_offset_realloc_dbg "
      "_aligned_realloc_dbg _atodbl_l _atof_l _atoflt_l _atoi64_l _atoi_l _atol_l _atoldbl_l _calloc_dbg _cgets_s "
      "_cgetws_s _chsize_s _chvalidator _chvalidator_l _controlfp_s _cprintf_l _cprintf_p _cprintf_p_l _cprintf_s "
      "_cprintf_s_l _crtAssertBusy _crtBreakAlloc _crtDbgFlag _cscanf_l _cscanf_s _cscanf_s_l _ctime32 _ctime32_s "
      "_ctime64_s _cwprintf_l _cwprintf_p _cwprintf_p_l _cwprintf_s _cwprintf_s_l _cwscanf_l _cwscanf_s _cwscanf_s_l "
      "_difftime32 _difftime64 _ecvt_s _except_handler4_common _expand_dbg _fcvt_s _fprintf_l _fprintf_p "
      "_fprintf_p_l _fprintf_s_l _free_dbg _freea _freea_s _fscanf_l _fscanf_s_l _fseeki64 _ftime32 _ftime32_s "
      "_ftime64_s _ftol2 _ftol2_sse _ftol2_sse_excpt _fullpath_dbg _futime32 _fwprintf_l _fwprintf_p _fwprintf_p_l "
      "_fwprintf_s_l _fwscanf_l _fwscanf_s_l _gcvt_s _get_doserrno _get_environ _get_errno _get_fileinfo _get_fmode "
      "_get_osplatform _get_osver _get_output_format _get_pgmptr _get_wenviron _get_winmajor _get_winminor "
      "_get_winver _get_wpgmptr _gmtime32 _gmtime32_s _gmtime64_s _i64toa_s _i64tow_s _initterm_e _invalid_parameter "
      "_isalnum_l _isalpha_l _iscntrl_l _isctype_l _isdigit_l _isgraph_l _isleadbyte_l _islower_l _ismbbalnum_l "
      "_ismbbalpha_l _ismbbgraph_l _ismbbkalnum_l _ismbbkana_l _ismbbkprint_l _ismbbkpunct_l _ismbblead_l "
      "_ismbbprint_l _ismbbpunct_l _ismbbtrail_l _ismbcalnum_l _ismbcalpha_l _ismbcdigit_l _ismbcgraph_l "
      "_ismbchira_l _ismbckata_l _ismbcl0_l _ismbcl1_l _ismbcl2_l _ismbclegal_l _ismbclower_l _ismbcprint_l "
      "_ismbcpunct_l _ismbcspace_l _ismbcsymbol_l _ismbcupper_l _ismbslead_l _ismbstrail_l _isprint_l _isspace_l "
      "_isupper_l _iswalnum_l _iswalpha_l _iswcntrl_l _iswctype_l _iswdigit_l _iswgraph_l _iswlower_l _iswprint_l "
      "_iswpunct_l _iswspace_l _iswupper_l _iswxdigit_l _isxdigit_l _itoa_s _itow_s _lfind_s _local_unwind4 "
      "_localtime32 _localtime32_s _localtime64_s _lsearch_s _ltoa_s _ltow_s _makepath_s _malloc_dbg _mbbtombc_l "
      "_mbccpy_l _mbccpy_s _mbccpy_s_l _mbcjistojms_l _mbcjmstojis_l _mbclen_l _mbctohira_l _mbctokata_l "
      "_mbctolower_l _mbctombb_l _mbctoupper_l _mblen_l _mbsbtype_l _mbscat_s _mbscat_s_l _mbschr_l _mbscmp_l "
      "_mbscoll_l _mbscpy_s _mbscpy_s_l _mbscspn_l _mbsdec_l _mbsicmp_l _mbsicoll_l _mbsinc_l _mbslen_l _mbslwr_l "
      "_mbslwr_s _mbslwr_s_l _mbsnbcat_l _mbsnbcat_s _mbsnbcat_s_l _mbsnbcmp_l _mbsnbcnt_l _mbsnbcoll_l _mbsnbcpy_l "
      "_mbsnbcpy_s _mbsnbcpy_s_l _mbsnbicmp_l _mbsnbicoll_l _mbsnbset_l _mbsnbset_s _mbsnbset_s_l _mbsncat_l "
      "_mbsncat_s _mbsncat_s_l _mbsnccnt_l _mbsncmp_l _mbsncoll_l _mbsncpy_l _mbsncpy_s _mbsncpy_s_l _mbsnextc_l "
      "_mbsnicmp_l _mbsnicoll_l _mbsninc_l _mbsnlen _mbsnlen_l _mbsnset_l _mbsnset_s _mbsnset_s_l _mbspbrk_l "
      "_mbsrchr_l _mbsrev_l _mbsset_l _mbsset_s _mbsset_s_l _mbsspn_l _mbsspnp_l _mbsstr_l _mbstok_l _mbstok_s "
      "_mbstok_s_l _mbstowcs_l _mbstowcs_s_l _mbstrlen_l _mbstrnlen _mbstrnlen_l _mbsupr_l _mbsupr_s _mbsupr_s_l "
      "_mbtowc_l _memicmp_l _mkgmtime _mkgmtime32 _mkgmtime64 _mktemp_s _mktime32 _msize_debug _printf_l _printf_p "
      "_printf_p_l _printf_s_l _putenv_s _realloc_dbg _rotl64 _rotr64 _scanf_l _scanf_s_l _scprintf_l _scprintf_p_l "
      "_scwprintf_l _scwprintf_p_l _searchenv_s _seh_longjmp_unwind4 _set_controlfp _set_doserrno _set_errno "
      "_set_fileinfo _set_fmode _set_output_format _snprintf_c _snprintf_c_l _snprintf_l _snprintf_s _snprintf_s_l "
      "_snscanf_l _snscanf_s _snscanf_s_l _snwprintf_l _snwprintf_s _snwprintf_s_l _snwscanf_l _snwscanf_s "
      "_snwscanf_s_l _sopen_s _splitpath_s _sprintf_l _sprintf_p_l _sprintf_s_l _sscanf_l _sscanf_s_l _strcoll_l "
      "_strdate_s _strdup_dbg _strerror_s _stricmp_l _stricoll_l _strlwr_l _strlwr_s _strlwr_s_l _strncoll_l "
      "_strnicmp_l _strnicoll_l _strnset_s _strset_s _strtime_s _strtod_l _strtoi64_l _strtol_l _strtoui64_l "
      "_strtoul_l _strupr_l _strupr_s _strupr_s_l _strxfrm_l _swprintf _swprintf_c _swprintf_c_l _swprintf_p_l "
      "_swprintf_s_l _swscanf_l _swscanf_s_l _tempnam_dbg _time32 _tolower_l _toupper_l _towlower_l _towupper_l "
      "_ui64toa_s _ui64tow_s _ultoa_s _ultow_s _umask_s _utime32 _vcprintf _vcprintf_l _vcprintf_p _vcprintf_p_l "
      "_vcprintf_s _vcprintf_s_l _vcwprintf _vcwprintf_l _vcwprintf_p _vcwprintf_p_l _vcwprintf_s _vcwprintf_s_l "
      "_vfprintf_l _vfprintf_p _vfprintf_p_l _vfprintf_s_l _vfwprintf_l _vfwprintf_p _vfwprintf_p_l _vfwprintf_s_l "
      "_vprintf_l _vprintf_p _vprintf_p_l _vprintf_s_l _vscprintf_l _vscprintf_p_l _vscwprintf_l _vscwprintf_p_l "
      "_vsnprintf_c _vsnprintf_c_l _vsnprintf_l _vsnprintf_s _vsnprintf_s_l _vsnwprintf_l _vsnwprintf_s "
      "_vsnwprintf_s_l _vsprintf_l _vsprintf_p _vsprintf_p_l _vsprintf_s_l _vswprintf _vswprintf_c _vswprintf_c_l "
      "_vswprintf_l _vswprintf_p_l _vswprintf_s_l _vwprintf_l _vwprintf_p _vwprintf_p_l _vwprintf_s_l _waccess_s "
      "_wasctime_s _wassert _wcscoll_l _wcsdup_dbg _wcserror_s _wcsftime_l _wcsicmp_l _wcsicoll_l _wcslwr_l "
      "_wcslwr_s _wcslwr_s_l _wcsncoll_l _wcsnicmp_l _wcsnicoll_l _wcsnset_s _wcsset_s _wcstoi64_l _wcstol_l "
      "_wcstombs_l _wcstombs_s_l _wcstoui64_l _wcstoul_l _wcsupr_l _wcsupr_s _wcsupr_s_l _wcsxfrm_l _wctime32 "
      "_wctime32_s _wctime64_s _wctomb_l _wctomb_s_l _wctype _wfopen_s _wfreopen_s _wfullpath_dbg _wgetenv_s "
      "_winput_s _wmakepath_s _wmktemp_s _woutput_s _wprintf_l _wprintf_p _wprintf_p_l _wprintf_s_l _wputenv_s "
      "_wscanf_l _wscanf_s_l _wsearchenv_s _wsopen_s _wsplitpath_s _wstrdate_s _wstrtime_s _wtempnam_dbg _wtmpnam_s "
      "_wtof_l _wtoi64_l _wtoi_l _wtol_l _wutime32 asctime_s bsearch_s btowc clearerr_s fopen_s fprintf_s freopen_s "
      "fscanf_s fwprintf_s fwscanf_s getenv_s mbrlen mbrtowc mbsdup_dbg mbsrtowcs mbsrtowcs_s mbstowcs_s memcpy_s "
      "memmove_s printf_s qsort_s rand_s scanf_s sprintf_s sscanf_s strcat_s strcpy_s strerror_s strncat_s strncpy_s "
      "strnlen strtok_s swprintf_s swscanf_s tmpfile_s tmpnam_s utime vfprintf_s vfwprintf_s vprintf_s vsnprintf "
      "vsprintf_s vswprintf_s vwprintf_s wcrtomb wcrtomb_s wcscat_s wcscpy_s wcsncat_s wcsncpy_s wcsnlen wcsrtombs "
      "wcsrtombs_s wcstok_s wcstombs_s wctob wctomb_s wprintf_s wscanf_s " },
    { "netapi32.dll", 6, 0,                     /* Windows Vista */
      "DavAddConnection DavDeleteConnection DavFlushFile DavGetExtendedError DavGetHTTPFromUNCPath "
      "DavGetUNCFromHTTPPath DsRoleIfmHandleFree I_DsUpdateReadOnlyServerDnsRecords I_NetChainSetClientAttributes "
      "NetDfsAddRootTarget NetDfsGetSupportedNamespaceVersion NetDfsRemoveRootTarget NetServerAliasAdd "
      "NetServerAliasDel NetServerAliasEnum NetShareDelEx NetValidatePasswordPolicy NetValidatePasswordPolicyFree "
      "NetpAccessCheckAndAuditEx NetpEventlogClose NetpEventlogOpen NetpEventlogWriteEx " },
    { "netapi32.dll", 6, 1,                     /* Windows 7 */
      "NetAddServiceAccount NetEnumerateServiceAccounts NetIsServiceAccount NetProvisionComputerAccount "
      "NetQueryServiceAccount NetRemoveServiceAccount NetRequestOfflineDomainJoin " },
    { "netapi32.dll", 6, 2,                     /* Windows 8 */
      "NetCreateProvisioningPackage NetRequestProvisioningPackageInstall " },
    { "netapi32.dll", 10, 0,                    /* Windows 10 */
      "NetFreeAadJoinInformation NetGetAadJoinInformation " },
    { "newdev.dll", 6, 0,                       /* Windows Vista */
      "DiInstallDevice DiInstallDriverA DiInstallDriverW DiRollbackDriver DiShowUpdateDevice pDiDeviceInstallActionW "
      "pDiDeviceInstallNotificationW pDiDoDeviceInstallAsAdmin pDiDoFinishInstallAsAdmin pDiDoNullDriverInstall " },
    { "newdev.dll", 6, 1,                       /* Windows 7 */
      "DiUninstallDevice " },
    { "newdev.dll", 10, 0,                      /* Windows 10 */
      "DiUninstallDriverW " },
    { "ntdll.dll", 6, 0,                        /* Windows Vista */
      "A_SHAFinal A_SHAInit A_SHAUpdate AlpcAdjustCompletionListConcurrencyCount AlpcFreeCompletionListMessage "
      "AlpcGetCompletionListLastMessageInformation AlpcGetCompletionListMessageAttributes AlpcGetHeaderSize "
      "AlpcGetMessageAttribute AlpcGetMessageFromCompletionList AlpcGetOutstandingCompletionListMessageCount "
      "AlpcInitializeMessageAttribute AlpcMaxAllowedMessageLength AlpcRegisterCompletionList "
      "AlpcRegisterCompletionListWorkerThread AlpcUnregisterCompletionList AlpcUnregisterCompletionListWorkerThread "
      "CsrVerifyRegion EtwCreateTraceInstanceId EtwDeliverDataBlock EtwEnumerateProcessRegGuids "
      "EtwEventActivityIdControl EtwEventEnabled EtwEventProviderEnabled EtwEventRegister EtwEventUnregister "
      "EtwEventWrite EtwEventWriteEndScenario EtwEventWriteFull EtwEventWriteStartScenario EtwEventWriteString "
      "EtwEventWriteTransfer EtwGetTraceEnableFlags EtwGetTraceEnableLevel EtwGetTraceLoggerHandle EtwLogTraceEvent "
      "EtwNotificationRegister EtwNotificationUnregister EtwProcessPrivateLoggerRequest EtwRegisterSecurityProvider "
      "EtwRegisterTraceGuidsA EtwRegisterTraceGuidsW EtwReplyNotification EtwSendNotification EtwSetMark "
      "EtwTraceEventInstance EtwTraceMessage EtwTraceMessageVa EtwUnregisterTraceGuids EtwWriteUMSecurityEvent "
      "EtwpCreateEtwThread EtwpGetCpuSpeed EtwpNotificationThread ExpInterlockedPopEntrySListEnd "
      "ExpInterlockedPopEntrySListFault ExpInterlockedPopEntrySListResume LdrAddLoadAsDataTable LdrGetFailureData "
      "LdrGetFileNameFromLoadAsDataTable LdrGetProcedureAddressEx LdrLoadAlternateResourceModuleEx "
      "LdrOpenImageFileOptionsKey LdrQueryImageFileExecutionOptionsEx LdrQueryImageFileKeyOption "
      "LdrQueryModuleServiceTags LdrRegisterDllNotification LdrRemoveLoadAsDataTable LdrResFindResource "
      "LdrResFindResourceDirectory LdrResRelease LdrResSearchResource LdrSetMUICacheType "
      "LdrUnloadAlternateResourceModuleEx LdrUnregisterDllNotification LdrVerifyImageMatchesChecksumEx "
      "LdrpResGetMappingSize LdrpResGetRCConfig LdrpResGetResourceDirectory MD4Final MD4Init MD4Update MD5Final "
      "MD5Init MD5Update NtAcquireCMFViewOwnership NtAddDriverEntry NtAlpcAcceptConnectPort NtAlpcCancelMessage "
      "NtAlpcConnectPort NtAlpcCreatePort NtAlpcCreatePortSection NtAlpcCreateResourceReserve "
      "NtAlpcCreateSectionView NtAlpcCreateSecurityContext NtAlpcDeletePortSection NtAlpcDeleteResourceReserve "
      "NtAlpcDeleteSectionView NtAlpcDeleteSecurityContext NtAlpcDisconnectPort NtAlpcImpersonateClientOfPort "
      "NtAlpcOpenSenderProcess NtAlpcOpenSenderThread NtAlpcQueryInformation NtAlpcQueryInformationMessage "
      "NtAlpcRevokeSecurityContext NtAlpcSendWaitReceivePort NtAlpcSetInformation NtApphelpCacheControl "
      "NtCancelIoFileEx NtCancelSynchronousIoFile NtCommitComplete NtCommitEnlistment NtCommitTransaction "
      "NtCreateEnlistment NtCreateKeyTransacted NtCreatePrivateNamespace NtCreateResourceManager NtCreateThreadEx "
      "NtCreateTransaction NtCreateTransactionManager NtCreateUserProcess NtCreateWorkerFactory NtDeleteDriverEntry "
      "NtDeletePrivateNamespace NtEnumerateDriverEntries NtEnumerateTransactionObject NtFlushInstallUILanguage "
      "NtFlushProcessWriteBuffers NtFreezeRegistry NtFreezeTransactions NtGetCurrentProcessorNumber "
      "NtGetMUIRegistryInfo NtGetNextProcess NtGetNextThread NtGetNlsSectionPtr NtGetNotificationResourceManager "
      "NtGetTickCount NtInitializeNlsFiles NtIsUILanguageComitted NtLoadKeyEx NtMapCMFModule NtModifyDriverEntry "
      "NtOpenEnlistment NtOpenKeyTransacted NtOpenPrivateNamespace NtOpenResourceManager NtOpenSession "
      "NtOpenTransaction NtOpenTransactionManager NtPrePrepareComplete NtPrePrepareEnlistment NtPrepareComplete "
      "NtPrepareEnlistment NtPropagationComplete NtPropagationFailed NtQueryDriverEntryOrder "
      "NtQueryInformationEnlistment NtQueryInformationResourceManager NtQueryInformationTransaction "
      "NtQueryInformationTransactionManager NtQueryInformationWorkerFactory NtQueryLicenseValue NtQueryOpenSubKeysEx "
      "NtReadOnlyEnlistment NtRecoverEnlistment NtRecoverResourceManager NtRecoverTransactionManager "
      "NtRegisterProtocolAddressInformation NtReleaseCMFViewOwnership NtReleaseWorkerFactoryWorker "
      "NtRemoveIoCompletionEx NtRenameTransactionManager NtReplacePartitionUnit NtRollbackComplete "
      "NtRollbackEnlistment NtRollbackTransaction NtRollforwardTransactionManager NtSetDriverEntryOrder "
      "NtSetInformationEnlistment NtSetInformationResourceManager NtSetInformationTransaction "
      "NtSetInformationTransactionManager NtSetInformationWorkerFactory NtShutdownWorkerFactory NtSinglePhaseReject "
      "NtThawRegistry NtThawTransactions NtTraceControl NtUnloadKey2 NtWaitForMultipleObjects32 "
      "NtWaitForWorkViaWorkerFactory NtWorkerFactoryWorkerReady NtdllDefWindowProc_A NtdllDefWindowProc_W "
      "NtdllDialogWndProc_A NtdllDialogWndProc_W RtlAcquirePrivilege RtlAcquireSRWLockExclusive "
      "RtlAcquireSRWLockShared RtlAddMandatoryAce RtlAddSIDToBoundaryDescriptor RtlAddVectoredContinueHandler "
      "RtlAllocateActivationContextStack RtlAllocateMemoryBlockLookaside RtlAllocateMemoryZone RtlBarrier "
      "RtlBarrierForDelete RtlCleanUpTEBLangLists RtlCloneUserProcess RtlCmDecodeMemIoResource "
      "RtlCmEncodeMemIoResource RtlCommitDebugInfo RtlCompareAltitudes RtlCompareUnicodeStrings RtlConnectToSm "
      "RtlConvertLCIDToString RtlCopyMappedMemory RtlCreateBoundaryDescriptor RtlCreateEnvironmentEx "
      "RtlCreateMemoryBlockLookaside RtlCreateMemoryZone RtlCreateProcessParametersEx RtlCreateServiceSid "
      "RtlCreateUserStack RtlCultureNameToLCID RtlDeCommitDebugInfo RtlDeleteBarrier RtlDeleteBoundaryDescriptor "
      "RtlDeregisterSecureMemoryCacheCallback RtlDestroyMemoryBlockLookaside RtlDestroyMemoryZone "
      "RtlDosPathNameToNtPathName_U_WithStatus RtlDosPathNameToRelativeNtPathName_U "
      "RtlDosPathNameToRelativeNtPathName_U_WithStatus RtlExitUserProcess RtlExpandEnvironmentStrings "
      "RtlExtendMemoryBlockLookaside RtlExtendMemoryZone RtlFindAceByType RtlFindClosestEncodableLength RtlFlsAlloc "
      "RtlFlsFree RtlFormatMessageEx RtlFreeActivationContextStack RtlFreeMemoryBlockLookaside RtlFreeUserStack "
      "RtlGetCriticalSectionRecursionCount RtlGetCurrentProcessorNumber RtlGetCurrentTransaction RtlGetFileMUIPath "
      "RtlGetFullPathName_UstrEx RtlGetIntegerAtom RtlGetParentLocaleName RtlGetProductInfo "
      "RtlGetSystemPreferredUILanguages RtlGetThreadErrorMode RtlGetThreadLangIdByIndex "
      "RtlGetThreadPreferredUILanguages RtlGetUILanguageInfo RtlGetUnloadEventTraceEx RtlGetUserPreferredUILanguages "
      "RtlHeapTrkInitialize RtlIdnToAscii RtlIdnToNameprepUnicode RtlIdnToUnicode RtlImageNtHeaderEx "
      "RtlImpersonateSelfEx RtlInitAnsiStringEx RtlInitBarrier RtlInitializeConditionVariable "
      "RtlInitializeCriticalSectionEx RtlInitializeExceptionChain RtlInitializeNtUserPfn RtlInitializeSRWLock "
      "RtlInsertElementGenericTableFull RtlInsertElementGenericTableFullAvl RtlInterlockedCompareExchange64 "
      "RtlIoDecodeMemIoResource RtlIoEncodeMemIoResource RtlIsCriticalSectionLocked "
      "RtlIsCriticalSectionLockedByThread RtlIsCurrentThreadAttachExempt RtlIsNormalizedString RtlIsValidLocaleName "
      "RtlLCIDToCultureName RtlLcidToLocaleName RtlLocaleNameToLcid RtlLockCurrentThread RtlLockMemoryBlockLookaside "
      "RtlLockMemoryZone RtlLockModuleSection RtlLookupElementGenericTableFull RtlLookupElementGenericTableFullAvl "
      "RtlMultipleAllocateHeap RtlMultipleFreeHeap RtlNormalizeString RtlNumberOfSetBitsUlongPtr RtlOwnerAcesPresent "
      "RtlProcessFlsData RtlQueryActivationContextApplicationSettings RtlQueryCriticalSectionOwner "
      "RtlQueryDynamicTimeZoneInformation RtlQueryElevationFlags RtlQueryEnvironmentVariable "
      "RtlQueryModuleInformation RtlRegisterThreadWithCsrss RtlReleasePrivilege RtlReleaseRelativeName "
      "RtlReleaseSRWLockExclusive RtlReleaseSRWLockShared RtlRemovePrivileges RtlRemoveVectoredContinueHandler "
      "RtlReportException RtlResetMemoryBlockLookaside RtlResetMemoryZone RtlRetrieveNtUserPfn "
      "RtlRunOnceBeginInitialize RtlRunOnceComplete RtlRunOnceExecuteOnce RtlRunOnceInitialize RtlSendMsgToSm "
      "RtlSetCurrentTransaction RtlSetDynamicTimeZoneInformation RtlSetEnvironmentStrings RtlSetEnvironmentVar "
      "RtlSetProcessDebugInformation RtlSetThreadErrorMode RtlSetThreadPreferredUILanguages "
      "RtlSetUnhandledExceptionFilter RtlSidDominates RtlSidEqualLevel RtlSidHashInitialize RtlSidHashLookup "
      "RtlSidIsHigherLevel RtlSleepConditionVariableCS RtlSleepConditionVariableSRW RtlTestBit RtlTryAcquirePebLock "
      "RtlUnlockCurrentThread RtlUnlockMemoryBlockLookaside RtlUnlockMemoryZone RtlUnlockModuleSection "
      "RtlUpdateClonedCriticalSection RtlUpdateClonedSRWLock RtlUserThreadStart RtlWakeAllConditionVariable "
      "RtlWakeConditionVariable RtlWerpReportException RtlWow64CallFunction64 RtlWow64EnableFsRedirection "
      "RtlWow64EnableFsRedirectionEx RtlpCheckDynamicTimeZoneInformation RtlpCleanupRegistryKeys "
      "RtlpConvertCultureNamesToLCIDs RtlpConvertLCIDsToCultureNames RtlpCreateProcessRegistryInfo "
      "RtlpGetLCIDFromLangInfoNode RtlpGetNameFromLangInfoNode RtlpGetSystemDefaultUILanguage "
      "RtlpGetUserOrMachineUILanguage4NLS RtlpInitializeLangRegistryInfo RtlpIsQualifiedLanguage "
      "RtlpLoadMachineUIByPolicy RtlpLoadUserUIByPolicy RtlpMuiFreeLangRegistryInfo RtlpMuiRegCreateRegistryInfo "
      "RtlpMuiRegFreeRegistryInfo RtlpMuiRegLoadRegistryInfo RtlpQueryDefaultUILanguage RtlpRefreshCachedUILanguage "
      "RtlpSetInstallLanguage RtlpSetPreferredUILanguages RtlpSetUserPreferredUILanguages "
      "RtlpVerifyAndCommitUILanguageSettings ShipAssert ShipAssertGetBufferInfo ShipAssertMsgA ShipAssertMsgW "
      "TpAllocAlpcCompletion TpAllocCleanupGroup TpAllocIoCompletion TpAllocPool TpAllocTimer TpAllocWait "
      "TpAllocWork TpCallbackLeaveCriticalSectionOnCompletion TpCallbackMayRunLong "
      "TpCallbackReleaseMutexOnCompletion TpCallbackReleaseSemaphoreOnCompletion TpCallbackSetEventOnCompletion "
      "TpCallbackUnloadDllOnCompletion TpCancelAsyncIoOperation TpCaptureCaller TpCheckTerminateWorker "
      "TpDbgDumpHeapUsage TpDbgSetLogRoutine TpDisassociateCallback TpIsTimerSet TpPostWork TpReleaseAlpcCompletion "
      "TpReleaseCleanupGroup TpReleaseCleanupGroupMembers TpReleaseIoCompletion TpReleasePool TpReleaseTimer "
      "TpReleaseWait TpReleaseWork TpSetPoolMaxThreads TpSetPoolMinThreads TpSetTimer TpSetWait TpSimpleTryPost "
      "TpStartAsyncIoOperation TpWaitForAlpcCompletion TpWaitForIoCompletion TpWaitForTimer TpWaitForWait "
      "TpWaitForWork WerCheckEventEscalation WerReportSQMEvent WerReportWatsonEvent WinSqmAddToStream "
      "WinSqmEndSession WinSqmEventEnabled WinSqmEventWrite WinSqmIsOptedIn WinSqmSetString WinSqmStartSession "
      "ZwAcquireCMFViewOwnership ZwAddDriverEntry ZwAlpcAcceptConnectPort ZwAlpcCancelMessage ZwAlpcConnectPort "
      "ZwAlpcCreatePort ZwAlpcCreatePortSection ZwAlpcCreateResourceReserve ZwAlpcCreateSectionView "
      "ZwAlpcCreateSecurityContext ZwAlpcDeletePortSection ZwAlpcDeleteResourceReserve ZwAlpcDeleteSectionView "
      "ZwAlpcDeleteSecurityContext ZwAlpcDisconnectPort ZwAlpcImpersonateClientOfPort ZwAlpcOpenSenderProcess "
      "ZwAlpcOpenSenderThread ZwAlpcQueryInformation ZwAlpcQueryInformationMessage ZwAlpcRevokeSecurityContext "
      "ZwAlpcSendWaitReceivePort ZwAlpcSetInformation ZwApphelpCacheControl ZwCancelIoFileEx "
      "ZwCancelSynchronousIoFile ZwCommitComplete ZwCommitEnlistment ZwCommitTransaction ZwCreateEnlistment "
      "ZwCreateKeyTransacted ZwCreatePrivateNamespace ZwCreateResourceManager ZwCreateThreadEx ZwCreateTransaction "
      "ZwCreateTransactionManager ZwCreateUserProcess ZwCreateWorkerFactory ZwDeleteDriverEntry "
      "ZwDeletePrivateNamespace ZwEnumerateDriverEntries ZwEnumerateTransactionObject ZwFlushInstallUILanguage "
      "ZwFlushProcessWriteBuffers ZwFreezeRegistry ZwFreezeTransactions ZwGetCurrentProcessorNumber "
      "ZwGetMUIRegistryInfo ZwGetNextProcess ZwGetNextThread ZwGetNlsSectionPtr ZwGetNotificationResourceManager "
      "ZwInitializeNlsFiles ZwIsUILanguageComitted ZwLoadKeyEx ZwMapCMFModule ZwModifyDriverEntry ZwOpenEnlistment "
      "ZwOpenKeyTransacted ZwOpenPrivateNamespace ZwOpenResourceManager ZwOpenSession ZwOpenTransaction "
      "ZwOpenTransactionManager ZwPrePrepareComplete ZwPrePrepareEnlistment ZwPrepareComplete ZwPrepareEnlistment "
      "ZwPropagationComplete ZwPropagationFailed ZwQueryDriverEntryOrder ZwQueryInformationEnlistment "
      "ZwQueryInformationResourceManager ZwQueryInformationTransaction ZwQueryInformationTransactionManager "
      "ZwQueryInformationWorkerFactory ZwQueryLicenseValue ZwQueryOpenSubKeysEx ZwReadOnlyEnlistment "
      "ZwRecoverEnlistment ZwRecoverResourceManager ZwRecoverTransactionManager ZwRegisterProtocolAddressInformation "
      "ZwReleaseCMFViewOwnership ZwReleaseWorkerFactoryWorker ZwRemoveIoCompletionEx ZwRenameTransactionManager "
      "ZwReplacePartitionUnit ZwRollbackComplete ZwRollbackEnlistment ZwRollbackTransaction "
      "ZwRollforwardTransactionManager ZwSetDriverEntryOrder ZwSetInformationEnlistment "
      "ZwSetInformationResourceManager ZwSetInformationTransaction ZwSetInformationTransactionManager "
      "ZwSetInformationWorkerFactory ZwShutdownWorkerFactory ZwSinglePhaseReject ZwThawRegistry ZwThawTransactions "
      "ZwTraceControl ZwUnloadKey2 ZwWaitForMultipleObjects32 ZwWaitForWorkViaWorkerFactory "
      "ZwWorkerFactoryWorkerReady _alloca_probe_16 _alloca_probe_8 _swprintf _vscwprintf _vswprintf _wcstoui64 " },
    { "ntdll.dll", 6, 1,                        /* Windows 7 */
      "RtlEthernetAddressToStringA RtlEthernetAddressToStringW RtlEthernetStringToAddressA "
      "RtlEthernetStringToAddressW " },
    { "ntdll.dll", 6, 2,                        /* Windows 8 */
      "RtlAddGrowableFunctionTable RtlDeleteGrowableFunctionTable RtlGrowFunctionTable " },
    { "ole32.dll", 6, 0,                        /* Windows Vista */
      "CoDisconnectContext CoGetActivationState CoGetCallState CoGetModuleType CoVrfCheckThreadState "
      "CoVrfGetThreadState CoVrfReleaseThreadState HRGN_UserFree HRGN_UserMarshal HRGN_UserSize HRGN_UserUnmarshal "
      "UpdateProcessTracing " },
    { "ole32.dll", 6, 1,                        /* Windows 7 */
      "CoGetApartmentType " },
    { "ole32.dll", 6, 2,                        /* Windows 8 */
      "CoAllowUnmarshalerCLSID CoCreateInstanceFromApp " },
    { "ole32.dll", 6, 3,                        /* Windows 8.1 */
      "RoGetAgileReference " },
    { "ole32.dll", 10, 0,                       /* Windows 10 */
      "OleGetClipboardWithEnterpriseInfo " },
    { "oleacc.dll", 6, 0,                       /* Windows Vista */
      "GetProcessHandleFromHwnd " },
    { "oleacc.dll", 6, 2,                       /* Windows 8 */
      "AccNotifyTouchInteraction AccSetRunningUtilityState " },
    { "pdh.dll", 6, 0,                          /* Windows Vista */
      "PdhAddEnglishCounterA PdhAddEnglishCounterW PdhCollectQueryDataWithTime PdhGetExplainText PdhValidatePathExA "
      "PdhValidatePathExW PdhpGetLoggerName " },
    { "powrprof.dll", 6, 0,                     /* Windows Vista */
      "DevicePowerClose DevicePowerEnumDevices DevicePowerOpen DevicePowerSetDeviceState "
      "GUIDFormatToGlobalPowerPolicy GUIDFormatToPowerPolicy PowerCanRestoreIndividualDefaultPowerScheme "
      "PowerCreatePossibleSetting PowerCreateSetting PowerCustomizePlatformPowerSettings PowerDebugDifPowerPolicies "
      "PowerDebugDifSystemPowerPolicies PowerDebugDumpPowerPolicy PowerDebugDumpPowerScheme "
      "PowerDebugDumpSystemPowerCapabilities PowerDebugDumpSystemPowerPolicy PowerDeleteScheme "
      "PowerDeterminePlatformRole PowerDuplicateScheme PowerEnumerate PowerGetActiveScheme PowerImportPowerScheme "
      "PowerInternalDeleteScheme PowerInternalDuplicateScheme PowerInternalImportPowerScheme "
      "PowerInternalRestoreDefaultPowerSchemes PowerInternalRestoreIndividualDefaultPowerScheme "
      "PowerInternalSetActiveScheme PowerInternalWriteToUserPowerKey PowerOpenSystemPowerKey PowerOpenUserPowerKey "
      "PowerPolicyToGUIDFormat PowerReadACDefaultIndex PowerReadACValue PowerReadACValueIndex "
      "PowerReadDCDefaultIndex PowerReadDCValue PowerReadDCValueIndex PowerReadDescription PowerReadFriendlyName "
      "PowerReadIconResourceSpecifier PowerReadPossibleDescription PowerReadPossibleFriendlyName "
      "PowerReadPossibleValue PowerReadSecurityDescriptor PowerReadSettingAttributes PowerReadValueIncrement "
      "PowerReadValueMax PowerReadValueMin PowerReadValueUnitsSpecifier PowerRemovePowerSetting "
      "PowerReplaceDefaultPowerSchemes PowerRestoreDefaultPowerSchemes PowerRestoreIndividualDefaultPowerScheme "
      "PowerSetActiveScheme PowerSettingAccessCheck PowerWriteACDefaultIndex PowerWriteACValueIndex "
      "PowerWriteDCDefaultIndex PowerWriteDCValueIndex PowerWriteDescription PowerWriteFriendlyName "
      "PowerWriteIconResourceSpecifier PowerWritePossibleDescription PowerWritePossibleFriendlyName "
      "PowerWritePossibleValue PowerWriteSecurityDescriptor PowerWriteSettingAttributes PowerWriteValueIncrement "
      "PowerWriteValueMax PowerWriteValueMin PowerWriteValueUnitsSpecifier Sysprep_Generalize_Power " },
    { "powrprof.dll", 6, 1,                     /* Windows 7 */
      "PowerIsSettingRangeDefined PowerSettingAccessCheckEx PowerSettingRegisterNotification "
      "PowerSettingUnregisterNotification " },
    { "powrprof.dll", 6, 2,                     /* Windows 8 */
      "PowerDeterminePlatformRoleEx PowerRegisterSuspendResumeNotification PowerUnregisterSuspendResumeNotification " },
    { "powrprof.dll", 6, 3,                     /* Windows 8.1 */
      "PowerReportThermalEvent " },
    { "powrprof.dll", 10, 0,                    /* Windows 10 */
      "PowerRegisterForEffectivePowerModeNotifications PowerUnregisterFromEffectivePowerModeNotifications " },
    { "psapi.dll", 6, 0,                        /* Windows Vista */
      "EnumProcessModulesEx GetWsChangesEx QueryWorkingSetEx " },
    { "rasapi32.dll", 6, 0,                     /* Windows Vista */
      "DDMFreePhonebookContext RasIsPublicPhonebook RasWriteSharedPbkOptions " },
    { "rasapi32.dll", 6, 1,                     /* Windows 7 */
      "RasGetProjectionInfoEx RasUpdateConnection " },
    { "rpcrt4.dll", 6, 0,                       /* Windows Vista */
      "I_RpcBindingCreateNP I_RpcBindingInqMarshalledTargetInfo I_RpcBindingInqSecurityContextKeyInfo "
      "I_RpcCompleteAndFree I_RpcFilterDCOMActivation I_RpcFwThisIsTheManager I_RpcGetPortAllocationData "
      "I_RpcInitHttpImports I_RpcMarshalBindingHandleAndInterfaceForNDF I_RpcNDRCGetWireRepresentation "
      "I_RpcNDRSContextEmergencyCleanup I_RpcOpenClientProcess I_RpcRecordCalloutFailure I_RpcSNCHOption "
      "I_RpcServerInqRemoteConnAddress I_RpcServerIsClientDisconnected I_RpcServerStartService "
      "I_RpcServerTurnOnOffKeepalives I_RpcSetDCOMAppId I_RpcTransGetThreadEventThreadOptional "
      "I_RpcVerifierCorruptionExpected NdrGetBaseInterfaceFromStub RpcBindingBind RpcBindingCreateA "
      "RpcBindingCreateW RpcBindingUnbind RpcCertMatchPrincipalName RpcExceptionFilter "
      "RpcServerCompleteSecurityCallback RpcServerInqBindingHandle RpcServerSubscribeForNotification "
      "RpcServerUnsubscribeForNotification " },
    { "rpcrt4.dll", 6, 2,                       /* Windows 8 */
      "RpcServerInterfaceGroupActivate RpcServerInterfaceGroupClose RpcServerInterfaceGroupCreateA "
      "RpcServerInterfaceGroupCreateW RpcServerInterfaceGroupDeactivate RpcServerInterfaceGroupInqBindings "
      "RpcServerRegisterIf3 " },
    { "rpcrt4.dll", 10, 0,                      /* Windows 10 */
      "RpcImpersonateClientContainer RpcRevertContainerImpersonation " },
    { "secur32.dll", 6, 0,                      /* Windows Vista */
      "ChangeAccountPasswordA ChangeAccountPasswordW CloseLsaPerformanceData CollectLsaPerformanceData "
      "CredParseUserNameWithType OpenLsaPerformanceData SaslGetContextOption SaslSetContextOption "
      "SeciAllocateAndSetCallFlags SeciAllocateAndSetIPAddress SeciFreeCallContext SetCredentialsAttributesA "
      "SetCredentialsAttributesW " },
    { "secur32.dll", 6, 1,                      /* Windows 7 */
      "SspiCompareAuthIdentities SspiCopyAuthIdentity SspiDecryptAuthIdentity SspiEncodeAuthIdentityAsStrings "
      "SspiEncodeStringsAsAuthIdentity SspiEncryptAuthIdentity SspiExcludePackage SspiFreeAuthIdentity "
      "SspiGetTargetHostName SspiIsAuthIdentityEncrypted SspiLocalFree SspiMarshalAuthIdentity "
      "SspiPrepareForCredRead SspiPrepareForCredWrite SspiUnmarshalAuthIdentity SspiValidateAuthIdentity "
      "SspiZeroAuthIdentity " },
    { "setupapi.dll", 6, 0,                     /* Windows Vista */
      "CM_Apply_PowerScheme CM_Delete_Device_Interface_KeyA CM_Delete_Device_Interface_KeyW "
      "CM_Delete_Device_Interface_Key_ExA CM_Delete_Device_Interface_Key_ExW CM_Delete_PowerScheme "
      "CM_Duplicate_PowerScheme CM_Import_PowerScheme CM_Install_DevNodeW CM_Install_DevNode_ExW "
      "CM_Open_Device_Interface_KeyA CM_Open_Device_Interface_KeyW CM_Open_Device_Interface_Key_ExA "
      "CM_Open_Device_Interface_Key_ExW CM_RestoreAll_DefaultPowerSchemes CM_Restore_DefaultPowerScheme "
      "CM_Set_ActiveScheme CM_Write_UserPowerKey DriverStoreAddDriverPackageA DriverStoreAddDriverPackageW "
      "DriverStoreDeleteDriverPackageA DriverStoreDeleteDriverPackageW DriverStoreEnumDriverPackageA "
      "DriverStoreEnumDriverPackageW DriverStoreFindDriverPackageA DriverStoreFindDriverPackageW PnpEnumDrpFile "
      "PnpIsFileAclIntact PnpIsFileContentIntact PnpIsFilePnpDriver PnpRepairWindowsProtectedDriver "
      "SetupConfigureWmiFromInfSectionA SetupConfigureWmiFromInfSectionW SetupDiApplyPowerScheme "
      "SetupDiGetActualModelsSectionA SetupDiGetActualModelsSectionW SetupDiGetClassPropertyExW "
      "SetupDiGetClassPropertyKeys SetupDiGetClassPropertyKeysExW SetupDiGetClassPropertyW "
      "SetupDiGetDeviceInterfacePropertyKeys SetupDiGetDeviceInterfacePropertyW SetupDiGetDevicePropertyKeys "
      "SetupDiGetDevicePropertyW SetupDiLoadDeviceIcon SetupDiReportDeviceInstallError "
      "SetupDiReportDriverNotFoundError SetupDiReportDriverPackageImportationError "
      "SetupDiReportGenericDriverInstalled SetupDiReportPnPDeviceProblem SetupDiRestartDevices "
      "SetupDiSetClassPropertyExW SetupDiSetClassPropertyW SetupDiSetDeviceInterfacePropertyW "
      "SetupDiSetDevicePropertyW SetupEnumPublishedInfA SetupEnumPublishedInfW SetupGetInfDriverStoreLocationA "
      "SetupGetInfDriverStoreLocationW SetupGetInfPublishedNameA SetupGetInfPublishedNameW SetupGetThreadLogToken "
      "SetupInstallLogCloseEventGroup SetupInstallLogCreateEventGroup SetupSetThreadLogToken SetupWriteTextLog "
      "SetupWriteTextLogError SetupWriteTextLogInfLine UpdateAllDeviceIndirectStrings pGetDriverPackageHash "
      "pServerAddDriverPackage pServerDeleteDriverPackage pSetupAppendPath pSetupCloseTextLogSection "
      "pSetupCreateTextLogSectionA pSetupCreateTextLogSectionW pSetupDiBuildInfoDataFromStrongName "
      "pSetupDiCrimsonLogDeviceInstall pSetupDiGetStrongNameForDriverNode pSetupDiInvalidateHelperModules "
      "pSetupDoLastKnownGoodBackup pSetupGetDriverDate pSetupGetDriverVersion pSetupGetIndirectStringsFromDriverInfo "
      "pSetupInfGetDigitalSignatureInfo pSetupInfSetDigitalSignatureInfo pSetupIsBiDiLocalizedSystemEx "
      "pSetupIsLocalSystem pSetupIsUserTrustedInstaller pSetupLoadIndirectString pSpAddInboxDriverPackage "
      "pSpDeleteInboxDriverPackage " },
    { "shell32.dll", 6, 0,                      /* Windows Vista */
      "AssocCreateForClasses AssocGetDetailsOfPropKey CIDLData_CreateFromIDArray ILLoadFromStreamEx "
      "InitNetworkAddressControl PrepareDiscForBurnRunDllW SHAddDefaultPropertiesByExt SHAssocEnumHandlers "
      "SHBindToFolderIDListParent SHBindToFolderIDListParentEx SHBindToObject SHChangeNotifyRegisterThread "
      "SHCreateAssociationRegistration SHCreateDataObject SHCreateDefaultContextMenu SHCreateDefaultExtractIcon "
      "SHCreateDefaultPropertiesOp SHCreateItemFromIDList SHCreateItemFromParsingName SHCreateItemFromRelativeName "
      "SHCreateItemInKnownFolder SHCreateItemWithParent SHCreateShellItemArray SHCreateShellItemArrayFromDataObject "
      "SHCreateShellItemArrayFromIDLists SHCreateShellItemArrayFromShellItem SHEvaluateSystemCommandTemplate "
      "SHGetDriveMedia SHGetFolderPathEx SHGetIDListFromObject SHGetKnownFolderIDList SHGetKnownFolderPath "
      "SHGetLocalizedName SHGetNameFromIDList SHGetPathFromIDListEx SHGetPropertyStoreFromIDList "
      "SHGetPropertyStoreFromParsingName SHGetSetFolderCustomSettings SHGetStockIconInfo "
      "SHGetTemporaryPropertyForItem SHOpenWithDialog SHQueryUserNotificationState SHRemoveLocalizedName "
      "SHSetDefaultProperties SHSetFolderPathA SHSetFolderPathW SHSetKnownFolderPath SHSetTemporaryPropertyForItem "
      "Shell_GetCachedImageIndexA Shell_GetCachedImageIndexW WaitForExplorerRestartW " },
    { "shell32.dll", 6, 1,                      /* Windows 7 */
      "GetCurrentProcessExplicitAppUserModelID SHAssocEnumHandlersForProtocolByApplication SHGetItemFromDataObject "
      "SHGetItemFromObject SHGetKnownFolderItem SHGetPropertyStoreForWindow SHResolveLibrary SHShowManageLibraryUI "
      "SetCurrentProcessExplicitAppUserModelID Shell_NotifyIconGetRect StgMakeUniqueName " },
    { "shlwapi.dll", 6, 0,                      /* Windows Vista */
      "ConnectToConnectionPoint IStream_Copy IStream_Read IStream_ReadPidl IStream_ReadStr IStream_Reset "
      "IStream_Size IStream_Write IStream_WritePidl IStream_WriteStr IUnknown_AtomicRelease IUnknown_GetSite "
      "IUnknown_GetWindow IUnknown_QueryService IUnknown_Set IUnknown_SetSite IsInternetESCEnabled IsOS "
      "MLFreeLibrary MLLoadLibraryA MLLoadLibraryW ParseURLA ParseURLW PathCreateFromUrlAlloc PathMatchSpecExA "
      "PathMatchSpecExW QISearch SHAnsiToAnsi SHAnsiToUnicode SHCreateMemStream SHCreateThreadWithHandle "
      "SHFormatDateTimeA SHFormatDateTimeW SHIsChildOrSelf SHMessageBoxCheckA SHMessageBoxCheckW "
      "SHPropertyBag_ReadStrAlloc SHRegGetIntW SHRegGetValueFromHKCUHKLM SHRunIndirectRegClientCommand "
      "SHSendMessageBroadcastA SHSendMessageBroadcastW SHStripMneumonicA SHStripMneumonicW SHUnicodeToAnsi "
      "SHUnicodeToUnicode ShellMessageBoxA ShellMessageBoxW StrCmpNCA StrCmpNCW StrCmpNICA StrCmpNICW "
      "StrFormatByteSizeEx UrlFixupW WhichPlatform " },
    { "shlwapi.dll", 6, 1,                      /* Windows 7 */
      "SHGlobalCounterDecrement SHGlobalCounterGetValue SHGlobalCounterIncrement " },
    { "user32.dll", 6, 0,                       /* Windows Vista */
      "AddClipboardFormatListener CancelShutdown ChangeWindowMessageFilter CheckDesktopByThreadId "
      "CheckWindowThreadDesktop CreateDesktopExA CreateDesktopExW DisplayConfigGetDeviceInfo "
      "DisplayConfigSetDeviceInfo DoSoundConnect DoSoundDisconnect DwmGetDxRgn DwmHintDxUpdate DwmStartRedirection "
      "DwmStopRedirection FrostCrashedWindow GetDisplayConfigBufferSizes GetIconInfoExA GetIconInfoExW "
      "GetPhysicalCursorPos GetSendMessageReceiver GetUpdatedClipboardFormats GetWindowMinimizeRect GetWindowRgnEx "
      "GhostWindowFromHungWindow HungWindowFromGhostWindow InternalGetWindowIcon IsProcessDPIAware IsSETEnabled "
      "IsThreadDesktopComposited IsWindowRedirectedForPrint IsWow64Message LogicalToPhysicalPoint OpenThreadDesktop "
      "PaintMonitor PhysicalToLogicalPoint PrivateRegisterICSProc RegisterErrorReportingDialog RegisterFrostWindow "
      "RegisterGhostWindow RegisterPowerSettingNotification RegisterSessionPort RemoveClipboardFormatListener "
      "SetMirrorRendering SetPhysicalCursorPos SetProcessDPIAware SetWindowRgnEx ShowSystemCursor "
      "ShutdownBlockReasonCreate ShutdownBlockReasonDestroy ShutdownBlockReasonQuery SoundSentry "
      "SwitchDesktopWithFade UnregisterPowerSettingNotification UnregisterSessionPort UpdateLayeredWindowIndirect "
      "UpdateWindowTransform WindowFromPhysicalPoint _UserTestTokenForInteractive " },
    { "user32.dll", 6, 1,                       /* Windows 7 */
      "CalculatePopupWindowPosition ChangeWindowMessageFilterEx CloseGestureInfoHandle CloseTouchInputHandle "
      "GetGestureConfig GetGestureExtraArgs GetGestureInfo GetTouchInputInfo GetWindowDisplayAffinity IsTouchWindow "
      "QueryDisplayConfig RegisterTouchWindow SetDisplayConfig SetGestureConfig SetWindowDisplayAffinity "
      "UnregisterTouchWindow " },
    { "user32.dll", 6, 2,                       /* Windows 8 */
      "EnableMouseInPointer EvaluateProximityToPolygon EvaluateProximityToRect GetCIMSSM "
      "GetCurrentInputMessageSource GetPointerCursorId GetPointerDevice GetPointerDeviceCursors "
      "GetPointerDeviceProperties GetPointerDeviceRects GetPointerDevices GetPointerFrameInfo "
      "GetPointerFrameInfoHistory GetPointerFramePenInfo GetPointerFramePenInfoHistory GetPointerFrameTouchInfo "
      "GetPointerFrameTouchInfoHistory GetPointerInfo GetPointerInfoHistory GetPointerPenInfo "
      "GetPointerPenInfoHistory GetPointerTouchInfo GetPointerTouchInfoHistory GetPointerType "
      "GetRawPointerDeviceData GetUnpredictedMessagePos GetWindowFeedbackSetting InitializeTouchInjection "
      "InjectTouchInput IsImmersiveProcess IsMouseInPointerEnabled PackTouchHitTestingProximityEvaluation "
      "RegisterPointerDeviceNotifications RegisterPointerInputTarget RegisterSuspendResumeNotification "
      "RegisterTouchHitTestingWindow SetCoalescableTimer SetProcessRestrictionExemption SetWindowFeedbackSetting "
      "SkipPointerFrameMessages UnregisterPointerInputTarget UnregisterSuspendResumeNotification " },
    { "user32.dll", 6, 3,                       /* Windows 8.1 */
      "GetPointerInputTransform LogicalToPhysicalPointForPerMonitorDPI PhysicalToLogicalPointForPerMonitorDPI " },
    { "user32.dll", 10, 0,                      /* Windows 10 */
      "AdjustWindowRectExForDpi AreDpiAwarenessContextsEqual CreateSyntheticPointerDevice "
      "DestroySyntheticPointerDevice EnableNonClientDpiScaling GetAwarenessFromDpiAwarenessContext "
      "GetDialogControlDpiChangeBehavior GetDialogDpiChangeBehavior GetDpiForSystem GetDpiForWindow "
      "GetDpiFromDpiAwarenessContext GetSystemDpiForProcess GetSystemMetricsForDpi GetThreadDpiAwarenessContext "
      "GetThreadDpiHostingBehavior GetWindowDpiAwarenessContext GetWindowDpiHostingBehavior "
      "InjectSyntheticPointerInput IsValidDpiAwarenessContext RegisterPointerInputTargetEx "
      "SetDialogControlDpiChangeBehavior SetDialogDpiChangeBehavior SetProcessDpiAwarenessContext "
      "SetThreadDpiAwarenessContext SetThreadDpiHostingBehavior SystemParametersInfoForDpi "
      "UnregisterPointerInputTargetEx " },
    { "userenv.dll", 6, 0,                      /* Windows Vista */
      "CreateProfile " },
    { "userenv.dll", 6, 2,                      /* Windows 8 */
      "CreateAppContainerProfile DeleteAppContainerProfile DeriveAppContainerSidFromAppContainerName "
      "GetAppContainerFolderPath GetAppContainerRegistryLocation " },
    { "userenv.dll", 10, 0,                     /* Windows 10 */
      "DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName " },
    { "usp10.dll", 6, 0,                        /* Windows Vista */
      "ScriptGetFontAlternateGlyphs ScriptGetFontFeatureTags ScriptGetFontLanguageTags ScriptGetFontScriptTags "
      "ScriptItemizeOpenType ScriptPlaceOpenType ScriptPositionSingleGlyph ScriptShapeOpenType "
      "ScriptSubstituteSingleGlyph " },
    { "uxtheme.dll", 6, 0,                      /* Windows Vista */
      "BeginBufferedAnimation BeginBufferedPaint BufferedPaintClear BufferedPaintInit BufferedPaintRenderAnimation "
      "BufferedPaintSetAlpha BufferedPaintStopAllAnimations BufferedPaintUnInit DrawThemeParentBackgroundEx "
      "DrawThemeTextEx EndBufferedAnimation EndBufferedPaint GetBufferedPaintBits GetBufferedPaintDC "
      "GetBufferedPaintTargetDC GetBufferedPaintTargetRect GetThemeBitmap GetThemeStream GetThemeTransitionDuration "
      "IsCompositionActive OpenThemeDataEx SetWindowThemeAttribute ThemeInitApiHook " },
    { "uxtheme.dll", 6, 1,                      /* Windows 7 */
      "BeginPanningFeedback EndPanningFeedback UpdatePanningFeedback " },
    { "uxtheme.dll", 6, 2,                      /* Windows 8 */
      "GetThemeAnimationProperty GetThemeAnimationTransform GetThemeTimingFunction " },
    { "uxtheme.dll", 10, 0,                     /* Windows 10 */
      "OpenThemeDataForDpi " },
    { "version.dll", 6, 0,                      /* Windows Vista */
      "GetFileVersionInfoExA GetFileVersionInfoExW GetFileVersionInfoSizeExA GetFileVersionInfoSizeExW " },
    { "winhttp.dll", 6, 0,                      /* Windows Vista */
      "SvchostPushServiceGlobals WinHttpAutoProxySvcMain " },
    { "winhttp.dll", 6, 2,                      /* Windows 8 */
      "WinHttpCreateProxyResolver WinHttpFreeProxyResult WinHttpGetProxyForUrlEx WinHttpGetProxyResult "
      "WinHttpResetAutoProxy WinHttpWebSocketClose WinHttpWebSocketCompleteUpgrade WinHttpWebSocketQueryCloseStatus "
      "WinHttpWebSocketReceive WinHttpWebSocketSend WinHttpWebSocketShutdown " },
    { "winscard.dll", 6, 0,                     /* Windows Vista */
      "SCardGetTransmitCount SCardReadCacheA SCardReadCacheW SCardWriteCacheA SCardWriteCacheW " },
    { "winscard.dll", 6, 2,                     /* Windows 8 */
      "SCardAudit SCardGetDeviceTypeIdA SCardGetDeviceTypeIdW SCardGetReaderDeviceInstanceIdA "
      "SCardGetReaderDeviceInstanceIdW SCardGetReaderIconA SCardGetReaderIconW SCardListReadersWithDeviceInstanceIdA "
      "SCardListReadersWithDeviceInstanceIdW " },
    { "winspool.drv", 6, 0,                     /* Windows Vista */
      "AddPrinterConnection2A AddPrinterConnection2W CorePrinterDriverInstalledA CorePrinterDriverInstalledW "
      "CreatePrintAsyncNotifyChannel DeletePrinterDriverPackageA DeletePrinterDriverPackageW GetCorePrinterDriversA "
      "GetCorePrinterDriversW GetPrinterDriver2A GetPrinterDriver2W GetPrinterDriverPackagePathA "
      "GetPrinterDriverPackagePathW InstallPrinterDriverFromPackageA InstallPrinterDriverFromPackageW OpenPrinter2A "
      "OpenPrinter2W RegisterForPrintAsyncNotifications ReportJobProcessingProgress "
      "UnRegisterForPrintAsyncNotifications UploadPrinterDriverPackageA UploadPrinterDriverPackageW " },
    { "wintrust.dll", 6, 0,                     /* Windows Vista */
      "CryptCATAllocSortedMemberInfo CryptCATFreeSortedMemberInfo WintrustSetDefaultIncludePEPageHashes " },
    { "wintrust.dll", 6, 2,                     /* Windows 8 */
      "CryptCATAdminAcquireContext2 CryptCATAdminCalcHashFromFileHandle2 CryptSIPGetCaps " },
    { "wlanapi.dll", 6, 1,                      /* Windows 7 */
      "WlanHostedNetworkForceStart WlanHostedNetworkForceStop WlanHostedNetworkInitSettings "
      "WlanHostedNetworkQueryProperty WlanHostedNetworkQuerySecondaryKey WlanHostedNetworkQueryStatus "
      "WlanHostedNetworkRefreshSecuritySettings WlanHostedNetworkSetProperty WlanHostedNetworkSetSecondaryKey "
      "WlanHostedNetworkStartUsing WlanHostedNetworkStopUsing WlanRegisterVirtualStationNotification " },
    { "wlanapi.dll", 6, 2,                      /* Windows 8 */
      "WFDCancelOpenSession WFDCloseHandle WFDCloseSession WFDOpenHandle WFDOpenLegacySession WFDStartOpenSession "
      "WFDUpdateDeviceVisibility " },
    { "ws2_32.dll", 6, 0,                       /* Windows Vista */
      "FreeAddrInfoEx FreeAddrInfoExW GetAddrInfoExA GetAddrInfoExW InetNtopW InetPtonW SetAddrInfoExA "
      "SetAddrInfoExW WSAAdvertiseProvider WSAConnectByList WSAConnectByNameA WSAConnectByNameW "
      "WSAEnumNameSpaceProvidersExA WSAEnumNameSpaceProvidersExW WSAPoll WSAProviderCompleteAsyncCall WSASendMsg "
      "WSAUnadvertiseProvider WSCDeinstallProvider32 WSCEnableNSProvider32 WSCEnumNameSpaceProviders32 "
      "WSCEnumNameSpaceProvidersEx32 WSCEnumProtocols32 WSCGetApplicationCategory WSCGetProviderInfo "
      "WSCGetProviderInfo32 WSCGetProviderPath32 WSCInstallNameSpace32 WSCInstallNameSpaceEx WSCInstallNameSpaceEx32 "
      "WSCInstallProviderAndChains WSCInstallProviderAndChains64_32 WSCSetApplicationCategory WSCSetProviderInfo "
      "WSCSetProviderInfo32 WSCUnInstallNameSpace32 WSCUpdateProvider32 WSCWriteNameSpaceOrder32 "
      "WSCWriteProviderOrder32 WahCloseApcHelper WahCloseHandleHelper WahCloseNotificationHandleHelper "
      "WahCloseSocketHandle WahCloseThread WahCompleteRequest WahCreateHandleContextTable "
      "WahCreateNotificationHandle WahCreateSocketHandle WahDestroyHandleContextTable WahDisableNonIFSHandleSupport "
      "WahEnableNonIFSHandleSupport WahEnumerateHandleContexts WahInsertHandleContext WahNotifyAllProcesses "
      "WahOpenApcHelper WahOpenCurrentThread WahOpenHandleHelper WahOpenNotificationHandleHelper WahQueueUserApc "
      "WahReferenceContextByHandle WahRemoveHandleContext WahWaitForNotification WahWriteLSPEvent inet_ntop "
      "inet_pton " },
    { "ws2_32.dll", 6, 3,                       /* Windows 8.1 */
      "GetAddrInfoExCancel GetAddrInfoExOverlappedResult GetHostNameW " },
    { "wtsapi32.dll", 6, 0,                     /* Windows Vista */
      "WTSConnectSessionA WTSConnectSessionW WTSRegisterSessionNotificationEx WTSStartRemoteControlSessionA "
      "WTSStartRemoteControlSessionW WTSStopRemoteControlSession WTSUnRegisterSessionNotificationEx "
      "WTSVirtualChannelOpenEx " },
    { "wtsapi32.dll", 6, 1,                     /* Windows 7 */
      "WTSCreateListenerA WTSCreateListenerW WTSEnumerateListenersA WTSEnumerateListenersW WTSEnumerateProcessesExA "
      "WTSEnumerateProcessesExW WTSEnumerateSessionsExA WTSEnumerateSessionsExW WTSFreeMemoryExA WTSFreeMemoryExW "
      "WTSGetListenerSecurityA WTSGetListenerSecurityW WTSOpenServerExA WTSOpenServerExW WTSQueryListenerConfigA "
      "WTSQueryListenerConfigW WTSSetListenerSecurityA WTSSetListenerSecurityW " },
    { "wtsapi32.dll", 6, 2,                     /* Windows 8 */
      "WTSEnableChildSessions WTSGetChildSessionId WTSIsChildSessionsEnabled WTSSetRenderHint " },
    { NULL, 0, 0, NULL }
};
