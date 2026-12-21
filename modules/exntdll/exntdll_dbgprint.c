/*===========================================================================
  exntdll_dbgprint.c -- ExNtdll: Windows XP's filtered debug output.

      DbgPrintEx               vDbgPrintEx             vDbgPrintExWithPrefix
      DbgQueryDebugFilterState DbgSetDebugFilterState
      NtQueryDebugFilterState  NtSetDebugFilterState  (and the Zw names)

  WHAT WINDOWS XP DOES
  --------------------
  Windows XP's kernel keeps a debug-print filter: a mask for each of the
  kernel's 95 components (KdComponentTable, Kd_SYSTEM_Mask ..
  Kd_ENDOFTABLE_Mask) and one more, Kd_WIN2000_Mask, which every component
  shares. They are loaded at boot from the values of
      HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Debug Print Filter
  (WIN2000 = 1 when the value is not there, every component 0). Two system
  services read and change them (ntoskrnl 00420E4D, 00585DEC):

    NtQueryDebugFilterState(ComponentId, Level): the level's bit is 1 << Level
      for a Level of 0..31, the Level itself otherwise; the answer is TRUE
      when that bit is set in Kd_WIN2000_Mask or in the component's mask
      (ComponentId -1 means Kd_WIN2000_Mask itself), FALSE when not, and
      STATUS_INVALID_PARAMETER_1 for another ComponentId;
    NtSetDebugFilterState(ComponentId, Level, State): SeDebugPrivilege first
      (STATUS_ACCESS_DENIED without it), the same mask and bit, and the bit
      set or cleared.

  ntdll's DbgPrintEx (7C91EAD5) and vDbgPrintEx (7C920304) are
  vDbgPrintExWithPrefix (7C91EA5B) with an empty prefix, which:
    * unless ComponentId is -1, asks NtQueryDebugFilterState and prints only
      on a non-zero answer (0 is returned otherwise);
    * refuses to recurse, through the thread's TEB.InDbgPrint byte (+F74h:
      Windows 2000's DbgPrint keeps the same byte);
    * formats into 512 bytes: the prefix, then _vsnprintf of the rest into
      what is left (an exception while formatting is caught: its code is the
      answer); a result of -1 -- no prefix and the text did not fit -- takes
      all 512 bytes and makes the last one a line feed;
    * with a user-mode debugger attached (PEB.BeingDebugged), hands the text
      to it as Windows' OutputDebugString does -- the exception
      DBG_PRINTEXCEPTION_C (40010006h) with the length + 1 and the text --
      and is done (0);
    * otherwise asks the kernel debugger to print it: int 2Dh with
      BREAKPOINT_PRINT (EAX 1), the text (ECX, EDX) and the component and
      level (EBX, EDI) -- the same request Windows 2000's DbgPrint makes;
      STATUS_BREAKPOINT from it (the debugger's Ctrl+C) breaks in with
      DbgBreakPointWithStatus(DBG_STATUS_CONTROL_C) and the answer is 0.
  DbgQueryDebugFilterState and DbgSetDebugFilterState call the two services.

  ON WINDOWS 2000
  ---------------
  Windows 2000's kernel has no debug-print filter: ExWrapper's driver
  ExNtos.sys keeps Windows XP's (the masks loaded from the same values when
  it starts, modules/exntos/exntos_debugfilter.c) and answers the two
  services through its device \Device\ExNtos -- so every process sees one
  filter, as on Windows XP, and a debugger's own change made through
  NtSetDebugFilterState holds for all of them. The device is opened once per
  process and kept. Windows 2000's int 2Dh prints whatever it is given, so the
  filtering is exactly the test above, made before the request.

  Without the device (ExNtos.sys not running: safe mode, an incomplete
  installation) the filter is this process's own copy of the masks, loaded
  from the same registry values on first use and changed by
  NtSetDebugFilterState after the same SeDebugPrivilege check.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Windows 2000's ntdll, resolved by name (ExCoreGetNtRoutine).
---------------------------------------------------------------------------*/
typedef struct EXDBG_UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } EXDBG_UNICODE_STRING;
typedef struct EXDBG_OBJECT_ATTRIBUTES {
    ULONG Length; HANDLE RootDirectory; EXDBG_UNICODE_STRING *ObjectName; ULONG Attributes;
    PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} EXDBG_OBJECT_ATTRIBUTES;
typedef struct EXDBG_IO_STATUS_BLOCK { NTSTATUS Status; ULONG_PTR Information; } EXDBG_IO_STATUS_BLOCK;

typedef int      (__cdecl *PFN_vsnprintf)(char *buffer, SIZE_T count, const char *format, char *arguments);
typedef NTSTATUS (WINAPI *PFN_NtOpenFile)(HANDLE *file, ULONG access, EXDBG_OBJECT_ATTRIBUTES *attributes,
                                          EXDBG_IO_STATUS_BLOCK *ioStatus, ULONG share, ULONG options);
typedef NTSTATUS (WINAPI *PFN_NtDeviceIoControlFile)(HANDLE file, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                                     EXDBG_IO_STATUS_BLOCK *ioStatus, ULONG code, PVOID input,
                                                     ULONG inputLength, PVOID output, ULONG outputLength);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);
typedef VOID     (WINAPI *PFN_RtlRaiseException)(PVOID exceptionRecord);
typedef VOID     (WINAPI *PFN_DbgBreakPointWithStatus)(ULONG status);
typedef NTSTATUS (WINAPI *PFN_NtOpenKey)(HANDLE *key, ULONG access, EXDBG_OBJECT_ATTRIBUTES *attributes);
typedef NTSTATUS (WINAPI *PFN_NtQueryValueKey)(HANDLE key, EXDBG_UNICODE_STRING *name, ULONG informationClass,
                                               PVOID information, ULONG length, PULONG resultLength);
typedef NTSTATUS (WINAPI *PFN_NtOpenThreadToken)(HANDLE thread, ULONG access, BOOLEAN openAsSelf, HANDLE *token);
typedef NTSTATUS (WINAPI *PFN_NtOpenProcessToken)(HANDLE process, ULONG access, HANDLE *token);
typedef NTSTATUS (WINAPI *PFN_NtPrivilegeCheck)(HANDLE token, PVOID requiredPrivileges, BOOLEAN *result);

/*---------------------------------------------------------------------------
  Constants.
---------------------------------------------------------------------------*/
#define DBG_DEFAULT_COMPONENT            0xFFFFFFFFUL   /* DPFLTR_DEFAULT_ID: Kd_WIN2000_Mask */
#define DBG_COMPONENT_COUNT              95             /* XP's KdComponentTableSize          */
#define DBG_HIGHEST_SHIFTED_LEVEL        31
#define DBG_PRINT_BUFFER_BYTES           512
#define DBG_BREAKPOINT_PRINT             1              /* DebugService's print request      */
#define DBG_STATUS_CONTROL_C             1
#define DBG_PRINTEXCEPTION_C             0x40010006UL
#define DBG_TEB_IN_DBG_PRINT             0xF74          /* TEB.InDbgPrint (2000 and XP)      */
#define DBG_TEB_PEB                      0x30
#define DBG_PEB_BEING_DEBUGGED           0x02
#define DBG_STATUS_SUCCESS               0x00000000L
#define DBG_STATUS_BREAKPOINT            ((NTSTATUS)0x80000003L)
#define DBG_STATUS_ACCESS_DENIED         ((NTSTATUS)0xC0000022L)
#define DBG_STATUS_INVALID_PARAMETER_1   ((NTSTATUS)0xC00000EFL)
#define DBG_STATUS_NO_TOKEN              ((NTSTATUS)0xC000007CL)
#define DBG_SE_DEBUG_PRIVILEGE           20
#define DBG_SE_PRIVILEGE_ENABLED         0x00000002UL
#define DBG_PRIVILEGE_SET_ALL_NECESSARY  1
#define DBG_TOKEN_QUERY                  0x0008UL
#define DBG_KEY_QUERY_VALUE              0x0001UL
#define DBG_KEY_VALUE_PARTIAL_INFORMATION 2
#define DBG_OBJ_CASE_INSENSITIVE         0x00000040UL
#define DBG_SYNCHRONIZE                  0x00100000UL
#define DBG_FILE_SHARE_READ_WRITE        0x00000003UL
#define DBG_FILE_SYNCHRONOUS_IO_NONALERT 0x00000020UL

/* \Device\ExNtos's requests (modules/exntos/exntos_debugfilter.c):
   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802 / 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS). */
#define IOCTL_EXNTOS_QUERY_DEBUG_FILTER_STATE 0x00222008UL
#define IOCTL_EXNTOS_SET_DEBUG_FILTER_STATE   0x0022200CUL
typedef struct EXNTOS_DEBUG_FILTER_REQUEST { ULONG ComponentId; ULONG Level; ULONG State; } EXNTOS_DEBUG_FILTER_REQUEST;

/* The registry values the masks come from, in Windows XP's table order
   (ntoskrnl's CmControlVector): WIN2000 first, then component 0, 1, ... 93
   (component 94, ENDOFTABLE, has no value). */
static const char *const kDebugFilterValueNames[] = {
    "WIN2000", "SYSTEM", "SMSS", "SETUP", "NTFS", "FSTUB", "CRASHDUMP", "CDAUDIO", "CDROM", "CLASSPNP",
    "DISK", "REDBOOK", "STORPROP", "SCSIPORT", "SCSIMINIPORT", "CONFIG", "I8042PRT", "SERMOUSE", "LSERMOUS",
    "KBDHID", "MOUHID", "KBDCLASS", "MOUCLASS", "TWOTRACK", "WMILIB", "ACPI", "AMLI", "HALIA64", "VIDEO",
    "SVCHOST", "VIDEOPRT", "TCPIP", "DMSYNTH", "NTOSPNP", "FASTFAT", "SAMSS", "PNPMGR", "NETAPI", "SCSERVER",
    "SCCLIENT", "SERIAL", "SERENUM", "UHCD", "BOOTOK", "BOOTVRFY", "RPCPROXY", "AUTOCHK", "DCOMSS",
    "UNIMODEM", "SIS", "FLTMGR", "WMICORE", "BURNENG", "IMAPI", "SXS", "FUSION", "IDLETASK", "SOFTPCI",
    "TAPE", "MCHGR", "IDEP", "PCIIDE", "FLOPPY", "FDC", "TERMSRV", "W32TIME", "PREFETCHER", "RSFILTER",
    "FCPORT", "PCI", "DMIO", "DMCONFIG", "DMADMIN", "WSOCKTRANSPORT", "VSS", "PNPMEM", "PROCESSOR",
    "DMSERVER", "SR", "INFINIBAND", "IHVDRIVER", "IHVVIDEO", "IHVAUDIO", "IHVNETWORK", "IHVSTREAMING",
    "IHVBUS", "HPS", "RTLTHREADPOOL", "LDR", "TCPIP6", "ISAPNP", "SHPC", "STORPORT", "STORMINIPORT",
    "PRINTSPOOLER"
};
#define DBG_VALUE_NAME_COUNT (sizeof(kDebugFilterValueNames) / sizeof(kDebugFilterValueNames[0]))

/*===========================================================================
  The filter: \Device\ExNtos, or this process's own copy without it.
===========================================================================*/
static HANDLE volatile g_filterDevice = NULL;           /* opened once, kept      */
static LONG volatile   g_filterDeviceState = 0;         /* 0 untried, 1 tried     */
static ULONG g_localWin2000Mask = 1;                     /* the copy (no device)   */
static ULONG g_localComponentMasks[DBG_COMPONENT_COUNT];
static LONG volatile g_localMasksLoaded = 0;             /* 0, 1 loading, 2 loaded */

__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);

/* \Device\ExNtos, opened on first use; NULL when it is not there. */
static HANDLE DebugFilterDevice(void)
{
    static const WCHAR kDeviceName[] = { '\\','D','e','v','i','c','e','\\','E','x','N','t','o','s', 0 };
    if (InterlockedCompareExchange(&g_filterDeviceState, 1, 0) == 0) {
        PFN_NtOpenFile openFile = (PFN_NtOpenFile)ExCoreGetNtRoutine("NtOpenFile");
        EXDBG_UNICODE_STRING name;
        EXDBG_OBJECT_ATTRIBUTES attributes;
        EXDBG_IO_STATUS_BLOCK ioStatus;
        HANDLE device = NULL;
        name.Buffer = (PWSTR)kDeviceName;
        name.Length = (USHORT)(sizeof(kDeviceName) - sizeof(WCHAR));
        name.MaximumLength = (USHORT)sizeof(kDeviceName);
        attributes.Length = sizeof(attributes);
        attributes.RootDirectory = NULL;
        attributes.ObjectName = &name;
        attributes.Attributes = DBG_OBJ_CASE_INSENSITIVE;
        attributes.SecurityDescriptor = NULL;
        attributes.SecurityQualityOfService = NULL;
        if (openFile != NULL &&
            openFile(&device, DBG_SYNCHRONIZE, &attributes, &ioStatus, DBG_FILE_SHARE_READ_WRITE,
                     DBG_FILE_SYNCHRONOUS_IO_NONALERT) >= 0)
            g_filterDevice = device;
    }
    return g_filterDevice;
}

/* The local copy of the masks: Windows XP's boot-time values, from the
   registry (each value's first four bytes, as the kernel copies them). */
static void LoadLocalMasks(void)
{
    static const WCHAR kKeyName[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\','S','Y','S','T','E','M','\\',
        'C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t','\\','C','o','n','t','r','o','l','\\',
        'S','e','s','s','i','o','n',' ','M','a','n','a','g','e','r','\\',
        'D','e','b','u','g',' ','P','r','i','n','t',' ','F','i','l','t','e','r', 0 };
    PFN_NtOpenKey openKey;
    PFN_NtQueryValueKey queryValue;
    PFN_NtClose closeHandle;
    EXDBG_UNICODE_STRING name;
    EXDBG_OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    SIZE_T index;

    if (InterlockedCompareExchange(&g_localMasksLoaded, 1, 0) != 0) {
        while (g_localMasksLoaded != 2) SwitchToThread();     /* another thread is loading them */
        return;
    }
    openKey = (PFN_NtOpenKey)ExCoreGetNtRoutine("NtOpenKey");
    queryValue = (PFN_NtQueryValueKey)ExCoreGetNtRoutine("NtQueryValueKey");
    closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    name.Buffer = (PWSTR)kKeyName;
    name.Length = (USHORT)(sizeof(kKeyName) - sizeof(WCHAR));
    name.MaximumLength = (USHORT)sizeof(kKeyName);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = DBG_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (openKey != NULL && queryValue != NULL && openKey(&key, DBG_KEY_QUERY_VALUE, &attributes) >= 0) {
        for (index = 0; index < DBG_VALUE_NAME_COUNT; index++) {
            WCHAR valueName[24];
            ULONG information[8];               /* KEY_VALUE_PARTIAL_INFORMATION + data */
            ULONG resultLength = 0, dataLength, mask = 0;
            SIZE_T character;
            for (character = 0; kDebugFilterValueNames[index][character] != 0; character++)
                valueName[character] = (WCHAR)kDebugFilterValueNames[index][character];
            name.Buffer = valueName;
            name.Length = (USHORT)(character * sizeof(WCHAR));
            name.MaximumLength = name.Length;
            if (queryValue(key, &name, DBG_KEY_VALUE_PARTIAL_INFORMATION, information, sizeof(information),
                           &resultLength) < 0)
                continue;
            dataLength = information[2];         /* TitleIndex, Type, DataLength, Data */
            {
                const BYTE *data = (const BYTE *)&information[3];
                ULONG byteIndex;
                for (byteIndex = 0; byteIndex < dataLength && byteIndex < sizeof(mask); byteIndex++)
                    ((BYTE *)&mask)[byteIndex] = data[byteIndex];
            }
            if (index == 0) g_localWin2000Mask = mask;
            else            g_localComponentMasks[index - 1] = mask;
        }
        if (closeHandle != NULL) closeHandle(key);
    }
    InterlockedCompareExchange(&g_localMasksLoaded, 2, 1);
}

/* The mask a component id names (the kernel's choice), or NULL. */
static ULONG *LocalMaskOf(ULONG componentId)
{
    if (componentId < DBG_COMPONENT_COUNT) return &g_localComponentMasks[componentId];
    if (componentId == DBG_DEFAULT_COMPONENT) return &g_localWin2000Mask;
    return NULL;
}

static ULONG LevelBit(ULONG level)
{
    return level > DBG_HIGHEST_SHIFTED_LEVEL ? level : (1UL << level);
}

/* Does the caller hold SeDebugPrivilege, enabled (the thread's token when it
   impersonates, else the process's)? */
static BOOL CallerHasDebugPrivilege(void)
{
    PFN_NtOpenThreadToken openThreadToken = (PFN_NtOpenThreadToken)ExCoreGetNtRoutine("NtOpenThreadToken");
    PFN_NtOpenProcessToken openProcessToken = (PFN_NtOpenProcessToken)ExCoreGetNtRoutine("NtOpenProcessToken");
    PFN_NtPrivilegeCheck privilegeCheck = (PFN_NtPrivilegeCheck)ExCoreGetNtRoutine("NtPrivilegeCheck");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    struct { ULONG count; ULONG control; ULONG lowPart; LONG highPart; ULONG attributes; } required;
    BOOLEAN held = FALSE;
    HANDLE token = NULL;
    NTSTATUS status;

    if (openThreadToken == NULL || openProcessToken == NULL || privilegeCheck == NULL || closeHandle == NULL)
        return FALSE;
    status = openThreadToken((HANDLE)(LONG_PTR)-2, DBG_TOKEN_QUERY, TRUE, &token);
    if (status == DBG_STATUS_NO_TOKEN) status = openProcessToken((HANDLE)(LONG_PTR)-1, DBG_TOKEN_QUERY, &token);
    if (status < 0) return FALSE;
    required.count = 1;
    required.control = DBG_PRIVILEGE_SET_ALL_NECESSARY;
    required.lowPart = DBG_SE_DEBUG_PRIVILEGE;
    required.highPart = 0;
    required.attributes = 0;
    status = privilegeCheck(token, &required, &held);
    closeHandle(token);
    return status >= 0 && held;
}

/*===========================================================================
  NtQueryDebugFilterState / NtSetDebugFilterState (and their Zw names).
===========================================================================*/
NTSTATUS WINAPI ExNtdllNtQueryDebugFilterState(ULONG ComponentId, ULONG Level)
{
    HANDLE device = DebugFilterDevice();
    ULONG *mask;
    if (device != NULL) {
        PFN_NtDeviceIoControlFile control = (PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
        EXNTOS_DEBUG_FILTER_REQUEST request;
        EXDBG_IO_STATUS_BLOCK ioStatus;
        ULONG answer = 0;
        NTSTATUS status;
        request.ComponentId = ComponentId;
        request.Level = Level;
        request.State = 0;
        status = control != NULL
            ? control(device, NULL, NULL, NULL, &ioStatus, IOCTL_EXNTOS_QUERY_DEBUG_FILTER_STATE,
                      &request, sizeof(request), &answer, sizeof(answer))
            : DBG_STATUS_ACCESS_DENIED;
        return status < 0 ? status : (NTSTATUS)answer;
    }
    LoadLocalMasks();
    mask = LocalMaskOf(ComponentId);
    if (mask == NULL) return DBG_STATUS_INVALID_PARAMETER_1;
    return ((g_localWin2000Mask & LevelBit(Level)) != 0 || (*mask & LevelBit(Level)) != 0) ? TRUE : FALSE;
}

NTSTATUS WINAPI ExNtdllNtSetDebugFilterState(ULONG ComponentId, ULONG Level, BOOLEAN State)
{
    HANDLE device = DebugFilterDevice();
    ULONG *mask, bit;
    if (device != NULL) {
        PFN_NtDeviceIoControlFile control = (PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
        EXNTOS_DEBUG_FILTER_REQUEST request;
        EXDBG_IO_STATUS_BLOCK ioStatus;
        request.ComponentId = ComponentId;
        request.Level = Level;
        request.State = State;
        return control != NULL
            ? control(device, NULL, NULL, NULL, &ioStatus, IOCTL_EXNTOS_SET_DEBUG_FILTER_STATE,
                      &request, sizeof(request), NULL, 0)
            : DBG_STATUS_ACCESS_DENIED;
    }
    if (!CallerHasDebugPrivilege()) return DBG_STATUS_ACCESS_DENIED;
    LoadLocalMasks();
    mask = LocalMaskOf(ComponentId);
    if (mask == NULL) return DBG_STATUS_INVALID_PARAMETER_1;
    bit = LevelBit(Level);
    *mask = (*mask & ~bit) | (State ? bit : 0);
    return DBG_STATUS_SUCCESS;
}

/* DbgQueryDebugFilterState / DbgSetDebugFilterState (7C9581B7, 7C9581C7). */
NTSTATUS WINAPI ExNtdllDbgQueryDebugFilterState(ULONG ComponentId, ULONG Level)
{
    return ExNtdllNtQueryDebugFilterState(ComponentId, Level);
}

NTSTATUS WINAPI ExNtdllDbgSetDebugFilterState(ULONG ComponentId, ULONG Level, BOOLEAN State)
{
    return ExNtdllNtSetDebugFilterState(ComponentId, Level, State);
}

/*===========================================================================
  The print.
===========================================================================*/

/* DebugPrint / DebugService (7C92FC9F): the kernel debugger's print request,
   int 2Dh with BREAKPOINT_PRINT, the text in ECX/EDX and the component and
   level in EBX/EDI; then an int 3 the kernel steps over. */
static NTSTATUS DebugServicePrint(const char *text, ULONG length, ULONG componentId, ULONG level)
{
    NTSTATUS status;
    __asm__ volatile (
        "int $0x2d\n\t"
        "int3\n\t"
        : "=a"(status)
        : "a"(DBG_BREAKPOINT_PRINT), "c"(text), "d"(length), "b"(componentId), "D"(level)
        : "memory");
    return status;
}

/* The exception registration around the formatting: an exception there
   ends the formatting and its code is the answer (Windows XP's __except
   around _vsnprintf). EXDBG_FORMAT_FRAME is the record GuardedFormat (below)
   builds on its stack: the x86 registration (next, handler) and what the
   handler needs to resume after the call. */
typedef struct EXDBG_FORMAT_FRAME {
    struct EXDBG_FORMAT_FRAME *next;
    PVOID     handler;
    ULONG     savedStack;               /* ESP of the record itself            */
    ULONG     savedFrame;               /* EBP of GuardedFormat                */
    ULONG     resumeAddress;            /* after the call                      */
    NTSTATUS *caughtStatus;             /* where the exception's code goes     */
} EXDBG_FORMAT_FRAME;

#define EXDBG_EXCEPTION_UNWINDING   0x6
#define EXDBG_CONTEXT_EIP           0xB8
#define EXDBG_CONTEXT_ESP           0xC4
#define EXDBG_CONTEXT_EBP           0xB4
#define EXDBG_CONTEXT_EAX           0xB0
#define EXDBG_FORMAT_FAILED         (-2)

int __cdecl ExNtdllDbgFormatExceptionHandler(const DWORD *exceptionRecord, EXDBG_FORMAT_FRAME *frame,
                                             BYTE *context, PVOID dispatcherContext)
{
    (void)dispatcherContext;
    if ((exceptionRecord[1] & EXDBG_EXCEPTION_UNWINDING) != 0) return 1;      /* continue the search */
    *frame->caughtStatus = (NTSTATUS)exceptionRecord[0];
    *(ULONG *)(context + EXDBG_CONTEXT_ESP) = frame->savedStack;
    *(ULONG *)(context + EXDBG_CONTEXT_EBP) = frame->savedFrame;
    *(ULONG *)(context + EXDBG_CONTEXT_EIP) = frame->resumeAddress;
    *(ULONG *)(context + EXDBG_CONTEXT_EAX) = (ULONG)EXDBG_FORMAT_FAILED;
    return 0;                                                  /* continue execution */
}

/* int GuardedFormat(vsnprintf, buffer, capacity, format, arguments, caught):
   _vsnprintf's result, or EXDBG_FORMAT_FAILED with *caught = the exception's
   code. cdecl; the registration is linked at fs:[0] for the call only. */
__attribute__((naked)) int __cdecl ExNtdllDbgGuardedFormat(PFN_vsnprintf formatter, char *buffer, SIZE_T capacity,
                                                         const char *format, char *arguments, NTSTATUS *caught)
{
    __asm__ volatile (
        "pushl %ebp\n\t"
        "movl %esp, %ebp\n\t"
        "pushl %ebx\n\t"
        "pushl %esi\n\t"
        "pushl %edi\n\t"
        "subl $24, %esp\n\t"                    /* the EXDBG_FORMAT_FRAME          */
        "movl %fs:0, %eax\n\t"
        "movl %eax, 0(%esp)\n\t"                /* next                            */
        "movl $_ExNtdllDbgFormatExceptionHandler, 4(%esp)\n\t"
        "movl %esp, 8(%esp)\n\t"                /* savedStack                      */
        "movl %ebp, 12(%esp)\n\t"               /* savedFrame                      */
        "movl $1f, 16(%esp)\n\t"                /* resumeAddress                   */
        "movl 28(%ebp), %eax\n\t"
        "movl %eax, 20(%esp)\n\t"               /* caughtStatus                    */
        "movl $0, (%eax)\n\t"
        "movl %esp, %fs:0\n\t"                  /* linked                          */
        "pushl 24(%ebp)\n\t"                    /* arguments                       */
        "pushl 20(%ebp)\n\t"                    /* format                          */
        "pushl 16(%ebp)\n\t"                    /* capacity                        */
        "pushl 12(%ebp)\n\t"                    /* buffer                          */
        "call *8(%ebp)\n\t"                     /* _vsnprintf                      */
        "addl $16, %esp\n"
        "1:\n\t"                                /* here too after an exception     */
        "movl 0(%esp), %ecx\n\t"
        "movl %ecx, %fs:0\n\t"                  /* unlinked                        */
        "addl $24, %esp\n\t"
        "popl %edi\n\t"
        "popl %esi\n\t"
        "popl %ebx\n\t"
        "popl %ebp\n\t"
        "ret\n");
}

/* vDbgPrintExWithPrefix (7C91EA5B). */
ULONG WINAPI ExNtdllvDbgPrintExWithPrefix(const char *Prefix, ULONG ComponentId, ULONG Level,
                                          const char *Format, char *Arguments)
{
    char buffer[DBG_PRINT_BUFFER_BYTES];
    PFN_vsnprintf formatter;
    BYTE *threadBlock, *processBlock;
    NTSTATUS status, caught;
    SIZE_T prefixLength;
    int formatted;
    ULONG length;

    if (ComponentId != DBG_DEFAULT_COMPONENT && ExNtdllNtQueryDebugFilterState(ComponentId, Level) == 0)
        return DBG_STATUS_SUCCESS;

    __asm__ volatile ("movl %%fs:0x18, %0" : "=r"(threadBlock));
    if (threadBlock[DBG_TEB_IN_DBG_PRINT] != 0) return DBG_STATUS_SUCCESS;      /* no recursion */
    threadBlock[DBG_TEB_IN_DBG_PRINT] = 1;

    /* the prefix, then the text in what is left of the 512 bytes */
    for (prefixLength = 0; Prefix[prefixLength] != 0; prefixLength++) buffer[prefixLength] = Prefix[prefixLength];
    buffer[prefixLength] = 0;
    formatter = (PFN_vsnprintf)ExCoreGetNtRoutine("_vsnprintf");
    formatted = formatter != NULL
        ? ExNtdllDbgGuardedFormat(formatter, buffer + prefixLength, DBG_PRINT_BUFFER_BYTES - prefixLength,
                                  Format, Arguments, &caught)
        : 0;
    if (formatter != NULL && formatted == EXDBG_FORMAT_FAILED && caught != 0) {
        threadBlock[DBG_TEB_IN_DBG_PRINT] = 0;
        return (ULONG)caught;
    }
    length = (ULONG)prefixLength + (ULONG)formatted;
    if (length == (ULONG)-1) {                     /* no prefix, the text did not fit */
        length = DBG_PRINT_BUFFER_BYTES;
        buffer[DBG_PRINT_BUFFER_BYTES - 1] = '\n';
    }

    processBlock = *(BYTE **)(threadBlock + DBG_TEB_PEB);
    if (processBlock[DBG_PEB_BEING_DEBUGGED] != 0) {
        /* a user-mode debugger: OutputDebugString's exception, then done */
        PFN_RtlRaiseException raiseException = (PFN_RtlRaiseException)ExCoreGetNtRoutine("RtlRaiseException");
        ULONG record[20];
        __builtin_memset(record, 0, sizeof(record));
        record[0] = DBG_PRINTEXCEPTION_C;          /* ExceptionCode              */
        record[4] = 2;                             /* NumberParameters           */
        record[5] = (USHORT)length + 1;            /* the text's length + 1      */
        record[6] = (ULONG)(ULONG_PTR)buffer;      /* the text                   */
        if (raiseException != NULL) raiseException(record);
        threadBlock[DBG_TEB_IN_DBG_PRINT] = 0;
        return DBG_STATUS_SUCCESS;
    }

    status = DebugServicePrint(buffer, (USHORT)length, ComponentId, Level);
    if (status == DBG_STATUS_BREAKPOINT) {         /* the debugger's Ctrl+C       */
        PFN_DbgBreakPointWithStatus breakIn =
            (PFN_DbgBreakPointWithStatus)ExCoreGetNtRoutine("DbgBreakPointWithStatus");
        if (breakIn != NULL) breakIn(DBG_STATUS_CONTROL_C);
        status = DBG_STATUS_SUCCESS;
    }
    threadBlock[DBG_TEB_IN_DBG_PRINT] = 0;
    return (ULONG)status;
}

/* vDbgPrintEx (7C920304) and DbgPrintEx (7C91EAD5): an empty prefix. */
ULONG WINAPI ExNtdllvDbgPrintEx(ULONG ComponentId, ULONG Level, const char *Format, char *Arguments)
{
    static const char kNoPrefix[] = "";
    return ExNtdllvDbgPrintExWithPrefix(kNoPrefix, ComponentId, Level, Format, Arguments);
}

ULONG __cdecl ExNtdllDbgPrintEx(ULONG ComponentId, ULONG Level, const char *Format, ...)
{
    static const char kNoPrefix[] = "";
    char *arguments = (char *)&Format + sizeof(Format);      /* x86 va_start */
    return ExNtdllvDbgPrintExWithPrefix(kNoPrefix, ComponentId, Level, Format, arguments);
}
