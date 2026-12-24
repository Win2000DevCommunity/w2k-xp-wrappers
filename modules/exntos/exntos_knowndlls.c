/*============================================================================
 * exntos_knowndlls.c -- Windows XP's rule that a process's activation context
 *                       comes before the Known DLLs.
 *
 * WHY
 * ---
 * A program written for Windows XP asks for the version of a system DLL it
 * was built against in its application manifest. The commonest request is
 * Common Controls 6.0 ("Microsoft.Windows.Common-Controls" 6.0.0.0): Office
 * 2010, Adobe Creative Suite 4 and nearly every program from the XP years
 * carry it. Windows XP then loads comctl32.dll 6.0 from WinSxS into that
 * process; every other process keeps comctl32.dll 5.82 from system32.
 *
 * ExWrapper brings the side-by-side store and activation contexts to Windows
 * 2000 (exsxs*.c in ExKernel), and the Common Controls 6.0 assembly is
 * installed from the user's own Windows XP SP3 media. The creating process's
 * CreateProcess puts the assembly's directory first in the new process's DLL
 * search path (exsxs_loader.c), which is how MSVCR90.dll and its kin are
 * found. comctl32.dll is different: Windows 2000's session manager makes it
 * a Known DLL -- shell32.dll and comdlg32.dll, both Known DLLs, import it, and
 * smss.exe makes every Known DLL's static imports Known DLLs too -- and the
 * Windows 2000 loader maps a Known DLL from its section in \KnownDlls before
 * it would look at any search path. Every program got comctl32.dll 5.81, and
 * one written for 6.0 could fail: Adobe's ExtendScript Toolkit CS4 builds a
 * tree view whose 5.81 code asks the parent for the edit control's brush
 * (WM_CTLCOLOREDIT) while the tree view is still taking its font -- 6.0 asks
 * only when it paints -- and the Toolkit, whose window is not ready yet,
 * crashes (DEFERRED_LOWLEVEL.md B37).
 *
 * WHAT WINDOWS XP DOES (ntdll 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * Windows XP's smss.exe makes the same Known DLLs -- \KnownDlls holds
 * COMCTL32.dll on XP too (both systems' lists were read on the machines
 * themselves). The difference is the loader's order. For every static import
 * (LdrpLoadImportModule) and every LoadLibrary (LdrpLoadDll) of a name
 * without a path, XP's ntdll first asks the activation contexts --
 * RtlDosApplyFileIsolationRedirection_Ustr: the thread's active context, else
 * the process default context CreateProcess built from the application
 * manifest, else the system default context. A name a context redirects
 * becomes the full path of the assembly's file, and LdrpMapDll looks in
 * \KnownDlls only for a name that was not redirected. A Known DLL a process's
 * context does not redirect is still mapped from its section.
 *
 * ON WINDOWS 2000
 * ---------------
 * Windows 2000's loader asks \KnownDlls for every name without a path,
 * opening the section relative to the directory handle it opened at process
 * start (NtOpenSection, RootDirectory = that handle, ObjectName = the DLL
 * name as the import names it); when the section is not there it searches
 * the DLL path. So the process gets XP's order when exactly the names its
 * activation contexts redirect are not found in \KnownDlls for it -- its
 * search path, which ExKernel composed from the same contexts, then leads to
 * the assembly's file, and every other Known DLL keeps its section:
 *
 *   1. The creating process, inside CreateProcess (ExKernel, exsxs_loader.c),
 *      builds the new process's application context from its manifest, picks
 *      out the DLL names that context and the system default context redirect
 *      to a file outside system32 and that are Known DLLs on this machine,
 *      and hands them to \Device\ExNtos (IOCTL_EXNTOS_SET_KNOWN_DLL_
 *      REDIRECTIONS) with its handle to the new process -- before the new
 *      process's first thread exists, so before its loader runs.
 *   2. The kernel service NtOpenSection is pointed at ExnOpenSectionXp below
 *      (the service-table entry, as exntos_queryservices.c points the query
 *      services). For a caller in user mode whose process has names, a
 *      section opened relative to the \KnownDlls directory under one of them
 *      is STATUS_OBJECT_NAME_NOT_FOUND -- what the loader gets for any name
 *      that is not a Known DLL. Every other open, and every open by any other
 *      process, goes to Windows 2000's own NtOpenSection unchanged.
 *   3. The names go with the process. Its record holds a reference on the
 *      process object, so no other process can ever be found at that address
 *      while the record exists, and the calling process alone selects it.
 *      The record goes when the process ends (the kernel's process
 *      notification: Windows 2000 gives a process its id only when its first
 *      thread is created -- PspCreateThread takes it from the CID table for a
 *      process that has none (read in the SP4 kernel) -- so ExKernel, which
 *      names the process before that thread exists, cannot key the record by
 *      id, and the ended process is found by the id its own process object
 *      carries by then), when its creator hands over new names or none, and
 *      when nothing but the record holds the process any more: a process
 *      whose creator gave up before its first thread (a CreateProcess that
 *      failed) never ends with a notification, and its record is released
 *      the next time a creator hands over names.
 *
 * Only a caller that may already write to the new process's memory can name
 * its redirections (the handle must grant PROCESS_VM_WRITE: its creator holds
 * every right); the rule can only make a process load a DLL by its search
 * path, never map anything else. The table is bounded (a process names at
 * most EXNTOS_REDIRECTED_KNOWN_DLLS_MAX names); a process that cannot be
 * given its names keeps Windows 2000's order, as on a machine without
 * ExWrapper.
 *
 * Windows 2000 adaptation, stated plainly: the rule follows the activation
 * contexts the process starts with (its application manifest's and the
 * system default). XP also honours a context a thread activates later, or a
 * DLL's own manifest, for a Known DLL loaded under it; on Windows 2000 a
 * process holds one module per base name (exsxs_loader.c), and the copy of a
 * Known DLL loaded first serves the whole process.
 *============================================================================*/
#include "exntos.h"
#include "exntos_layout.h"

#define OPEN_SECTION_ARGUMENT_BYTES     12          /* SectionHandle, DesiredAccess, ObjectAttributes */
#define STATUS_OBJECT_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034L)
#define STATUS_INVALID_DEVICE_STATE     ((NTSTATUS)0xC0000184L)
#define DIRECTORY_QUERY_ACCESS          0x0001
#define PROCESS_VM_WRITE_ACCESS         0x0020
#define KNOWN_DLLS_POOL_TAG             0x6C44784BUL    /* pool tag "KxDl" */
#define EXNTOS_SERVICE_KEY_PATH         L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\ExNtos"

/* One process's redirected Known DLLs, in nonpaged pool (read under
   g_redirectionsMutex). The record holds a reference on the process object:
   while it exists no other process object can occupy that address, so the
   process object alone identifies the record's process -- no process id is
   kept, since on Windows 2000 a process has none until its first thread is
   created, which is after its creator hands over the names. */
typedef struct _KNOWN_DLL_REDIRECTIONS {
    struct _KNOWN_DLL_REDIRECTIONS *Next;
    PVOID   Process;                                            /* the EPROCESS, referenced by the record */
    ULONG   NameCount;
    USHORT  NameCharacters[EXNTOS_REDIRECTED_KNOWN_DLLS_MAX];
    WCHAR   Names[EXNTOS_REDIRECTED_KNOWN_DLLS_MAX][EXNTOS_KNOWN_DLL_NAME_CHARS];   /* ASCII letters lower-cased */
} KNOWN_DLL_REDIRECTIONS;

typedef NTSTATUS (__stdcall *EXN_OPEN_SECTION)(HANDLE *sectionHandle, ULONG desiredAccess,
                                               OBJECT_ATTRIBUTES *objectAttributes);

__declspec(dllimport) NTSTATUS __stdcall ZwOpenDirectoryObject(HANDLE *directoryHandle, ULONG desiredAccess,
                                                               OBJECT_ATTRIBUTES *objectAttributes);
__declspec(dllimport) void     __stdcall ProbeForRead(const void *address, ULONG length, ULONG alignment);
__declspec(dllimport) LONG     __stdcall ObGetObjectPointerCount(PVOID object);    /* pageable: below DISPATCH_LEVEL */

static EXN_OPEN_SECTION         g_windowsOpenSection;           /* Windows 2000's NtOpenSection */
static BOOLEAN                  g_ruleInService;
static KMUTEX                   g_redirectionsMutex;            /* guards g_redirections (all callers at PASSIVE_LEVEL) */
static KNOWN_DLL_REDIRECTIONS  *g_redirections;                 /* every process that has names */
static volatile LONG            g_processesWithRedirections;    /* their number: 0 = nothing to look at */
static PVOID volatile           g_knownDllsDirectory;           /* \KnownDlls, referenced once found */
static volatile LONG            g_processNotifyState;           /* 0 not yet, 1 registered, 2 refused */
static KMUTEX                   g_setupMutex;                   /* the directory and the notification, once */

/*----------------------------------------------------------------------------
 * Names: the loader's DLL names are ASCII in practice; ASCII letters compare
 * without case, as the object manager compares the names of \KnownDlls
 * (OBJ_CASE_INSENSITIVE), and any other character must be equal.
 *--------------------------------------------------------------------------*/
static WCHAR FoldAsciiCase(WCHAR character)
{
    return (character >= 'A' && character <= 'Z') ? (WCHAR)(character + ('a' - 'A')) : character;
}

static BOOLEAN NameMatches(const WCHAR *registeredName, USHORT registeredCharacters, const WCHAR *name,
                           USHORT nameCharacters)
{
    USHORT index;
    if (registeredCharacters != nameCharacters) return FALSE;
    for (index = 0; index < nameCharacters; index++)
        if (registeredName[index] != FoldAsciiCase(name[index])) return FALSE;
    return TRUE;
}

/* A process's id, from its EPROCESS -- Windows 2000 exports no
   PsGetProcessId; the field's offset is the one ExNtos.sys verified against
   the running kernel (exntos_psaccess.c, ExnProcessAccessorsAvailable). */
static HANDLE ProcessIdOf(PVOID process)
{
    return *(HANDLE const *)((const UCHAR *)process + EPROCESS_UNIQUE_PROCESS_ID);
}

/* The table's lock. Every caller runs at PASSIVE_LEVEL -- the service entry
   (a system service called from user mode), the device control and the
   process notification -- and the abandoned-record check calls the kernel's
   pageable ObGetObjectPointerCount, so the table is guarded by a mutex, not
   a spin lock. Nothing that could reach the table again (object deletion,
   pool frees) is done while it is held. */
static void LockRedirections(void)
{
    KeEnterCriticalRegion();
    KeWaitForSingleObject(&g_redirectionsMutex, 0 /* Executive */, KERNEL_MODE, FALSE, NULL);
}

static void UnlockRedirections(void)
{
    KeReleaseMutex(&g_redirectionsMutex, FALSE);
    KeLeaveCriticalRegion();
}

/* The record of the process object `process`; called with the lock held.
   `link` receives the pointer that leads to it, for unlinking. */
static KNOWN_DLL_REDIRECTIONS *FindRedirectionsLocked(PVOID process, KNOWN_DLL_REDIRECTIONS ***link)
{
    KNOWN_DLL_REDIRECTIONS **current = &g_redirections;
    while (*current != NULL) {
        if ((*current)->Process == process) {
            if (link != NULL) *link = current;
            return *current;
        }
        current = &(*current)->Next;
    }
    return NULL;
}

/* Unlinks the record `*link` points at and puts it on the caller's list of
   records to release once the lock is dropped. */
static void UnlinkRedirectionsLocked(KNOWN_DLL_REDIRECTIONS **link, KNOWN_DLL_REDIRECTIONS **toRelease)
{
    KNOWN_DLL_REDIRECTIONS *record = *link;
    *link = record->Next;
    record->Next = *toRelease;
    *toRelease = record;
    InterlockedDecrement(&g_processesWithRedirections);
}

/* Releases unlinked records: each one's reference on its process, then the
   record itself. Called without the lock (the last reference on a process
   object deletes it). */
static void ReleaseRedirections(KNOWN_DLL_REDIRECTIONS *records)
{
    while (records != NULL) {
        KNOWN_DLL_REDIRECTIONS *next = records->Next;
        ObfDereferenceObject(records->Process);
        ExFreePool(records);
        records = next;
    }
}

/* Records whose process object nobody but the record holds any more: no
   handle, no thread, no other component refers to that process, so it can
   never run (again). That is a process that ended without the notification
   finding its record, or one whose creator gave up before its first thread
   (Windows 2000 sends no notification for a process that never had one).
   Called with the lock held. */
static void UnlinkAbandonedRedirectionsLocked(KNOWN_DLL_REDIRECTIONS **toRelease)
{
    KNOWN_DLL_REDIRECTIONS **current = &g_redirections;
    while (*current != NULL) {
        if (ObGetObjectPointerCount((*current)->Process) <= 1)
            UnlinkRedirectionsLocked(current, toRelease);
        else
            current = &(*current)->Next;
    }
}

static BOOLEAN ProcessHasRedirections(PVOID process)
{
    BOOLEAN found;
    LockRedirections();
    found = FindRedirectionsLocked(process, NULL) != NULL;
    UnlockRedirections();
    return found;
}

static BOOLEAN ProcessRedirectsName(PVOID process, const WCHAR *name, USHORT nameCharacters)
{
    KNOWN_DLL_REDIRECTIONS *redirections;
    BOOLEAN redirected = FALSE;
    ULONG index;
    LockRedirections();
    redirections = FindRedirectionsLocked(process, NULL);
    if (redirections != NULL)
        for (index = 0; index < redirections->NameCount && !redirected; index++)
            redirected = NameMatches(redirections->Names[index], redirections->NameCharacters[index], name,
                                     nameCharacters);
    UnlockRedirections();
    return redirected;
}

/*----------------------------------------------------------------------------
 * The service entry.
 *--------------------------------------------------------------------------*/

/* Is this open the loader asking \KnownDlls for a name the calling process's
   activation contexts redirect? The caller's attributes are read with the
   probes Windows 2000's own service applies; anything unreadable or unusual
   is left to that service, which reports it. */
static BOOLEAN IsRedirectedKnownDllOpen(OBJECT_ATTRIBUTES *objectAttributes)
{
    WCHAR name[EXNTOS_KNOWN_DLL_NAME_CHARS];
    USHORT nameCharacters = 0;
    HANDLE rootDirectory = NULL;
    BOOLEAN captured = FALSE, knownDllsDirectory = FALSE;
    PVOID process = IoGetCurrentProcess(), directory;

    if (g_knownDllsDirectory == NULL || !ProcessHasRedirections(process)) return FALSE;
    __try {
        UNICODE_STRING *objectName, nameString;
        ProbeForRead(objectAttributes, sizeof(OBJECT_ATTRIBUTES), sizeof(ULONG));
        rootDirectory = objectAttributes->RootDirectory;
        objectName = objectAttributes->ObjectName;
        if (rootDirectory != NULL && objectName != NULL) {
            ProbeForRead(objectName, sizeof(UNICODE_STRING), sizeof(ULONG));
            nameString = *objectName;
            if (nameString.Length != 0 && (nameString.Length & 1) == 0 &&
                nameString.Length < sizeof(name)) {
                ProbeForRead(nameString.Buffer, nameString.Length, sizeof(WCHAR));
                memcpy(name, nameString.Buffer, nameString.Length);
                nameCharacters = (USHORT)(nameString.Length / sizeof(WCHAR));
                captured = TRUE;
            }
        }
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        captured = FALSE;
    }
    if (!captured) return FALSE;
    /* Relative to the \KnownDlls directory itself (the handle the process's
       loader opened), not to some other directory. */
    if (!NT_SUCCESS(ObReferenceObjectByHandle(rootDirectory, 0, NULL, USER_MODE, &directory, NULL))) return FALSE;
    knownDllsDirectory = (directory == g_knownDllsDirectory) ? TRUE : FALSE;
    ObfDereferenceObject(directory);
    if (!knownDllsDirectory) return FALSE;
    return ProcessRedirectsName(process, name, nameCharacters);
}

NTSTATUS __stdcall ExnOpenSectionXp(HANDLE *sectionHandle, ULONG desiredAccess, OBJECT_ATTRIBUTES *objectAttributes)
{
    if (g_processesWithRedirections != 0 && ExGetPreviousMode() == USER_MODE &&
        IsRedirectedKnownDllOpen(objectAttributes))
        return STATUS_OBJECT_NAME_NOT_FOUND;
    return g_windowsOpenSection(sectionHandle, desiredAccess, objectAttributes);
}

/*----------------------------------------------------------------------------
 * The names of a process: handed over by its creator, gone with the process.
 *--------------------------------------------------------------------------*/
static void __stdcall ProcessCreatedOrEnded(HANDLE parentProcessId, HANDLE processId, BOOLEAN create)
{
    KNOWN_DLL_REDIRECTIONS **current, *toRelease = NULL;
    (void)parentProcessId;
    if (create || processId == NULL || g_processesWithRedirections == 0) return;
    /* The notification names the ended process by its id. Each record's
       process object is referenced, so its id field can be read safely; the
       process got that id when its first thread was created, after the
       record was made (the kernel's own lookup by id does not find a process
       that is ending, so the records are searched instead). */
    LockRedirections();
    for (current = &g_redirections; *current != NULL; current = &(*current)->Next) {
        if (ProcessIdOf((*current)->Process) == processId) {
            UnlinkRedirectionsLocked(current, &toRelease);
            break;
        }
    }
    UnlockRedirections();
    ReleaseRedirections(toRelease);
}

/* The \KnownDlls directory object and the process notification, the first
   time a creator hands over names (\KnownDlls is made by smss.exe, after
   this boot driver started). */
static BOOLEAN EnsureRuleCanServe(void)
{
    BOOLEAN ready;
    KeEnterCriticalRegion();
    KeWaitForSingleObject(&g_setupMutex, 0 /* Executive */, KERNEL_MODE, FALSE, NULL);
    if (g_knownDllsDirectory == NULL) {
        OBJECT_ATTRIBUTES attributes;
        UNICODE_STRING directoryName;
        HANDLE directoryHandle;
        PVOID directory;
        RtlInitUnicodeString(&directoryName, L"\\KnownDlls");
        attributes.Length = sizeof(attributes);
        attributes.RootDirectory = NULL;
        attributes.ObjectName = &directoryName;
        attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
        attributes.SecurityDescriptor = NULL;
        attributes.SecurityQualityOfService = NULL;
        if (NT_SUCCESS(ZwOpenDirectoryObject(&directoryHandle, DIRECTORY_QUERY_ACCESS, &attributes))) {
            if (NT_SUCCESS(ObReferenceObjectByHandle(directoryHandle, 0, NULL, KERNEL_MODE, &directory, NULL)))
                g_knownDllsDirectory = directory;               /* kept: the directory lives until the restart */
            ZwClose(directoryHandle);
        }
    }
    if (g_processNotifyState == 0)
        g_processNotifyState = NT_SUCCESS(PsSetCreateProcessNotifyRoutine(ProcessCreatedOrEnded, FALSE)) ? 1 : 2;
    ready = (g_knownDllsDirectory != NULL && g_processNotifyState == 1) ? TRUE : FALSE;
    KeReleaseMutex(&g_setupMutex, FALSE);
    KeLeaveCriticalRegion();
    return ready;
}

NTSTATUS ExnSetKnownDllRedirections(const EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST *request, CHAR requestorMode)
{
    KNOWN_DLL_REDIRECTIONS *redirections = NULL, *toRelease = NULL, **link;
    PVOID process;
    ULONG index;
    NTSTATUS status;

    if (!g_ruleInService) return STATUS_INVALID_DEVICE_STATE;
    if (request->NameCount > EXNTOS_REDIRECTED_KNOWN_DLLS_MAX) return STATUS_INVALID_PARAMETER;
    status = ObReferenceObjectByHandle(request->ProcessHandle, PROCESS_VM_WRITE_ACCESS, PsProcessType,
                                       requestorMode, &process, NULL);
    if (!NT_SUCCESS(status)) return status;
    /* From here the reference taken above is the record's own, or released
       below when the process ends up with no names. */
    if (request->NameCount != 0) {
        if (!EnsureRuleCanServe()) {
            ObfDereferenceObject(process);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        redirections = (KNOWN_DLL_REDIRECTIONS *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*redirections),
                                                                       KNOWN_DLLS_POOL_TAG);
        if (redirections == NULL) {
            ObfDereferenceObject(process);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        memset(redirections, 0, sizeof(*redirections));
        redirections->Process = process;
        for (index = 0; index < request->NameCount; index++) {
            const WCHAR *name = request->Names[index];
            USHORT characters = 0;
            while (characters < EXNTOS_KNOWN_DLL_NAME_CHARS && name[characters] != 0) {
                if (name[characters] == '\\' || name[characters] == '/') break;    /* a base name only */
                redirections->Names[redirections->NameCount][characters] = FoldAsciiCase(name[characters]);
                characters++;
            }
            if (characters == 0 || characters == EXNTOS_KNOWN_DLL_NAME_CHARS || name[characters] != 0) continue;
            redirections->NameCharacters[redirections->NameCount++] = characters;
        }
        if (redirections->NameCount == 0) {
            ExFreePool(redirections);
            redirections = NULL;
        }
    }
    /* In place of any names the process had: a creator states them whole.
       Records no one else's process remains behind go at the same time. */
    LockRedirections();
    if (FindRedirectionsLocked(process, &link) != NULL) UnlinkRedirectionsLocked(link, &toRelease);
    UnlinkAbandonedRedirectionsLocked(&toRelease);
    if (redirections != NULL) {
        redirections->Next = g_redirections;
        g_redirections = redirections;
        InterlockedIncrement(&g_processesWithRedirections);
    }
    UnlockRedirections();
    ReleaseRedirections(toRelease);
    if (redirections == NULL) ObfDereferenceObject(process);      /* no names: the reference is not kept */
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * DriverEntry, once.
 *--------------------------------------------------------------------------*/
static void RecordInService(ULONG inService)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING keyName, valueName;
    HANDLE key;
    RtlInitUnicodeString(&keyName, EXNTOS_SERVICE_KEY_PATH);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &keyName;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_SET_VALUE_ACCESS, &attributes))) return;
    RtlInitUnicodeString(&valueName, L"XpKnownDllRule");
    ZwSetValueKey(key, &valueName, 0, REG_DWORD_TYPE, &inService, sizeof(inService));
    ZwClose(key);
}

void ExnStartKnownDllRule(void)
{
    ULONG openSectionNumber, serviceCount = 0;
    const UCHAR *argumentBytes = NULL;
    PVOID *serviceTable = ExnKernelServiceTable(&serviceCount, &argumentBytes);

    KeInitializeMutex(&g_redirectionsMutex, 0);
    KeInitializeMutex(&g_setupMutex, 0);
    /* The process notification is matched to a record by the id read from
       the record's process object, with the layout ExNtos.sys verified for
       this kernel; without it the rule stays out of service. */
    if (!ExnProcessAccessorsAvailable()) {
        RecordInService(0);
        return;
    }
    /* The kernel exports no NtOpenSection, only the ZwOpenSection stub: its
       number and argument bytes are checked against the table. */
    openSectionNumber = ExnKernelServiceNumberOf(L"ZwOpenSection", NULL, OPEN_SECTION_ARGUMENT_BYTES);
    if (serviceTable == NULL || openSectionNumber == EXN_SERVICE_NUMBER_UNKNOWN) {
        RecordInService(0);
        return;
    }
    g_windowsOpenSection = (EXN_OPEN_SECTION)serviceTable[openSectionNumber];
    ExnKeepLoadedUntilRestart();            /* the service dispatcher calls into ExNtos.sys from now on */
    ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)&serviceTable[openSectionNumber],
                                   (ULONG)(ULONG_PTR)ExnOpenSectionXp);
    g_ruleInService = TRUE;
    RecordInService(1);
}
