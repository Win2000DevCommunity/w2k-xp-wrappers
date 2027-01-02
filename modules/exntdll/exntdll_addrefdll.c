/*============================================================================
 * exntdll_addrefdll.c -- LdrAddRefDll: one more user of a DLL that the program
 * has, or the DLL for as long as the program runs.
 *
 *   NTSTATUS LdrAddRefDll(ULONG Flags, PVOID DllHandle)
 *     Flags      0, or LDR_ADDREF_DLL_PIN (1): the DLL stays until the program
 *                ends, whoever lets go of it how often.
 *     DllHandle  the address of the DLL.
 *     Returns STATUS_SUCCESS, or STATUS_INVALID_PARAMETER: another flag, or no
 *     module of the program is at that address.
 *
 * (Windows XP SP3's ntdll.dll 5.1.2600.5512: 0x7C92CAD5.) kernel32's
 * GetModuleHandleEx is its caller. Windows 2000's ntdll has no such function;
 * LoadLibrary counts a user of a DLL that is there already, too, but asks for it
 * by its file's name, and looks for the file first: a thread that acts for a
 * client may not be allowed to see it, and the file of a running DLL can have
 * got another name meanwhile. This function needs nothing but the loader's list.
 *
 * HOW WINDOWS 2000 COUNTS. Every module's entry in the loader's list has the
 * number of its users, LoadCount. A user of a DLL counts as a user of each DLL
 * it imports, and of those they import: LoadLibrary counts all of them up and
 * FreeLibrary all of them down again, with one routine for both directions
 * (ntdll.dll 5.0.2195.7006: 0x77F8C3CB). What is counted up here is counted down
 * there, so this has to go the very same way:
 *   * the names are those in the DLL's table of bound imports, with the modules
 *     they forward to, or, when it has none, those of its imports;
 *   * the module of a name is the first one in the list with it;
 *   * a module counts a user for each DLL that imports it, and goes on to its own
 *     imports once: a mark in its entry says that it has done so;
 *   * the count 0xFFFF never changes: the program itself, the DLLs it was linked
 *     with, and every DLL that is pinned;
 *   * a DLL that was mapped without its imports (DONT_RESOLVE_DLL_REFERENCES)
 *     has no users to count but its own.
 *============================================================================*/
#include "excore.h"

NTSTATUS WINAPI ExNtdllLdrLockLoaderLock(ULONG flags, ULONG *disposition, ULONG *cookie);       /* exntdll_loaderlock.c */
NTSTATUS WINAPI ExNtdllLdrUnlockLoaderLock(ULONG flags, ULONG cookie);

#define EXNT_STATUS_SUCCESS             0x00000000
#define EXNT_STATUS_INVALID_PARAMETER   ((NTSTATUS)0xC000000D)

#define LDR_ADDREF_DLL_PIN              0x00000001u

typedef struct _LIST_LINK { struct _LIST_LINK *Next, *Previous; } LIST_LINK;                    /* LIST_ENTRY */

typedef struct _COUNTED_STRING {                                                                /* UNICODE_STRING */
    USHORT Length, MaximumLength;
    WCHAR *Buffer;
} COUNTED_STRING;

/* LDR_DATA_TABLE_ENTRY; the same on Windows XP up to TimeDateStamp. */
typedef struct _LOADED_MODULE {
    LIST_LINK      InLoadOrderLinks;
    LIST_LINK      InMemoryOrderLinks;          /* .Next is NULL while the module is being unloaded */
    LIST_LINK      InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    COUNTED_STRING FullDllName;
    COUNTED_STRING BaseDllName;
    ULONG          Flags;
    USHORT         LoadCount;
    USHORT         TlsIndex;
} LOADED_MODULE;
typedef char LoadCountIsWhereTheLoaderHasIt[(SIZE_T)&((LOADED_MODULE *)0)->LoadCount == 0x38 ? 1 : -1];

#define LOADED_WITH_ITS_IMPORTS         0x00000004u         /* LDRP_IMAGE_DLL                                   */
#define ALREADY_COUNTED                 0x00001000u         /* LDRP_LOAD_IN_PROGRESS, the loader's own mark     */
#define STAYS_FOR_EVER                  0xFFFFu             /* LoadCount                                        */

#define DIRECTORY_IMPORT                1                   /* IMAGE_DIRECTORY_ENTRY_...                        */
#define DIRECTORY_BOUND_IMPORT          11

typedef struct _IMPORTED_MODULE {                                                               /* IMAGE_IMPORT_DESCRIPTOR */
    ULONG NameTable, TimeDateStamp, ForwarderChain, ModuleName, AddressTable;
} IMPORTED_MODULE;
typedef struct _BOUND_MODULE {                  /* IMAGE_BOUND_IMPORT_DESCRIPTOR, and IMAGE_BOUND_FORWARDER_REF */
    ULONG  TimeDateStamp;
    USHORT NameOffset;                          /* from the beginning of the table */
    USHORT ForwarderCount;                      /* that many entries of this kind follow (a forwarder's: none) */
} BOUND_MODULE;

typedef PVOID   (WINAPI *PFN_RtlImageDirectoryEntryToData)(PVOID image, BOOLEAN isMappedAsImage, USHORT directory, ULONG *bytes);
typedef BOOLEAN (WINAPI *PFN_RtlEqualUnicodeString)(const COUNTED_STRING *one, const COUNTED_STRING *other, BOOLEAN ignoreCase);

typedef struct _COUNTING {
    LIST_LINK                       *Modules;               /* the loader's lists: their heads */
    LIST_LINK                       *ModulesByInitialization;
    BOOL                             Pins;
    PFN_RtlImageDirectoryEntryToData FindDirectory;
    PFN_RtlEqualUnicodeString        AreEqual;
} COUNTING;

#define MODULE_NAME_CHARACTERS          261                 /* as long as the loader takes it, with its end */

static void CountImportsOf(const COUNTING *counting, LOADED_MODULE *importer);

static BYTE *LoaderData(void)                               /* PEB_LDR_DATA */
{
    const BYTE *processBlock;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(processBlock));
    return *(BYTE *const *)(processBlock + 0x0C);           /* PEB.Ldr */
}
#define IN_LOAD_ORDER_MODULES           0x0C                /* PEB_LDR_DATA.InLoadOrderModuleList               */
#define IN_INITIALIZATION_ORDER_MODULES 0x1C                /* PEB_LDR_DATA.InInitializationOrderModuleList     */
#define MODULE_BY_INITIALIZATION(link) \
    ((LOADED_MODULE *)((BYTE *)(link) - (SIZE_T)&((LOADED_MODULE *)0)->InInitializationOrderLinks))

static void CountUser(const COUNTING *counting, LOADED_MODULE *module)
{
    if (module->LoadCount == STAYS_FOR_EVER) return;
    module->LoadCount = counting->Pins ? STAYS_FOR_EVER : (USHORT)(module->LoadCount + 1);
}

/* (Its own routine: the names take room, and the walk goes as deep as DLLs import
   each other.) */
static __declspec(noinline) LOADED_MODULE *FindModuleNamed(const COUNTING *counting, LPCSTR name)
{
    WCHAR wideName[MODULE_NAME_CHARACTERS];
    COUNTED_STRING wanted;
    LIST_LINK *link;
    INT characters = ExCoreAnsiToWide(name, -1, wideName, MODULE_NAME_CHARACTERS);              /* with its end */

    if (characters <= 1) return NULL;
    wanted.Buffer = wideName;
    wanted.Length = (USHORT)((characters - 1) * sizeof(WCHAR));
    wanted.MaximumLength = (USHORT)(characters * sizeof(WCHAR));
    for (link = counting->Modules->Next; link != counting->Modules; link = link->Next) {
        LOADED_MODULE *module = (LOADED_MODULE *)link;
        if (module->InMemoryOrderLinks.Next != NULL && counting->AreEqual(&wanted, &module->BaseDllName, TRUE)) return module;
    }
    return NULL;
}

static void CountUserOfModuleNamed(const COUNTING *counting, LPCSTR name)
{
    LOADED_MODULE *module = FindModuleNamed(counting, name);
    if (module == NULL) return;
    CountUser(counting, module);
    CountImportsOf(counting, module);
}

static void CountImportsOf(const COUNTING *counting, LOADED_MODULE *importer)
{
    const BYTE *image = (const BYTE *)importer->DllBase;
    const BOUND_MODULE *table, *bound;
    const IMPORTED_MODULE *import;
    ULONG bytes, entries;

    if (importer->Flags & ALREADY_COUNTED) return;
    importer->Flags |= ALREADY_COUNTED;

    table = (const BOUND_MODULE *)counting->FindDirectory(importer->DllBase, TRUE, DIRECTORY_BOUND_IMPORT, &bytes);
    if (table != NULL) {
        for (bound = table; bound->NameOffset != 0; bound += entries)
            for (entries = 0; entries == 0 || entries <= bound->ForwarderCount; entries++)
                CountUserOfModuleNamed(counting, (LPCSTR)table + bound[entries].NameOffset);
        return;
    }
    import = (const IMPORTED_MODULE *)counting->FindDirectory(importer->DllBase, TRUE, DIRECTORY_IMPORT, &bytes);
    if (import == NULL) return;
    for (; import->ModuleName != 0 && import->AddressTable != 0; import++)
        if (*(const ULONG *)(image + import->AddressTable) != 0)                                /* it imports something */
            CountUserOfModuleNamed(counting, (LPCSTR)image + import->ModuleName);
}

/* Takes the marks away again, as the loader does after each of its walks: of the DLLs
   (the program itself has nothing to count, and keeps its own). */
static void ForgetWhoIsCounted(const COUNTING *counting)
{
    LIST_LINK *link;
    for (link = counting->ModulesByInitialization->Next; link != counting->ModulesByInitialization; link = link->Next)
        MODULE_BY_INITIALIZATION(link)->Flags &= ~ALREADY_COUNTED;
}

NTSTATUS WINAPI ExNtdllLdrAddRefDll(ULONG flags, PVOID dllHandle)
{
    COUNTING counting;
    LIST_LINK *link;
    NTSTATUS status;
    ULONG cookie;

    if (flags & ~LDR_ADDREF_DLL_PIN) return EXNT_STATUS_INVALID_PARAMETER;
    counting.Pins = (flags & LDR_ADDREF_DLL_PIN) != 0;
    counting.Modules = (LIST_LINK *)(LoaderData() + IN_LOAD_ORDER_MODULES);
    counting.ModulesByInitialization = (LIST_LINK *)(LoaderData() + IN_INITIALIZATION_ORDER_MODULES);
    counting.FindDirectory = (PFN_RtlImageDirectoryEntryToData)ExCoreGetNtRoutine("RtlImageDirectoryEntryToData");
    counting.AreEqual = (PFN_RtlEqualUnicodeString)ExCoreGetNtRoutine("RtlEqualUnicodeString");

    status = ExNtdllLdrLockLoaderLock(0, NULL, &cookie);
    if (status < 0) return status;
    status = EXNT_STATUS_INVALID_PARAMETER;
    for (link = counting.Modules->Next; link != counting.Modules; link = link->Next) {
        LOADED_MODULE *module = (LOADED_MODULE *)link;
        if (module->DllBase != dllHandle || module->InMemoryOrderLinks.Next == NULL) continue;
        status = EXNT_STATUS_SUCCESS;
        if (module->LoadCount == STAYS_FOR_EVER) break;
        CountUser(&counting, module);
        if (module->Flags & LOADED_WITH_ITS_IMPORTS) {
            CountImportsOf(&counting, module);
            ForgetWhoIsCounted(&counting);
        }
        break;
    }
    ExNtdllLdrUnlockLoaderLock(0, cookie);
    return status;
}
