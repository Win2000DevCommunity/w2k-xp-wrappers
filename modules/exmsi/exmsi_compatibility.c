/*===========================================================================
  exmsi_compatibility.c -- Windows Installer asks the database of application
                           compatibility about each package, and learns here
                           which Windows version to tell it.

  HOW WINDOWS MENDS A PACKAGE
    (Windows Installer 4.5's msi.dll, read with Microsoft's symbols:
    CMsiEngine::ApplyAppCompatTransforms; its log says the same, "APPCOMPAT:
    looking for appcompat database entry with ProductCode ...")
    When the engine starts with a package, it asks the database
    \SystemRoot\AppPatch\msimain.sdb -- through SDBAPIU.DLL on Windows 2000,
    APPHELP.DLL on Windows XP -- for entries with the package's product code,
    once before the installation's own transforms are applied and once after
    them. An entry can ask for more (a property, a cell of a table), and holds
    transforms, which the engine applies to the package in memory: that is how
    Microsoft corrects a launch condition that is too strict.

  WHAT THIS PART ADDS
    One more entry, in front of those the database has, when the package is to
    be told another Windows version than the one that runs (exmsi_following.c):
        APPLYPOINT   2: after the installation's own transforms
        MSIDBCELL    the sequence the transform changes has to be there, with
                     an action every package has in it (a package without
                     dialogs must not get a sequence for dialogs)
        a transform  that sets VersionNT, WindowsBuild and ServicePackLevel
                     (exmsi_transform.c)
    For all that the engine does itself it goes on seeing Windows 2000.
    Windows' own database is asked as before and answers for itself; without
    it the added entry is still there.

  HOW IT GETS THERE
    msi.dll looks the functions of SDBAPIU.DLL up by name when it needs them
    the first time (exmsi_startup.c). It gets these, which pass everything on
    that is not about the added entry. In a program that was given Windows XP or
    later msi.dll asks for APPHELP.DLL instead, as it does there, and gets the
    same library and the same functions; and before it applies an entry's
    transforms it asks APPHELP.DLL whether the user is to be warned of the
    package (SdbGetMsiPackageInformation), which Windows 2000's library does not
    know: not for the added entry.
===========================================================================*/
#include "exmsi_private.h"

__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

/*---------------------------------------------------------------------------
  The functions of SDBAPIU.DLL msi.dll uses. A TAGREF names an entry, or
  something in it; 0 is none.
---------------------------------------------------------------------------*/
typedef DWORD TAGREF;
typedef void *HSDB;

typedef struct _EXM_TRANSFORM_INFO {        /* SDBMSITRANSFORMINFO */
    LPCWSTR Name;
    TAGREF  Transform;
    TAGREF  File;
} EXM_TRANSFORM_INFO;

typedef HSDB   (WINAPI *PFN_SdbInitDatabase)(DWORD flags, LPCWSTR path);
typedef void   (WINAPI *PFN_SdbReleaseDatabase)(HSDB database);
typedef TAGREF (WINAPI *PFN_SdbFindFirstMsiPackage_Str)(HSDB database, LPCWSTR productCode, LPCWSTR localDatabase,
                                                        void *search);
typedef TAGREF (WINAPI *PFN_SdbFindNextMsiPackage)(HSDB database, void *search);
typedef DWORD  (WINAPI *PFN_SdbQueryDataEx)(HSDB database, TAGREF entry, LPCWSTR name, DWORD *type,
                                            void *data, DWORD *bytes, TAGREF *dataReference);
typedef BOOL   (WINAPI *PFN_SdbReadMsiTransformInfo)(HSDB database, TAGREF reference, EXM_TRANSFORM_INFO *information);
typedef BOOL   (WINAPI *PFN_SdbCreateMsiTransformFile)(HSDB database, LPCWSTR path,
                                                       const EXM_TRANSFORM_INFO *information);
typedef TAGREF (WINAPI *PFN_SdbFindFirstTagRef)(HSDB database, TAGREF parent, DWORD tag);
typedef TAGREF (WINAPI *PFN_SdbFindNextTagRef)(HSDB database, TAGREF parent, TAGREF previous);
typedef BOOL   (WINAPI *PFN_SdbReadStringTagRef)(HSDB database, TAGREF reference, LPWSTR text, DWORD capacity);

static struct {
    PFN_SdbInitDatabase            InitDatabase;
    PFN_SdbReleaseDatabase         ReleaseDatabase;
    PFN_SdbFindFirstMsiPackage_Str FindFirstMsiPackage_Str;
    PFN_SdbFindNextMsiPackage      FindNextMsiPackage;
    PFN_SdbQueryDataEx             QueryDataEx;
    PFN_SdbReadMsiTransformInfo    ReadMsiTransformInfo;
    PFN_SdbCreateMsiTransformFile  CreateMsiTransformFile;
    PFN_SdbFindFirstTagRef         FindFirstTagRef;
    PFN_SdbFindNextTagRef          FindNextTagRef;
    PFN_SdbReadStringTagRef        ReadStringTagRef;
} g_windows;                                 /* Windows' own, once msi.dll has asked for them */

/* The tags msi.dll looks for in an entry. */
#define EXM_TAG_NAME                0x6001u
#define EXM_TAG_MSI_TRANSFORM_REF   0x7011u

/* The kinds of data in an entry are those of the registry. */
#define EXM_DATA_NONE               0u       /* no value: the data has data of its own */
#define EXM_DATA_STRING             1u
#define EXM_DATA_NUMBER             4u
#define EXM_DATA_NAMES              7u       /* the names of all data, one after another */

#define EXM_ERROR_SUCCESS           0u
#define EXM_ERROR_INSUFFICIENT_BUFFER 122u
#define EXM_ERROR_NOT_FOUND         1168u

/* CMsiEngine's iacpAppCompatTransformApplyPoint: after the transforms. */
#define EXM_APPLY_AFTER_TRANSFORMS  2u

/*---------------------------------------------------------------------------
  The added entry's references. In a TAGREF the uppermost four bits number the
  database; the library opens the main one, the test database and those of
  single programs, and never comes to the last number.
---------------------------------------------------------------------------*/
#define EXM_REFERENCE_MARK          0xF0000000u
typedef enum _EXM_PART {
    ExmPartEntry = 1,                        /* the entry itself: one for each sequence      */
    ExmPartName,                             /* its name, for the log                        */
    ExmPartCell,                             /* "this table has to have ..."                 */
    ExmPartKeys,                             /* "... a row with this key"                    */
    ExmPartTransform
} EXM_PART;

static TAGREF ExmReference(EXM_PART part, ULONG sequence)
{
    return EXM_REFERENCE_MARK | ((TAGREF)part << 8) | sequence;
}
static BOOL ExmIsOurs(TAGREF reference)
{
    return (reference & EXM_REFERENCE_MARK) == EXM_REFERENCE_MARK;
}
static EXM_PART ExmPartOf(TAGREF reference)
{
    return (EXM_PART)((reference >> 8) & 0xFFu);
}
static EXM_SEQUENCE ExmSequenceOf(TAGREF reference)
{
    return (EXM_SEQUENCE)(reference & 0xFFu);
}

/* What msi.dll gets as its database: Windows' own and the added entry. */
typedef struct _EXM_DATABASE {
    HSDB        Windows;                     /* NULL: the machine has none                    */
    EXM_VERSION Version;                     /* what the package is to be told, or none       */
    ULONG       NextSequence;                /* the entry the next search answers with        */
    WCHAR       ProductCode[EXM_PRODUCT_CODE_CAPACITY];
} EXM_DATABASE;

/*---------------------------------------------------------------------------
  The transform as a file: msi.dll names a file in its folder for temporary
  ones, applies it, and deletes it.
---------------------------------------------------------------------------*/
typedef LONG HRESULT;                        /* negative: failed */
typedef struct _GUID { ULONG Data1; USHORT Data2, Data3; BYTE Data4[8]; } GUID;
typedef struct IStorage IStorage;
typedef struct IStream  IStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IStream *stream, const GUID *interfaceId, void **object);
    ULONG   (WINAPI *AddRef)(IStream *stream);
    ULONG   (WINAPI *Release)(IStream *stream);
    HRESULT (WINAPI *Read)(IStream *stream, void *data, ULONG bytes, ULONG *read);
    HRESULT (WINAPI *Write)(IStream *stream, const void *data, ULONG bytes, ULONG *written);
} IStreamMethods;                            /* as far as they are used */
struct IStream { const IStreamMethods *Methods; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IStorage *storage, const GUID *interfaceId, void **object);
    ULONG   (WINAPI *AddRef)(IStorage *storage);
    ULONG   (WINAPI *Release)(IStorage *storage);
    HRESULT (WINAPI *CreateStream)(IStorage *storage, LPCWSTR name, DWORD mode, DWORD reserved1, DWORD reserved2,
                                   IStream **stream);
    HRESULT (WINAPI *OpenStream)(IStorage *storage, LPCWSTR name, void *reserved1, DWORD mode, DWORD reserved2,
                                 IStream **stream);
    HRESULT (WINAPI *CreateStorage)(IStorage *storage, LPCWSTR name, DWORD mode, DWORD reserved1, DWORD reserved2,
                                    IStorage **child);
    HRESULT (WINAPI *OpenStorage)(IStorage *storage, LPCWSTR name, IStorage *priority, DWORD mode, void *exclude,
                                  DWORD reserved, IStorage **child);
    HRESULT (WINAPI *CopyTo)(IStorage *storage, DWORD count, const GUID *exclude, void *excludeNames, IStorage *target);
    HRESULT (WINAPI *MoveElementTo)(IStorage *storage, LPCWSTR name, IStorage *target, LPCWSTR newName, DWORD flags);
    HRESULT (WINAPI *Commit)(IStorage *storage, DWORD flags);
    HRESULT (WINAPI *Revert)(IStorage *storage);
    HRESULT (WINAPI *EnumElements)(IStorage *storage, DWORD reserved1, void *reserved2, DWORD reserved3, void **elements);
    HRESULT (WINAPI *DestroyElement)(IStorage *storage, LPCWSTR name);
    HRESULT (WINAPI *RenameElement)(IStorage *storage, LPCWSTR oldName, LPCWSTR newName);
    HRESULT (WINAPI *SetElementTimes)(IStorage *storage, LPCWSTR name, const void *created, const void *accessed,
                                      const void *modified);
    HRESULT (WINAPI *SetClass)(IStorage *storage, const GUID *classId);
} IStorageMethods;                           /* as far as they are used */
struct IStorage { const IStorageMethods *Methods; };

__declspec(dllimport) HRESULT WINAPI StgCreateDocfile(LPCWSTR path, DWORD mode, DWORD reserved, IStorage **storage);

#define EXM_STGM_READWRITE        0x00000002u
#define EXM_STGM_SHARE_EXCLUSIVE  0x00000010u
#define EXM_STGM_CREATE           0x00001000u

/* The class of a transform's file, by which the engine knows it. */
static const GUID kTransformClass = { 0x000C1082, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static BOOL ExmWriteTransformFile(LPCWSTR path, const EXM_TRANSFORM_STREAM *streams)
{
    IStorage *storage = NULL;
    IStream  *stream;
    HRESULT   result;
    ULONG     i, written;

    result = StgCreateDocfile(path, EXM_STGM_READWRITE | EXM_STGM_SHARE_EXCLUSIVE | EXM_STGM_CREATE, 0, &storage);
    if (result < 0) return FALSE;
    result = storage->Methods->SetClass(storage, &kTransformClass);
    for (i = 0; result >= 0 && i < EXM_TRANSFORM_STREAMS; i++) {
        result = storage->Methods->CreateStream(storage, streams[i].Name,
                                                EXM_STGM_READWRITE | EXM_STGM_SHARE_EXCLUSIVE | EXM_STGM_CREATE,
                                                0, 0, &stream);
        if (result < 0) break;
        result = stream->Methods->Write(stream, streams[i].Data, streams[i].Bytes, &written);
        stream->Methods->Release(stream);
    }
    if (result >= 0) result = storage->Methods->Commit(storage, 0);
    storage->Methods->Release(storage);
    return result >= 0;
}

/*---------------------------------------------------------------------------
  The data of the added entry.
---------------------------------------------------------------------------*/

/* Hand out `available` bytes the way the library does: too small a buffer is
   an error that says how much it takes. */
static DWORD ExmAnswer(DWORD type, const void *source, DWORD available,
                       DWORD *typeOut, void *data, DWORD *bytes)
{
    DWORD i, capacity = bytes != NULL ? *bytes : 0;

    if (typeOut != NULL) *typeOut = type;
    if (bytes != NULL) *bytes = available;
    if (data == NULL) return EXM_ERROR_SUCCESS;
    if (capacity < available) return EXM_ERROR_INSUFFICIENT_BUFFER;
    for (i = 0; i < available; i++) ((BYTE *)data)[i] = ((const BYTE *)source)[i];
    return EXM_ERROR_SUCCESS;
}

static DWORD ExmAnswerText(const char *text, DWORD *typeOut, void *data, DWORD *bytes)
{
    WCHAR wide[64];
    ULONG length = 0;
    while (text[length] != 0 && length + 1 < sizeof(wide) / sizeof(wide[0])) {
        wide[length] = (WCHAR)(BYTE)text[length];
        length++;
    }
    wide[length] = 0;
    return ExmAnswer(EXM_DATA_STRING, wide, (length + 1) * sizeof(WCHAR), typeOut, data, bytes);
}

static BOOL ExmSameName(LPCWSTR first, LPCWSTR second)
{
    for (;; first++, second++) {
        WCHAR a = *first, b = *second;
        if (a >= 'a' && a <= 'z') a = (WCHAR)(a - 'a' + 'A');
        if (b >= 'a' && b <= 'z') b = (WCHAR)(b - 'a' + 'A');
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

/* SdbQueryDataEx for the added entry; a name of NULL asks for all names. */
static DWORD ExmQueryAddedEntry(TAGREF reference, LPCWSTR name, DWORD *type, void *data, DWORD *bytes,
                                TAGREF *dataReference)
{
    static const WCHAR kEntryNames[] = L"APPLYPOINT\0MSIDBCELL\0";
    static const WCHAR kCellNames[]  = L"PRIMARYKEYS\0";
    static const WCHAR kKeyNames[]   = L"Action\0";
    static const DWORD kApplyPoint   = EXM_APPLY_AFTER_TRANSFORMS;
    EXM_SEQUENCE sequence = ExmSequenceOf(reference);

    if (dataReference != NULL) *dataReference = 0;
    switch (ExmPartOf(reference)) {
    case ExmPartEntry:
        if (name == NULL) return ExmAnswer(EXM_DATA_NAMES, kEntryNames, sizeof(kEntryNames), type, data, bytes);
        if (ExmSameName(name, L"APPLYPOINT"))
            return ExmAnswer(EXM_DATA_NUMBER, &kApplyPoint, sizeof(kApplyPoint), type, data, bytes);
        if (ExmSameName(name, L"MSIDBCELL")) {
            if (dataReference != NULL) *dataReference = ExmReference(ExmPartCell, sequence);
            return ExmAnswerText(ExmSequenceTable(sequence), type, data, bytes);
        }
        break;
    case ExmPartCell:
        if (name == NULL) return ExmAnswer(EXM_DATA_NAMES, kCellNames, sizeof(kCellNames), type, data, bytes);
        if (ExmSameName(name, L"PRIMARYKEYS")) {
            if (dataReference != NULL) *dataReference = ExmReference(ExmPartKeys, sequence);
            return ExmAnswer(EXM_DATA_NONE, NULL, 0, type, data, bytes);
        }
        break;                               /* no LOOKUPDATA: that the row exists is enough */
    case ExmPartKeys:
        if (name == NULL) return ExmAnswer(EXM_DATA_NAMES, kKeyNames, sizeof(kKeyNames), type, data, bytes);
        if (ExmSameName(name, L"Action")) return ExmAnswerText(ExmSequenceAction(sequence), type, data, bytes);
        break;
    default:
        break;
    }
    return EXM_ERROR_NOT_FOUND;
}

/*---------------------------------------------------------------------------
  The functions msi.dll gets.
---------------------------------------------------------------------------*/
static HSDB WINAPI ExmSdbInitDatabase(DWORD flags, LPCWSTR path)
{
    EXM_DATABASE *database = (EXM_DATABASE *)HeapAlloc(GetProcessHeap(), 0, sizeof(*database));

    if (database == NULL) return NULL;       /* "unable to initialize database": the package is taken as it is */
    database->Windows        = g_windows.InitDatabase != NULL ? g_windows.InitDatabase(flags, path) : NULL;
    database->Version        = EXM_NO_VERSION;
    database->NextSequence   = ExmSequenceCount;
    database->ProductCode[0] = 0;
    return database;
}

static void WINAPI ExmSdbReleaseDatabase(HSDB handle)
{
    EXM_DATABASE *database = (EXM_DATABASE *)handle;
    if (database == NULL) return;
    if (database->Windows != NULL) g_windows.ReleaseDatabase(database->Windows);
    HeapFree(GetProcessHeap(), 0, database);
}

/* The next of the added entries, or the first of Windows' own. */
static TAGREF ExmNextEntry(EXM_DATABASE *database, void *search)
{
    if (database->NextSequence < ExmSequenceCount)
        return ExmReference(ExmPartEntry, database->NextSequence++);
    if (database->NextSequence == ExmSequenceCount) {
        database->NextSequence++;
        return database->Windows != NULL
               ? g_windows.FindFirstMsiPackage_Str(database->Windows, database->ProductCode, NULL, search) : 0;
    }
    return database->Windows != NULL ? g_windows.FindNextMsiPackage(database->Windows, search) : 0;
}

static TAGREF WINAPI ExmSdbFindFirstMsiPackage_Str(HSDB handle, LPCWSTR productCode, LPCWSTR localDatabase,
                                                   void *search)
{
    EXM_DATABASE *database = (EXM_DATABASE *)handle;
    ULONG length = 0;

    if (database == NULL || productCode == NULL) return 0;
    while (productCode[length] != 0 && length + 1 < EXM_PRODUCT_CODE_CAPACITY) {
        database->ProductCode[length] = productCode[length];
        length++;
    }
    database->ProductCode[length] = 0;
    if (localDatabase != NULL || productCode[length] != 0) {
        /* Not how the engine asks: the question is Windows' alone. */
        database->NextSequence = ExmSequenceCount + 1;
        return database->Windows != NULL
               ? g_windows.FindFirstMsiPackage_Str(database->Windows, productCode, localDatabase, search) : 0;
    }
    database->Version = ExmVersionForPackage(database->ProductCode);
    database->NextSequence = database->Version != EXM_NO_VERSION ? 0 : ExmSequenceCount;
    return ExmNextEntry(database, search);
}

static TAGREF WINAPI ExmSdbFindNextMsiPackage(HSDB handle, void *search)
{
    return handle != NULL ? ExmNextEntry((EXM_DATABASE *)handle, search) : 0;
}

static DWORD WINAPI ExmSdbQueryDataEx(HSDB handle, TAGREF reference, LPCWSTR name, DWORD *type, void *data,
                                      DWORD *bytes, TAGREF *dataReference)
{
    EXM_DATABASE *database = (EXM_DATABASE *)handle;
    if (ExmIsOurs(reference)) return ExmQueryAddedEntry(reference, name, type, data, bytes, dataReference);
    if (database == NULL || database->Windows == NULL) return EXM_ERROR_NOT_FOUND;
    return g_windows.QueryDataEx(database->Windows, reference, name, type, data, bytes, dataReference);
}

static TAGREF WINAPI ExmSdbFindFirstTagRef(HSDB handle, TAGREF parent, DWORD tag)
{
    EXM_DATABASE *database = (EXM_DATABASE *)handle;
    if (ExmIsOurs(parent)) {
        if (ExmPartOf(parent) != ExmPartEntry) return 0;
        tag &= 0xFFFFu;
        if (tag == EXM_TAG_NAME) return ExmReference(ExmPartName, ExmSequenceOf(parent));
        if (tag == EXM_TAG_MSI_TRANSFORM_REF) return ExmReference(ExmPartTransform, ExmSequenceOf(parent));
        return 0;
    }
    return database != NULL && database->Windows != NULL
           ? g_windows.FindFirstTagRef(database->Windows, parent, tag) : 0;
}

static TAGREF WINAPI ExmSdbFindNextTagRef(HSDB handle, TAGREF parent, TAGREF previous)
{
    EXM_DATABASE *database = (EXM_DATABASE *)handle;
    if (ExmIsOurs(parent)) return 0;         /* one of each */
    return database != NULL && database->Windows != NULL
           ? g_windows.FindNextTagRef(database->Windows, parent, previous) : 0;
}

static BOOL WINAPI ExmSdbReadStringTagRef(HSDB handle, TAGREF reference, LPWSTR text, DWORD capacity)
{
    static const WCHAR kEntryName[] = L"The Windows version its program sees (ExWrapper)";
    EXM_DATABASE *database = (EXM_DATABASE *)handle;
    ULONG i;

    if (ExmIsOurs(reference)) {
        if (ExmPartOf(reference) != ExmPartName || text == NULL || capacity == 0) return FALSE;
        for (i = 0; kEntryName[i] != 0 && i + 1 < capacity; i++) text[i] = kEntryName[i];
        text[i] = 0;
        return TRUE;
    }
    return database != NULL && database->Windows != NULL &&
           g_windows.ReadStringTagRef(database->Windows, reference, text, capacity);
}

static BOOL WINAPI ExmSdbReadMsiTransformInfo(HSDB handle, TAGREF reference, EXM_TRANSFORM_INFO *information)
{
    EXM_DATABASE *database = (EXM_DATABASE *)handle;
    if (ExmIsOurs(reference)) {
        if (ExmPartOf(reference) != ExmPartTransform || information == NULL) return FALSE;
        information->Name      = L"ExWrapper";
        information->Transform = reference;
        information->File      = reference;
        return TRUE;
    }
    return database != NULL && database->Windows != NULL &&
           g_windows.ReadMsiTransformInfo(database->Windows, reference, information);
}

/* What Windows XP's database says about a package besides the transforms:
   MSIPACKAGEINFO -- the numbers (GUIDs) of the database and of the entry, and
   whether there is a warning for the user, or worse. */
typedef struct _EXM_PACKAGE_INFORMATION {
    DWORD Numbers[12];
    DWORD Flags;                             /* 1: ApphelpCheckMsiPackage has something to say */
} EXM_PACKAGE_INFORMATION;

/* (FALSE is no obstacle: msi.dll notes it in its log and applies the entry's
   transforms, as on Windows 2000, where it does not ask.) */
static BOOL WINAPI ExmSdbGetMsiPackageInformation(HSDB handle, TAGREF reference, EXM_PACKAGE_INFORMATION *information)
{
    ULONG i;

    (void)handle;
    if (!ExmIsOurs(reference) || information == NULL) return FALSE;
    for (i = 0; i < sizeof(information->Numbers) / sizeof(information->Numbers[0]); i++) information->Numbers[i] = 0;
    information->Flags = 0;
    return TRUE;
}

static BOOL WINAPI ExmSdbCreateMsiTransformFile(HSDB handle, LPCWSTR path, const EXM_TRANSFORM_INFO *information)
{
    EXM_DATABASE *database = (EXM_DATABASE *)handle;
    EXM_TRANSFORM_STREAM *streams;
    BOOL written;

    if (database == NULL || information == NULL) return FALSE;
    if (!ExmIsOurs(information->Transform))
        return database->Windows != NULL &&
               g_windows.CreateMsiTransformFile(database->Windows, path, information);

    streams = (EXM_TRANSFORM_STREAM *)HeapAlloc(GetProcessHeap(), 0, EXM_TRANSFORM_STREAMS * sizeof(*streams));
    if (streams == NULL) return FALSE;
    written = ExmBuildTransform(ExmSequenceOf(information->Transform), database->Version, streams) &&
              ExmWriteTransformFile(path, streams);
    HeapFree(GetProcessHeap(), 0, streams);
    return written;
}

/*---------------------------------------------------------------------------
  The functions by their names.
---------------------------------------------------------------------------*/
static const struct {
    const char *Name;
    FARPROC     Replacement;
    FARPROC    *WindowsOwn;
} g_functions[] = {
    { "SdbInitDatabase",            (FARPROC)ExmSdbInitDatabase,            (FARPROC *)&g_windows.InitDatabase },
    { "SdbReleaseDatabase",         (FARPROC)ExmSdbReleaseDatabase,         (FARPROC *)&g_windows.ReleaseDatabase },
    { "SdbFindFirstMsiPackage_Str", (FARPROC)ExmSdbFindFirstMsiPackage_Str, (FARPROC *)&g_windows.FindFirstMsiPackage_Str },
    { "SdbFindNextMsiPackage",      (FARPROC)ExmSdbFindNextMsiPackage,      (FARPROC *)&g_windows.FindNextMsiPackage },
    { "SdbQueryDataEx",             (FARPROC)ExmSdbQueryDataEx,             (FARPROC *)&g_windows.QueryDataEx },
    { "SdbReadMsiTransformInfo",    (FARPROC)ExmSdbReadMsiTransformInfo,    (FARPROC *)&g_windows.ReadMsiTransformInfo },
    { "SdbCreateMsiTransformFile",  (FARPROC)ExmSdbCreateMsiTransformFile,  (FARPROC *)&g_windows.CreateMsiTransformFile },
    { "SdbFindFirstTagRef",         (FARPROC)ExmSdbFindFirstTagRef,         (FARPROC *)&g_windows.FindFirstTagRef },
    { "SdbFindNextTagRef",          (FARPROC)ExmSdbFindNextTagRef,          (FARPROC *)&g_windows.FindNextTagRef },
    { "SdbReadStringTagRef",        (FARPROC)ExmSdbReadStringTagRef,        (FARPROC *)&g_windows.ReadStringTagRef }
};
#define EXM_FUNCTION_COUNT  (sizeof(g_functions) / sizeof(g_functions[0]))

/* All of the library's functions, looked up together: msi.dll asks for them one
   by one, and an entry must not be handed on half. */
static BOOL ExmLearnWindowsFunctions(HMODULE library)
{
    ULONG i;
    BOOL  hasAll = TRUE;
    for (i = 0; i < EXM_FUNCTION_COUNT; i++) {
        FARPROC function = GetProcAddress(library, g_functions[i].Name);
        *g_functions[i].WindowsOwn = function;
        if (function == NULL) hasAll = FALSE;
    }
    return hasAll;
}

FARPROC ExmCompatibilityFunction(HMODULE library, LPCSTR name)
{
    ULONG i;
    if (ExmIsNamed(name, "SdbGetMsiPackageInformation")) return (FARPROC)ExmSdbGetMsiPackageInformation;
    for (i = 0; i < EXM_FUNCTION_COUNT; i++)
        if (ExmIsNamed(name, g_functions[i].Name))
            return ExmLearnWindowsFunctions(library) ? g_functions[i].Replacement : NULL;
    return NULL;
}
