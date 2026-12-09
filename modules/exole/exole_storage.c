/*============================================================================
 * exole_storage.c -- Windows XP's STGOPTIONS version 2 in StgCreateStorageEx
 *                    and StgOpenStorageEx, for Windows 2000
 *
 * WHAT DIFFERS
 * ------------
 * StgCreateStorageEx and StgOpenStorageEx take an optional STGOPTIONS block.
 * Windows 2000 defined version 1 of it (the sector size of a compound file);
 * Windows XP added version 2, which appends pwcsTemplateFile: a file whose
 * EFS encryption a new compound file takes over. Windows 2000's ole32
 * (5.0.2195.7034, its check at 0x7CE2AF93) accepts version 1 only and
 * refuses a version-2 block with STG_E_INVALIDPARAMETER; Windows XP SP3's
 * (5.1.2600.5512, StgCreateStorageEx 0x7753B9C0, StgOpenStorageEx 0x7754ED80,
 * the check 0x7753BB01) accepts both.
 *
 * WHO NEEDS IT
 * ------------
 * Publisher 2010 creates the scratch compound file of every publication
 * with a version-2 block (no template file, 512-byte sectors,
 * STGM_DELETEONRELEASE), and its save file too. On Windows 2000 the refusal
 * meant no publication could be made, and Publisher started by COM as an
 * automation server ended its start-up at once -- CreateObject("Publisher.
 * Application") failed with RPC_E_DISCONNECTED, the server having posted
 * WM_CLOSE to its own main window when its first blank publication could not
 * be made (traced live: MSPUB+0x56640 -> ole32!StgCreateStorageEx ->
 * 0x80030057; MSPUB+0x5468E -> 14; start-up step MSPUB+0x25D36 ->
 * 0x80FF0009). Word passes the document itself as the template file when it
 * saves a 97-2003 document (simple mode).
 *
 * HOW PROGRAMS REACH THIS CODE
 * ----------------------------
 * The augmented ole32.dll (tools/augment_sysrepl_office.py, OLE32_REDIRECTS)
 * repoints both exports here; the genuine Windows 2000 routines stay at the
 * ordinal-only aliases 1100 (StgCreateStorageEx) and 1101 (StgOpenStorageEx),
 * which this module calls. On an ole32 without the aliases (a plain Windows
 * 2000, reached only by a program that loads ExOle itself) the export names
 * are the genuine routines; a name that leads back into this module is never
 * called, so a call cannot recurse. ole32 is found by module name only, so
 * this works on every language edition and wherever Windows is installed.
 *
 * WHAT A CALL DOES
 * ----------------
 *   * No options, unreadable options, or any version but 2: the genuine
 *     routine, unchanged -- Windows 2000 and Windows XP give these calls the
 *     same answers (version 1 obeys the same rules on both; versions 0 and 3+
 *     are refused by both, at the same point).
 *   * Version 2: Windows XP's checks in Windows XP's order -- the result
 *     pointer, the security descriptor, the name (opening), the attributes,
 *     the access mode, the sharing mode, then the options (exole_stgcheck.c)
 *     -- so a faulty call gets XP's answer. Then, creating a compound file
 *     with a template file, XP's template step (below). Then the genuine
 *     routine with the same request in version 1 (the same sector size, which
 *     is all either system takes from the block for these calls). Opening,
 *     the sector size the genuine routine reports back is copied into the
 *     caller's block, as Windows XP's StgOpenStorageEx writes it there.
 *
 * THE TEMPLATE FILE
 * -----------------
 * Windows XP, creating a compound file (STGFMT_DOCFILE) with a version-2
 * block that names a template file: reads the template's attributes (an
 * error ends the call with that error as an HRESULT); when the template is
 * EFS-encrypted, creates the new file with DuplicateEncryptionInfoFile -- an
 * empty file carrying the template's encryption, created as STGM_CREATE
 * says (CREATE_ALWAYS, else CREATE_NEW) -- and builds the compound file
 * inside it; an unencrypted template changes nothing.
 * Windows 2000's docfile code builds a compound file only in a file it
 * creates itself (with STGM_CREATE it deletes an existing file first), and
 * its DuplicateEncryptionInfoFile takes the source and an EXISTING
 * destination only, which it re-creates empty with the source's encryption.
 * So for an encrypted template this module gives the call XP's result in
 * steps Windows 2000 supports: it creates the file as XP would; gives it the
 * template's encryption with Windows 2000's DuplicateEncryptionInfoFile;
 * then
 *   - in simple mode (Word's call when it saves a 97-2003 document: the
 *     document is the template), lets the genuine routine create the
 *     compound file in that file -- Windows 2000's simple-mode creation opens
 *     it with CREATE_ALWAYS and deletes nothing, so it writes in place and
 *     the file keeps its encryption, as on XP;
 *   - otherwise has the genuine routine build an empty compound file of the
 *     requested sector size in a scratch file (ole32's own "~DF" temporary-
 *     file convention), copies it into the encrypted file (EFS encrypts what
 *     is written), and opens the new compound file with the caller's mode,
 *     minus the creation flags. STGM_CONVERT changes nothing there, as on XP,
 *     whose docfile layer starts the file it was handed afresh (S_OK, no
 *     "CONTENTS" stream -- measured on Windows XP SP3).
 * One combination cannot be built this way: STGM_DELETEONRELEASE (a storage
 * deleted when released, which only a creation can request) with an
 * encrypted template. It is refused with STG_E_INVALIDFLAG rather than leave
 * an unencrypted copy of protected data or a file that is never deleted.
 *============================================================================*/
#include "exole_storage.h"

/*----------------------------------------------------------------------------
 * Win32 and COM imports (kernel32, ole32).
 *----------------------------------------------------------------------------*/
typedef struct _EX_IID { DWORD Data1; USHORT Data2, Data3; BYTE Data4[8]; } EX_IID;

__declspec(dllimport) BOOL    WINAPI IsBadReadPtr(const void *address, ULONG_PTR length);
__declspec(dllimport) BOOL    WINAPI IsBadStringPtrW(LPCWSTR text, ULONG_PTR maximumLength);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR path);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR path, DWORD access, DWORD sharing, PVOID security,
                                                 DWORD disposition, DWORD flagsAndAttributes, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, PVOID buffer, DWORD length, DWORD *done, PVOID overlapped);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE file, const void *buffer, DWORD length, DWORD *done,
                                               PVOID overlapped);
__declspec(dllimport) BOOL    WINAPI SetEndOfFile(HANDLE file);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR path);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD length, LPWSTR buffer);
__declspec(dllimport) UINT    WINAPI GetTempFileNameW(LPCWSTR directory, LPCWSTR prefix, UINT unique, LPWSTR name);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

#define EX_GENERIC_READ             0x80000000u
#define EX_GENERIC_WRITE            0x40000000u
#define EX_CREATE_NEW               1u
#define EX_CREATE_ALWAYS            2u
#define EX_OPEN_EXISTING            3u
#define EX_FILE_ATTRIBUTE_NORMAL    0x00000080u
#define EX_FILE_ATTRIBUTE_ENCRYPTED 0x00004000u
#define EX_INVALID_FILE_ATTRIBUTES  0xFFFFFFFFu
#define EX_INVALID_HANDLE           ((HANDLE)(ULONG_PTR)-1)
#define EX_ERROR_INVALID_PARAMETER  87u
#define EX_ERROR_PROC_NOT_FOUND     127u
#define EX_PATH_LENGTH              260u        /* MAX_PATH */

/* IID_IStorage {0000000B-0000-0000-C000-000000000046}. */
static const EX_IID IidIStorage = { 0x0000000B, 0x0000, 0x0000,
                                    { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* The first three slots of every COM interface. */
typedef struct _EX_UNKNOWN_VTBL {
    EX_HRESULT (WINAPI *QueryInterface)(void *self, const EX_IID *iid, void **object);
    ULONG (WINAPI *AddRef)(void *self);
    ULONG (WINAPI *Release)(void *self);
} EX_UNKNOWN_VTBL;
typedef struct _EX_UNKNOWN { const EX_UNKNOWN_VTBL *lpVtbl; } EX_UNKNOWN;

typedef EX_HRESULT (WINAPI *EX_STORAGE_EX_ROUTINE)(LPCWSTR name, DWORD grfMode, DWORD stgfmt, DWORD grfAttrs,
                                                   EX_STGOPTIONS *options, PVOID securityDescriptor,
                                                   const EX_IID *iid, void **object);
/* Windows 2000's advapi32 form: source and an existing destination. */
typedef DWORD (WINAPI *EX_DUPLICATE_ENCRYPTION_INFO)(LPCWSTR source, LPCWSTR destination);

/* An HRESULT from a Win32 error, as Windows XP's ole32 forms it (positive
   codes get FACILITY_WIN32; zero and HRESULTs pass unchanged). */
static EX_HRESULT HresultFromWin32(DWORD error)
{
    return (LONG)error > 0 ? (EX_HRESULT)((error & 0x0000FFFFu) | 0x80070000u) : (EX_HRESULT)error;
}

BOOL ExOleStorageCanRead(const void *address, ULONG length)
{
    return address != NULL && !IsBadReadPtr(address, length);
}

/*============================================================================
 * The genuine Windows 2000 routines behind the redirected exports.
 *
 * The ORDER is a contract with tools/augment_sysrepl_office.py
 * (OLE32_REDIRECTS): the original of redirected entry N stays reachable at
 * ole32 ordinal EX_OLE32_FIRST_ALIAS_ORDINAL + N (Windows 2000's ole32 uses
 * ordinals 1..305 and ExWrapper's additions 306..308). Never reorder;
 * append only, in both places.
 *============================================================================*/
#define EX_OLE32_FIRST_ALIAS_ORDINAL 1100

typedef enum _EX_NATIVE_OLE32_ROUTINE {
    ExNativeStgCreateStorageEx = 0,             /* alias 1100 */
    ExNativeStgOpenStorageEx,                   /* alias 1101 */
    ExNativeOle32RoutineCount
} EX_NATIVE_OLE32_ROUTINE;

static const char *const NativeRoutineNames[ExNativeOle32RoutineCount] = {
    "StgCreateStorageEx",
    "StgOpenStorageEx",
};

/* Resolution state per routine (one thread records, an interlocked store of
   the final state publishes the address with it). */
#define NATIVE_UNRESOLVED   0
#define NATIVE_RECORDING    1
#define NATIVE_RESOLVED     2
#define NATIVE_UNREACHABLE  3

static LONG volatile g_nativeState[ExNativeOle32RoutineCount];
static void         *g_nativeAddress[ExNativeOle32RoutineCount];
static HMODULE       g_thisModule;

static const WCHAR Ole32Name[] = { 'o','l','e','3','2','.','d','l','l', 0 };
static const WCHAR Advapi32Name[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };

/* This module's own image range, from its PE header. */
static BOOL IsInsideThisModule(const void *address)
{
    static const WCHAR ourName[] = { 'E','x','O','l','e','.','d','l','l', 0 };
    const BYTE *base = (const BYTE *)(g_thisModule != NULL ? g_thisModule : GetModuleHandleW(ourName));
    ULONG headerOffset, imageSize;
    if (base == NULL || address == NULL) return FALSE;
    headerOffset = *(const ULONG *)(base + 0x3C);                  /* IMAGE_DOS_HEADER.e_lfanew  */
    imageSize    = *(const ULONG *)(base + headerOffset + 0x50);   /* OptionalHeader.SizeOfImage */
    return (const BYTE *)address >= base && (const BYTE *)address < base + imageSize;
}

static void *LookUpNativeRoutine(HMODULE ole32, EX_NATIVE_OLE32_ROUTINE routine)
{
    /* 1. The ordinal-only alias of the untouched original (augmented ole32). */
    void *found = (void *)GetProcAddress(ole32,
                      (LPCSTR)(ULONG_PTR)(EX_OLE32_FIRST_ALIAS_ORDINAL + (DWORD)routine));
    /* 2. No alias: an ole32 whose name IS the genuine routine -- unless the
          name leads back here (a redirecting ole32 without its aliases). */
    if (found == NULL) {
        found = (void *)GetProcAddress(ole32, NativeRoutineNames[routine]);
        if (IsInsideThisModule(found)) found = NULL;
    }
    return found;
}

static void RecordNativeRoutine(EX_NATIVE_OLE32_ROUTINE routine, void *address)
{
    if (InterlockedCompareExchange(&g_nativeState[routine], NATIVE_RECORDING, NATIVE_UNRESOLVED) ==
        NATIVE_UNRESOLVED) {
        g_nativeAddress[routine] = address;
        InterlockedExchange(&g_nativeState[routine], address != NULL ? NATIVE_RESOLVED : NATIVE_UNREACHABLE);
    }
}

static EX_STORAGE_EX_ROUTINE NativeRoutine(EX_NATIVE_OLE32_ROUTINE routine)
{
    LONG state = InterlockedCompareExchange(&g_nativeState[routine], NATIVE_UNRESOLVED, NATIVE_UNRESOLVED);
    HMODULE ole32;
    void *address;

    if (state == NATIVE_RESOLVED)    return (EX_STORAGE_EX_ROUTINE)g_nativeAddress[routine];
    if (state == NATIVE_UNREACHABLE) return NULL;
    /* Not resolved at attach time (ole32 was not mapped then). */
    ole32 = GetModuleHandleW(Ole32Name);
    if (ole32 == NULL) ole32 = LoadLibraryW(Ole32Name);
    address = ole32 != NULL ? LookUpNativeRoutine(ole32, routine) : NULL;
    RecordNativeRoutine(routine, address);
    return (EX_STORAGE_EX_ROUTINE)address;
}

/* At process attach (DllEntry, loader lock held): find ole32, never load it.
   ExOle imports ole32, so it is mapped before this module's entry runs. */
void ExOleStorageAttach(HMODULE thisModule)
{
    HMODULE ole32;
    int routine;

    g_thisModule = thisModule;
    ole32 = GetModuleHandleW(Ole32Name);
    if (ole32 == NULL) return;
    for (routine = 0; routine < ExNativeOle32RoutineCount; routine++)
        RecordNativeRoutine((EX_NATIVE_OLE32_ROUTINE)routine,
                            LookUpNativeRoutine(ole32, (EX_NATIVE_OLE32_ROUTINE)routine));
}

/*============================================================================
 * Windows XP's front-end checks, in its order (StgCreateStorageEx
 * 0x7753B9C0, StgOpenStorageEx 0x7754ED80).
 *============================================================================*/

/* A version-2 block (the only one whose handling differs from Windows 2000). */
static BOOL IsVersion2Options(const EX_STGOPTIONS *options)
{
    return ExOleStorageCanRead(options, sizeof(USHORT) * 2) && options->usVersion == EX_STGOPTIONS_VERSION_XP;
}

/* The storage name (XP 0x7750587A): readable and shorter than MAX_PATH.
   XP measures the whole name (lstrlenW, under an exception handler); the
   count here stops at the limit, which gives the same verdict without
   reading past what IsBadStringPtrW checked. */
static EX_HRESULT VerifyName(LPCWSTR name)
{
    ULONG length = 0;
    if (IsBadStringPtrW(name, EX_STORAGE_NAME_LIMIT))
        return EX_STG_E_INVALIDNAME;
    while (length < EX_STORAGE_NAME_LIMIT && name[length] != 0)
        length++;
    return length >= EX_STORAGE_NAME_LIMIT ? EX_STG_E_INVALIDNAME : EX_S_OK;
}

/* The checks both calls start with: the result pointer (cleared), then no
   security descriptor. Windows 2000 always probes the pointer; Windows XP
   does when its pointer-validation compatibility flag is set. */
static EX_HRESULT VerifyResultAndSecurity(void **object, PVOID securityDescriptor)
{
    if (object == NULL || IsBadReadPtr(object, sizeof(void *)))
        return EX_STG_E_INVALIDPOINTER;
    *object = NULL;
    if (securityDescriptor != NULL)
        return EX_STG_E_INVALIDPARAMETER;
    return EX_S_OK;
}

/* The version-1 block equivalent to a valid version-2 one for these calls. */
static void ToVersion1(const EX_STGOPTIONS *version2, EX_STGOPTIONS *version1)
{
    version1->usVersion = EX_STGOPTIONS_VERSION_2000;
    version1->reserved = 0;
    version1->ulSectorSize = version2->ulSectorSize;
    version1->pwcsTemplateFile = NULL;          /* not part of a version-1 block */
}

/*============================================================================
 * The encrypted-template creation (see THE TEMPLATE FILE above).
 *============================================================================*/

/* Copy the whole of `source` over `destination` (an existing file). The
   chunk stays below one page, so the frame needs no stack probe. */
static DWORD CopyFileContents(LPCWSTR source, LPCWSTR destination)
{
    BYTE chunk[2048];
    DWORD got, put, error = 0;
    HANDLE from, to;

    from = CreateFileW(source, EX_GENERIC_READ, 0, NULL, EX_OPEN_EXISTING, EX_FILE_ATTRIBUTE_NORMAL, NULL);
    if (from == EX_INVALID_HANDLE) return GetLastError();
    to = CreateFileW(destination, EX_GENERIC_WRITE, 0, NULL, EX_OPEN_EXISTING, EX_FILE_ATTRIBUTE_NORMAL, NULL);
    if (to == EX_INVALID_HANDLE) {
        error = GetLastError();
        CloseHandle(from);
        return error;
    }
    for (;;) {
        if (!ReadFile(from, chunk, sizeof(chunk), &got, NULL)) { error = GetLastError(); break; }
        if (got == 0) break;
        if (!WriteFile(to, chunk, got, &put, NULL) || put != got) { error = GetLastError(); break; }
    }
    if (error == 0 && !SetEndOfFile(to)) error = GetLastError();
    CloseHandle(to);
    CloseHandle(from);
    return error;
}

/* An empty compound file of the requested sector size, built afresh by the
   genuine routine in a new scratch file (ole32's "~DF" temporary-file
   convention). */
static EX_HRESULT BuildEmptyCompoundFile(EX_STORAGE_EX_ROUTINE genuineCreate, EX_STGOPTIONS *version1,
                                         LPWSTR scratchName)
{
    static const WCHAR prefix[] = { '~','D','F', 0 };
    WCHAR directory[EX_PATH_LENGTH];
    DWORD length = GetTempPathW(EX_PATH_LENGTH, directory);
    EX_UNKNOWN *storage = NULL;
    EX_HRESULT hr;

    if (length == 0 || length >= EX_PATH_LENGTH) return HresultFromWin32(GetLastError());
    if (GetTempFileNameW(directory, prefix, 0, scratchName) == 0) return HresultFromWin32(GetLastError());
    hr = genuineCreate(scratchName, EX_STGM_CREATE | EX_STGM_READWRITE | EX_STGM_SHARE_EXCLUSIVE,
                       EX_STGFMT_DOCFILE, 0, version1, NULL, &IidIStorage, (void **)&storage);
    if (storage != NULL) storage->lpVtbl->Release(storage);
    if (hr < 0) DeleteFileW(scratchName);
    return hr;
}

static EX_HRESULT CreateWithEncryptedTemplate(LPCWSTR name, DWORD grfMode, DWORD grfAttrs, LPCWSTR templateFile,
                                              EX_STGOPTIONS *version1, const EX_IID *iid, void **object)
{
    EX_STORAGE_EX_ROUTINE genuineCreate = NativeRoutine(ExNativeStgCreateStorageEx);
    EX_STORAGE_EX_ROUTINE genuineOpen = NativeRoutine(ExNativeStgOpenStorageEx);
    EX_DUPLICATE_ENCRYPTION_INFO duplicateEncryption;
    HMODULE advapi32;
    WCHAR scratchName[EX_PATH_LENGTH];
    EX_HRESULT built, opened;
    HANDLE file;
    DWORD error;

    if (grfMode & EX_STGM_DELETEONRELEASE)
        return EX_STG_E_INVALIDFLAG;
    if (genuineCreate == NULL || genuineOpen == NULL)
        return HresultFromWin32(EX_ERROR_PROC_NOT_FOUND);
    advapi32 = GetModuleHandleW(Advapi32Name);
    if (advapi32 == NULL) advapi32 = LoadLibraryW(Advapi32Name);
    duplicateEncryption = advapi32 != NULL
        ? (EX_DUPLICATE_ENCRYPTION_INFO)GetProcAddress(advapi32, "DuplicateEncryptionInfoFile") : NULL;
    if (duplicateEncryption == NULL)
        return HresultFromWin32(EX_ERROR_PROC_NOT_FOUND);
    /* No destination: DuplicateEncryptionInfoFile's own answer. */
    if (name == NULL)
        return HresultFromWin32(EX_ERROR_INVALID_PARAMETER);

    /* 1. The new file, created as XP's DuplicateEncryptionInfoFile creates it. */
    file = CreateFileW(name, EX_GENERIC_WRITE, 0, NULL,
                       (grfMode & EX_STGM_CREATE) ? EX_CREATE_ALWAYS : EX_CREATE_NEW,
                       EX_FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == EX_INVALID_HANDLE)
        return HresultFromWin32(GetLastError());
    CloseHandle(file);

    /* 2. The template's encryption (Windows 2000 re-creates the file empty). */
    error = duplicateEncryption(templateFile, name);
    if (error != 0) {
        DeleteFileW(name);
        return HresultFromWin32(error);
    }

    /* Simple mode: the genuine simple-mode creation (0x7CE2C716) opens the
       file with CREATE_ALWAYS, so it writes into the encrypted file in place
       -- XP's path. Its answer is the call's, a failure included (simple mode
       refuses sectors over 512 bytes; XP too leaves the encrypted file). */
    if (grfMode & EX_STGM_SIMPLE)
        return genuineCreate(name, grfMode, EX_STGFMT_DOCFILE, grfAttrs, version1, NULL, iid, object);

    /* 3. An empty compound file, written into the encrypted file. */
    built = BuildEmptyCompoundFile(genuineCreate, version1, scratchName);
    if (built < 0) {
        DeleteFileW(name);
        return built;
    }
    error = CopyFileContents(scratchName, name);
    DeleteFileW(scratchName);
    if (error != 0) {
        DeleteFileW(name);
        return HresultFromWin32(error);
    }

    /* 4. The new compound file, opened as the caller asked to create it. */
    opened = genuineOpen(name, grfMode & ~(EX_STGM_CREATE | EX_STGM_CONVERT), EX_STGFMT_DOCFILE, grfAttrs,
                         version1, NULL, iid, object);
    if (opened < 0)
        DeleteFileW(name);
    return opened;
}

/*============================================================================
 * StgCreateStorageEx
 *============================================================================*/
EX_HRESULT WINAPI ExOleStgCreateStorageEx(LPCWSTR pwcsName, DWORD grfMode, DWORD stgfmt, DWORD grfAttrs,
                                          EX_STGOPTIONS *pStgOptions, PVOID pSecurityDescriptor,
                                          const EX_IID *riid, void **ppObjectOpen)
{
    EX_STORAGE_EX_ROUTINE genuine = NativeRoutine(ExNativeStgCreateStorageEx);
    EX_STGOPTIONS version1;
    EX_HRESULT hr;

    if (genuine == NULL)
        return HresultFromWin32(EX_ERROR_PROC_NOT_FOUND);
    if (!IsVersion2Options(pStgOptions))
        return genuine(pwcsName, grfMode, stgfmt, grfAttrs, pStgOptions, pSecurityDescriptor, riid, ppObjectOpen);

    /* Windows XP's order. A version-2 block is valid for compound files only,
       so STGFMT_FILE's temporary-name step never applies past these checks. */
    if ((hr = VerifyResultAndSecurity(ppObjectOpen, pSecurityDescriptor)) < 0) return hr;
    if ((hr = ExOleStorageVerifyAttributes(grfAttrs, stgfmt)) < 0) return hr;
    if ((hr = ExOleStorageVerifyMode(grfMode, TRUE)) < 0) return hr;
    if ((hr = ExOleStorageVerifySharing(grfMode, TRUE)) < 0) return hr;
    if ((hr = ExOleStorageVerifyOptions(pStgOptions, stgfmt, TRUE)) < 0) return hr;
    ToVersion1(pStgOptions, &version1);

    /* The template step (XP 0x7753BA6F..0x7753BAB6). */
    if (stgfmt == EX_STGFMT_DOCFILE && pStgOptions->pwcsTemplateFile != NULL) {
        DWORD attributes = GetFileAttributesW(pStgOptions->pwcsTemplateFile);
        if (attributes == EX_INVALID_FILE_ATTRIBUTES) {
            /* XP: an error with a code ends the call; a failure that leaves
               no error code carries on with the all-ones attributes. */
            hr = HresultFromWin32(GetLastError());
            if (hr < 0) return hr;
        }
        if (attributes & EX_FILE_ATTRIBUTE_ENCRYPTED)
            return CreateWithEncryptedTemplate(pwcsName, grfMode, grfAttrs, pStgOptions->pwcsTemplateFile,
                                               &version1, riid, ppObjectOpen);
    }
    return genuine(pwcsName, grfMode, stgfmt, grfAttrs, &version1, NULL, riid, ppObjectOpen);
}

/*============================================================================
 * StgOpenStorageEx
 *============================================================================*/
EX_HRESULT WINAPI ExOleStgOpenStorageEx(LPCWSTR pwcsName, DWORD grfMode, DWORD stgfmt, DWORD grfAttrs,
                                        EX_STGOPTIONS *pStgOptions, PVOID pSecurityDescriptor,
                                        const EX_IID *riid, void **ppObjectOpen)
{
    EX_STORAGE_EX_ROUTINE genuine = NativeRoutine(ExNativeStgOpenStorageEx);
    EX_STGOPTIONS version1;
    EX_HRESULT hr;

    if (genuine == NULL)
        return HresultFromWin32(EX_ERROR_PROC_NOT_FOUND);
    if (!IsVersion2Options(pStgOptions))
        return genuine(pwcsName, grfMode, stgfmt, grfAttrs, pStgOptions, pSecurityDescriptor, riid, ppObjectOpen);

    if ((hr = VerifyResultAndSecurity(ppObjectOpen, pSecurityDescriptor)) < 0) return hr;
    if ((hr = VerifyName(pwcsName)) < 0) return hr;
    if ((hr = ExOleStorageVerifyAttributes(grfAttrs, stgfmt)) < 0) return hr;
    if ((hr = ExOleStorageVerifyMode(grfMode, FALSE)) < 0) return hr;
    if ((hr = ExOleStorageVerifySharing(grfMode, TRUE)) < 0) return hr;
    if ((hr = ExOleStorageVerifyOptions(pStgOptions, stgfmt, FALSE)) < 0) return hr;

    /* Both systems report the compound file's sector size into the block
       when they open one (Windows 2000 0x7CE85BE9, XP 0x7756C60B). */
    ToVersion1(pStgOptions, &version1);
    hr = genuine(pwcsName, grfMode, stgfmt, grfAttrs, &version1, NULL, riid, ppObjectOpen);
    if (version1.ulSectorSize != pStgOptions->ulSectorSize)
        pStgOptions->ulSectorSize = version1.ulSectorSize;
    return hr;
}
