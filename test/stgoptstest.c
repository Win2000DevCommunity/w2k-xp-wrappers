/*===========================================================================
  stgoptstest.c -- on-target test of Windows XP's STGOPTIONS version 2 in
                   StgCreateStorageEx / StgOpenStorageEx (ole32 -> ExOle on
                   Windows 2000 + ExWrapper, modules/exole/exole_storage.c).

  Windows XP's ole32 accepts version 2 of the STGOPTIONS block (it adds a
  template file whose EFS encryption a new compound file takes over);
  Windows 2000's refuses it with STG_E_INVALIDPARAMETER. Publisher 2010
  creates the scratch file of every publication with a version-2 block. The
  checks, each giving Windows XP's own answer (the program gives the same
  verdicts on Windows XP, where the functions are ole32's own):

    * exports: ole32 exports both functions; the line names the module that
      implements them;
    * create-v2 / open-v2 / open-v1: a compound file created with a version-2
      block, written, then opened with a version-2 and a version-1 block --
      the sector size reported back into the block, the data read back;
    * scratch-v2: Publisher's own call -- an unnamed scratch compound file,
      deleted on release, created with a version-2 block;
    * sector-4096: 4096-byte sectors through a version-2 block;
    * refused: the version-2 blocks Windows XP refuses (not a compound file,
      a template file when opening, a sector size of 1024, `reserved` set,
      version 3) and Windows XP's order of checks (access mode, attributes,
      security descriptor, result pointer, name before the block);
    * template-missing / template-plain / template-plain-simple: a template
      file that does not exist (its error) and an unencrypted one (no effect),
      also in simple mode -- Word's own call when it saves a 97-2003
      document, with the document as the template;
    * template-encrypted (when EFS can encrypt in the test folder): the new
      compound file is encrypted, works, and reopens -- also in simple mode
      (Word's call on an encrypted document); the same name created
      again without STGM_CREATE, with STGM_CONVERT, and with
      STGM_DELETEONRELEASE (refused on Windows 2000 -- the one documented
      difference, see exole_storage.c).

  Results go to the console and to COM1, one "STGOPT: PASS|FAIL <check>"
  line each with details, then "STGOPT: RESULT pass=<n> fail=<m>". The exit
  code is the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);

#define GENERIC_WRITE                   0x40000000UL
#define CREATE_ALWAYS_                  2UL
#define OPEN_EXISTING                   3UL
#define FILE_ATTRIBUTE_NORMAL_          0x80UL
#define FILE_ATTRIBUTE_ENCRYPTED_       0x4000UL
#define INVALID_FILE_ATTRIBUTES_        0xFFFFFFFFUL
#define COINIT_APARTMENTTHREADED_       2UL

/* HRESULTs (winerror.h). */
#define S_OK_                           0x00000000UL
#define STG_E_FILENOTFOUND_             0x80030002UL
#define STG_E_INVALIDPOINTER_           0x80030009UL
#define STG_E_INVALIDPARAMETER_         0x80030057UL
#define STG_E_INVALIDNAME_              0x800300FCUL
#define STG_E_INVALIDFLAG_              0x800300FFUL
#define HRESULT_FILE_NOT_FOUND          0x80070002UL     /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
#define HRESULT_FILE_EXISTS             0x80070050UL     /* HRESULT_FROM_WIN32(ERROR_FILE_EXISTS)    */

/* Access modes (objbase.h). */
#define STGM_READ_                      0x00000000UL
#define STGM_READWRITE_                 0x00000002UL
#define STGM_SHARE_EXCLUSIVE_           0x00000010UL
#define STGM_CREATE_                    0x00001000UL
#define STGM_CONVERT_                   0x00020000UL
#define STGM_DELETEONRELEASE_           0x04000000UL
#define STGM_SIMPLE_                    0x08000000UL
#define MODE_CREATE      (STGM_CREATE_ | STGM_READWRITE_ | STGM_SHARE_EXCLUSIVE_)
#define MODE_NEW         (STGM_READWRITE_ | STGM_SHARE_EXCLUSIVE_)
#define MODE_READ        (STGM_READ_ | STGM_SHARE_EXCLUSIVE_)

#define STGFMT_STORAGE_                 0UL
#define STGFMT_DOCFILE_                 5UL
#define STATFLAG_DEFAULT_               0UL

typedef struct { DWORD Data1; USHORT Data2, Data3; BYTE Data4[8]; } IID_;
static const IID_ IidIStorage = { 0x0000000B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

typedef struct {
    USHORT  usVersion;
    USHORT  reserved;
    ULONG   ulSectorSize;
    LPCWSTR pwcsTemplateFile;
} STGOPTIONS_;

typedef struct {
    LPWSTR   pwcsName;
    DWORD    type;
    DWORD    cbSizeLow, cbSizeHigh;
    FILETIME mtime, ctime, atime;
    DWORD    grfMode, grfLocksSupported;
    IID_     clsid;
    DWORD    grfStateBits, reserved;
} STATSTG_;

/* The IStorage and IStream slots used here (objidl.h order). */
typedef struct _STORAGE_ STORAGE_;
typedef struct _STREAM_ STREAM_;
typedef struct {
    DWORD (WINAPI *QueryInterface)(STORAGE_ *, const IID_ *, void **);
    ULONG (WINAPI *AddRef)(STORAGE_ *);
    ULONG (WINAPI *Release)(STORAGE_ *);
    DWORD (WINAPI *CreateStream)(STORAGE_ *, LPCWSTR, DWORD, DWORD, DWORD, STREAM_ **);
    DWORD (WINAPI *OpenStream)(STORAGE_ *, LPCWSTR, PVOID, DWORD, DWORD, STREAM_ **);
    PVOID CreateStorage, OpenStorage, CopyTo, MoveElementTo;
    DWORD (WINAPI *Commit)(STORAGE_ *, DWORD);
    PVOID Revert, EnumElements, DestroyElement, RenameElement, SetElementTimes, SetClass, SetStateBits;
    DWORD (WINAPI *Stat)(STORAGE_ *, STATSTG_ *, DWORD);
} STORAGE_VTBL_;
struct _STORAGE_ { const STORAGE_VTBL_ *lpVtbl; };
typedef struct {
    PVOID QueryInterface, AddRef;
    ULONG (WINAPI *Release)(STREAM_ *);
    DWORD (WINAPI *Read)(STREAM_ *, PVOID, ULONG, ULONG *);
    DWORD (WINAPI *Write)(STREAM_ *, const void *, ULONG, ULONG *);
} STREAM_VTBL_;
struct _STREAM_ { const STREAM_VTBL_ *lpVtbl; };

typedef DWORD (WINAPI *PFN_StorageEx)(LPCWSTR, DWORD, DWORD, DWORD, STGOPTIONS_ *, PVOID, const IID_ *, void **);
typedef DWORD (WINAPI *PFN_StgIsStorageFile)(LPCWSTR);
typedef DWORD (WINAPI *PFN_CoInitializeEx)(PVOID, DWORD);
typedef VOID  (WINAPI *PFN_CoTaskMemFree)(PVOID);
typedef BOOL  (WINAPI *PFN_EncryptFileW)(LPCWSTR);

static PFN_StorageEx        g_create, g_open;
static PFN_StgIsStorageFile g_isStorageFile;
static PFN_CoTaskMemFree    g_taskMemFree;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15]; value >>= 4; }
    Emit(text);
}

static void EmitWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    if (text == NULL) { Emit("(null)"); return; }
    for (; *text != 0; text++) {
        unit[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(unit);
    }
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "STGOPT: PASS " : "STGOPT: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/* " name=0x..." */
static void EmitResult(const char *name, DWORD value)
{
    Emit(" "); Emit(name); Emit("="); EmitHex(value);
}

/* The base name of the module holding `address`. */
static void EmitModuleOf(const void *address)
{
    static WCHAR path[260];
    MEMORY_BASIC_INFORMATION region;
    const WCHAR *name;
    if (address == NULL || VirtualQuery(address, &region, sizeof(region)) != sizeof(region) ||
        GetModuleFileNameW((HMODULE)region.AllocationBase, path, 260) == 0) {
        Emit("(none)");
        return;
    }
    for (name = path; *name != 0; name++) {}
    while (name > path && name[-1] != '\\') name--;
    EmitWide(name);
}

/*---------------------------------------------------------------------------
  The test folder (%TEMP%\STGOPTT\) and its files.
---------------------------------------------------------------------------*/
static WCHAR g_folder[300];

static void PathOf(LPWSTR out, const char *name)
{
    int index = 0, from = 0;
    while (g_folder[index] != 0) { out[index] = g_folder[index]; index++; }
    while (name[from] != 0) out[index++] = (WCHAR)name[from++];
    out[index] = 0;
}

static BOOL MakeFolder(void)
{
    static const char leaf[] = "STGOPTT\\";
    DWORD length = GetTempPathW(260, g_folder);
    int index;
    if (length == 0 || length > 260 - sizeof(leaf)) return FALSE;
    for (index = 0; leaf[index] != 0; index++) g_folder[length + index] = (WCHAR)leaf[index];
    g_folder[length + index] = 0;
    CreateDirectoryW(g_folder, NULL);
    return TRUE;
}

static void WriteTextFile(LPCWSTR path, const char *text)
{
    DWORD length = 0, written;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS_, FILE_ATTRIBUTE_NORMAL_, NULL);
    while (text[length] != 0) length++;
    if (file != INVALID_HANDLE_VALUE) { WriteFile(file, text, length, &written, NULL); CloseHandle(file); }
}

static const WCHAR kStreamName[] = { 'E','x','W','r','a','p','p','e','r', 0 };
static const char  kStreamData[] = "STGOPTIONS version 2";
#define STREAM_DATA_LENGTH (sizeof(kStreamData) - 1)

static void Options(STGOPTIONS_ *options, USHORT version, ULONG sectorSize, LPCWSTR templateFile)
{
    options->usVersion = version;
    options->reserved = 0;
    options->ulSectorSize = sectorSize;
    options->pwcsTemplateFile = templateFile;
}

/* Write the test stream into `storage`, commit, release. */
static DWORD FillAndRelease(STORAGE_ *storage)
{
    STREAM_ *stream = NULL;
    ULONG written = 0;
    DWORD hr = storage->lpVtbl->CreateStream(storage, kStreamName, STGM_READWRITE_ | STGM_SHARE_EXCLUSIVE_,
                                             0, 0, &stream);
    if (hr == S_OK_) {
        hr = stream->lpVtbl->Write(stream, kStreamData, STREAM_DATA_LENGTH, &written);
        stream->lpVtbl->Release(stream);
        if (hr == S_OK_ && written != STREAM_DATA_LENGTH) hr = 0xFFFFFFFFUL;
    }
    if (hr == S_OK_) hr = storage->lpVtbl->Commit(storage, 0);
    storage->lpVtbl->Release(storage);
    return hr;
}

/* Whether `storage` holds the test stream; releases it. A stream written in
   simple mode is at least 4096 bytes long (the rest zeros), so the data is
   checked as the stream's start: what was written, then nothing or zeros. */
static BOOL ReadsBackAndRelease(STORAGE_ *storage)
{
    STREAM_ *stream = NULL;
    char data[STREAM_DATA_LENGTH + 16];
    ULONG got = 0, index;
    BOOL same = FALSE;
    if (storage->lpVtbl->OpenStream(storage, kStreamName, NULL, STGM_READ_ | STGM_SHARE_EXCLUSIVE_, 0,
                                    &stream) == S_OK_) {
        if (stream->lpVtbl->Read(stream, data, sizeof(data), &got) == S_OK_ && got >= STREAM_DATA_LENGTH) {
            same = TRUE;
            for (index = 0; index < got; index++)
                if (data[index] != (index < STREAM_DATA_LENGTH ? kStreamData[index] : 0)) same = FALSE;
        }
        stream->lpVtbl->Release(stream);
    }
    storage->lpVtbl->Release(storage);
    return same;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckCreateAndOpen(void)
{
    WCHAR path[320], path4096[320];
    STGOPTIONS_ options;
    STORAGE_ *storage = NULL;
    STATSTG_ statistics;
    DWORD hr, hr2, attributes;
    BOOL readBack;

    PathOf(path, "create-v2.stg");
    DeleteFileW(path);
    Options(&options, 2, 512, NULL);
    hr = g_create(path, MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage);
    hr2 = (hr == S_OK_ && storage != NULL) ? FillAndRelease(storage) : 0xFFFFFFFFUL;
    attributes = GetFileAttributesW(path);
    Verdict(hr == S_OK_ && hr2 == S_OK_ && g_isStorageFile(path) == S_OK_ &&
            attributes != INVALID_FILE_ATTRIBUTES_ && !(attributes & FILE_ATTRIBUTE_ENCRYPTED_), "create-v2");
    EmitResult("hr", hr); EmitResult("write", hr2); EmitResult("attributes", attributes); Emit("\r\n");

    Options(&options, 2, 0, NULL);
    storage = NULL;
    hr = g_open(path, MODE_READ, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage);
    readBack = (hr == S_OK_ && storage != NULL) ? ReadsBackAndRelease(storage) : FALSE;
    Verdict(hr == S_OK_ && readBack && options.ulSectorSize == 512, "open-v2");
    EmitResult("hr", hr); Emit(" sector="); EmitDecimal(options.ulSectorSize);
    Emit(readBack ? " data=read-back" : " data=missing"); Emit("\r\n");

    Options(&options, 1, 0, NULL);
    storage = NULL;
    hr = g_open(path, MODE_READ, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage);
    readBack = (hr == S_OK_ && storage != NULL) ? ReadsBackAndRelease(storage) : FALSE;
    Verdict(hr == S_OK_ && readBack && options.ulSectorSize == 512, "open-v1");
    EmitResult("hr", hr); Emit(" sector="); EmitDecimal(options.ulSectorSize); Emit("\r\n");

    /* Publisher's call: an unnamed scratch file, deleted on release. */
    Options(&options, 2, 512, NULL);
    storage = NULL;
    hr = g_create(NULL, STGM_DELETEONRELEASE_ | MODE_NEW, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage,
                  (void **)&storage);
    {
        BOOL existedWhileOpen = FALSE, goneAfterRelease = FALSE;
        WCHAR scratch[320];
        scratch[0] = 0;
        if (hr == S_OK_ && storage != NULL) {
            statistics.pwcsName = NULL;
            if (storage->lpVtbl->Stat(storage, &statistics, STATFLAG_DEFAULT_) == S_OK_ &&
                statistics.pwcsName != NULL) {
                int index = 0;
                while (statistics.pwcsName[index] != 0 && index < 319) {
                    scratch[index] = statistics.pwcsName[index];
                    index++;
                }
                scratch[index] = 0;
                g_taskMemFree(statistics.pwcsName);
                existedWhileOpen = GetFileAttributesW(scratch) != INVALID_FILE_ATTRIBUTES_;
            }
            storage->lpVtbl->Release(storage);
            goneAfterRelease = scratch[0] != 0 && GetFileAttributesW(scratch) == INVALID_FILE_ATTRIBUTES_;
        }
        Verdict(hr == S_OK_ && existedWhileOpen && goneAfterRelease, "scratch-v2");
        EmitResult("hr", hr); Emit(existedWhileOpen ? " file-while-open" : " no-file-while-open");
        Emit(goneAfterRelease ? " deleted-on-release" : " not-deleted"); Emit("\r\n");
    }

    /* 4096-byte sectors. */
    PathOf(path4096, "sector-4096.stg");
    DeleteFileW(path4096);
    Options(&options, 2, 4096, NULL);
    storage = NULL;
    hr = g_create(path4096, MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage);
    hr2 = (hr == S_OK_ && storage != NULL) ? FillAndRelease(storage) : 0xFFFFFFFFUL;
    Options(&options, 2, 0, NULL);
    storage = NULL;
    {
        DWORD opened = g_open(path4096, MODE_READ, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage,
                              (void **)&storage);
        readBack = (opened == S_OK_ && storage != NULL) ? ReadsBackAndRelease(storage) : FALSE;
        Verdict(hr == S_OK_ && hr2 == S_OK_ && opened == S_OK_ && readBack && options.ulSectorSize == 4096,
                "sector-4096");
        EmitResult("create", hr); EmitResult("open", opened); Emit(" sector="); EmitDecimal(options.ulSectorSize);
        Emit("\r\n");
    }
    DeleteFileW(path4096);
}

/* One refused call: its HRESULT must be `expected`, the result pointer NULL. */
static void ExpectRefusal(const char *check, DWORD hr, DWORD expected, STORAGE_ *storage)
{
    Verdict(hr == expected && storage == NULL, check);
    EmitResult("hr", hr); EmitResult("expected", expected); Emit("\r\n");
    if (storage != NULL) storage->lpVtbl->Release(storage);
}

static void CheckRefusals(void)
{
    static const WCHAR templateName[] = { 'x','.','t','x','t', 0 };
    WCHAR path[320], existing[320];
    STGOPTIONS_ options;
    STORAGE_ *storage;
    BYTE securityDescriptor[20];
    int index;

    for (index = 0; index < 20; index++) securityDescriptor[index] = 0;
    PathOf(path, "refused.stg");
    PathOf(existing, "create-v2.stg");
    DeleteFileW(path);

    Options(&options, 2, 512, NULL); storage = NULL;
    ExpectRefusal("v2-not-docfile",
                  g_create(path, MODE_CREATE, STGFMT_STORAGE_, 0, &options, NULL, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDPARAMETER_, storage);
    Options(&options, 2, 0, templateName); storage = NULL;
    ExpectRefusal("v2-open-template",
                  g_open(existing, MODE_READ, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDPARAMETER_, storage);
    Options(&options, 2, 1024, NULL); storage = NULL;
    ExpectRefusal("v2-sector-1024",
                  g_create(path, MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDPARAMETER_, storage);
    Options(&options, 2, 512, NULL); options.reserved = 1; storage = NULL;
    ExpectRefusal("v2-reserved",
                  g_create(path, MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDPARAMETER_, storage);
    Options(&options, 3, 512, NULL); storage = NULL;
    ExpectRefusal("v3",
                  g_create(path, MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDPARAMETER_, storage);
    /* Windows XP's order: the result pointer, the security descriptor, the
       name (opening), the attributes, the access mode -- each before the
       block (here a version-2 block XP refuses for a non-compound format). */
    Options(&options, 2, 512, NULL); storage = NULL;
    ExpectRefusal("order-mode",
                  g_create(path, STGM_CREATE_ | STGM_READ_ | STGM_SHARE_EXCLUSIVE_, STGFMT_STORAGE_, 0, &options,
                           NULL, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDFLAG_, storage);
    storage = NULL;
    ExpectRefusal("order-attributes",
                  g_create(path, MODE_CREATE, STGFMT_STORAGE_, 1, &options, NULL, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDFLAG_, storage);
    storage = NULL;
    ExpectRefusal("order-security",
                  g_create(path, STGM_CREATE_ | STGM_READ_ | STGM_SHARE_EXCLUSIVE_, STGFMT_STORAGE_, 0, &options,
                           securityDescriptor, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDPARAMETER_, storage);
    ExpectRefusal("order-result-pointer",
                  g_create(path, MODE_CREATE, STGFMT_STORAGE_, 0, &options, NULL, &IidIStorage, NULL),
                  STG_E_INVALIDPOINTER_, NULL);
    Options(&options, 2, 0, templateName); storage = NULL;
    ExpectRefusal("order-name",
                  g_open(NULL, MODE_READ, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDNAME_, storage);
    Options(&options, 2, 0, NULL); storage = NULL;
    ExpectRefusal("open-v2-create-flag",
                  g_open(existing, MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage),
                  STG_E_INVALIDPARAMETER_, storage);
    DeleteFileW(path);
}

static void CheckTemplates(void)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    WCHAR missing[320], plain[320], encrypted[320], made[320];
    STGOPTIONS_ options;
    STORAGE_ *storage = NULL;
    PFN_EncryptFileW encryptFile;
    DWORD hr, hr2, attributes;
    BOOL readBack;

    PathOf(missing, "no-such-template.txt");
    PathOf(plain, "template-plain.txt");
    PathOf(encrypted, "template-encrypted.txt");
    PathOf(made, "templated.stg");
    DeleteFileW(missing);
    DeleteFileW(made);

    Options(&options, 2, 512, missing);
    hr = g_create(made, MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage);
    ExpectRefusal("template-missing", hr, HRESULT_FILE_NOT_FOUND, storage);
    DeleteFileW(made);

    WriteTextFile(plain, "plain template");
    Options(&options, 2, 512, plain);
    storage = NULL;
    hr = g_create(made, MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage);
    hr2 = (hr == S_OK_ && storage != NULL) ? FillAndRelease(storage) : 0xFFFFFFFFUL;
    attributes = GetFileAttributesW(made);
    Verdict(hr == S_OK_ && hr2 == S_OK_ && attributes != INVALID_FILE_ATTRIBUTES_ &&
            !(attributes & FILE_ATTRIBUTE_ENCRYPTED_), "template-plain");
    EmitResult("hr", hr); EmitResult("attributes", attributes); Emit("\r\n");
    DeleteFileW(made);

    /* Word's call when it saves a 97-2003 document (simple mode, the
       document as the template) on an ordinary, unencrypted document. */
    storage = NULL;
    hr = g_create(made, STGM_SIMPLE_ | MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage,
                  (void **)&storage);
    hr2 = (hr == S_OK_ && storage != NULL) ? FillAndRelease(storage) : 0xFFFFFFFFUL;
    attributes = GetFileAttributesW(made);
    {
        STGOPTIONS_ readOptions;
        Options(&readOptions, 1, 0, NULL);
        storage = NULL;
        readBack = g_open(made, MODE_READ, STGFMT_DOCFILE_, 0, &readOptions, NULL, &IidIStorage,
                          (void **)&storage) == S_OK_ && storage != NULL && ReadsBackAndRelease(storage);
    }
    Verdict(hr == S_OK_ && hr2 == S_OK_ && attributes != INVALID_FILE_ATTRIBUTES_ &&
            !(attributes & FILE_ATTRIBUTE_ENCRYPTED_) && readBack, "template-plain-simple");
    EmitResult("hr", hr); EmitResult("write", hr2); EmitResult("attributes", attributes); Emit("\r\n");
    DeleteFileW(made);

    /* An EFS-encrypted template, where the test folder can be encrypted. */
    DeleteFileW(encrypted);
    WriteTextFile(encrypted, "encrypted template");
    encryptFile = (PFN_EncryptFileW)GetProcAddress(LoadLibraryW(advapiName), "EncryptFileW");
    if (encryptFile == NULL || !encryptFile(encrypted) ||
        !(GetFileAttributesW(encrypted) & FILE_ATTRIBUTE_ENCRYPTED_)) {
        Emit("STGOPT: INFO template-encrypted skipped: EncryptFileW error ");
        EmitDecimal(GetLastError()); Emit("\r\n");
        DeleteFileW(plain);
        DeleteFileW(encrypted);
        return;
    }

    Options(&options, 2, 512, encrypted);
    storage = NULL;
    hr = g_create(made, MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage);
    hr2 = (hr == S_OK_ && storage != NULL) ? FillAndRelease(storage) : 0xFFFFFFFFUL;
    attributes = GetFileAttributesW(made);
    storage = NULL;
    Options(&options, 1, 0, NULL);
    readBack = g_open(made, MODE_READ, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage) == S_OK_ &&
               storage != NULL && ReadsBackAndRelease(storage);
    Verdict(hr == S_OK_ && hr2 == S_OK_ && attributes != INVALID_FILE_ATTRIBUTES_ &&
            (attributes & FILE_ATTRIBUTE_ENCRYPTED_) && readBack, "template-encrypted");
    EmitResult("hr", hr); EmitResult("write", hr2); EmitResult("attributes", attributes);
    Emit(readBack ? " data=read-back" : " data=missing"); Emit("\r\n");

    /* Word's own call when it saves a 97-2003 document: a simple-mode
       compound file with the document as the template. */
    DeleteFileW(made);
    Options(&options, 2, 512, encrypted);
    storage = NULL;
    hr = g_create(made, STGM_SIMPLE_ | MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage,
                  (void **)&storage);
    hr2 = (hr == S_OK_ && storage != NULL) ? FillAndRelease(storage) : 0xFFFFFFFFUL;
    attributes = GetFileAttributesW(made);
    storage = NULL;
    Options(&options, 1, 0, NULL);
    readBack = g_open(made, MODE_READ, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage) == S_OK_ &&
               storage != NULL && ReadsBackAndRelease(storage);
    Verdict(hr == S_OK_ && hr2 == S_OK_ && attributes != INVALID_FILE_ATTRIBUTES_ &&
            (attributes & FILE_ATTRIBUTE_ENCRYPTED_) && readBack, "template-encrypted-simple");
    EmitResult("hr", hr); EmitResult("write", hr2); EmitResult("attributes", attributes);
    Emit(readBack ? " data=read-back" : " data=missing"); Emit("\r\n");

    /* The same name again, without STGM_CREATE: the file exists. */
    Options(&options, 2, 512, encrypted);
    storage = NULL;
    hr = g_create(made, MODE_NEW, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage, (void **)&storage);
    ExpectRefusal("template-encrypted-exists", hr, HRESULT_FILE_EXISTS, storage);
    DeleteFileW(made);

    /* STGM_CONVERT: XP starts the empty encrypted file it made afresh --
       S_OK, no "CONTENTS" stream (nothing was converted). */
    storage = NULL;
    hr = g_create(made, STGM_CONVERT_ | MODE_NEW, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage,
                  (void **)&storage);
    attributes = GetFileAttributesW(made);
    {
        static const WCHAR contentsName[] = { 'C','O','N','T','E','N','T','S', 0 };
        STREAM_ *contents = NULL;
        DWORD found = storage != NULL
            ? storage->lpVtbl->OpenStream(storage, contentsName, NULL, STGM_READ_ | STGM_SHARE_EXCLUSIVE_, 0,
                                          &contents)
            : 0xFFFFFFFFUL;
        if (contents != NULL) contents->lpVtbl->Release(contents);
        Verdict(hr == S_OK_ && storage != NULL && (attributes & FILE_ATTRIBUTE_ENCRYPTED_) &&
                attributes != INVALID_FILE_ATTRIBUTES_ && found == STG_E_FILENOTFOUND_,
                "template-encrypted-convert");
        EmitResult("hr", hr); EmitResult("attributes", attributes); EmitResult("contents-stream", found);
        Emit("\r\n");
    }
    if (storage != NULL) storage->lpVtbl->Release(storage);
    DeleteFileW(made);

    /* STGM_DELETEONRELEASE: Windows XP creates it; ExWrapper refuses it
       (documented in modules/exole/exole_storage.c). */
    storage = NULL;
    hr = g_create(made, STGM_DELETEONRELEASE_ | MODE_CREATE, STGFMT_DOCFILE_, 0, &options, NULL, &IidIStorage,
                  (void **)&storage);
    attributes = GetFileAttributesW(made);
    if (storage != NULL) storage->lpVtbl->Release(storage);
    Verdict((hr == S_OK_ && (attributes & FILE_ATTRIBUTE_ENCRYPTED_) && attributes != INVALID_FILE_ATTRIBUTES_ &&
             GetFileAttributesW(made) == INVALID_FILE_ATTRIBUTES_) ||
            (hr == STG_E_INVALIDFLAG_ && attributes == INVALID_FILE_ATTRIBUTES_), "template-encrypted-deleteonrelease");
    EmitResult("hr", hr); EmitResult("attributes-while-open", attributes);
    Emit(hr == S_OK_ ? " (Windows XP's answer)" : " (ExWrapper's documented refusal)"); Emit("\r\n");
    DeleteFileW(made);

    DeleteFileW(plain);
    DeleteFileW(encrypted);
}

static int RunChecks(void)
{
    static const WCHAR ole32Name[] = { 'o','l','e','3','2','.','d','l','l', 0 };
    HMODULE ole32 = LoadLibraryW(ole32Name);
    PFN_CoInitializeEx initialize;

    Emit("STGOPT: START\r\n");
    g_create = (PFN_StorageEx)GetProcAddress(ole32, "StgCreateStorageEx");
    g_open = (PFN_StorageEx)GetProcAddress(ole32, "StgOpenStorageEx");
    g_isStorageFile = (PFN_StgIsStorageFile)GetProcAddress(ole32, "StgIsStorageFile");
    g_taskMemFree = (PFN_CoTaskMemFree)GetProcAddress(ole32, "CoTaskMemFree");
    initialize = (PFN_CoInitializeEx)GetProcAddress(ole32, "CoInitializeEx");
    Verdict(g_create != NULL && g_open != NULL && g_isStorageFile != NULL && g_taskMemFree != NULL &&
            initialize != NULL, "exports");
    Emit(" StgCreateStorageEx in "); EmitModuleOf((const void *)g_create);
    Emit(", StgOpenStorageEx in "); EmitModuleOf((const void *)g_open); Emit("\r\n");
    if (g_create != NULL && g_open != NULL && g_isStorageFile != NULL && g_taskMemFree != NULL &&
        initialize != NULL && MakeFolder()) {
        initialize(NULL, COINIT_APARTMENTTHREADED_);
        CheckCreateAndOpen();
        CheckRefusals();
        CheckTemplates();
    }
    Emit("STGOPT: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    return g_failed;
}

void __stdcall start(void) { ExitProcess((UINT)RunChecks()); }
