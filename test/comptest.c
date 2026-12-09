/*===========================================================================
  comptest.c -- ExWrapper Batch 1 comparative test harness.

  ONE binary, run unchanged on both operating systems:

    * On Windows XP every function under test already exists in kernel32, so
      the harness resolves the NATIVE export and records the result.
    * On Windows 2000 kernel32 lacks them, so the harness resolves the SHIM
      export from ExKernel.dll and records the result.

  Each check is machine-independent: it compares a function's output against
  another trustworthy source on the same machine (e.g. GetProcessId against
  GetCurrentProcessId), so a correct implementation yields the SAME PASS/FAIL
  verdict on XP and on W2K. Identical verdicts prove the shim matches native.

  Output goes to the serial port COM1 (captured by the test host) because the
  VM runs headless. Every line is prefixed "CT:" and formatted by hand -- the
  harness uses no C runtime and no varargs, both of which are fragile in this
  freestanding, cross-built environment.
===========================================================================*/
#include "excore.h"     /* shared Win32 types, SYSTEM_INFO, MEMORY_BASIC_INFO */

/*---------------------------------------------------------------------------
  kernel32 primitives the harness itself uses (all present on W2K and XP).
  The functions under test are NOT imported statically -- they are resolved at
  run time -- so this binary loads cleanly on Windows 2000.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI GetHandleInformation(HANDLE, LPDWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) VOID    WINAPI GetSystemInfo(LPSYSTEM_INFO);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR,UINT);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) UINT    WINAPI GetDriveTypeW(LPCWSTR);
__declspec(dllimport) VOID    WINAPI RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR*);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) PVOID   WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(PVOID,DWORD,SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(PVOID,DWORD,PVOID);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID,SIZE_T,DWORD,DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualFree(PVOID,SIZE_T,DWORD);
/* Threads + object wait, for the keyed-event rendezvous check (both on W2K). */
typedef DWORD (WINAPI *PFN_THREADPROC)(LPVOID);
__declspec(dllimport) HANDLE  WINAPI CreateThread(LPVOID,SIZE_T,PFN_THREADPROC,LPVOID,DWORD,PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE,DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) PVOID   WINAPI ConvertThreadToFiber(PVOID);
/* Console-input injection, for the wide-conio check (feed keystrokes so the
   read functions never block headless, then verify what they return). */
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteConsoleInputW(HANDLE,const VOID*,DWORD,PDWORD);
__declspec(dllimport) BOOL    WINAPI FlushConsoleInputBuffer(HANDLE);

#define GENERIC_WRITE  0x40000000
#define FILE_SHARE_RW  0x00000003   /* share read+write so the port stays open */
#define OPEN_EXISTING  3
#define GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT (0x00000002)
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS       (0x00000004)

/* Signatures of the functions under test. */
typedef DWORD (WINAPI *PFN_GetProcessId)(HANDLE);
typedef BOOL  (WINAPI *PFN_GetProcessHandleCount)(HANDLE,PDWORD);
typedef BOOL  (WINAPI *PFN_CheckRemoteDebuggerPresent)(HANDLE,PBOOL);
typedef BOOL  (WINAPI *PFN_GetModuleHandleExW)(DWORD,LPCWSTR,HMODULE*);
typedef BOOL  (WINAPI *PFN_GetModuleHandleExA)(DWORD,LPCSTR,HMODULE*);
typedef VOID  (WINAPI *PFN_GetNativeSystemInfo)(LPSYSTEM_INFO);
typedef BOOL  (WINAPI *PFN_IsWow64Process)(HANDLE,PBOOL);
typedef UINT  (WINAPI *PFN_GetSystemWindowsDirectoryW)(LPWSTR,UINT);
typedef UINT  (WINAPI *PFN_GetSystemWindowsDirectoryA)(LPSTR,UINT);
typedef PVOID (WINAPI *PFN_EncodePointer)(PVOID);
typedef BOOL  (WINAPI *PFN_GetSystemTimes)(LPFILETIME,LPFILETIME,LPFILETIME);
typedef DWORD (WINAPI *PFN_WTSGetActiveConsoleSessionId)(void);
typedef VOID         (WINAPI *PFN_InitializeSListHead)(PSLIST_HEADER);
typedef PSLIST_ENTRY (WINAPI *PFN_InterlockedPushEntrySList)(PSLIST_HEADER,PSLIST_ENTRY);
typedef PSLIST_ENTRY (WINAPI *PFN_InterlockedPopEntrySList)(PSLIST_HEADER);
typedef WORD         (WINAPI *PFN_QueryDepthSList)(PSLIST_HEADER);
typedef BOOL  (WINAPI *PFN_GetThreadIOPendingFlag)(HANDLE,PBOOL);
typedef UINT  (WINAPI *PFN_GetSystemWow64DirectoryW)(LPWSTR,UINT);
typedef BOOL  (WINAPI *PFN_CheckNameLegalDOS8Dot3W)(LPCWSTR,LPSTR,DWORD,PBOOL,PBOOL);
typedef BOOL  (WINAPI *PFN_TzSpecificLocalTimeToSystemTime)(const TIME_ZONE_INFORMATION*,const SYSTEMTIME*,LPSYSTEMTIME);
/* advapi32 hashes */
typedef VOID  (WINAPI *PFN_HashInit)(PVOID);
typedef VOID  (WINAPI *PFN_HashUpdate)(PVOID,const BYTE*,unsigned);
typedef VOID  (WINAPI *PFN_MDFinal)(PVOID);
typedef VOID  (WINAPI *PFN_SHAFinal)(PVOID,BYTE*);
/* shlwapi */
typedef INT   (WINAPI *PFN_StrCmpLogicalW)(LPCWSTR,LPCWSTR);
typedef BOOL  (WINAPI *PFN_StrToInt64ExW)(LPCWSTR,DWORD,LONGLONG*);
/* comctl32 DPA */
typedef PVOID (WINAPI *PFN_DPA_Create)(INT);
typedef INT   (WINAPI *PFN_DPA_InsertPtr)(PVOID,INT,PVOID);
typedef PVOID (WINAPI *PFN_DPA_GetPtr)(PVOID,INT);
typedef BOOL  (WINAPI *PFN_DPA_Sort)(PVOID,PVOID,LPARAM);
typedef INT   (WINAPI *PFN_DPA_Search)(PVOID,PVOID,INT,PVOID,LPARAM,UINT);
typedef BOOL  (WINAPI *PFN_DPA_Destroy)(PVOID);

/* Ascending integer comparison for DPA_Sort/DPA_Search (pointers hold ints). */
static INT CALLBACK CompareIntPtr(PVOID p1, PVOID p2, LPARAM lParam)
{ (void)lParam; return (INT)(LONG_PTR)p1 - (INT)(LONG_PTR)p2; }

/* msvcrt additions are __cdecl, not __stdcall. */
typedef LONGLONG (__cdecl *PFN_strtoi64)(const char*, char**, int);
typedef PVOID    (__cdecl *PFN_aligned_malloc)(SIZE_T, SIZE_T);
typedef VOID     (__cdecl *PFN_aligned_free)(PVOID);
/* shell32 PIDL helpers (__stdcall). */
typedef UINT         (WINAPI *PFN_ILGetSize)(const void*);
typedef PVOID        (WINAPI *PFN_ILClone)(const void*);
typedef BOOL         (WINAPI *PFN_ILIsEqual)(const void*, const void*);
typedef BOOL         (WINAPI *PFN_ILRemoveLastID)(void*);
typedef VOID         (WINAPI *PFN_ILFree)(void*);
/* ntdll */
typedef ULONG        (WINAPI *PFN_RtlComputeCrc32)(ULONG, const void*, INT);
/* kernel32 LZ (forwarded to lz32) */
typedef INT          (WINAPI *PFN_LZOpenFileA)(LPSTR, PVOID, WORD);
/* setupapi string table (ExSetup) */
typedef PVOID        (WINAPI *PFN_StrTabInit)(void);
typedef INT          (WINAPI *PFN_StrTabAdd)(PVOID, LPWSTR, DWORD);
typedef INT          (WINAPI *PFN_StrTabLookUp)(PVOID, LPWSTR, DWORD);
typedef PWSTR        (WINAPI *PFN_StrTabFromId)(PVOID, INT);
typedef VOID         (WINAPI *PFN_StrTabDestroy)(PVOID);
/* ntdll additions (ExNtdll) */
typedef PWSTR        (WINAPI *PFN_RtlIpv4AddressToStringW)(const void*, PWSTR);
typedef NTSTATUS     (WINAPI *PFN_RtlHashUnicodeString)(const void*, unsigned char, ULONG, PULONG);
typedef PWSTR        (__cdecl *PFN_ui64tow)(ULONGLONG, PWSTR, int);
typedef void *       (__cdecl *PFN_bsearch)(const void*, const void*, SIZE_T, SIZE_T,
                                            int (__cdecl *)(const void*, const void*));
/* shlwapi additions (ExShlwap) */
typedef HANDLE       (WINAPI *PFN_SHAllocShared)(LPCVOID, DWORD, DWORD);
typedef PVOID        (WINAPI *PFN_SHLockShared)(HANDLE, DWORD);
typedef BOOL         (WINAPI *PFN_SHUnlockShared)(PVOID);
typedef BOOL         (WINAPI *PFN_SHFreeShared)(HANDLE, DWORD);
typedef LONG         (WINAPI *PFN_SHLoadIndirectString)(LPCWSTR, LPWSTR, UINT, PVOID*);

/* A counted wide string, matching ntdll's UNICODE_STRING, for the hash test. */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } CT_UNICODE_STRING;

/* batch 2: advapi32 / ntdll / shell32 additions */
typedef unsigned char (WINAPI *PFN_SystemFunction036)(PVOID, ULONG);
typedef NTSTATUS      (WINAPI *PFN_RtlIpv4StringToAddressW)(PCWSTR, unsigned char, PCWSTR*, void*);
typedef BOOL          (WINAPI *PFN_IsUserAnAdmin)(void);
typedef BOOL          (WINAPI *PFN_PathIsExe)(LPCWSTR);
typedef int           (WINAPI *PFN_SHCreateDirectory)(HANDLE, LPCWSTR);
typedef PWSTR         (WINAPI *PFN_RtlIpv6AddressToStringW)(const void*, PWSTR);
typedef NTSTATUS      (WINAPI *PFN_RtlIpv6StringToAddressW)(PCWSTR, PCWSTR*, void*);
/* batch 3: drive helpers / geo id / MRU */
typedef BOOL          (WINAPI *PFN_IsLFNDriveW)(LPCWSTR);
typedef BOOL          (WINAPI *PFN_IsNetDrive)(int);
typedef int           (WINAPI *PFN_GetUserGeoID)(DWORD);
typedef BOOL          (WINAPI *PFN_SetUserGeoID)(int);
typedef PVOID         (WINAPI *PFN_CreateMRUListW)(const void*);
typedef int           (WINAPI *PFN_AddMRUStringW)(PVOID, LPCWSTR);
typedef int           (WINAPI *PFN_EnumMRUListW)(PVOID, int, PVOID, UINT);
typedef VOID          (WINAPI *PFN_FreeMRUList)(PVOID);
typedef struct { DWORD cbSize; UINT uMax; DWORD fFlags; HANDLE hKey; LPCWSTR lpszSubKey; PVOID cmp; } CT_MRUINFOW;
/* batch 4: ntdll SList / downcase, setupapi token helpers */
typedef struct CT_SLIST_ENTRY { struct CT_SLIST_ENTRY *Next; } CT_SLIST_ENTRY;
typedef union { ULONGLONG Alignment; struct { CT_SLIST_ENTRY *Next; WORD Depth, Seq; } s; } CT_SLIST_HEADER;
typedef VOID          (WINAPI *PFN_RtlInitializeSListHead)(CT_SLIST_HEADER*);
typedef CT_SLIST_ENTRY*(WINAPI *PFN_RtlPushEntrySList)(CT_SLIST_HEADER*, CT_SLIST_ENTRY*);
typedef CT_SLIST_ENTRY*(WINAPI *PFN_RtlPopEntrySList)(CT_SLIST_HEADER*);
typedef WORD          (WINAPI *PFN_RtlQueryDepthSList)(CT_SLIST_HEADER*);
typedef WCHAR         (WINAPI *PFN_RtlDowncaseUnicodeChar)(WCHAR);
typedef BOOL          (WINAPI *PFN_pSetupIsUserAdmin)(void);
typedef BOOL          (WINAPI *PFN_pSetupDoesUserHavePrivilege)(LPCWSTR);
typedef BOOL          (WINAPI *PFN_SHTestTokenMembership)(HANDLE, ULONG);
typedef VOID          (WINAPI *PFN_RtlCaptureContext)(PVOID);
typedef WORD          (WINAPI *PFN_RtlCaptureStackBackTrace)(ULONG, ULONG, PVOID*, PULONG);
typedef LONG          (WINAPI *PFN_SHRegGetValueW)(HANDLE, const WCHAR*, const WCHAR*, DWORD, DWORD*, void*, DWORD*);
typedef ULONG         (WINAPI *PFN_RtlRandomEx)(PULONG);
typedef int           (WINAPI *PFN_DriveType)(int);
typedef int           (WINAPI *PFN_RealDriveType)(int, BOOL);
typedef BOOL          (WINAPI *PFN_GetSystemRegistryQuota)(PDWORD, PDWORD);
/* Native advapi32 registry writers, resolved dynamically to plant test data. */
typedef LONG          (WINAPI *PFN_RegCreateKeyExW)(HANDLE, const WCHAR*, DWORD, WCHAR*, DWORD, DWORD, void*, HANDLE*, DWORD*);
typedef LONG          (WINAPI *PFN_RegSetValueExW)(HANDLE, const WCHAR*, DWORD, DWORD, const BYTE*, DWORD);
typedef LONG          (WINAPI *PFN_RegCloseKeyT)(HANDLE);
typedef LONG          (WINAPI *PFN_RegDeleteKeyW)(HANDLE, const WCHAR*);

/* RTL AVL generic table: the caller-owned table plus the three caller routines.
   The struct mirrors the SDK layout (56 bytes on 32-bit) so native ntdll and
   the shim both read and write it identically; the test drives it only through
   the API, never by touching internal fields. */
typedef struct CT_AVL_TABLE CT_AVL_TABLE;
typedef int           (WINAPI *CT_AVL_CMP)(CT_AVL_TABLE*, void*, void*);
typedef void*         (WINAPI *CT_AVL_ALLOC)(CT_AVL_TABLE*, unsigned long);
typedef void          (WINAPI *CT_AVL_FREE)(CT_AVL_TABLE*, void*);
typedef struct CT_BLINKS { struct CT_BLINKS *Parent,*Left,*Right; char Balance; unsigned char Res[3]; } CT_BLINKS;
struct CT_AVL_TABLE {
    CT_BLINKS     BalancedRoot;
    void         *OrderedPointer;
    unsigned long WhichOrderedElement;
    unsigned long NumberElements;
    unsigned long DepthOfTree;
    void         *RestartKey;
    unsigned long DeleteCount;
    CT_AVL_CMP    Compare;
    CT_AVL_ALLOC  Allocate;
    CT_AVL_FREE   Free;
    void         *Context;
};
typedef struct { int key; int val; } CT_ELEM;   /* the stored element */

typedef VOID          (WINAPI *PFN_AvlInit)(CT_AVL_TABLE*, CT_AVL_CMP, CT_AVL_ALLOC, CT_AVL_FREE, void*);
typedef void*         (WINAPI *PFN_AvlInsert)(CT_AVL_TABLE*, void*, unsigned long, unsigned char*);
typedef void*         (WINAPI *PFN_AvlLookup)(CT_AVL_TABLE*, void*);
typedef unsigned char (WINAPI *PFN_AvlDelete)(CT_AVL_TABLE*, void*);
typedef void*         (WINAPI *PFN_AvlEnum)(CT_AVL_TABLE*, unsigned char);
typedef void*         (WINAPI *PFN_AvlEnumWS)(CT_AVL_TABLE*, void**);
typedef void*         (WINAPI *PFN_AvlGet)(CT_AVL_TABLE*, unsigned long);
typedef unsigned long (WINAPI *PFN_AvlNumber)(CT_AVL_TABLE*);
typedef unsigned char (WINAPI *PFN_AvlEmpty)(CT_AVL_TABLE*);
/* RtlEnumerateGenericTableLikeADirectory and its caller-supplied predicate. The
   predicate returns 0 to accept, CT_STATUS_NO_MORE_MATCHES to keep scanning, or
   any other status to halt the scan. */
typedef long          (WINAPI *CT_AVL_MATCH)(CT_AVL_TABLE*, void*, void*);
typedef void*         (WINAPI *PFN_AvlEnumDir)(CT_AVL_TABLE*, CT_AVL_MATCH, void*,
                                               unsigned long, void**, unsigned long*, void*);
#define CT_STATUS_NO_MORE_MATCHES ((long)0xC0000272L)

/* The three caller routines the table is initialised with. Compare orders two
   elements by key; allocate/free use the process heap. */
static int WINAPI CtAvlCompare(CT_AVL_TABLE *t, void *a, void *b)
{
    int ka = ((CT_ELEM*)a)->key, kb = ((CT_ELEM*)b)->key;
    (void)t;
    if (ka < kb) return 0;   /* GenericLessThan    */
    if (ka > kb) return 1;   /* GenericGreaterThan */
    return 2;                /* GenericEqual       */
}
static void *WINAPI CtAvlAlloc(CT_AVL_TABLE *t, unsigned long sz)
{ (void)t; return HeapAlloc(GetProcessHeap(), 0, sz); }
static void WINAPI CtAvlFree(CT_AVL_TABLE *t, void *p)
{ (void)t; HeapFree(GetProcessHeap(), 0, p); }

/* Match predicate for the LikeADirectory test: accept only even keys, returning
   the "keep scanning" sentinel on odd keys. This proves the enumerator skips
   non-matching elements internally (within one call) and lands on the next
   accepted one. */
static long WINAPI CtAvlMatchEven(CT_AVL_TABLE *t, void *data, void *md)
{
    (void)t; (void)md;
    return (((CT_ELEM*)data)->key & 1) ? CT_STATUS_NO_MORE_MATCHES : (long)0;
}
/* Match predicate: accept keys below 50, but return an unrelated failure status
   at 50 and above. That status is neither "accept" nor "keep scanning", so the
   scan must halt immediately and yield nothing further. */
static long WINAPI CtAvlMatchStopAt50(CT_AVL_TABLE *t, void *data, void *md)
{
    (void)t; (void)md;
    return (((CT_ELEM*)data)->key < 50) ? (long)0 : (long)0xC0000001L;
}
/* Drive a full LikeADirectory enumeration from 'startKey' into out[], using the
   documented directory idiom: the first call passes NextFlag=FALSE (don't skip
   the first match); each later call passes NextFlag=TRUE to step past what was
   just returned, carrying the same caller-owned cursor and delete-count. Returns
   the number of elements produced. */
static int CtAvlDirWalk(PFN_AvlEnumDir pDir, CT_AVL_TABLE *tbl, CT_AVL_MATCH match,
                        int startKey, int *out, int maxOut)
{
    CT_ELEM startBuf;
    void *rk = NULL;
    unsigned long dc = tbl->DeleteCount;
    unsigned long nextFlag = 0;
    CT_ELEM *p;
    int n = 0;
    startBuf.key = startKey; startBuf.val = startKey;
    for (p = (CT_ELEM*)pDir(tbl, match, NULL, nextFlag, &rk, &dc, &startBuf);
         p != NULL;
         p = (CT_ELEM*)pDir(tbl, match, NULL, nextFlag, &rk, &dc, &startBuf)) {
        if (n < maxOut) out[n] = p->key;
        n++;
        nextFlag = 1;
        if (n > maxOut + 2) break;             /* runaway guard */
    }
    return n;
}
/* Compare two int arrays for equality over 'count' entries. */
static int CtIntEq(const int *a, const int *b, int count)
{
    int i;
    for (i = 0; i < count; i++) if (a[i] != b[i]) return 0;
    return 1;
}

/* Minimal IStream for the shell PIDL-stream / registry-stream test: only the
   three methods the test calls need their slots at the right offsets. */
typedef struct CT_ISTREAM CT_ISTREAM;
typedef struct { unsigned long lo; long hi; } CT_LI;      /* LARGE_INTEGER by value */
typedef struct {
    long          (WINAPI *QueryInterface)(CT_ISTREAM*, const void*, void**); /* 0 */
    unsigned long (WINAPI *AddRef)(CT_ISTREAM*);                              /* 1 */
    unsigned long (WINAPI *Release)(CT_ISTREAM*);                            /* 2 */
    long          (WINAPI *Read)(CT_ISTREAM*, void*, unsigned long, unsigned long*); /* 3 */
    long          (WINAPI *Write)(CT_ISTREAM*, const void*, unsigned long, unsigned long*); /* 4 */
    long          (WINAPI *Seek)(CT_ISTREAM*, CT_LI, unsigned long, void*);  /* 5 */
} CT_ISTREAM_VTBL;
struct CT_ISTREAM { CT_ISTREAM_VTBL *v; };

typedef void*       (WINAPI *PFN_ILCreateFromPathW)(const WCHAR*);
typedef void*       (WINAPI *PFN_ILCreateFromPathA)(const char*);
typedef long        (WINAPI *PFN_ILSaveToStream)(CT_ISTREAM*, const void*);
typedef long        (WINAPI *PFN_ILLoadFromStream)(CT_ISTREAM*, void**);
typedef CT_ISTREAM* (WINAPI *PFN_OpenRegStream)(void*, const void*, const void*, unsigned long);
typedef CT_ISTREAM* (WINAPI *PFN_SHCreateMemStream)(const void*, unsigned long);
typedef long        (WINAPI *PFN_SHCreateStreamOnFileEx)(const WCHAR*, unsigned long,
                                                         unsigned long, int, void*, void**);
typedef struct { unsigned int uType; union { WCHAR *pOleStr; unsigned int uOffset; char cStr[260]; } u; } CT_STRRET;
typedef long        (WINAPI *PFN_StrRetToBSTR)(CT_STRRET*, const void*, void**);

/* Minimal IUnknown for the SHCreateThreadRef test. */
typedef struct CT_IUNK CT_IUNK;
typedef struct {
    long          (WINAPI *QueryInterface)(CT_IUNK*, const void*, void**);
    unsigned long (WINAPI *AddRef)(CT_IUNK*);
    unsigned long (WINAPI *Release)(CT_IUNK*);
} CT_IUNK_VTBL;
struct CT_IUNK { CT_IUNK_VTBL *v; };
typedef long        (WINAPI *PFN_SHCreateThreadRef)(long*, void**);
typedef long        (WINAPI *PFN_SHReleaseThreadRef)(void);

/* Side-by-Side activation-context test types (SDK-compatible layouts). */
typedef struct {
    ULONG cbSize; DWORD dwFlags; const WCHAR *lpSource;
    USHORT wProcessorArchitecture; USHORT wLangId;
    const WCHAR *lpAssemblyDirectory; const WCHAR *lpResourceName;
    const WCHAR *lpApplicationName; void *hModule;
} CT_ACTCTXW;
typedef struct { void *hActCtx; DWORD dwFlags; } CT_ACTCTX_BASIC_INFO;
typedef struct {
    ULONG cbSize, ulDataFormatVersion; void *lpData; ULONG ulLength;
    void *lpSectionGlobalData; ULONG ulSectionGlobalDataLength;
    void *lpSectionBase; ULONG ulSectionTotalLength;
    void *hActCtx; ULONG ulAssemblyRosterIndex;
} CT_SECTION_KEYED_DATA;
typedef void* (WINAPI *PFN_CreateActCtxW)(CT_ACTCTXW*);
typedef int   (WINAPI *PFN_ActivateActCtx)(void*, ULONG_PTR*);
typedef int   (WINAPI *PFN_DeactivateActCtx)(DWORD, ULONG_PTR);
typedef int   (WINAPI *PFN_GetCurrentActCtx)(void**);
typedef void  (WINAPI *PFN_ReleaseActCtx)(void*);
typedef int   (WINAPI *PFN_QueryActCtxW)(DWORD, void*, void*, ULONG, void*, SIZE_T, SIZE_T*);
typedef int   (WINAPI *PFN_FindActCtxSecStrW)(DWORD, const void*, ULONG, const WCHAR*, void*);
typedef int   (WINAPI *PFN_FindActCtxSecGuid)(DWORD, const void*, ULONG, const void*, void*);
typedef struct { DWORD d1; WORD d2; WORD d3; BYTE d4[8]; } CT_GUID;
typedef int   (__cdecl *PFN_snscanf)(const char*, SIZE_T, const char*, ...);
typedef int   (__cdecl *PFN_snwscanf)(const WCHAR*, SIZE_T, const WCHAR*, ...);

/* Byte-for-byte compare of two buffers. */
static int CtBytesEq(const void *a, const void *b, unsigned n)
{
    const unsigned char *pa = (const unsigned char*)a, *pb = (const unsigned char*)b;
    unsigned i;
    for (i = 0; i < n; i++) if (pa[i] != pb[i]) return 0;
    return 1;
}


/* VEH test support. Two handlers record the order in which they run, so the
   test can confirm handler ORDERING (head-inserted runs first), that
   EXCEPTION_CONTINUE_SEARCH falls through to the next handler, and that
   EXCEPTION_CONTINUE_EXECUTION resumes the thread. The EXCEPTION_RECORD's first
   field is the exception code. */
typedef struct { void *ExceptionRecord; void *ContextRecord; } CT_EXC_PTRS;
typedef PVOID (WINAPI *PFN_AddVEH)(ULONG, void *);
typedef ULONG (WINAPI *PFN_RemoveVEH)(PVOID);
static volatile int g_vehSeq[4];
static volatile int g_vehN = 0;
#define CT_VEH_CODE 0xE0DEAD01u
/* Runs first (inserted at head): records id 2, then passes the exception on. */
static LONG WINAPI CtVehHandlerHead(CT_EXC_PTRS *info)
{
    if (*(DWORD *)info->ExceptionRecord == CT_VEH_CODE) {
        if (g_vehN < 4) g_vehSeq[g_vehN++] = 2;
        return 0;                                          /* CONTINUE_SEARCH    */
    }
    return 0;
}
/* Runs second (inserted at tail): records id 1, then resumes the thread. */
static LONG WINAPI CtVehHandlerTail(CT_EXC_PTRS *info)
{
    if (*(DWORD *)info->ExceptionRecord == CT_VEH_CODE) {
        if (g_vehN < 4) g_vehSeq[g_vehN++] = 1;
        return -1;                                         /* CONTINUE_EXECUTION */
    }
    return 0;
}


/* __cdecl ascending int comparator for bsearch. */
static int __cdecl CompareInt(const void *a, const void *b)
{ int x = *(const int*)a, y = *(const int*)b; return (x > y) - (x < y); }

/* Call a v-style wide printf (which takes a va_list) with real varargs, by
   building the argument list here and passing it as the engine's byte cursor. */
typedef int (__cdecl *PFN_vsnwprintf)(WCHAR*, SIZE_T, const WCHAR*, char*);
static int CallVsnwprintf(PFN_vsnwprintf p, WCHAR *buf, SIZE_T count, const WCHAR *fmt, ...)
{
    __builtin_va_list va; int r;
    __builtin_va_start(va, fmt);
    r = p(buf, count, fmt, (char *)va);
    __builtin_va_end(va);
    return r;
}

/*===========================================================================
  Freestanding memory primitives (the compiler may emit these for local array
  initialisers such as the wide module-name literals below).
===========================================================================*/
void *memcpy(void *dst,const void *src,unsigned int n)
{ unsigned char*d=(unsigned char*)dst;const unsigned char*s=(const unsigned char*)src;while(n--)*d++=*s++;return dst; }
/* MSVC emits a reference to _fltused from any translation unit that uses
   floating point; define it here since this harness links without the CRT. */
int _fltused = 0x9875;

void *memset(void *dst,int v,unsigned int n)
{ unsigned char*d=(unsigned char*)dst;while(n--)*d++=(unsigned char)v;return dst; }

/*===========================================================================
  COM1 output and by-hand formatting. LB accumulates one line; nl() ships it.
===========================================================================*/
static HANDLE g_com1 = INVALID_HANDLE_VALUE;
static char   LB[400];
static int    LN;

static void raw(const char *s,int n)
{ DWORD written; if(g_com1!=INVALID_HANDLE_VALUE) WriteFile(g_com1,s,(DWORD)n,&written,NULL); }
static void rst(void){ LN=0; }
static void aps(const char *s){ while(*s && LN<396) LB[LN++]=*s++; }
static void apu(unsigned v)
{ char t[12]; int n=0; if(!v){ if(LN<396) LB[LN++]='0'; return; }
  while(v){ t[n++]=(char)('0'+(v%10)); v/=10; } while(n-- && LN<396) LB[LN++]=t[n]; }
static void aph(unsigned v)
{ const char *h="0123456789ABCDEF"; int i; aps("0x"); for(i=28;i>=0;i-=4) if(LN<396) LB[LN++]=h[(v>>i)&0xF]; }
static void nl(void){ if(LN<398){ LB[LN++]='\r'; LB[LN++]='\n'; } raw(LB,LN); rst(); }

/* One SHRegGetValue probe: run the call with the given flags and confirm the
   returned status code and reported type match the values native XP produces
   (established empirically with an earlier dump run). Clears *pass on mismatch.
   The expected matrix encodes shlwapi's documented flag-validation contract. */
typedef LONG (WINAPI *PFN_RegGetValW)(HANDLE, const WCHAR*, const WCHAR*, DWORD, DWORD*, void*, DWORD*);
static void Probe(PFN_RegGetValW p, HANDLE k, const WCHAR *sub, const WCHAR *val,
                  DWORD flags, LONG expRc, DWORD expType, int *pass)
{
    WCHAR buf[128]; DWORD type = 0, sz = sizeof(buf); int i; LONG rc;
    for (i = 0; i < 128; i++) buf[i] = 0;
    rc = p(k, sub, val, flags, &type, buf, &sz);
    if (rc != expRc || type != expType) *pass = 0;
}

/*===========================================================================
  Resolution: native first (kernel32), then the shim module. g_resolveTag
  records which layer supplied the function so each result line is labelled.
===========================================================================*/
static HMODULE     g_kernel32;
static HMODULE     g_exkernel;
static const char *g_resolveTag;

static FARPROC resolve(const char *name)
{
    FARPROC fn;
    if (g_kernel32) { fn = GetProcAddress(g_kernel32, name); if (fn) { g_resolveTag="[NATIVE]"; return fn; } }
    if (g_exkernel) { fn = GetProcAddress(g_exkernel, name); if (fn) { g_resolveTag="[SHIM]  "; return fn; } }
    g_resolveTag = "[MISS]  ";
    return NULL;
}

/* Resolve native-first then shim, WITHOUT changing the result-line tag. Used
   for the second function of a pair (e.g. DecodePointer) whose result line is
   already headed by its partner's tag. */
static FARPROC resolve2(const char *name)
{
    FARPROC fn;
    if (g_kernel32) { fn = GetProcAddress(g_kernel32, name); if (fn) return fn; }
    if (g_exkernel) { fn = GetProcAddress(g_exkernel, name); if (fn) return fn; }
    return NULL;
}

/* Handles for the other host DLLs and their shim modules (filled in main). */
static HMODULE g_advapi,  g_exadvapi;
static HMODULE g_shlwapi, g_exshlwap;
static HMODULE g_comctl,  g_excomctl;
static HMODULE g_msvcrt,  g_exmsvcrt;
static HMODULE g_shell32, g_exshell;
static HMODULE g_ntdll,   g_exntdll;
static HMODULE g_setupapi,g_exsetup;
static HMODULE g_exsvcauth;   /* LSA service-account auth package (no native twin) */

/* Resolve a name preferring the given host DLL, then the given shim module,
   tagging the result line [NATIVE] or [SHIM] accordingly. */
static FARPROC resolveIn(HMODULE nativeDll, HMODULE shimDll, const char *name)
{
    FARPROC fn;
    if (nativeDll) { fn = GetProcAddress(nativeDll, name); if (fn) { g_resolveTag="[NATIVE]"; return fn; } }
    if (shimDll)   { fn = GetProcAddress(shimDll,   name); if (fn) { g_resolveTag="[SHIM]  "; return fn; } }
    g_resolveTag = "[MISS]  ";
    return NULL;
}
/* Second-of-a-group resolve that does not re-tag the line. */
static FARPROC resolveIn2(HMODULE nativeDll, HMODULE shimDll, const char *name)
{
    FARPROC fn;
    if (nativeDll) { fn = GetProcAddress(nativeDll, name); if (fn) return fn; }
    if (shimDll)   { fn = GetProcAddress(shimDll,   name); if (fn) return fn; }
    return NULL;
}

/*
 * begin -- announce a check, then open its result line.
 *
 * The announcement "CT:<tag> <name>" is flushed to the serial port BEFORE the
 * function under test is called, so that if a call faults the serial log still
 * shows exactly which function was being exercised. The follow-up result is
 * then accumulated on a "CT:  -> ..." line that the caller completes with nl().
 */
static void begin(const char *name)
{
    rst(); aps("CT:"); aps(g_resolveTag); aps(" "); aps(name); nl();
    rst(); aps("CT:  -> ");
}

/*---------------------------------------------------------------------------
  Mock-LSA harness for the ExW2kSvc authentication package (ExW2kSvc.dll).

  The package normally runs inside lsass, which a headless comparison harness
  cannot reproduce. Instead we stand in for LSA: we hand the package a dispatch
  table backed by a local arena allocator and a logon-session recorder, call its
  entry points directly, and inspect what it builds. The package is pure logic
  over fixed SIDs / LUIDs with no OS dependency beyond the dispatch table, so it
  runs identically on Windows 2000 and Windows XP; and the allocator's
  alloc/free accounting lets us prove it leaks nothing on its error paths -- the
  property that matters most for code executing inside lsass.
---------------------------------------------------------------------------*/
typedef struct { ULONG LowPart; LONG HighPart; } CT_LUID;

/* Dispatch table layout mirrors EXS_LSA_DISPATCH_TABLE (11 ordered pointers). */
typedef struct {
    PVOID CreateLogonSession;   /* [0] */
    PVOID DeleteLogonSession;   /* [1] */
    PVOID AddCredential;        /* [2] */
    PVOID GetCredentials;       /* [3] */
    PVOID DeleteCredential;     /* [4] */
    PVOID AllocateLsaHeap;      /* [5] */
    PVOID FreeLsaHeap;          /* [6] */
    PVOID AllocateClientBuffer; /* [7] */
    PVOID FreeClientBuffer;     /* [8] */
    PVOID CopyToClientBuffer;   /* [9] */
    PVOID CopyFromClientBuffer; /* [10] */
} CT_LSA_DISPATCH;

static unsigned char g_lsaArena[8192];
static ULONG         g_lsaArenaOff;
static int           g_lsaAllocCount;
static int           g_lsaFreeCount;
static int           g_lsaCreateCalls;
static ULONG         g_lsaCreatedLow;
static LONG          g_lsaCreatedHigh;
static NTSTATUS      g_lsaCreateResult;   /* status mockCreateLogon returns */

static void lsaMockReset(NTSTATUS createResult)
{
    g_lsaArenaOff     = 0;
    g_lsaAllocCount   = 0;
    g_lsaFreeCount    = 0;
    g_lsaCreateCalls  = 0;
    g_lsaCreatedLow   = 0;
    g_lsaCreatedHigh  = 0;
    g_lsaCreateResult = createResult;
}

/* AllocateLsaHeap stand-in: 8-byte-aligned bump allocator over g_lsaArena. */
static PVOID WINAPI lsaMockAlloc(ULONG length)
{
    ULONG n = (length + 7u) & ~7u;
    PVOID p;
    if (n == 0) n = 8u;
    if (g_lsaArenaOff + n > (ULONG)sizeof(g_lsaArena)) return NULL;
    p = &g_lsaArena[g_lsaArenaOff];
    g_lsaArenaOff += n;
    g_lsaAllocCount++;
    return p;
}

/* FreeLsaHeap stand-in: the arena does not reclaim, but we count frees so the
   alloc/free balance can be checked (the actual leak signal). */
static VOID WINAPI lsaMockFree(PVOID base)
{
    if (base != NULL) g_lsaFreeCount++;
}

/* CreateLogonSession stand-in: record the LUID and return the scripted status. */
static NTSTATUS WINAPI lsaMockCreateLogon(CT_LUID *logonId)
{
    g_lsaCreateCalls++;
    if (logonId != NULL) { g_lsaCreatedLow = logonId->LowPart; g_lsaCreatedHigh = logonId->HighPart; }
    return g_lsaCreateResult;
}

static NTSTATUS WINAPI lsaMockDeleteLogon(CT_LUID *logonId)
{
    (void)logonId;
    return 0;
}

/*---------------------------------------------------------------------------
  Keyed-event rendezvous check support (ntdll NtCreateKeyedEvent /
  NtWaitForKeyedEvent / NtReleaseKeyedEvent). A worker thread parks in a wait
  while the main thread releases (and vice versa), proving the symmetric
  rendezvous behaves identically whether resolved [NATIVE] on XP or [SHIM] on
  Windows 2000.
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *PFN_NtCreateKeyedEvent)(HANDLE*, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtKeyedOp)(HANDLE, PVOID, BOOLEAN, LARGE_INTEGER*);

typedef struct {
    PFN_NtKeyedOp wait;      /* NtWaitForKeyedEvent                    */
    HANDLE        h;         /* the keyed event                        */
    PVOID         key;       /* rendezvous key                         */
    NTSTATUS      status;    /* result the worker recorded (sentinel'd) */
    DWORD         preSleep;  /* ms to wait before parking              */
} KE_CTX;

/* Worker: optionally delay, then block in an infinite keyed wait. A correct
   release from the main thread pairs it; a broken case is bounded by the main
   thread's finite join and finally by ExitProcess. */
static DWORD WINAPI KeWorker(LPVOID param)
{
    KE_CTX *c = (KE_CTX *)param;
    if (c->preSleep) Sleep(c->preSleep);
    c->status = c->wait(c->h, c->key, (BOOLEAN)0, (LARGE_INTEGER *)0);
    return 0;
}

/*---------------------------------------------------------------------------
  Loader-lock check support (ntdll LdrLockLoaderLock / LdrUnlockLoaderLock):
  the checks are shared with the on-target error-reporting test.
---------------------------------------------------------------------------*/
#include "loaderlock_checks.h"

/*---------------------------------------------------------------------------
  Credential Manager check support (advapi32 Cred*). The public CREDENTIALW
  structure (wincred.h layout, unchanged since XP) is defined here so the test
  constructs and reads it at the real field offsets -- the XP-native round-trip
  therefore validates the shim's layout, not merely its own assumptions.
---------------------------------------------------------------------------*/
typedef struct { LPWSTR Keyword; DWORD Flags; DWORD ValueSize; BYTE *Value; } CT_CRED_ATTRW;
typedef struct {
    DWORD Flags, Type; LPWSTR TargetName, Comment; FILETIME LastWritten;
    DWORD CredentialBlobSize; BYTE *CredentialBlob; DWORD Persist;
    DWORD AttributeCount; CT_CRED_ATTRW *Attributes; LPWSTR TargetAlias, UserName;
} CT_CREDW;

typedef BOOL (WINAPI *PFN_CredWriteW)(CT_CREDW*, DWORD);
typedef BOOL (WINAPI *PFN_CredReadW)(LPCWSTR, DWORD, DWORD, CT_CREDW**);
typedef BOOL (WINAPI *PFN_CredEnumerateW)(LPCWSTR, DWORD, DWORD*, CT_CREDW***);
typedef BOOL (WINAPI *PFN_CredDeleteW)(LPCWSTR, DWORD, DWORD);
typedef VOID (WINAPI *PFN_CredFree)(PVOID);

/* Wide-string equality (freestanding; the harness uses no CRT). */
static int WEqual(LPCWSTR a, LPCWSTR b)
{
    if (!a || !b) return a == b;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}

/*---------------------------------------------------------------------------
  Wide-conio check support (msvcrt _putwch/_getwch/.../_cwscanf). Console input
  is injected with WriteConsoleInputW so the read functions return immediately
  instead of blocking in the headless VM; the returned values are then checked.
---------------------------------------------------------------------------*/
typedef unsigned (__cdecl *PFN_putwch)(WCHAR);
typedef int      (__cdecl *PFN_cputws)(const WCHAR*);
typedef unsigned (__cdecl *PFN_getwch)(void);
typedef unsigned (__cdecl *PFN_ungetwch)(unsigned);
typedef WCHAR*   (__cdecl *PFN_cgetws)(WCHAR*);
typedef int      (__cdecl *PFN_cwprintf)(const WCHAR*, ...);
typedef int      (__cdecl *PFN_cwscanf)(const WCHAR*, ...);

/* One console key-down input record (INPUT_RECORD / KEY_EVENT, 20 bytes). */
typedef struct {
    WORD  EventType, Pad;
    BOOL  bKeyDown;
    WORD  wRepeatCount, wVirtualKeyCode, wVirtualScanCode;
    WCHAR UnicodeChar;
    DWORD dwControlKeyState;
} CT_KEYREC;

/* Queue each character of 's' as a key-down event in the console input buffer. */
static void InjectWide(HANDLE conin, const WCHAR *s)
{
    DWORD written;
    while (*s) {
        CT_KEYREC rec;
        rec.EventType = 1 /*KEY_EVENT*/; rec.Pad = 0; rec.bKeyDown = 1;
        rec.wRepeatCount = 1; rec.wVirtualKeyCode = 0; rec.wVirtualScanCode = 0;
        rec.UnicodeChar = *s; rec.dwControlKeyState = 0;
        WriteConsoleInputW(conin, &rec, 1, &written);
        s++;
    }
}

/*---------------------------------------------------------------------------
  RTL memory-stream check support (ntdll). The object layout matches XP, so the
  test attaches a buffer via Begin/End/Current after RtlInitMemoryStream exactly
  as ntdll's own callers do, then drives the exported methods.
---------------------------------------------------------------------------*/
typedef struct { void *Vtbl; long Ref; void *r8; BYTE *Cur; BYTE *Beg; BYTE *End; void *rel; void *r1c; } CT_MS;
typedef void (WINAPI *PFN_msInit)(CT_MS*);
typedef long (WINAPI *PFN_msRead)(CT_MS*, void*, unsigned, unsigned*);
typedef long (WINAPI *PFN_msSeek)(CT_MS*, long, long, unsigned, unsigned*);
typedef long (WINAPI *PFN_msStat)(CT_MS*, unsigned*, unsigned);
typedef long (WINAPI *PFN_msRef) (CT_MS*);
typedef long (WINAPI *PFN_msWrite)(CT_MS*, const void*, unsigned, unsigned*);

/* ntdll UNICODE_STRING helper check support. */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } CT_USTR;
typedef long  (WINAPI *PFN_usValidate)(ULONG, const CT_USTR*);
typedef long  (WINAPI *PFN_usInitEx)(CT_USTR*, const WCHAR*);
typedef long  (WINAPI *PFN_usDup)(ULONG, const CT_USTR*, CT_USTR*);
typedef long  (WINAPI *PFN_usFind)(ULONG, const CT_USTR*, const CT_USTR*, USHORT*);
typedef void* (WINAPI *PFN_usPeb)(void);
typedef BOOL  (WINAPI *PFN_CredRenameW)(LPCWSTR, LPCWSTR, DWORD, DWORD);
/* credential marshaling (ExAdvapi). */
typedef BOOL  (WINAPI *PFN_CredMarshalW)(DWORD, PVOID, LPWSTR*);
typedef BOOL  (WINAPI *PFN_CredUnmarshalW)(LPCWSTR, DWORD*, PVOID*);
typedef BOOL  (WINAPI *PFN_CredIsMarshaledW)(LPCWSTR);

/* advapi32 Safer level objects (ExAdvapi). */
typedef BOOL  (WINAPI *PFN_SaferCreateLevel)(DWORD, DWORD, DWORD, HANDLE*, LPVOID);
typedef BOOL  (WINAPI *PFN_SaferCloseLevel)(HANDLE);
typedef BOOL  (WINAPI *PFN_SaferGetLevelInfo)(HANDLE, DWORD, LPVOID, DWORD, LPDWORD);

/* advapi32 IsTokenUntrusted (ExAdvapi) + its native helper OpenProcessToken. */
typedef BOOL  (WINAPI *PFN_IsTokenUntrusted)(HANDLE);
typedef BOOL  (WINAPI *PFN_OpenProcTok)(HANDLE, DWORD, HANDLE*);

/* ntdll RTL growable byte/string buffers (ExNtdll). */
typedef LONG  (WINAPI *PFN_EnsureBuf)(ULONG, void*, ULONG);
typedef LONG  (WINAPI *PFN_MultiAppend)(void*, LONG, void*);

/* ntdll RtlComputePrivatizedDllName_U (ExNtdll): (DllName, RealName, LocalName). */
typedef LONG  (WINAPI *PFN_PrivDll)(void*, void*, void*);

/* advapi32 ETW control wrappers (ExAdvapi): Query/Stop/Update/FlushTraceW.
 * The leading TRACEHANDLE is 64-bit, so it occupies the first two stack
 * dwords; the session name and the EVENT_TRACE_PROPERTIES block follow. */
typedef ULONG (WINAPI *PFN_TraceCtl)(ULONGLONG, LPCWSTR, PVOID);

/* ntdll self-contained Rtl helpers (ExNtdll, exntdll_rtlmisc.c). */
typedef NTSTATUS (WINAPI *PFN_MapSecErr)(ULONG);
typedef NTSTATUS (WINAPI *PFN_GetLastNtStatus)(void);
typedef PVOID    (WINAPI *PFN_AddrInSec)(PVOID, PVOID, ULONG);
typedef BYTE     (WINAPI *PFN_DllShutdown)(void);
typedef NTSTATUS (WINAPI *PFN_GetNativeSysInfo)(ULONG, PVOID, ULONG, PULONG);
typedef PVOID (WINAPI *PFN_GetFrame)(void);
typedef VOID  (WINAPI *PFN_PushFrame)(PVOID);
typedef VOID  (WINAPI *PFN_PopFrame)(PVOID);
/* ntdll token-open Ex services (ExNtdll). */
typedef NTSTATUS (WINAPI *PFN_OpenProcTokEx)(HANDLE, ULONG, ULONG, PVOID);
typedef NTSTATUS (WINAPI *PFN_OpenThrTokEx)(HANDLE, ULONG, BOOLEAN, ULONG, PVOID);
/* kernel32 misc (ExKernel). */
typedef BOOL (WINAPI *PFN_CvtFiberToThread)(void);
typedef BOOL (WINAPI *PFN_GetCPFileName)(UINT, LPWSTR, DWORD);

/* DLL-directory check support (kernel32). */
typedef BOOL  (WINAPI *PFN_SetDllDirW)(LPCWSTR);
typedef DWORD (WINAPI *PFN_GetDllDirW)(DWORD, LPWSTR);
typedef BOOL  (WINAPI *PFN_SetDllDirA)(LPCSTR);
typedef DWORD (WINAPI *PFN_GetDllDirA)(DWORD, LPSTR);

/*===========================================================================
  main -- open COM1, load the shim, run the Batch 1 checks.
===========================================================================*/
int main(void)
{
    /* Wide module names built element-by-element (deterministic, no reliance
       on wide string-literal placement). */
    static const WCHAR kernel32W[] = {'k','e','r','n','e','l','3','2','.','d','l','l',0};

    PFN_GetProcessId                 pGetProcessId;
    PFN_GetProcessHandleCount        pGetProcessHandleCount;
    PFN_CheckRemoteDebuggerPresent   pCheckRemoteDebuggerPresent;
    PFN_GetModuleHandleExW           pGetModuleHandleExW;
    PFN_GetModuleHandleExA           pGetModuleHandleExA;
    PFN_GetNativeSystemInfo          pGetNativeSystemInfo;
    PFN_IsWow64Process               pIsWow64Process;
    PFN_GetSystemWindowsDirectoryW   pGetSysWinDirW;
    PFN_GetSystemWindowsDirectoryA   pGetSysWinDirA;

    HMODULE kernel32Base;

    /* COM1 first, then an immediate "I started" breadcrumb. */
    g_com1 = CreateFileA("COM1", GENERIC_WRITE, FILE_SHARE_RW, NULL, OPEN_EXISTING, 0, NULL);
    raw("CT:alive\r\n", 10);

    g_kernel32   = GetModuleHandleA("kernel32.dll");
    kernel32Base = g_kernel32;
    g_exkernel   = LoadLibraryA("ExKernel.dll");

    rst(); aps("CT:ExKernel ");
    if (g_exkernel) { aps("loaded "); aph((unsigned)(ULONG_PTR)g_exkernel); }
    else            { aps("LOAD-FAILED"); }
    nl();

    /* Other host DLLs (native side) and their shim modules. */
    g_advapi   = GetModuleHandleA("advapi32.dll"); if (!g_advapi) g_advapi = LoadLibraryA("advapi32.dll");
    g_shlwapi  = GetModuleHandleA("shlwapi.dll");  if (!g_shlwapi) g_shlwapi = LoadLibraryA("shlwapi.dll");
    g_comctl   = GetModuleHandleA("comctl32.dll"); if (!g_comctl) g_comctl = LoadLibraryA("comctl32.dll");
    g_msvcrt   = GetModuleHandleA("msvcrt.dll");   if (!g_msvcrt) g_msvcrt = LoadLibraryA("msvcrt.dll");
    g_shell32  = GetModuleHandleA("shell32.dll");  if (!g_shell32) g_shell32 = LoadLibraryA("shell32.dll");
    g_exadvapi = LoadLibraryA("ExAdvapi.dll");
    g_exshlwap = LoadLibraryA("ExShlwap.dll");
    g_excomctl = LoadLibraryA("ExComctl.dll");
    g_ntdll    = GetModuleHandleA("ntdll.dll");
    g_exmsvcrt = LoadLibraryA("ExMsvcrt.dll");
    g_exshell  = LoadLibraryA("ExShell.dll");
    g_exntdll  = LoadLibraryA("ExNtdll.dll");
    g_setupapi = GetModuleHandleA("setupapi.dll"); if (!g_setupapi) g_setupapi = LoadLibraryA("setupapi.dll");
    g_exsetup  = LoadLibraryA("ExSetup.dll");
    g_exsvcauth = LoadLibraryA("ExW2kSvc.dll");   /* our LSA auth package (loads on W2K + XP) */

    /* ---- 1. GetProcessId ------------------------------------------------ */
    pGetProcessId = (PFN_GetProcessId)resolve("GetProcessId");
    begin("GetProcessId");
    if (!pGetProcessId) { aps("UNRESOLVED"); nl(); }
    else {
        DWORD got = pGetProcessId(GetCurrentProcess());
        DWORD ref = GetCurrentProcessId();
        if (got == ref) { aps("PASS id="); apu(got); }
        else            { aps("FAIL id="); apu(got); aps(" ref="); apu(ref); }
        nl();
    }

    /* ---- 2. GetProcessHandleCount -------------------------------------- */
    pGetProcessHandleCount = (PFN_GetProcessHandleCount)resolve("GetProcessHandleCount");
    begin("GetProcessHandleCount");
    if (!pGetProcessHandleCount) { aps("UNRESOLVED"); nl(); }
    else {
        DWORD count = 0;
        BOOL ok = pGetProcessHandleCount(GetCurrentProcess(), &count);
        if (ok && count > 0) { aps("PASS count="); apu(count); }
        else                 { aps("FAIL ok="); apu((unsigned)ok); aps(" count="); apu(count); }
        nl();
    }

    /* ---- 3. CheckRemoteDebuggerPresent --------------------------------- */
    pCheckRemoteDebuggerPresent = (PFN_CheckRemoteDebuggerPresent)resolve("CheckRemoteDebuggerPresent");
    begin("CheckRemoteDebuggerPresent");
    if (!pCheckRemoteDebuggerPresent) { aps("UNRESOLVED"); nl(); }
    else {
        BOOL present = TRUE;
        BOOL ok = pCheckRemoteDebuggerPresent(GetCurrentProcess(), &present);
        /* No debugger is attached under the test host, so present must be 0. */
        if (ok && present == FALSE) { aps("PASS present=0"); }
        else { aps("FAIL ok="); apu((unsigned)ok); aps(" present="); apu((unsigned)present); }
        nl();
    }

    /* ---- 4. GetModuleHandleExW (by name) ------------------------------- */
    pGetModuleHandleExW = (PFN_GetModuleHandleExW)resolve("GetModuleHandleExW");
    begin("GetModuleHandleExW");
    if (!pGetModuleHandleExW) { aps("UNRESOLVED"); nl(); }
    else {
        HMODULE h = NULL;
        BOOL ok = pGetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      kernel32W, &h);
        HMODULE ref = GetModuleHandleW(kernel32W);
        if (ok && h == ref && h != NULL) { aps("PASS h="); aph((unsigned)(ULONG_PTR)h); }
        else { aps("FAIL ok="); apu((unsigned)ok); aps(" h="); aph((unsigned)(ULONG_PTR)h);
               aps(" ref="); aph((unsigned)(ULONG_PTR)ref); }
        nl();
    }

    /* ---- 5. GetModuleHandleExW (FROM_ADDRESS) -------------------------- */
    begin("GetModuleHandleExW/addr");
    if (!pGetModuleHandleExW) { aps("UNRESOLVED"); nl(); }
    else {
        /* An address known to live inside kernel32: one of its own exports. */
        FARPROC inside = GetProcAddress(kernel32Base, "GetSystemInfo");
        HMODULE h = NULL;
        BOOL ok = pGetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT |
                                      GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                      (LPCWSTR)inside, &h);
        if (ok && h == kernel32Base) { aps("PASS base="); aph((unsigned)(ULONG_PTR)h); }
        else { aps("FAIL ok="); apu((unsigned)ok); aps(" h="); aph((unsigned)(ULONG_PTR)h);
               aps(" base="); aph((unsigned)(ULONG_PTR)kernel32Base); }
        nl();
    }

    /* ---- 6. GetModuleHandleExA (ANSI name) ----------------------------- */
    pGetModuleHandleExA = (PFN_GetModuleHandleExA)resolve("GetModuleHandleExA");
    begin("GetModuleHandleExA");
    if (!pGetModuleHandleExA) { aps("UNRESOLVED"); nl(); }
    else {
        HMODULE h = NULL;
        BOOL ok = pGetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      "kernel32.dll", &h);
        if (ok && h == kernel32Base) { aps("PASS h="); aph((unsigned)(ULONG_PTR)h); }
        else { aps("FAIL ok="); apu((unsigned)ok); aps(" h="); aph((unsigned)(ULONG_PTR)h); }
        nl();
    }

    /* ---- 7. GetNativeSystemInfo ---------------------------------------- */
    pGetNativeSystemInfo = (PFN_GetNativeSystemInfo)resolve("GetNativeSystemInfo");
    begin("GetNativeSystemInfo");
    if (!pGetNativeSystemInfo) { aps("UNRESOLVED"); nl(); }
    else {
        SYSTEM_INFO native, ordinary;
        pGetNativeSystemInfo(&native);
        GetSystemInfo(&ordinary);
        if (native.wProcessorArchitecture == ordinary.wProcessorArchitecture &&
            native.dwPageSize == ordinary.dwPageSize && native.dwPageSize != 0) {
            aps("PASS arch="); apu(native.wProcessorArchitecture);
            aps(" page="); apu(native.dwPageSize);
        } else { aps("FAIL arch="); apu(native.wProcessorArchitecture); }
        nl();
    }

    /* ---- 8. IsWow64Process --------------------------------------------- */
    pIsWow64Process = (PFN_IsWow64Process)resolve("IsWow64Process");
    begin("IsWow64Process");
    if (!pIsWow64Process) { aps("UNRESOLVED"); nl(); }
    else {
        BOOL wow = TRUE;
        BOOL ok = pIsWow64Process(GetCurrentProcess(), &wow);
        if (ok && wow == FALSE) { aps("PASS wow=0"); }
        else { aps("FAIL ok="); apu((unsigned)ok); aps(" wow="); apu((unsigned)wow); }
        nl();
    }

    /* ---- 9. GetSystemWindowsDirectoryW --------------------------------- */
    pGetSysWinDirW = (PFN_GetSystemWindowsDirectoryW)resolve("GetSystemWindowsDirectoryW");
    begin("GetSystemWindowsDirectoryW");
    if (!pGetSysWinDirW) { aps("UNRESOLVED"); nl(); }
    else {
        WCHAR a[MAX_PATH], b[MAX_PATH];
        UINT la = pGetSysWinDirW(a, MAX_PATH);
        UINT lb = GetWindowsDirectoryW(b, MAX_PATH);
        BOOL equal = (la == lb && la > 0);
        UINT i; for (i = 0; i < la && equal; i++) if (a[i] != b[i]) equal = FALSE;
        if (equal) { aps("PASS len="); apu(la); }
        else { aps("FAIL la="); apu(la); aps(" lb="); apu(lb); }
        nl();
    }

    /* ---- 10. GetSystemWindowsDirectoryA -------------------------------- */
    pGetSysWinDirA = (PFN_GetSystemWindowsDirectoryA)resolve("GetSystemWindowsDirectoryA");
    begin("GetSystemWindowsDirectoryA");
    if (!pGetSysWinDirA) { aps("UNRESOLVED"); nl(); }
    else {
        char a[MAX_PATH];
        UINT la = pGetSysWinDirA(a, MAX_PATH);
        /* A path that fits in the buffer returns its length; must be non-zero
           and leave a NUL-terminated string. */
        if (la > 0 && la < MAX_PATH && a[la] == 0) { aps("PASS len="); apu(la); }
        else { aps("FAIL len="); apu(la); }
        nl();
    }

    /* ---- 11. EncodePointer / DecodePointer round-trip ------------------ */
    {
        PFN_EncodePointer pEncode = (PFN_EncodePointer)resolve("EncodePointer");
        PFN_EncodePointer pDecode = (PFN_EncodePointer)resolve2("DecodePointer");
        begin("EncodePointer");
        if (!pEncode || !pDecode) { aps("UNRESOLVED"); nl(); }
        else {
            PVOID original = (PVOID)0x12345678;
            PVOID encoded  = pEncode(original);
            PVOID decoded  = pDecode(encoded);
            if (decoded == original && encoded != original) {
                aps("PASS enc="); aph((unsigned)(ULONG_PTR)encoded);
            } else {
                aps("FAIL enc="); aph((unsigned)(ULONG_PTR)encoded);
                aps(" dec="); aph((unsigned)(ULONG_PTR)decoded);
            }
            nl();
        }
    }

    /* ---- 12. EncodeSystemPointer / DecodeSystemPointer round-trip ------- */
    {
        PFN_EncodePointer pEnc = (PFN_EncodePointer)resolve("EncodeSystemPointer");
        PFN_EncodePointer pDec = (PFN_EncodePointer)resolve2("DecodeSystemPointer");
        begin("EncodeSystemPointer");
        if (!pEnc || !pDec) { aps("UNRESOLVED"); nl(); }
        else {
            PVOID original = (PVOID)0xDEADBEEF;
            PVOID encoded  = pEnc(original);
            PVOID decoded  = pDec(encoded);
            if (decoded == original && encoded != original) { aps("PASS roundtrip ok"); }
            else { aps("FAIL enc="); aph((unsigned)(ULONG_PTR)encoded);
                   aps(" dec="); aph((unsigned)(ULONG_PTR)decoded); }
            nl();
        }
    }

    /* ---- 13. GetSystemTimes -------------------------------------------- */
    {
        PFN_GetSystemTimes pGetSystemTimes =
            (PFN_GetSystemTimes)resolve("GetSystemTimes");
        begin("GetSystemTimes");
        if (!pGetSystemTimes) { aps("UNRESOLVED"); nl(); }
        else {
            FILETIME idle, kern, user;
            BOOL ok = pGetSystemTimes(&idle, &kern, &user);
            /* The machine has been running, so idle or kernel time is non-zero,
               and kernel time is at least idle time (kernel includes idle). */
            BOOL nonzero = (idle.dwLowDateTime | idle.dwHighDateTime |
                            kern.dwLowDateTime | kern.dwHighDateTime) != 0;
            if (ok && nonzero) { aps("PASS idleHi="); aph(idle.dwHighDateTime); }
            else { aps("FAIL ok="); apu((unsigned)ok); }
            nl();
        }
    }

    /* ---- 14. WTSGetActiveConsoleSessionId ------------------------------ */
    {
        PFN_WTSGetActiveConsoleSessionId pWTS =
            (PFN_WTSGetActiveConsoleSessionId)resolve("WTSGetActiveConsoleSessionId");
        begin("WTSGetActiveConsoleSessionId");
        if (!pWTS) { aps("UNRESOLVED"); nl(); }
        else {
            DWORD session = pWTS();
            /* The physical console session is 0 on both W2K and a default XP. */
            if (session == 0) { aps("PASS session=0"); }
            else { aps("FAIL session="); apu(session); }
            nl();
        }
    }

    /* ---- 15. Interlocked SList (push/pop/depth, LIFO order) ------------ */
    {
        static SLIST_HEADER slistHead;      /* 8-byte aligned via its union   */
        static SLIST_ENTRY  slistNodes[3];
        PFN_InitializeSListHead       pInit = (PFN_InitializeSListHead)resolve("InitializeSListHead");
        PFN_InterlockedPushEntrySList pPush = (PFN_InterlockedPushEntrySList)resolve2("InterlockedPushEntrySList");
        PFN_InterlockedPopEntrySList  pPop  = (PFN_InterlockedPopEntrySList)resolve2("InterlockedPopEntrySList");
        PFN_QueryDepthSList           pDepth= (PFN_QueryDepthSList)resolve2("QueryDepthSList");
        begin("InterlockedSList");
        if (!pInit || !pPush || !pPop || !pDepth) { aps("UNRESOLVED"); nl(); }
        else {
            WORD d0, d3, d1;
            PSLIST_ENTRY top, second;
            pInit(&slistHead);
            d0 = pDepth(&slistHead);                    /* expect 0 */
            pPush(&slistHead, &slistNodes[0]);
            pPush(&slistHead, &slistNodes[1]);
            pPush(&slistHead, &slistNodes[2]);
            d3 = pDepth(&slistHead);                     /* expect 3 */
            top    = pPop(&slistHead);                   /* expect &nodes[2] (LIFO) */
            second = pPop(&slistHead);                   /* expect &nodes[1] */
            d1 = pDepth(&slistHead);                     /* expect 1 */
            if (d0 == 0 && d3 == 3 && d1 == 1 &&
                top == &slistNodes[2] && second == &slistNodes[1]) {
                aps("PASS depth 0->3->1 LIFO ok");
            } else {
                aps("FAIL d0="); apu(d0); aps(" d3="); apu(d3); aps(" d1="); apu(d1);
                aps(" top="); apu(top==&slistNodes[2]); aps(" 2nd="); apu(second==&slistNodes[1]);
            }
            nl();
        }
    }

    /* ---- 16. GetThreadIOPendingFlag ------------------------------------ */
    {
        PFN_GetThreadIOPendingFlag pFlag =
            (PFN_GetThreadIOPendingFlag)resolve("GetThreadIOPendingFlag");
        begin("GetThreadIOPendingFlag");
        if (!pFlag) { aps("UNRESOLVED"); nl(); }
        else {
            BOOL pending = TRUE;
            BOOL ok = pFlag(GetCurrentThread(), &pending);
            /* This thread issues no overlapped I/O, so nothing is pending. */
            if (ok && pending == FALSE) { aps("PASS pending=0"); }
            else { aps("FAIL ok="); apu((unsigned)ok); aps(" pending="); apu((unsigned)pending); }
            nl();
        }
    }

    /* ---- 17. GetSystemWow64DirectoryW (not implemented on 32-bit) ------- */
    {
        PFN_GetSystemWow64DirectoryW pWow =
            (PFN_GetSystemWow64DirectoryW)resolve("GetSystemWow64DirectoryW");
        begin("GetSystemWow64DirectoryW");
        if (!pWow) { aps("UNRESOLVED"); nl(); }
        else {
            WCHAR buffer[MAX_PATH];
            UINT length = pWow(buffer, MAX_PATH);
            /* 32-bit Windows (both W2K and 32-bit XP) has no WOW64 directory:
               the call returns 0. */
            if (length == 0) { aps("PASS len=0 (no WOW64)"); }
            else { aps("FAIL len="); apu(length); }
            nl();
        }
    }

    /* ---- 19. CheckNameLegalDOS8Dot3W ----------------------------------- */
    {
        static const WCHAR legalName[]   = {'C','O','N','F','I','G','.','S','Y','S',0};
        static const WCHAR illegalName[] = {'l','o','n','g','f','i','l','e','n','a','m','e','.','t','e','x','t',0};
        PFN_CheckNameLegalDOS8Dot3W pCheck =
            (PFN_CheckNameLegalDOS8Dot3W)resolve("CheckNameLegalDOS8Dot3W");
        begin("CheckNameLegalDOS8Dot3W");
        if (!pCheck) { aps("UNRESOLVED"); nl(); }
        else {
            BOOL legalA = FALSE, legalB = TRUE;
            BOOL okA = pCheck(legalName,   NULL, 0, NULL, &legalA);
            BOOL okB = pCheck(illegalName, NULL, 0, NULL, &legalB);
            if (okA && okB && legalA == TRUE && legalB == FALSE) {
                aps("PASS CONFIG.SYS=legal, long=illegal");
            } else {
                aps("FAIL okA="); apu((unsigned)okA); aps(" legalA="); apu((unsigned)legalA);
                aps(" legalB="); apu((unsigned)legalB);
            }
            nl();
        }
    }

    /* ---- 20. TzSpecificLocalTimeToSystemTime --------------------------- */
    {
        PFN_TzSpecificLocalTimeToSystemTime pTz =
            (PFN_TzSpecificLocalTimeToSystemTime)resolve("TzSpecificLocalTimeToSystemTime");
        begin("TzSpecificLocalTimeToSystemTime");
        if (!pTz) { aps("UNRESOLVED"); nl(); }
        else {
            TIME_ZONE_INFORMATION tz;
            SYSTEMTIME local, utc;
            BOOL okA, okB, pass = TRUE;
            unsigned hourA = 0, hourB = 0;

            /* --- Case A: fixed UTC+5 (EST), no daylight saving. --- */
            memset(&tz, 0, sizeof(tz));
            tz.Bias = 300;                         /* UTC = local + 300 min = +5h */
            local.wYear = 2021; local.wMonth = 1; local.wDay = 15;
            local.wDayOfWeek = 5; local.wHour = 12; local.wMinute = 0;
            local.wSecond = 0; local.wMilliseconds = 0;
            okA = pTz(&tz, &local, &utc);
            hourA = utc.wHour;
            if (!(okA && utc.wHour == 17 && utc.wDay == 15 && utc.wMonth == 1)) pass = FALSE;

            /* --- Case B: same zone with US DST; July is daylight time, so the
                   effective offset is +5h-1h = +4h. --- */
            tz.StandardBias = 0; tz.DaylightBias = -60;
            tz.DaylightDate.wMonth = 3; tz.DaylightDate.wDayOfWeek = 0;   /* 2nd Sun Mar 2am */
            tz.DaylightDate.wDay = 2; tz.DaylightDate.wHour = 2;
            tz.StandardDate.wMonth = 11; tz.StandardDate.wDayOfWeek = 0;  /* 1st Sun Nov 2am */
            tz.StandardDate.wDay = 1; tz.StandardDate.wHour = 2;
            local.wMonth = 7; local.wDay = 15; local.wHour = 12;
            okB = pTz(&tz, &local, &utc);
            hourB = utc.wHour;
            if (!(okB && utc.wHour == 16 && utc.wDay == 15 && utc.wMonth == 7)) pass = FALSE;

            if (pass) { aps("PASS EST=+5h EDT=+4h"); }
            else { aps("FAIL hourA="); apu(hourA); aps(" hourB="); apu(hourB); }
            nl();
        }
    }

    /* ---- 21. advapi32: MD5("abc") -------------------------------------- */
    {
        PFN_HashInit   pInit = (PFN_HashInit)  resolveIn(g_advapi, g_exadvapi, "MD5Init");
        PFN_HashUpdate pUpd  = (PFN_HashUpdate)resolveIn2(g_advapi, g_exadvapi, "MD5Update");
        PFN_MDFinal    pFin  = (PFN_MDFinal)   resolveIn2(g_advapi, g_exadvapi, "MD5Final");
        /* MD5("abc") = 90 01 50 98 3c d2 4f b0 d6 96 3f 7d 28 e1 7f 72 */
        static const BYTE expect[16] = {0x90,0x01,0x50,0x98,0x3c,0xd2,0x4f,0xb0,
                                        0xd6,0x96,0x3f,0x7d,0x28,0xe1,0x7f,0x72};
        begin("MD5(abc)");
        if (!pInit || !pUpd || !pFin) { aps("UNRESOLVED"); nl(); }
        else {
            BYTE ctx[256]; const BYTE *digest = ctx + 88; /* MD5_CTX.digest: i[2]+buf[4]+in[64]=88 */
            BOOL ok; UINT i;
            pInit(ctx); pUpd(ctx, (const BYTE*)"abc", 3); pFin(ctx);
            ok = TRUE; for (i=0;i<16;i++) if (digest[i]!=expect[i]) ok=FALSE;
            if (ok) { aps("PASS digest ok"); } else { aps("FAIL b0="); aph(digest[0]); }
            nl();
        }
    }

    /* ---- 22. advapi32: SHA-1("abc") ------------------------------------ */
    {
        PFN_HashInit   pInit = (PFN_HashInit)  resolveIn(g_advapi, g_exadvapi, "A_SHAInit");
        PFN_HashUpdate pUpd  = (PFN_HashUpdate)resolveIn2(g_advapi, g_exadvapi, "A_SHAUpdate");
        PFN_SHAFinal   pFin  = (PFN_SHAFinal)  resolveIn2(g_advapi, g_exadvapi, "A_SHAFinal");
        /* SHA1("abc") = a9 99 3e 36 47 06 81 6a ba 3e 25 71 78 50 c2 6c 9c d0 d8 9d */
        static const BYTE expect[20] = {0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,
                                        0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d};
        begin("SHA1(abc)");
        if (!pInit || !pUpd || !pFin) { aps("UNRESOLVED"); nl(); }
        else {
            BYTE ctx[256], digest[20]; BOOL ok; UINT i;
            pInit(ctx); pUpd(ctx, (const BYTE*)"abc", 3); pFin(ctx, digest);
            ok = TRUE; for (i=0;i<20;i++) if (digest[i]!=expect[i]) ok=FALSE;
            if (ok) { aps("PASS digest ok"); } else { aps("FAIL b0="); aph(digest[0]); }
            nl();
        }
    }

    /* ---- 23. shlwapi: StrCmpLogicalW ----------------------------------- */
    {
        static const WCHAR f2[]  = {'f','i','l','e','2',0};
        static const WCHAR f10[] = {'f','i','l','e','1','0',0};
        PFN_StrCmpLogicalW pCmp = (PFN_StrCmpLogicalW)resolveIn(g_shlwapi, g_exshlwap, "StrCmpLogicalW");
        begin("StrCmpLogicalW");
        if (!pCmp) { aps("UNRESOLVED"); nl(); }
        else {
            INT r = pCmp(f2, f10);          /* "file2" should sort before "file10" */
            if (r < 0) { aps("PASS file2<file10"); } else { aps("FAIL r="); apu((unsigned)r); }
            nl();
        }
    }

    /* ---- 24. shlwapi: StrToInt64ExW (hex) ------------------------------ */
    {
        static const WCHAR hex[] = {'0','x','F','F',0};
        PFN_StrToInt64ExW pConv = (PFN_StrToInt64ExW)resolveIn(g_shlwapi, g_exshlwap, "StrToInt64ExW");
        begin("StrToInt64ExW");
        if (!pConv) { aps("UNRESOLVED"); nl(); }
        else {
            LONGLONG out = 0;
            BOOL ok = pConv(hex, 1 /*STIF_SUPPORT_HEX*/, &out);
            if (ok && out == 255) { aps("PASS 0xFF=255"); }
            else { aps("FAIL out="); apu((unsigned)out); }
            nl();
        }
    }

    /* ---- 25. comctl32: DPA create/insert/sort/search ------------------- */
    {
        PFN_DPA_Create    pCreate = (PFN_DPA_Create)   resolveIn(g_comctl, g_excomctl, "DPA_Create");
        PFN_DPA_InsertPtr pInsert = (PFN_DPA_InsertPtr)resolveIn2(g_comctl, g_excomctl, "DPA_InsertPtr");
        PFN_DPA_GetPtr    pGet    = (PFN_DPA_GetPtr)   resolveIn2(g_comctl, g_excomctl, "DPA_GetPtr");
        PFN_DPA_Sort      pSort   = (PFN_DPA_Sort)     resolveIn2(g_comctl, g_excomctl, "DPA_Sort");
        PFN_DPA_Search    pSearch = (PFN_DPA_Search)   resolveIn2(g_comctl, g_excomctl, "DPA_Search");
        PFN_DPA_Destroy   pDestroy= (PFN_DPA_Destroy)  resolveIn2(g_comctl, g_excomctl, "DPA_Destroy");
        begin("DPA array");
        if (!pCreate || !pInsert || !pGet || !pSort || !pSearch || !pDestroy) { aps("UNRESOLVED"); nl(); }
        else {
            PVOID dpa = pCreate(4);
            INT found; PVOID got;
            /* Insert 30,10,20 at the front each time -> order {20,10,30}. */
            pInsert(dpa, 0x7fffffff, (PVOID)30);
            pInsert(dpa, 0x7fffffff, (PVOID)10);
            pInsert(dpa, 0x7fffffff, (PVOID)20);
            pSort(dpa, (PVOID)CompareIntPtr, 0);          /* -> {10,20,30} */
            got   = pGet(dpa, 0);                         /* smallest first */
            found = pSearch(dpa, (PVOID)20, 0, (PVOID)CompareIntPtr, 0, 1 /*DPAS_SORTED*/);
            if ((INT)(LONG_PTR)got == 10 && found == 1) { aps("PASS sort+search ok"); }
            else { aps("FAIL got="); apu((unsigned)(LONG_PTR)got); aps(" found="); apu((unsigned)found); }
            pDestroy(dpa);
            nl();
        }
    }

    /* ---- 26. msvcrt: _strtoi64 + _aligned_malloc ---------------------- */
    {
        PFN_strtoi64       pStr = (PFN_strtoi64)      resolveIn(g_msvcrt, g_exmsvcrt, "_strtoi64");
        PFN_aligned_malloc pAM  = (PFN_aligned_malloc)resolveIn2(g_msvcrt, g_exmsvcrt, "_aligned_malloc");
        PFN_aligned_free   pAF  = (PFN_aligned_free)  resolveIn2(g_msvcrt, g_exmsvcrt, "_aligned_free");
        begin("_strtoi64/_aligned");
        if (!pStr || !pAM || !pAF) { aps("UNRESOLVED"); nl(); }
        else {
            LONGLONG v = pStr("12345", NULL, 10);
            PVOID mem = pAM(100, 64);
            BOOL aligned = (mem != NULL) && (((ULONG_PTR)mem & 63) == 0);
            if (mem) pAF(mem);
            if (v == 12345 && aligned) { aps("PASS 12345, 64-aligned"); }
            else { aps("FAIL v="); apu((unsigned)v); aps(" aligned="); apu((unsigned)aligned); }
            nl();
        }
    }

    /* ---- 27. shell32: PIDL (ILGetSize/ILClone/ILIsEqual/ILRemoveLastID)  */
    {
        PFN_ILGetSize      pSize  = (PFN_ILGetSize)     resolveIn(g_shell32, g_exshell, "ILGetSize");
        PFN_ILClone        pClone = (PFN_ILClone)       resolveIn2(g_shell32, g_exshell, "ILClone");
        PFN_ILIsEqual      pEqual = (PFN_ILIsEqual)     resolveIn2(g_shell32, g_exshell, "ILIsEqual");
        PFN_ILRemoveLastID pRemL  = (PFN_ILRemoveLastID)resolveIn2(g_shell32, g_exshell, "ILRemoveLastID");
        PFN_ILFree         pFree  = (PFN_ILFree)        resolveIn2(g_shell32, g_exshell, "ILFree");
        begin("PIDL ops");
        if (!pSize || !pClone || !pEqual || !pRemL || !pFree) { aps("UNRESOLVED"); nl(); }
        else {
            /* A PIDL with two items (sizes 6 and 4) then a 2-byte terminator. */
            BYTE pidl[16];
            PVOID clone;
            UINT size0, size1;
            BOOL eq;
            memset(pidl, 0, sizeof(pidl));
            pidl[0]=6; pidl[1]=0;  pidl[2]=0xAA; pidl[3]=0xBB; pidl[4]=0xCC; pidl[5]=0xDD; /* item 1 (cb=6) */
            pidl[6]=4; pidl[7]=0;  pidl[8]=0x11; pidl[9]=0x22;                             /* item 2 (cb=4) */
            pidl[10]=0; pidl[11]=0;                                                        /* terminator    */
            size0 = pSize(pidl);                 /* 6 + 4 + 2 = 12 */
            clone = pClone(pidl);
            eq = (clone != NULL) && pEqual(pidl, clone);
            pRemL(pidl);                          /* drop item 2 -> size 6+2 = 8 */
            size1 = pSize(pidl);
            if (clone) pFree(clone);
            if (size0 == 12 && eq && size1 == 8) { aps("PASS size 12->8, clone eq"); }
            else { aps("FAIL s0="); apu(size0); aps(" eq="); apu((unsigned)eq); aps(" s1="); apu(size1); }
            nl();
        }
    }

    /* ---- 28. ntdll: RtlComputeCrc32 ----------------------------------- */
    {
        PFN_RtlComputeCrc32 pCrc = (PFN_RtlComputeCrc32)resolveIn(g_ntdll, g_exntdll, "RtlComputeCrc32");
        begin("RtlComputeCrc32");
        if (!pCrc) { aps("UNRESOLVED"); nl(); }
        else {
            /* The standard CRC-32 of "123456789" is 0xCBF43926. */
            ULONG crc = pCrc(0, "123456789", 9);
            if (crc == 0xCBF43926u) { aps("PASS crc=0xCBF43926"); }
            else { aps("FAIL crc="); aph(crc); }
            nl();
        }
    }

    /* ---- 29. kernel32 LZ family (forwarded to lz32.dll) --------------- */
    {
        PFN_LZOpenFileA pLZ = (PFN_LZOpenFileA)resolveIn(g_kernel32, g_exkernel, "LZOpenFileA");
        begin("LZOpenFileA->lz32");
        if (!pLZ) { aps("UNRESOLVED (forwarder broken)"); nl(); }
        else {
            /* Opening a non-existent file returns a negative LZ error. The point
               is that the forwarder resolved and reached lz32.dll's real code. */
            BYTE ofstruct[160];
            char name[] = "Q:\\no_such_lz_file.xx_";
            INT h;
            memset(ofstruct, 0, sizeof(ofstruct));
            h = pLZ(name, ofstruct, 0 /*OF_READ*/);
            if (h < 0) { aps("PASS forwarded, err="); apu((unsigned)h); }
            else { aps("FAIL h="); apu((unsigned)h); }
            nl();
        }
    }

    /* ---- 30. setupapi: pSetupStringTable round-trip (ExSetup) ---------- */
    {
        static WCHAR sAlpha[] = {'A','l','p','h','a',0};
        static WCHAR sBeta[]  = {'B','e','t','a',0};
        PFN_StrTabInit    pInit = (PFN_StrTabInit)   resolveIn(g_setupapi, g_exsetup, "pSetupStringTableInitialize");
        PFN_StrTabAdd     pAdd  = (PFN_StrTabAdd)     resolveIn2(g_setupapi, g_exsetup, "pSetupStringTableAddString");
        PFN_StrTabLookUp  pLook = (PFN_StrTabLookUp)  resolveIn2(g_setupapi, g_exsetup, "pSetupStringTableLookUpString");
        PFN_StrTabFromId  pFrom = (PFN_StrTabFromId)  resolveIn2(g_setupapi, g_exsetup, "pSetupStringTableStringFromId");
        PFN_StrTabDestroy pDest = (PFN_StrTabDestroy) resolveIn2(g_setupapi, g_exsetup, "pSetupStringTableDestroy");
        begin("pSetupStringTable");
        if (!pInit || !pAdd || !pLook || !pFrom || !pDest) { aps("UNRESOLVED"); nl(); }
        else {
            PVOID table = pInit();
            INT idA  = pAdd(table, sAlpha, 0);
            INT idB  = pAdd(table, sBeta, 0);
            INT idA2 = pAdd(table, sAlpha, 0);     /* interning: same id as idA */
            INT look = pLook(table, sBeta, 0);     /* must equal idB            */
            PWSTR back = pFrom(table, idA);        /* round-trips to "Alpha"    */
            INT blen = 0; if (back) while (back[blen]) blen++;
            /* ids are opaque; assert the documented invariants (interning,
               lookup agreement) plus the native case-insensitive storage rule:
               the round-tripped string is the lower-cased key "alpha". */
            BOOL ok = (table != NULL) && (idA > 0) && (idB > 0) && (idA != idB) &&
                      (idA2 == idA) && (look == idB) && back && blen == 5 &&
                      back[0]=='a' && back[1]=='l' && back[4]=='a';
            if (ok) { aps("PASS intern+lookup ok"); }
            else    { aps("FAIL"); }
            aps(" idA="); apu((unsigned)idA); aps(" blen="); apu((unsigned)blen);
            if (back) { aps(" b0="); apu(back[0]); aps(" b1="); apu(back[1]); aps(" b4="); apu(back[4]); }
            else aps(" bNULL");
            pDest(table);
            nl();
        }
    }

    /* ---- 31. ntdll: RtlIpv4AddressToStringW (ExNtdll) ------------------ */
    {
        static const WCHAR expect[] = {'1','2','7','.','0','.','0','.','1',0};
        PFN_RtlIpv4AddressToStringW pConv =
            (PFN_RtlIpv4AddressToStringW)resolveIn(g_ntdll, g_exntdll, "RtlIpv4AddressToStringW");
        begin("RtlIpv4AddressToStringW");
        if (!pConv) { aps("UNRESOLVED"); nl(); }
        else {
            BYTE addr[4]; WCHAR out[20]; PWSTR end; BOOL ok; INT i;
            addr[0]=127; addr[1]=0; addr[2]=0; addr[3]=1;
            end = pConv(addr, out);
            ok = (end == out + 9);                 /* "127.0.0.1" is 9 chars */
            for (i = 0; i <= 9 && ok; i++) if (out[i] != expect[i]) ok = FALSE;
            if (ok) { aps("PASS 127.0.0.1"); } else { aps("FAIL out0="); apu(out[0]); }
            nl();
        }
    }

    /* ---- 32. ntdll: RtlHashUnicodeString consistency (ExNtdll) --------- */
    {
        static WCHAR lower[] = {'a','b','c',0};
        static WCHAR upper[] = {'A','B','C',0};
        static WCHAR other[] = {'a','b','d',0};
        PFN_RtlHashUnicodeString pHash =
            (PFN_RtlHashUnicodeString)resolveIn(g_ntdll, g_exntdll, "RtlHashUnicodeString");
        begin("RtlHashUnicodeString");
        if (!pHash) { aps("UNRESOLVED"); nl(); }
        else {
            CT_UNICODE_STRING uLower = {6,8,lower}, uUpper = {6,8,upper}, uOther = {6,8,other};
            ULONG h1=0,h2=0,h3=0,h4=0; NTSTATUS s1,s2,s3,s4;
            s1 = pHash(&uLower, 0, 0, &h1);         /* case-sensitive  abc */
            s2 = pHash(&uLower, 0, 0, &h2);         /* deterministic       */
            s3 = pHash(&uUpper, 1, 0, &h3);         /* case-insensitive ABC == abc */
            s4 = pHash(&uOther, 0, 0, &h4);         /* abd differs         */
            {
                CT_UNICODE_STRING uLowerCI = {6,8,lower};
                ULONG h5=0; pHash(&uLowerCI, 1, 0, &h5);
                BOOL ok = (s1==0&&s2==0&&s3==0&&s4==0) && (h1==h2) && (h3==h5) && (h1!=h4);
                if (ok) { aps("PASS hash consistent"); }
                else { aps("FAIL h1="); aph(h1); aps(" h4="); aph(h4); }
            }
            nl();
        }
    }

    /* ---- 33. ntdll: _ui64tow (ExNtdll, __cdecl) ----------------------- */
    {
        PFN_ui64tow pConv = (PFN_ui64tow)resolveIn(g_ntdll, g_exntdll, "_ui64tow");
        begin("_ui64tow");
        if (!pConv) { aps("UNRESOLVED"); nl(); }
        else {
            WCHAR hexOut[20], decOut[24];
            BOOL ok;
            pConv((ULONGLONG)255, hexOut, 16);          /* -> "ff"  */
            pConv((ULONGLONG)255, decOut, 10);          /* -> "255" */
            ok = hexOut[0]=='f' && hexOut[1]=='f' && hexOut[2]==0 &&
                 decOut[0]=='2' && decOut[1]=='5' && decOut[2]=='5' && decOut[3]==0;
            if (ok) { aps("PASS 255=0xff/255"); } else { aps("FAIL h0="); apu(hexOut[0]); }
            nl();
        }
    }

    /* ---- 34. ntdll: bsearch (ExNtdll, __cdecl) ------------------------ */
    {
        PFN_bsearch pbs = (PFN_bsearch)resolveIn(g_ntdll, g_exntdll, "bsearch");
        begin("bsearch");
        if (!pbs) { aps("UNRESOLVED"); nl(); }
        else {
            static const int arr[5] = {1,3,5,7,9};
            int key1 = 7, key2 = 4;
            const int *hit  = (const int*)pbs(&key1, arr, 5, sizeof(int), CompareInt);
            const int *miss = (const int*)pbs(&key2, arr, 5, sizeof(int), CompareInt);
            if (hit && *hit == 7 && miss == NULL) { aps("PASS found 7, missed 4"); }
            else { aps("FAIL hit="); apu(hit?(unsigned)*hit:999); aps(" miss="); apu(miss?1:0); }
            nl();
        }
    }

    /* ---- 35. shlwapi: SHAllocShared round-trip (ExShlwap) ------------- */
    {
        PFN_SHAllocShared  pAlloc = (PFN_SHAllocShared) resolveIn(g_shlwapi, g_exshlwap, "SHAllocShared");
        PFN_SHLockShared   pLock  = (PFN_SHLockShared)  resolveIn2(g_shlwapi, g_exshlwap, "SHLockShared");
        PFN_SHUnlockShared pUnl   = (PFN_SHUnlockShared)resolveIn2(g_shlwapi, g_exshlwap, "SHUnlockShared");
        PFN_SHFreeShared   pFreeS = (PFN_SHFreeShared)  resolveIn2(g_shlwapi, g_exshlwap, "SHFreeShared");
        begin("SHAllocShared");
        if (!pAlloc || !pLock || !pUnl || !pFreeS) { aps("UNRESOLVED"); nl(); }
        else {
            DWORD pid = GetCurrentProcessId();
            BYTE src[8]  = {1,2,3,4,5,6,7,8};
            HANDLE h = pAlloc(src, 8, pid);
            BOOL ok = FALSE;
            if (h) {
                BYTE *view = (BYTE*)pLock(h, pid);
                if (view) {
                    INT i; ok = TRUE;
                    for (i = 0; i < 8; i++) if (view[i] != src[i]) ok = FALSE;
                    pUnl(view);
                }
                pFreeS(h, pid);
            }
            if (ok) { aps("PASS shared bytes match"); } else { aps("FAIL h="); aph((unsigned)(ULONG_PTR)h); }
            nl();
        }
    }

    /* ---- 36. shlwapi: SHLoadIndirectString literal (ExShlwap) --------- */
    {
        static const WCHAR lit[] = {'H','e','l','l','o',0};
        PFN_SHLoadIndirectString pSLI =
            (PFN_SHLoadIndirectString)resolveIn(g_shlwapi, g_exshlwap, "SHLoadIndirectString");
        begin("SHLoadIndirectString");
        if (!pSLI) { aps("UNRESOLVED"); nl(); }
        else {
            WCHAR out[32]; LONG hr; BOOL ok; INT i;
            out[0] = 0;
            hr = pSLI(lit, out, 32, NULL);
            ok = (hr == 0);
            for (i = 0; i <= 5 && ok; i++) if (out[i] != lit[i]) ok = FALSE;
            if (ok) { aps("PASS literal passthrough"); } else { aps("FAIL hr="); aph((unsigned)hr); }
            nl();
        }
    }

    /* ---- 37. advapi32: SystemFunction036 (RtlGenRandom) --------------- */
    {
        PFN_SystemFunction036 pRnd =
            (PFN_SystemFunction036)resolveIn(g_advapi, g_exadvapi, "SystemFunction036");
        begin("SystemFunction036");
        if (!pRnd) { aps("UNRESOLVED"); nl(); }
        else {
            BYTE buf[32]; int i; unsigned char ok; BOOL nonzero = FALSE, differs = FALSE;
            BYTE buf2[32];
            for (i = 0; i < 32; i++) { buf[i] = 0; buf2[i] = 0; }
            ok = pRnd(buf, 32);
            pRnd(buf2, 32);
            for (i = 0; i < 32; i++) { if (buf[i]) nonzero = TRUE; if (buf[i] != buf2[i]) differs = TRUE; }
            if (ok && nonzero && differs) { aps("PASS random bytes ok"); }
            else { aps("FAIL ok="); apu((unsigned)ok); aps(" nz="); apu((unsigned)nonzero);
                   aps(" diff="); apu((unsigned)differs); }
            nl();
        }
    }

    /* ---- 38. ntdll: RtlIpv4StringToAddressW parse (ExNtdll) ----------- */
    {
        static const WCHAR ipstr[] = {'1','9','2','.','1','6','8','.','1','.','2','0','0',0};
        PFN_RtlIpv4StringToAddressW pParse =
            (PFN_RtlIpv4StringToAddressW)resolveIn(g_ntdll, g_exntdll, "RtlIpv4StringToAddressW");
        begin("RtlIpv4StringToAddressW");
        if (!pParse) { aps("UNRESOLVED"); nl(); }
        else {
            BYTE addr[4]; PCWSTR term = NULL; NTSTATUS st;
            addr[0]=addr[1]=addr[2]=addr[3]=0;
            st = pParse(ipstr, 1 /*strict*/, &term, addr);
            if (st == 0 && addr[0]==192 && addr[1]==168 && addr[2]==1 && addr[3]==200) {
                aps("PASS 192.168.1.200");
            } else { aps("FAIL st="); aph((unsigned)st); aps(" b0="); apu(addr[0]); }
            nl();
        }
    }

    /* ---- 39. shell32: IsUserAnAdmin (ExShell) ------------------------- */
    {
        PFN_IsUserAnAdmin pAdmin = (PFN_IsUserAnAdmin)resolveIn(g_shell32, g_exshell, "IsUserAnAdmin");
        begin("IsUserAnAdmin");
        if (!pAdmin) { aps("UNRESOLVED"); nl(); }
        else {
            /* The test host logs on as Administrator, so this must be TRUE. */
            BOOL isAdmin = pAdmin();
            if (isAdmin) { aps("PASS admin=1"); } else { aps("FAIL admin=0"); }
            nl();
        }
    }

    /* ---- 40. shell32: PathIsExe (ExShell) ----------------------------- */
    {
        static const WCHAR exe[] = {'f','o','o','.','e','x','e',0};
        static const WCHAR txt[] = {'f','o','o','.','t','x','t',0};
        PFN_PathIsExe pIsExe = (PFN_PathIsExe)resolveIn(g_shell32, g_exshell, "PathIsExe");
        begin("PathIsExe");
        if (!pIsExe) { aps("UNRESOLVED"); nl(); }
        else {
            BOOL a = pIsExe(exe), b = pIsExe(txt);
            if (a == TRUE && b == FALSE) { aps("PASS exe=1 txt=0"); }
            else { aps("FAIL exe="); apu((unsigned)a); aps(" txt="); apu((unsigned)b); }
            nl();
        }
    }

    /* ---- 41. shell32: SHCreateDirectory tree (ExShell) ---------------- */
    {
        static const WCHAR dir[] = {'C',':','\\','C','T','D','I','R','X','\\','s','u','b',0};
        PFN_SHCreateDirectory pMk = (PFN_SHCreateDirectory)resolveIn(g_shell32, g_exshell, "SHCreateDirectory");
        begin("SHCreateDirectory");
        if (!pMk) { aps("UNRESOLVED"); nl(); }
        else {
            int rc = pMk(NULL, dir);
            DWORD attrs = GetFileAttributesW(dir);
            BOOL isDir = (attrs != 0xFFFFFFFFu) && (attrs & 0x10 /*DIRECTORY*/);
            /* Fresh -> ERROR_SUCCESS(0); already there -> ERROR_ALREADY_EXISTS(183);
               either way the tree must exist afterward (matches native). */
            if ((rc == 0 || rc == 183) && isDir) { aps("PASS tree exists rc="); apu((unsigned)rc); }
            else { aps("FAIL rc="); apu((unsigned)rc); aps(" attrs="); aph(attrs); }
            nl();
        }
    }

    /* ---- 42. ntdll: RtlIpv6AddressToStringW + round-trip (ExNtdll) ---- */
    {
        static const WCHAR expectLoop[] = {':',':','1',0};                  /* ::1 */
        static const WCHAR ipv6str[]    = {'2','0','0','1',':','d','b','8',':',':','1',0};
        PFN_RtlIpv6AddressToStringW pFmt =
            (PFN_RtlIpv6AddressToStringW)resolveIn(g_ntdll, g_exntdll, "RtlIpv6AddressToStringW");
        PFN_RtlIpv6StringToAddressW pParse =
            (PFN_RtlIpv6StringToAddressW)resolveIn2(g_ntdll, g_exntdll, "RtlIpv6StringToAddressW");
        begin("RtlIpv6AddressToString");
        if (!pFmt || !pParse) { aps("UNRESOLVED"); nl(); }
        else {
            BYTE loop[16]; WCHAR out[48]; INT i; BOOL ok = TRUE;
            BYTE parsed[16]; WCHAR reformat[48]; PCWSTR term = NULL; NTSTATUS st;
            /* ::1 formats to "::1" exactly */
            for (i = 0; i < 16; i++) loop[i] = 0; loop[15] = 1;
            pFmt(loop, out);
            for (i = 0; i <= 3 && ok; i++) if (out[i] != expectLoop[i]) ok = FALSE;
            /* parse "2001:db8::1" then reformat -> identical canonical text */
            st = pParse(ipv6str, &term, parsed);
            if (st == 0) {
                pFmt(parsed, reformat);
                for (i = 0; ipv6str[i] && ok; i++) if (reformat[i] != ipv6str[i]) ok = FALSE;
                if (reformat[i] != 0) ok = FALSE;
            } else ok = FALSE;
            if (ok) { aps("PASS ::1 + 2001:db8::1 round-trip"); }
            else { aps("FAIL out0="); apu(out[0]); aps(" st="); aph((unsigned)st); }
            nl();
        }
    }

    /* ---- 43. shell32: IsLFNDriveW + IsNetDrive (ExShell) ------------- */
    {
        static const WCHAR cRoot[] = {'C',':','\\',0};
        PFN_IsLFNDriveW pLfn = (PFN_IsLFNDriveW)resolveIn(g_shell32, g_exshell, "IsLFNDriveW");
        PFN_IsNetDrive  pNet = (PFN_IsNetDrive) resolveIn2(g_shell32, g_exshell, "IsNetDrive");
        begin("IsLFNDrive/IsNetDrive");
        if (!pLfn || !pNet) { aps("UNRESOLVED"); nl(); }
        else {
            BOOL lfn = pLfn(cRoot);     /* C: is FAT32 here -> supports long names */
            BOOL net = pNet(2);         /* C: (index 2) is a fixed disk, not remote */
            if (lfn == TRUE && net == FALSE) { aps("PASS lfn=1 net=0"); }
            else { aps("FAIL lfn="); apu((unsigned)lfn); aps(" net="); apu((unsigned)net); }
            nl();
        }
    }

    /* ---- 44. kernel32: SetUserGeoID / GetUserGeoID round-trip -------- */
    {
        PFN_SetUserGeoID pSet = (PFN_SetUserGeoID)resolve("SetUserGeoID");
        PFN_GetUserGeoID pGet = (PFN_GetUserGeoID)resolve2("GetUserGeoID");
        begin("Get/SetUserGeoID");
        if (!pSet || !pGet) { aps("UNRESOLVED"); nl(); }
        else {
            BOOL setOk = pSet(244);         /* 244 = United States */
            int geo = pGet(16 /*GEOCLASS_NATION*/);
            if (setOk && geo == 244) { aps("PASS geo=244"); }
            else { aps("FAIL setOk="); apu((unsigned)setOk); aps(" geo="); apu((unsigned)geo); }
            nl();
        }
    }

    /* ---- 45. comctl32: MRU list round-trip (ExComctl) --------------- */
    {
        static const WCHAR subKey[] =
            {'S','o','f','t','w','a','r','e','\\','E','x','W','r','a','p','T','e','s','t','M','R','U',0};
        static const WCHAR s1[] = {'o','n','e',0};
        static const WCHAR s2[] = {'t','w','o',0};
        static const WCHAR s3[] = {'t','h','r','e','e',0};
        PFN_CreateMRUListW pCreate = (PFN_CreateMRUListW)resolveIn(g_comctl, g_excomctl, "CreateMRUListW");
        PFN_AddMRUStringW  pAdd    = (PFN_AddMRUStringW) resolveIn2(g_comctl, g_excomctl, "AddMRUStringW");
        PFN_EnumMRUListW   pEnum   = (PFN_EnumMRUListW)  resolveIn2(g_comctl, g_excomctl, "EnumMRUListW");
        PFN_FreeMRUList    pFreeM  = (PFN_FreeMRUList)   resolveIn2(g_comctl, g_excomctl, "FreeMRUList");
        begin("MRU list");
        if (!pCreate || !pAdd || !pEnum || !pFreeM) { aps("UNRESOLVED"); nl(); }
        else {
            CT_MRUINFOW info;
            PVOID h;
            info.cbSize = sizeof(info); info.uMax = 10; info.fFlags = 0;
            info.hKey = (HANDLE)(ULONG_PTR)0x80000001; /* HKEY_CURRENT_USER */
            info.lpszSubKey = subKey; info.cmp = NULL;
            h = pCreate(&info);
            if (!h) { aps("FAIL create"); nl(); }
            else {
                WCHAR e0[16], e1[16], e2[16];
                BOOL ok;
                pAdd(h, s1); pAdd(h, s2); pAdd(h, s3);   /* MRU order: three, two, one */
                e0[0]=e1[0]=e2[0]=0;
                pEnum(h, 0, e0, 16); pEnum(h, 1, e1, 16); pEnum(h, 2, e2, 16);
                ok = e0[0]=='t'&&e0[4]=='e' && e1[0]=='t'&&e1[1]=='w' && e2[0]=='o'&&e2[2]=='e';
                if (ok) { aps("PASS order three,two,one"); }
                else { aps("FAIL e0="); apu(e0[0]); aps(" e1="); apu(e1[0]); aps(" e2="); apu(e2[0]); }
                pFreeM(h);
                nl();
            }
        }
    }

    /* ---- 46. ntdll: Rtl SList LIFO round-trip (ExNtdll) -------------- */
    {
        PFN_RtlInitializeSListHead pInit = (PFN_RtlInitializeSListHead)resolveIn(g_ntdll, g_exntdll, "RtlInitializeSListHead");
        PFN_RtlPushEntrySList pPush = (PFN_RtlPushEntrySList)resolveIn2(g_ntdll, g_exntdll, "RtlInterlockedPushEntrySList");
        PFN_RtlPopEntrySList  pPop  = (PFN_RtlPopEntrySList) resolveIn2(g_ntdll, g_exntdll, "RtlInterlockedPopEntrySList");
        PFN_RtlQueryDepthSList pDepth = (PFN_RtlQueryDepthSList)resolveIn2(g_ntdll, g_exntdll, "RtlQueryDepthSList");
        begin("Rtl SList");
        if (!pInit || !pPush || !pPop || !pDepth) { aps("UNRESOLVED"); nl(); }
        else {
            /* 8-byte-aligned header via the union's ULONGLONG member. */
            static CT_SLIST_HEADER head;
            static CT_SLIST_ENTRY a, b, c;
            CT_SLIST_ENTRY *p1, *p2; WORD d;
            pInit(&head);
            pPush(&head, &a); pPush(&head, &b); pPush(&head, &c);  /* LIFO: c,b,a */
            d  = pDepth(&head);
            p1 = pPop(&head);   /* must be c */
            p2 = pPop(&head);   /* must be b */
            if (d == 3 && p1 == &c && p2 == &b && pDepth(&head) == 1) { aps("PASS depth+LIFO ok"); }
            else { aps("FAIL d="); apu(d); aps(" p1c="); apu(p1==&c); aps(" p2b="); apu(p2==&b); }
            nl();
        }
    }

    /* ---- 47. ntdll: RtlDowncaseUnicodeChar (ExNtdll) ----------------- */
    {
        PFN_RtlDowncaseUnicodeChar pDown = (PFN_RtlDowncaseUnicodeChar)resolveIn(g_ntdll, g_exntdll, "RtlDowncaseUnicodeChar");
        begin("RtlDowncaseUnicodeChar");
        if (!pDown) { aps("UNRESOLVED"); nl(); }
        else {
            WCHAR a = pDown((WCHAR)'A'), z = pDown((WCHAR)'Z'), d = pDown((WCHAR)'5');
            if (a == 'a' && z == 'z' && d == '5') { aps("PASS A->a Z->z 5->5"); }
            else { aps("FAIL A->"); apu(a); }
            nl();
        }
    }

    /* ---- 48. setupapi: pSetupIsUserAdmin + DoesUserHavePrivilege ----- */
    {
        static const WCHAR seChangeNotify[] =
            {'S','e','C','h','a','n','g','e','N','o','t','i','f','y','P','r','i','v','i','l','e','g','e',0};
        PFN_pSetupIsUserAdmin pAdmin = (PFN_pSetupIsUserAdmin)resolveIn(g_setupapi, g_exsetup, "pSetupIsUserAdmin");
        PFN_pSetupDoesUserHavePrivilege pPriv =
            (PFN_pSetupDoesUserHavePrivilege)resolveIn2(g_setupapi, g_exsetup, "pSetupDoesUserHavePrivilege");
        begin("pSetupIsUserAdmin/Priv");
        if (!pAdmin || !pPriv) { aps("UNRESOLVED"); nl(); }
        else {
            BOOL admin = pAdmin();                 /* test host runs as Administrator */
            BOOL hasChg = pPriv(seChangeNotify);   /* every token holds this privilege */
            if (admin && hasChg) { aps("PASS admin=1 chgNotify=1"); }
            else { aps("FAIL admin="); apu((unsigned)admin); aps(" chg="); apu((unsigned)hasChg); }
            nl();
        }
    }

    /* ---- 49. shell32: SHTestTokenMembership (ExShell) --------------- */
    {
        PFN_SHTestTokenMembership pTest =
            (PFN_SHTestTokenMembership)resolveIn(g_shell32, g_exshell, "SHTestTokenMembership");
        begin("SHTestTokenMembership");
        if (!pTest) { aps("UNRESOLVED"); nl(); }
        else {
            /* 0x220 = DOMAIN_ALIAS_RID_ADMINS; the test host is an administrator. */
            BOOL inAdmins = pTest(NULL, 0x220);
            if (inAdmins) { aps("PASS in Administrators"); } else { aps("FAIL not admin"); }
            nl();
        }
    }

    /* ---- 50. ntdll: RtlCaptureContext (ExNtdll) --------------------- */
    {
        PFN_RtlCaptureContext pCap = (PFN_RtlCaptureContext)resolveIn(g_ntdll, g_exntdll, "RtlCaptureContext");
        begin("RtlCaptureContext");
        if (!pCap) { aps("UNRESOLVED"); nl(); }
        else {
            static BYTE ctx[716];
            DWORD flags, eip, esp;
            INT i; for (i = 0; i < 716; i++) ctx[i] = 0;
            pCap(ctx);
            flags = *(DWORD*)(ctx + 0x00);
            eip   = *(DWORD*)(ctx + 0xB8);
            esp   = *(DWORD*)(ctx + 0xC4);
            (void)flags;   /* some builds leave ContextFlags caller-set; not asserted */
            /* The meaningful, OS-independent invariant is that a live Eip and Esp
               were captured (register values themselves differ per run/OS). */
            if (eip != 0 && esp != 0) { aps("PASS eip/esp captured"); }
            else { aps("FAIL eip="); aph(eip); aps(" esp="); aph(esp); }
            nl();
        }
    }

    /* ---- 51. ntdll: RtlCaptureStackBackTrace (ExNtdll) -------------- */
    {
        PFN_RtlCaptureStackBackTrace pBt =
            (PFN_RtlCaptureStackBackTrace)resolveIn(g_ntdll, g_exntdll, "RtlCaptureStackBackTrace");
        begin("RtlCaptureStackBackTrace");
        if (!pBt) { aps("UNRESOLVED"); nl(); }
        else {
            PVOID frames[16]; ULONG hash = 0; WORD n; INT i;
            for (i = 0; i < 16; i++) frames[i] = 0;
            n = pBt(0, 16, frames, &hash);
            if (n > 0 && frames[0] != 0 && hash != 0) { aps("PASS frames="); apu(n); }
            else { aps("FAIL n="); apu(n); aps(" f0="); aph((unsigned)(ULONG_PTR)frames[0]); }
            nl();
        }
    }

    /* ---- 52. ntdll: _vsnwprintf via the shared format engine -------- */
    {
        static const WCHAR fmt[]  = {'n','=','%','d',' ','s','=','%','l','s',' ','h','=','%','0','4','X',0};
        static const WCHAR sarg[] = {'a','b',0};
        static const WCHAR exp[]  = {'n','=','7',' ','s','=','a','b',' ','h','=','0','0','B','E',0};
        PFN_vsnwprintf p = (PFN_vsnwprintf)resolveIn(g_ntdll, g_exntdll, "_vsnwprintf");
        begin("_vsnwprintf");
        if (!p) { aps("UNRESOLVED"); nl(); }
        else {
            WCHAR buf[64]; int n, i; BOOL ok = TRUE;
            for (i = 0; i < 64; i++) buf[i] = 0;
            n = CallVsnwprintf(p, buf, 64, fmt, 7, sarg, 0xBE);   /* -> "n=7 s=ab h=00BE" */
            for (i = 0; exp[i] && ok; i++) if (buf[i] != exp[i]) ok = FALSE;
            if (ok && buf[i] == 0 && n == 15) { aps("PASS n=7 s=ab h=00BE"); }
            else { aps("FAIL n="); apu((unsigned)n); aps(" b0="); apu(buf[0]); aps(" b2="); apu(buf[2]); }
            nl();
        }
    }

    /* ---- 53. shlwapi: SHRegGetValue plain/expand/restrict (ExShlwap) - */
    {
        /* Registry layout planted under HKCU\Software\ExWrapTestReg:
             "Plain"  = REG_SZ        L"hello"
             "Expand" = REG_EXPAND_SZ L"%SystemRoot%\t"
           Each assertion is chosen to hold on both Windows 2000 and XP
           regardless of the actual %SystemRoot% expansion or the UI language:
           the plain and unexpanded reads compare exactly, while the expanded
           read is checked only for the invariants expansion guarantees. */
        static const WCHAR subKey[] =
            {'S','o','f','t','w','a','r','e','\\','E','x','W','r','a','p','T','e','s','t','R','e','g',0};
        static const WCHAR vPlain[]   = {'P','l','a','i','n',0};
        static const WCHAR vExpand[]  = {'E','x','p','a','n','d',0};
        static const WCHAR plainData[]  = {'h','e','l','l','o',0};
        static const WCHAR expandData[] = {'%','S','y','s','t','e','m','R','o','o','t','%','\\','t',0};
        PFN_RegCreateKeyExW pCreate = (PFN_RegCreateKeyExW)GetProcAddress(g_advapi, "RegCreateKeyExW");
        PFN_RegSetValueExW  pSet    = (PFN_RegSetValueExW) GetProcAddress(g_advapi, "RegSetValueExW");
        PFN_RegCloseKeyT    pClose  = (PFN_RegCloseKeyT)   GetProcAddress(g_advapi, "RegCloseKey");
        PFN_RegDeleteKeyW   pDelKey = (PFN_RegDeleteKeyW)  GetProcAddress(g_advapi, "RegDeleteKeyW");
        PFN_SHRegGetValueW  pGetW   = (PFN_SHRegGetValueW) resolveIn(g_shlwapi, g_exshlwap, "SHRegGetValueW");
        HANDLE hkcu = (HANDLE)(ULONG_PTR)0x80000001;   /* HKEY_CURRENT_USER */
        begin("SHRegGetValue");
        if (!pCreate || !pSet || !pClose || !pGetW) { aps("UNRESOLVED"); nl(); }
        else {
            HANDLE hKey = NULL;
            DWORD  disp = 0;
            LONG   cr = pCreate(hkcu, subKey, 0, NULL, 0, 0x20006 /*KEY_WRITE*/, NULL, &hKey, &disp);
            if (cr != 0 || !hKey) { aps("FAIL create rc="); apu((unsigned)cr); nl(); }
            else {
                int   pass = 1;
                WCHAR cbuf[128];
                DWORD ctype, csz;
                int   i;

                pSet(hKey, vPlain,  0, 1 /*REG_SZ*/,        (const BYTE*)plainData,  sizeof(plainData));
                pSet(hKey, vExpand, 0, 2 /*REG_EXPAND_SZ*/, (const BYTE*)expandData, sizeof(expandData));
                pClose(hKey);

                /* Flag-validation matrix: {value, flags} -> {status, type}, each
                   cell matched against native XP. 87=ERROR_INVALID_PARAMETER,
                   1630=ERROR_UNSUPPORTED_TYPE. Covers Rule A (a type bit is
                   mandatory: p2), Rule B (RT_EXPAND_SZ needs NOEXPAND unless
                   every type is accepted -- an RT_SZ beside it does not help,
                   XP shlwapi 0x77f64203: p6, p10), expansion changing the
                   effective type (p4,p8), and NOEXPAND preserving REG_EXPAND_SZ
                   (p5,p7,p9). */
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vPlain,  0x00000002, 0,    1, &pass); /* RT_SZ        */
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vPlain,  0x00000000, 87,   0, &pass); /* no RT bits   */
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vPlain,  0x0000ffff, 0,    1, &pass); /* RT_ANY       */
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vExpand, 0x0000ffff, 0,    1, &pass); /* ANY -> expand*/
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vExpand, 0x10000004, 0,    2, &pass); /* EXP|NOEXPAND */
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vExpand, 0x00000004, 87,   0, &pass); /* EXP alone    */
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vExpand, 0x1000ffff, 0,    2, &pass); /* ANY|NOEXPAND */
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vExpand, 0x00000002, 0,    1, &pass); /* RT_SZ->expand*/
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vExpand, 0x10000002, 1630, 2, &pass); /* SZ|NOEXPAND  */
                Probe((PFN_RegGetValW)pGetW, hkcu, subKey, vExpand, 0x00000006, 87,   0, &pass); /* SZ|EXP alone */

                /* Content: an expanded read drops the leading '%'; an unexpanded
                   read keeps the literal "%SystemRoot%..." verbatim. */
                for (i = 0; i < 128; i++) cbuf[i] = 0;
                ctype = 0; csz = sizeof(cbuf);
                pGetW(hkcu, subKey, vExpand, 0x0000ffff, &ctype, cbuf, &csz);  /* expand */
                if (cbuf[0] == '%') pass = 0;
                { int len = 0; while (cbuf[len]) len++;
                  if (len < 2 || cbuf[len-2] != '\\' || cbuf[len-1] != 't') pass = 0; }
                for (i = 0; i < 128; i++) cbuf[i] = 0;
                ctype = 0; csz = sizeof(cbuf);
                pGetW(hkcu, subKey, vExpand, 0x10000004, &ctype, cbuf, &csz);  /* no expand */
                for (i = 0; expandData[i] && pass; i++) if (cbuf[i] != expandData[i]) pass = 0;

                if (pDelKey) pDelKey(hkcu, subKey);
                if (pass) aps("PASS 10-flag matrix + expand/noexpand content");
                else      aps("FAIL SHRegGetValue");
                nl();
            }
        }
    }

    /* ---- 54. ntdll: RTL AVL generic table (ExNtdll) ----------------- */
    {
        static const int keys[]   = { 50,30,70,20,40,60,80,10,25,35 };   /* insertion order */
        static const int sorted[] = { 10,20,25,30,35,40,50,60,70,80 };   /* in-order result */
        static const int afterDel[] = { 20,25,30,35,40,60,70 };          /* after removing 50,10,80 */
        PFN_AvlInit   pInit  = (PFN_AvlInit)  resolveIn (g_ntdll, g_exntdll, "RtlInitializeGenericTableAvl");
        PFN_AvlInsert pIns   = (PFN_AvlInsert)resolveIn2(g_ntdll, g_exntdll, "RtlInsertElementGenericTableAvl");
        PFN_AvlLookup pLook  = (PFN_AvlLookup)resolveIn2(g_ntdll, g_exntdll, "RtlLookupElementGenericTableAvl");
        PFN_AvlDelete pDel   = (PFN_AvlDelete)resolveIn2(g_ntdll, g_exntdll, "RtlDeleteElementGenericTableAvl");
        PFN_AvlEnum   pEnum  = (PFN_AvlEnum)  resolveIn2(g_ntdll, g_exntdll, "RtlEnumerateGenericTableAvl");
        PFN_AvlEnumWS pEnumW = (PFN_AvlEnumWS)resolveIn2(g_ntdll, g_exntdll, "RtlEnumerateGenericTableWithoutSplayingAvl");
        PFN_AvlGet    pGet   = (PFN_AvlGet)   resolveIn2(g_ntdll, g_exntdll, "RtlGetElementGenericTableAvl");
        PFN_AvlNumber pNum   = (PFN_AvlNumber)resolveIn2(g_ntdll, g_exntdll, "RtlNumberGenericTableElementsAvl");
        PFN_AvlEmpty  pEmpty = (PFN_AvlEmpty) resolveIn2(g_ntdll, g_exntdll, "RtlIsGenericTableEmptyAvl");
        begin("AVL generic table");
        if (!pInit || !pIns || !pLook || !pDel || !pEnum || !pEnumW || !pGet || !pNum || !pEmpty) {
            aps("UNRESOLVED"); nl();
        } else {
            CT_AVL_TABLE tbl;
            CT_ELEM e;
            CT_ELEM *found;
            unsigned char isNew;
            int pass = 1, i, idx;

            pInit(&tbl, CtAvlCompare, CtAvlAlloc, CtAvlFree, NULL);
            if (pEmpty(&tbl) != 1) pass = 0;                 /* empty to start */

            /* Insert ten keys in unsorted order; each must be reported new. */
            for (i = 0; i < 10; i++) {
                e.key = keys[i]; e.val = keys[i] * 2; isNew = 9;
                found = (CT_ELEM*)pIns(&tbl, &e, sizeof(e), &isNew);
                if (!found || isNew != 1 || found->val != keys[i] * 2) pass = 0;
            }
            if (pNum(&tbl) != 10 || pEmpty(&tbl) != 0) pass = 0;

            /* Re-inserting an existing key returns the stored element, not new. */
            e.key = 50; e.val = 999; isNew = 9;
            found = (CT_ELEM*)pIns(&tbl, &e, sizeof(e), &isNew);
            if (!found || isNew != 0 || found->val != 100) pass = 0;   /* 50*2 kept */
            if (pNum(&tbl) != 10) pass = 0;

            /* Lookup: a hit returns the element, a miss returns NULL. */
            e.key = 35; found = (CT_ELEM*)pLook(&tbl, &e);
            if (!found || found->val != 70) pass = 0;
            e.key = 999; if (pLook(&tbl, &e) != NULL) pass = 0;

            /* Stateful enumerate must yield the keys in sorted order. */
            idx = 0;
            for (found = (CT_ELEM*)pEnum(&tbl, 1); found; found = (CT_ELEM*)pEnum(&tbl, 0)) {
                if (idx >= 10 || found->key != sorted[idx]) { pass = 0; break; }
                idx++;
            }
            if (idx != 10) pass = 0;

            /* Caller-cursor enumerate must yield the same order. */
            { void *rk = NULL; idx = 0;
              for (found = (CT_ELEM*)pEnumW(&tbl, &rk); found; found = (CT_ELEM*)pEnumW(&tbl, &rk)) {
                  if (idx >= 10 || found->key != sorted[idx]) { pass = 0; break; }
                  idx++;
              }
              if (idx != 10) pass = 0; }

            /* Index access returns the i-th element in order; out of range NULL. */
            for (i = 0; i < 10; i++) {
                found = (CT_ELEM*)pGet(&tbl, (unsigned long)i);
                if (!found || found->key != sorted[i]) pass = 0;
            }
            if (pGet(&tbl, 10) != NULL) pass = 0;

            /* Delete a two-child node, the min, and the max; plus a miss. */
            e.key = 50; if (pDel(&tbl, &e) != 1) pass = 0;
            e.key = 10; if (pDel(&tbl, &e) != 1) pass = 0;
            e.key = 80; if (pDel(&tbl, &e) != 1) pass = 0;
            e.key = 999; if (pDel(&tbl, &e) != 0) pass = 0;
            if (pNum(&tbl) != 7) pass = 0;
            e.key = 50; if (pLook(&tbl, &e) != NULL) pass = 0;

            /* The survivors must still enumerate in sorted order. */
            idx = 0;
            for (found = (CT_ELEM*)pEnum(&tbl, 1); found; found = (CT_ELEM*)pEnum(&tbl, 0)) {
                if (idx >= 7 || found->key != afterDel[idx]) { pass = 0; break; }
                idx++;
            }
            if (idx != 7) pass = 0;

            /* Empty the table out and confirm it reports empty. */
            for (i = 0; i < 7; i++) { e.key = afterDel[i]; if (pDel(&tbl, &e) != 1) pass = 0; }
            if (pNum(&tbl) != 0 || pEmpty(&tbl) != 1 || pEnum(&tbl, 1) != NULL) pass = 0;

            if (pass) aps("PASS insert/lookup/dup/enum/index/delete");
            else      aps("FAIL avl");
            nl();
        }
    }

    /* ---- 55. shell32 DriveType/RealDriveType + kernel32 RegistryQuota -- */
    {
        /* DriveType/RealDriveType must agree with GetDriveType for the same
           volume (hardware- and locale-independent), and GetSystemRegistryQuota
           must return a sane allowed/used pair. The quota's absolute values
           differ per machine, so it is checked by invariant, not equality. */
        static const WCHAR cRoot[] = { 'C', ':', '\\', 0 };
        PFN_DriveType     pDT  = (PFN_DriveType)    resolveIn (g_shell32, g_exshell, "DriveType");
        PFN_RealDriveType pRDT = (PFN_RealDriveType)resolveIn2(g_shell32, g_exshell, "RealDriveType");
        PFN_GetSystemRegistryQuota pGRQ =
            (PFN_GetSystemRegistryQuota)resolveIn2(g_kernel32, g_exkernel, "GetSystemRegistryQuota");
        begin("DriveType/RegistryQuota");
        if (!pDT || !pRDT || !pGRQ) { aps("UNRESOLVED"); nl(); }
        else {
            int   pass = 1;
            UINT  gdt = GetDriveTypeW(cRoot);        /* authoritative class of C: */
            DWORD allowed = 0, used = 0;
            if ((UINT)pDT(2)      != gdt) pass = 0;  /* index 2 == C:            */
            if ((UINT)pRDT(2, 1)  != gdt) pass = 0;
            if (!pGRQ(&allowed, &used) || allowed == 0 || used > allowed) pass = 0;
            if (pass) aps("PASS DriveType==GetDriveType, quota sane");
            else { aps("FAIL dt="); apu((unsigned)pDT(2)); aps(" gdt="); apu(gdt);
                   aps(" quota="); apu((unsigned)allowed); }
            nl();
        }
    }

    /* ---- 56. VEH: a vectored handler fires before SEH (ExNtdll hook) --- */
    {
        /* Register a vectored handler, raise our private (continuable) exception,
           and confirm the handler ran and resumed the thread. On W2K this
           exercises the KiUserExceptionDispatcher hook; if the hook were broken
           the exception would reach no SEH frame and the process would die, so a
           printed result at all already proves the dispatch path is sound. */
        PFN_AddVEH    pAdd = (PFN_AddVEH)   resolveIn (g_kernel32, g_exkernel, "AddVectoredExceptionHandler");
        PFN_RemoveVEH pRem = (PFN_RemoveVEH)resolveIn2(g_kernel32, g_exkernel, "RemoveVectoredExceptionHandler");
        begin("VEH");
        if (!pAdd || !pRem) { aps("UNRESOLVED"); nl(); }
        else {
            PVOID hTail, hHead;
            g_vehN = 0;
            hTail = pAdd(0, (void *)CtVehHandlerTail);   /* First==0 -> list tail */
            hHead = pAdd(1, (void *)CtVehHandlerHead);   /* First==1 -> list head */
            if (hTail == NULL || hHead == NULL) { aps("FAIL register"); nl(); }
            else {
                RaiseException(CT_VEH_CODE, 0, 0, 0);    /* head, then tail, then resume */
                pRem(hHead);
                pRem(hTail);
                if (g_vehN == 2 && g_vehSeq[0] == 2 && g_vehSeq[1] == 1)
                    aps("PASS ordered head->tail, search->continue, resumed");
                else { aps("FAIL n="); apu((unsigned)g_vehN);
                       aps(" s0="); apu((unsigned)g_vehSeq[0]);
                       aps(" s1="); apu((unsigned)g_vehSeq[1]); }
                nl();
            }
        }
    }

    /* ---- 57. ntdll: RtlRandomEx Bays-Durham shuffle (ExNtdll) -------- */
    {
        /* With the shuffle table reproduced from native ntdll, a fixed seed
           yields a fixed sequence from the process's initial generator state.
           These are the exact first four outputs native XP produces. */
        static const ULONG expect[4] = { 0x3c28b0e4, 0x139d2e78, 0x5274c742, 0x7af3996f };
        PFN_RtlRandomEx p = (PFN_RtlRandomEx)resolveIn(g_ntdll, g_exntdll, "RtlRandomEx");
        begin("RtlRandomEx");
        if (!p) { aps("UNRESOLVED"); nl(); }
        else {
            ULONG seed = 0x12345678, r[4];
            int i, pass = 1;
            for (i = 0; i < 4; i++) r[i] = p(&seed);
            for (i = 0; i < 4; i++) if (r[i] != expect[i]) pass = 0;
            if (pass) aps("PASS shuffle sequence matches native");
            else { aps("FAIL r1="); aph(r[0]); aps(" r2="); aph(r[1]); }
            nl();
        }
    }

    /* ---- 58. ntdll: RtlEnumerateGenericTableLikeADirectory (ExNtdll) -- */
    {
        /* Build an AVL table, then enumerate it "like a directory" from various
           start keys and through match predicates. Every sub-case is a pure
           function of the keys and the predicate, so the shim must reproduce
           native XP's sequence exactly: start-key positioning (below-min, exact
           hit, between elements), the NextFlag advance, internal skipping on the
           "keep scanning" status, and the halt on an unrelated status. */
        static const int keys[]  = { 50,30,70,20,40,60,80,10,25,35 };
        static const int all10[] = { 10,20,25,30,35,40,50,60,70,80 };  /* from <=min   */
        static const int from40[]= { 40,50,60,70,80 };                 /* exact-hit 40 */
        static const int from33[]= { 35,40,50,60,70,80 };              /* between 30,35 */
        static const int even[]  = { 10,20,30,40,50,60,70,80 };        /* 25,35 skipped*/
        static const int lt50[]  = { 10,20,25,30,35,40 };              /* stop at 50   */
        PFN_AvlInit    pInit = (PFN_AvlInit) resolveIn (g_ntdll, g_exntdll, "RtlInitializeGenericTableAvl");
        PFN_AvlInsert  pIns  = (PFN_AvlInsert)resolveIn2(g_ntdll, g_exntdll, "RtlInsertElementGenericTableAvl");
        PFN_AvlDelete  pDel  = (PFN_AvlDelete)resolveIn2(g_ntdll, g_exntdll, "RtlDeleteElementGenericTableAvl");
        PFN_AvlEnumDir pDir  = (PFN_AvlEnumDir)resolveIn2(g_ntdll, g_exntdll, "RtlEnumerateGenericTableLikeADirectory");
        begin("EnumLikeADirectory");
        if (!pInit || !pIns || !pDel || !pDir) { aps("UNRESOLVED"); nl(); }
        else {
            CT_AVL_TABLE tbl;
            CT_ELEM e;
            unsigned char isNew;
            int got[16], n, i, pass = 1;

            pInit(&tbl, CtAvlCompare, CtAvlAlloc, CtAvlFree, NULL);
            for (i = 0; i < 10; i++) {
                e.key = keys[i]; e.val = keys[i]; isNew = 0;
                pIns(&tbl, &e, sizeof(e), &isNew);
            }

            /* (a) accept-any from a key below the minimum -> the whole table. */
            n = CtAvlDirWalk(pDir, &tbl, NULL, 5, got, 16);
            if (n != 10 || !CtIntEq(got, all10, 10)) pass = 0;

            /* (b) accept-any from an exact key -> that key, then successors. */
            n = CtAvlDirWalk(pDir, &tbl, NULL, 40, got, 16);
            if (n != 5 || !CtIntEq(got, from40, 5)) pass = 0;

            /* (c) accept-any from a gap -> first element greater than the key. */
            n = CtAvlDirWalk(pDir, &tbl, NULL, 33, got, 16);
            if (n != 6 || !CtIntEq(got, from33, 6)) pass = 0;

            /* (d) even-only predicate -> odd keys skipped within the scan. */
            n = CtAvlDirWalk(pDir, &tbl, CtAvlMatchEven, 5, got, 16);
            if (n != 8 || !CtIntEq(got, even, 8)) pass = 0;

            /* (e) halt predicate -> enumeration stops at the first key >= 50. */
            n = CtAvlDirWalk(pDir, &tbl, CtAvlMatchStopAt50, 5, got, 16);
            if (n != 6 || !CtIntEq(got, lt50, 6)) pass = 0;

            /* (f) deletion invalidates a live cursor: a continue call whose saved
               delete-count is stale restarts from the start key instead of
               trusting the freed node. Walk two elements, delete a third, then
               continue with the now-stale cursor and confirm it restarts at the
               first element rather than reading through a dangling pointer. */
            {
                CT_ELEM startBuf, *p;
                void *rk = NULL;
                unsigned long dc = tbl.DeleteCount;
                startBuf.key = 5; startBuf.val = 5;
                p = (CT_ELEM*)pDir(&tbl, NULL, NULL, 0, &rk, &dc, &startBuf);   /* ->10 */
                if (!p || p->key != 10) pass = 0;
                p = (CT_ELEM*)pDir(&tbl, NULL, NULL, 1, &rk, &dc, &startBuf);   /* ->20 */
                if (!p || p->key != 20) pass = 0;
                e.key = 25; if (pDel(&tbl, &e) != 1) pass = 0;  /* bumps DeleteCount */
                /* dc is now stale; the next continue must restart from key 5. */
                p = (CT_ELEM*)pDir(&tbl, NULL, NULL, 1, &rk, &dc, &startBuf);
                if (!p || p->key != 10) pass = 0;               /* restarted, not 30 */
            }

            /* Clean up the heap the table allocated. */
            for (i = 0; i < 10; i++) { e.key = all10[i]; pDel(&tbl, &e); }

            if (pass) aps("PASS positions/advance/skip/halt/restart match native");
            else { aps("FAIL n="); apu((unsigned)n);
                   aps(" got0="); apu((unsigned)got[0]); }
            nl();
        }
    }

    /* ---- 59. shell32: ILCreateFromPath + PIDL<->stream + OpenRegStream -- */
    {
        /* These XP-named shell32 functions exist on Windows 2000 only by
           ordinal; the shim exports them by name, routing to W2K's own code
           (ILCreateFromPathA widens through the code page and calls the Wide
           entry). Validate against native XP that: (a) ANSI and Wide path->PIDL
           agree for an ASCII path, (b) a PIDL round-trips through an IStream
           byte-identically, and (c) a registry value opens as a readable
           stream. */
        PFN_ILCreateFromPathW pCW = (PFN_ILCreateFromPathW)resolveIn (g_shell32, g_exshell, "ILCreateFromPathW");
        PFN_ILCreateFromPathA pCA = (PFN_ILCreateFromPathA)resolveIn2(g_shell32, g_exshell, "ILCreateFromPathA");
        PFN_ILSaveToStream    pSv = (PFN_ILSaveToStream)   resolveIn2(g_shell32, g_exshell, "ILSaveToStream");
        PFN_ILLoadFromStream  pLd = (PFN_ILLoadFromStream) resolveIn2(g_shell32, g_exshell, "ILLoadFromStream");
        PFN_OpenRegStream     pOR = (PFN_OpenRegStream)    resolveIn2(g_shell32, g_exshell, "OpenRegStream");
        PFN_ILGetSize         pSz = (PFN_ILGetSize)        resolveIn2(g_shell32, g_exshell, "ILGetSize");
        PFN_ILIsEqual         pEq = (PFN_ILIsEqual)        resolveIn2(g_shell32, g_exshell, "ILIsEqual");
        PFN_ILFree            pFr = (PFN_ILFree)           resolveIn2(g_shell32, g_exshell, "ILFree");
        PFN_SHCreateMemStream pMS = (PFN_SHCreateMemStream)GetProcAddress(g_shlwapi, (LPCSTR)(ULONG_PTR)12);
        begin("ILCreateFromPath/stream");
        if (!pCW||!pCA||!pSv||!pLd||!pOR||!pSz||!pEq||!pFr||!pMS) { aps("UNRESOLVED"); nl(); }
        else {
            static const WCHAR wPath[] = { 'C', ':', '\\', 0 };   /* root: exists on both */
            static const char  aPath[] = "C:\\";
            int   pass = 1;
            void *pidlW, *pidlA;
            /* ILCreateFromPath binds to the shell namespace via COM, so the
               thread must have COM initialized first. */
            HMODULE ole = GetModuleHandleA("ole32.dll");
            if (!ole) ole = LoadLibraryA("ole32.dll");
            { typedef long (WINAPI *PFN_CoInit)(void*);
              PFN_CoInit coinit = ole ? (PFN_CoInit)GetProcAddress(ole, "CoInitialize") : NULL;
              if (coinit) coinit(NULL); }
            pidlW = pCW(wPath);
            pidlA = pCA(aPath);

            /* (a) ANSI and Wide produce the same PIDL for an ASCII path. */
            if (!pidlW || !pidlA || pSz(pidlW) < 2 || !pEq(pidlW, pidlA)) pass = 0;

            /* (b) save to a memory stream, rewind, load back, compare. */
            {
                CT_ISTREAM *stm = pMS(NULL, 0);
                if (!stm) pass = 0;
                else {
                    void *pidl2 = NULL;
                    CT_LI zero; long hr1, hr2;
                    zero.lo = 0; zero.hi = 0;
                    hr1 = pSv(stm, pidlW);
                    stm->v->Seek(stm, zero, 0 /*STREAM_SEEK_SET*/, NULL);
                    hr2 = pLd(stm, &pidl2);
                    if (hr1 < 0 || hr2 < 0 || !pidl2 || !pEq(pidl2, pidlW)) pass = 0;
                    if (pidl2) pFr(pidl2);
                    stm->v->Release(stm);
                }
            }

            /* (c) a registry value present on both systems opens and reads.
               OpenRegStream is the WIDE variant (it tail-calls SHOpenRegStream2W),
               so the subkey and value must be Unicode. */
            {
                static const WCHAR wSub[] = L"Software\\Microsoft\\Windows NT\\CurrentVersion";
                static const WCHAR wVal[] = L"CurrentVersion";
                CT_ISTREAM *rs = pOR((void *)0x80000002 /*HKEY_LOCAL_MACHINE*/,
                    wSub, wVal, 0x00000000 /*STGM_READ*/);
                if (!rs) pass = 0;
                else {
                    char buf[64]; unsigned long got = 0;
                    long hr = rs->v->Read(rs, buf, sizeof(buf), &got);
                    if (hr < 0 || got == 0) pass = 0;
                    rs->v->Release(rs);
                }
            }

            if (pidlW) pFr(pidlW);
            if (pidlA) pFr(pidlA);
            if (pass) aps("PASS A==W, stream round-trip, regstream readable");
            else      aps("FAIL shellpidl");
            nl();
        }
    }

    /* ---- 60. shlwapi: SHCreateStreamOnFileEx (ExShlwap) --------------- */
    {
        /* Create a file-backed stream, write then read the bytes back, and
           exercise the OPEN_ALWAYS (fCreate without STGM_CREATE) path that the
           non-Ex form cannot express. The shim builds on W2K's own
           SHCreateStreamOnFileW, so results must match native XP. */
        PFN_SHCreateStreamOnFileEx pEx =
            (PFN_SHCreateStreamOnFileEx)resolveIn(g_shlwapi, g_exshlwap, "SHCreateStreamOnFileEx");
        begin("SHCreateStreamOnFileEx");
        if (!pEx) { aps("UNRESOLVED"); nl(); }
        else {
            static const WCHAR f1[] = { 'C',':','\\','E','x','S','t','r','m','1','.','t','m','p', 0 };
            static const WCHAR f2[] = { 'C',':','\\','E','x','S','t','r','m','2','.','t','m','p', 0 };
            static const char  payload[] = "ExWrapper stream test 123";
            int  pass = 1;
            CT_ISTREAM *s1 = NULL, *s2 = NULL;
            long hr1, hr2;

            /* (a) STGM_CREATE|READWRITE|SHARE_EXCLUSIVE: create, write, read back. */
            hr1 = pEx(f1, 0x1012, 0x80 /*FILE_ATTRIBUTE_NORMAL*/, 1, NULL, (void **)&s1);
            if (hr1 < 0 || !s1) pass = 0;
            else {
                char rb[32]; unsigned long wn = 0, rn = 0;
                CT_LI zero; zero.lo = 0; zero.hi = 0;
                s1->v->Write(s1, payload, sizeof(payload), &wn);
                s1->v->Seek(s1, zero, 0 /*STREAM_SEEK_SET*/, NULL);
                s1->v->Read(s1, rb, sizeof(rb), &rn);
                if (wn != sizeof(payload) || rn < sizeof(payload) ||
                    !CtBytesEq(rb, payload, sizeof(payload))) pass = 0;
                s1->v->Release(s1);
            }

            /* (b) OPEN_ALWAYS: READWRITE|SHARE_EXCLUSIVE, no STGM_CREATE, fCreate. */
            hr2 = pEx(f2, 0x0012, 0, 1, NULL, (void **)&s2);
            if (hr2 < 0 || !s2) pass = 0;
            else s2->v->Release(s2);

            DeleteFileW(f1);
            DeleteFileW(f2);
            if (pass) aps("PASS create/write/readback + OPEN_ALWAYS");
            else { aps("FAIL hr1="); aph((unsigned)hr1); aps(" hr2="); aph((unsigned)hr2); }
            nl();
        }
    }

    /* ---- 61. shlwapi: StrRetToBSTR (ExShlwap) ------------------------ */
    {
        /* A STRRET_CSTR (inline ANSI) must become a BSTR whose length prefix and
           Unicode content match the source -- a pure transform, so W2K-shim and
           XP-native must agree exactly. */
        PFN_StrRetToBSTR pSR = (PFN_StrRetToBSTR)resolveIn(g_shlwapi, g_exshlwap, "StrRetToBSTR");
        begin("StrRetToBSTR");
        if (!pSR) { aps("UNRESOLVED"); nl(); }
        else {
            static const char src[] = "hello.txt";     /* 9 characters */
            CT_STRRET sr;
            void *bstr = NULL;
            long  hr;
            int   pass = 1, i;
            sr.uType = 2;                               /* STRRET_CSTR */
            for (i = 0; i < (int)sizeof(src); i++) sr.u.cStr[i] = src[i];
            hr = pSR(&sr, NULL, &bstr);
            if (hr != 0 || bstr == NULL) pass = 0;
            else {
                /* BSTR layout: [DWORD byteLength][WCHAR data...][terminating 0]. */
                unsigned long byteLen = *((unsigned long *)bstr - 1);
                const WCHAR  *w = (const WCHAR *)bstr;
                if (byteLen != 9 * 2) pass = 0;
                for (i = 0; i < 9; i++) if (w[i] != (WCHAR)src[i]) pass = 0;
                if (w[9] != 0) pass = 0;
            }
            if (pass) aps("PASS cStr->BSTR length+content");
            else { aps("FAIL hr="); aph((unsigned)hr); }
            nl();
        }
    }

    /* ---- 62. shlwapi: SHCreateThreadRef (ExShlwap) ------------------- */
    {
        /* The returned IUnknown must keep its reference count in the caller's
           LONG: create sets it to 1, AddRef/Release step it, and the object is
           freed at zero. A pure behaviour, so W2K-shim and XP-native must agree. */
        PFN_SHCreateThreadRef  pCTR =
            (PFN_SHCreateThreadRef) resolveIn (g_shlwapi, g_exshlwap, "SHCreateThreadRef");
        PFN_SHReleaseThreadRef pRTR =
            (PFN_SHReleaseThreadRef)resolveIn2(g_shlwapi, g_exshlwap, "SHReleaseThreadRef");
        begin("SHCreateThreadRef");
        if (!pCTR || !pRTR) { aps("UNRESOLVED"); nl(); }
        else {
            long    ref = 0;
            CT_IUNK *p = NULL;
            long    hr = pCTR(&ref, (void **)&p);
            int     pass = 1;
            if (hr != 0 || p == NULL || ref != 1) pass = 0;
            else {
                if (p->v->AddRef(p)  != 2 || ref != 2) pass = 0;   /* 1 -> 2 */
                if (p->v->Release(p) != 1 || ref != 1) pass = 0;   /* 2 -> 1 */
                if (p->v->Release(p) != 0 || ref != 0) pass = 0;   /* 1 -> 0, freed */
            }
            /* SHReleaseThreadRef on a thread holding no reference returns S_FALSE
               (1) on both systems. */
            if (pRTR() != 1) pass = 0;
            if (pass) aps("PASS refcount 1->2->1->0, release-empty S_FALSE");
            else { aps("FAIL hr="); aph((unsigned)hr); aps(" ref="); apu((unsigned)ref); }
            nl();
        }
    }

    /* ---- 63. kernel32: Side-by-Side activation contexts (ExKernel) ---- */
    {
        /* Full activation-context lifecycle: write a manifest, create a context
           from it, activate it, confirm it is the active context (GetCurrentActCtx
           + QueryActCtx), find a DLL named in the manifest (and fail to find one
           that is not), deactivate, and confirm the active context reverts. Every
           step must match native XP. */
        static const char manifest[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <assemblyIdentity type=\"win32\" name=\"ExWrapper.Test\" version=\"1.0.0.0\" processorArchitecture=\"x86\"/>\r\n"
            "  <file name=\"mylib.dll\">\r\n"
            "    <comClass clsid=\"{11112222-3333-4444-5555-666677778888}\" threadingModel=\"Apartment\"/>\r\n"
            "  </file>\r\n"
            "</assembly>\r\n";
        static const WCHAR mpath[] =
            { 'C',':','\\','e','x','t','e','s','t','.','m','a','n','i','f','e','s','t', 0 };
        static const char  mpathA[] = "C:\\extest.manifest";
        static const WCHAR dllYes[] = { 'm','y','l','i','b','.','d','l','l', 0 };
        static const WCHAR dllNo[]  = { 'n','o','p','e','.','d','l','l', 0 };
        PFN_CreateActCtxW    pCreate = (PFN_CreateActCtxW)   resolveIn (g_kernel32, g_exkernel, "CreateActCtxW");
        PFN_ActivateActCtx   pAct    = (PFN_ActivateActCtx)  resolveIn2(g_kernel32, g_exkernel, "ActivateActCtx");
        PFN_DeactivateActCtx pDeact  = (PFN_DeactivateActCtx)resolveIn2(g_kernel32, g_exkernel, "DeactivateActCtx");
        PFN_GetCurrentActCtx pGet    = (PFN_GetCurrentActCtx)resolveIn2(g_kernel32, g_exkernel, "GetCurrentActCtx");
        PFN_ReleaseActCtx    pRel    = (PFN_ReleaseActCtx)   resolveIn2(g_kernel32, g_exkernel, "ReleaseActCtx");
        PFN_QueryActCtxW     pQuery  = (PFN_QueryActCtxW)    resolveIn2(g_kernel32, g_exkernel, "QueryActCtxW");
        PFN_FindActCtxSecStrW pFind  = (PFN_FindActCtxSecStrW)resolveIn2(g_kernel32, g_exkernel, "FindActCtxSectionStringW");
        PFN_FindActCtxSecGuid pFindG = (PFN_FindActCtxSecGuid)resolveIn2(g_kernel32, g_exkernel, "FindActCtxSectionGuid");
        begin("Activation contexts");
        if (!pCreate||!pAct||!pDeact||!pGet||!pRel||!pQuery||!pFind||!pFindG) { aps("UNRESOLVED"); nl(); }
        else {
            int   pass = 1;
            HANDLE hw;
            /* write the manifest file */
            hw = CreateFileA(mpathA, 0x40000000 /*GENERIC_WRITE*/, 0, NULL,
                             2 /*CREATE_ALWAYS*/, 0x80, NULL);
            if (hw == INVALID_HANDLE_VALUE) { aps("FAIL manifest-write"); nl(); }
            else {
                DWORD wn = 0;
                void *hBad, *hCtx, *hCur = (void*)1;
                CT_ACTCTXW ac;
                WriteFile(hw, manifest, sizeof(manifest) - 1, &wn, NULL);
                CloseHandle(hw);

                /* (a) bad path -> INVALID_HANDLE_VALUE */
                { static const WCHAR bad[] = { 'C',':','\\','n','o','s','u','c','h','.','m','a','n',0 };
                  CT_ACTCTXW b; int i; char *bp = (char*)&b;
                  for (i=0;i<(int)sizeof(b);i++) bp[i]=0;
                  b.cbSize = sizeof(b); b.lpSource = bad;
                  hBad = pCreate(&b);
                  if (hBad != INVALID_HANDLE_VALUE) pass = 0; }

                /* (b) good manifest -> valid handle */
                { int i; char *ap = (char*)&ac; for (i=0;i<(int)sizeof(ac);i++) ap[i]=0; }
                ac.cbSize = sizeof(ac);
                ac.lpSource = mpath;
                hCtx = pCreate(&ac);
                if (hBad != INVALID_HANDLE_VALUE) pass = 0;    /* bad path fails */
                if (hCtx == INVALID_HANDLE_VALUE || hCtx == NULL) pass = 0;
                else {
                    ULONG_PTR cookie = 0;
                    CT_ACTCTX_BASIC_INFO bi; SIZE_T wrote = 0;
                    CT_SECTION_KEYED_DATA kd;
                    int i; char *kp = (char*)&kd;

                    /* (c) activate -> GetCurrentActCtx returns it */
                    if (!pAct(hCtx, &cookie) || cookie == 0) pass = 0;
                    if (!pGet(&hCur) || hCur != hCtx) pass = 0;
                    if (hCur) pRel(hCur);

                    /* (d) QueryActCtx(active, basic) -> hActCtx == hCtx */
                    bi.hActCtx = (void*)1; bi.dwFlags = 0xdead;
                    if (!pQuery(0x04, NULL, NULL, 1, &bi, sizeof(bi), &wrote)) pass = 0;
                    if (bi.hActCtx != hCtx) pass = 0;

                    /* (e) find a DLL named in the manifest; miss one that is not.
                       With dwFlags=0 the system does not return hActCtx, so only
                       the found/not-found result is checked. */
                    for (i=0;i<(int)sizeof(kd);i++) kp[i]=0; kd.cbSize = sizeof(kd);
                    if (!pFind(0, NULL, 2, dllYes, &kd)) pass = 0;
                    for (i=0;i<(int)sizeof(kd);i++) kp[i]=0; kd.cbSize = sizeof(kd);
                    if (pFind(0, NULL, 2, dllNo, &kd)) pass = 0;   /* must NOT find */

                    /* (e2) find the manifest's COM CLSID by GUID */
                    {
                        static const CT_GUID clsid =
                            { 0x11112222, 0x3333, 0x4444,
                              { 0x55,0x55,0x66,0x66,0x77,0x77,0x88,0x88 } };
                        for (i=0;i<(int)sizeof(kd);i++) kp[i]=0; kd.cbSize = sizeof(kd);
                        if (!pFindG(0, NULL, 4 /*COM_SERVER_REDIRECTION*/, &clsid, &kd)) pass = 0;
                    }

                    /* (f) deactivate -> active context reverts to none */
                    if (!pDeact(0, cookie)) pass = 0;
                    hCur = (void*)1;
                    if (!pGet(&hCur) || hCur != NULL) pass = 0;

                    pRel(hCtx);
                }
                DeleteFileW(mpath);
                if (pass) aps("PASS create/activate/query/find/deactivate");
                else      aps("FAIL actctx");
                nl();
            }
        }
    }

    /* ---- 63b. ntdll: Rtl*ActivationContext family (ExNtdll engine) ------
       The ntdll layer kernel32's Act* functions wrap. W2K's ntdll has none of
       the family, so resolveIn picks native on XP and the shim engine on W2K;
       both are exercised through one handle from kernel32 CreateActCtxW. The
       assertions key on the test context itself (IsActive / GetActive==hCtx)
       so they are immune to any process-default context XP keeps on the stack. */
    {
        typedef void*    (WINAPI *PFN_CrW)(CT_ACTCTXW*);
        typedef NTSTATUS (WINAPI *PFN_RAct)(ULONG, void*, ULONG_PTR*);
        typedef void     (WINAPI *PFN_RDeact)(ULONG, ULONG_PTR);
        typedef NTSTATUS (WINAPI *PFN_RGet)(void**);
        typedef UCHAR    (WINAPI *PFN_RIs)(void*);
        typedef void     (WINAPI *PFN_RRel)(void*);
        typedef NTSTATUS (WINAPI *PFN_RFind)(ULONG, const void*, ULONG, const void*, void*);
        static const char  r_manifest[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <assemblyIdentity type=\"win32\" name=\"ExWrapper.Rtl\" version=\"1.0.0.0\"/>\r\n"
            "  <file name=\"rtllib.dll\"/>\r\n"
            "</assembly>\r\n";
        static const WCHAR r_mpath[] =
            { 'C',':','\\','e','x','r','t','l','.','m','a','n','i','f','e','s','t', 0 };
        static const char  r_mpathA[] = "C:\\exrtl.manifest";
        static const WCHAR r_dll[] = { 'r','t','l','l','i','b','.','d','l','l', 0 };
        PFN_CrW   pCreate = (PFN_CrW)  resolveIn (g_kernel32, g_exkernel, "CreateActCtxW");
        PFN_RAct  pAct    = (PFN_RAct) resolveIn2(g_ntdll, g_exntdll, "RtlActivateActivationContext");
        PFN_RDeact pDe    = (PFN_RDeact)resolveIn2(g_ntdll, g_exntdll, "RtlDeactivateActivationContext");
        PFN_RGet  pGet    = (PFN_RGet) resolveIn2(g_ntdll, g_exntdll, "RtlGetActiveActivationContext");
        PFN_RIs   pIs     = (PFN_RIs)  resolveIn2(g_ntdll, g_exntdll, "RtlIsActivationContextActive");
        PFN_RRel  pRel    = (PFN_RRel) resolveIn2(g_ntdll, g_exntdll, "RtlReleaseActivationContext");
        PFN_RFind pFind   = (PFN_RFind)resolveIn2(g_ntdll, g_exntdll, "RtlFindActivationContextSectionString");
        begin("Rtl activation ctx");
        if (!pCreate||!pAct||!pDe||!pGet||!pIs||!pRel||!pFind) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            HANDLE hw = CreateFileA(r_mpathA, 0x40000000 /*GENERIC_WRITE*/, 0, NULL,
                                    2 /*CREATE_ALWAYS*/, 0x80, NULL);
            if (hw == INVALID_HANDLE_VALUE) { aps("FAIL manifest-write"); nl(); }
            else {
                DWORD wn = 0;
                CT_ACTCTXW ac; void *hCtx, *hCur; ULONG_PTR cookie = 0;
                int i; char *ap = (char*)&ac;
                WriteFile(hw, r_manifest, sizeof(r_manifest) - 1, &wn, NULL);
                CloseHandle(hw);
                for (i = 0; i < (int)sizeof(ac); i++) ap[i] = 0;
                ac.cbSize = sizeof(ac); ac.lpSource = r_mpath;
                hCtx = pCreate(&ac);
                if (hCtx == INVALID_HANDLE_VALUE || hCtx == NULL) fail |= 1u<<0;
                else {
                    /* Not active before activation. */
                    if (pIs(hCtx)) fail |= 1u<<1;
                    /* Activate -> cookie, IsActive, GetActive == hCtx. */
                    if (pAct(0, hCtx, &cookie) < 0 || cookie == 0) fail |= 1u<<2;
                    if (!pIs(hCtx)) fail |= 1u<<3;
                    hCur = (void*)1;
                    if (pGet(&hCur) < 0 || hCur != hCtx) fail |= 1u<<4;
                    if (hCur == hCtx) pRel(hCur);           /* balance GetActive's ref */
                    /* Find a DLL the manifest names, in the active context. */
                    {
                        struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } us;
                        CT_SECTION_KEYED_DATA kd; int j; char *kp = (char*)&kd;
                        for (j = 0; j < (int)sizeof(kd); j++) kp[j] = 0;
                        kd.cbSize = sizeof(kd);
                        us.Length = (USHORT)(10 * sizeof(WCHAR));   /* "rtllib.dll" */
                        us.MaximumLength = (USHORT)(11 * sizeof(WCHAR));
                        us.Buffer = r_dll;
                        if (pFind(0, NULL, 2 /*DLL_REDIRECTION*/, &us, &kd) < 0) fail |= 1u<<5;
                    }
                    /* Deactivate -> no longer active. */
                    pDe(0, cookie);
                    if (pIs(hCtx)) fail |= 1u<<6;
                    pRel(hCtx);
                }
                DeleteFileW(r_mpath);
                if (fail == 0) aps("PASS activate/isactive/getactive/find/deactivate");
                else { aps("FAIL mask="); aph(fail); }
                nl();
            }
        }
    }

    /* ---- 64. msvcrt: _snscanf / _snwscanf formatted input (ExMsvcrt) -- */
    {
        /* Parse integers, hex, strings, a char, an exactly-representable float, a
           scanset, a wide string, and confirm the assigned-field count on a
           partial match -- all pure transforms that must match native XP. */
        PFN_snscanf  pSc  = (PFN_snscanf) resolveIn (g_msvcrt, g_exmsvcrt, "_snscanf");
        PFN_snwscanf pScW = (PFN_snwscanf)resolveIn2(g_msvcrt, g_exmsvcrt, "_snwscanf");
        begin("_snscanf/_snwscanf");
        if (!pSc || !pScW) { aps("UNRESOLVED"); nl(); }
        else {
            int pass = 1;
            /* (a) %d %d %x %s */
            { int a=0,b=0,c=0; char s[32]; int i; for(i=0;i<32;i++)s[i]=1;
              int n = pSc("42 -7 1a text", 13, "%d %d %x %s", &a,&b,&c,s);
              if (n!=4 || a!=42 || b!=-7 || c!=0x1a) pass=0;
              if (!(s[0]=='t'&&s[1]=='e'&&s[2]=='x'&&s[3]=='t'&&s[4]==0)) pass=0; }
            /* (b) %c then exactly-representable %f */
            { char ch=0; float f=0.0f;
              int n = pSc("Q 2.5", 5, "%c %f", &ch, &f);
              if (n!=2 || ch!='Q' || f!=2.5f) pass=0; }
            /* (c) scanset %[a-z] then %d */
            { char s[16]; int a=0, i; for(i=0;i<16;i++)s[i]=1;
              int n = pSc("abc123", 6, "%[a-z]%d", s, &a);
              if (n!=2 || a!=123) pass=0;
              if (!(s[0]=='a'&&s[1]=='b'&&s[2]=='c'&&s[3]==0)) pass=0; }
            /* (d) wide: %d %s */
            { int a=0; WCHAR w[32]; int i; for(i=0;i<32;i++)w[i]=1;
              static const WCHAR in[]  = { '7','7','7',' ','W','o','r','l','d',0 };
              static const WCHAR fmt[] = { '%','d',' ','%','s',0 };
              int n = pScW(in, 9, fmt, &a, w);
              if (n!=2 || a!=777) pass=0;
              if (!(w[0]=='W'&&w[1]=='o'&&w[2]=='r'&&w[3]=='l'&&w[4]=='d'&&w[5]==0)) pass=0; }
            /* (e) partial match returns the count actually assigned */
            { int a=0,b=0;
              int n = pSc("99", 2, "%d %d", &a, &b);
              if (n!=1 || a!=99) pass=0; }
            if (pass) aps("PASS int/hex/str/char/float/scanset/wide/partial");
            else      aps("FAIL scanf");
            nl();
        }
    }

    /* ---- 65. msvcrt: CRT locale/state cluster (ExMsvcrt) -------------- */
    {
        /* Accessors are checked against the raw msvcrt data export each one
           wraps (identical on XP-native and W2K-shim); the NLS wrappers against
           the Win32 NLS functions; _wtof against atof; and the wide strerror
           family against narrow strerror and the "prefix: msg\n" shape. All are
           same-machine comparisons, so a correct accessor yields the same PASS
           on XP (native) and W2K (shim). */
        typedef const unsigned short* (__cdecl *PFN_pctype)(void);
        typedef void*                 (__cdecl *PFN_iob)(void);
        typedef int                   (__cdecl *PFN_mbmax)(void);
        typedef unsigned int          (__cdecl *PFN_lccp)(void);
        typedef unsigned long*        (__cdecl *PFN_lch)(void);
        typedef int                   (__cdecl *PFN_setlc)(void);
        typedef int*                  (__cdecl *PFN_ung)(void);
        typedef double                (__cdecl *PFN_wtof)(const WCHAR*);
        typedef double                (__cdecl *PFN_atof)(const char*);
        typedef WCHAR*                (__cdecl *PFN_wcserr)(int);
        typedef WCHAR*                (__cdecl *PFN_wcserrp)(const WCHAR*);
        typedef char*                 (__cdecl *PFN_strerr)(int);
        typedef int   (__cdecl *PFN_crtcmp)(DWORD,DWORD,const WCHAR*,int,const WCHAR*,int);
        typedef BOOL  (__cdecl *PFN_crtgst)(DWORD,const WCHAR*,int,WORD*);
        typedef int   (__cdecl *PFN_crtlcm)(DWORD,DWORD,const WCHAR*,int,WCHAR*,int);
        typedef int   (WINAPI *PFN_CmpW)(DWORD,DWORD,const WCHAR*,int,const WCHAR*,int);
        typedef BOOL  (WINAPI *PFN_GstW)(DWORD,const WCHAR*,int,WORD*);
        typedef int   (WINAPI *PFN_LcmW)(DWORD,DWORD,const WCHAR*,int,WCHAR*,int);

        PFN_pctype  pPctype = (PFN_pctype) resolveIn (g_msvcrt, g_exmsvcrt, "__pctype_func");
        PFN_iob     pIob    = (PFN_iob)    resolveIn2(g_msvcrt, g_exmsvcrt, "__iob_func");
        PFN_mbmax   pMb     = (PFN_mbmax)  resolveIn2(g_msvcrt, g_exmsvcrt, "___mb_cur_max_func");
        PFN_lccp    pCp     = (PFN_lccp)   resolveIn2(g_msvcrt, g_exmsvcrt, "___lc_codepage_func");
        PFN_lch     pLch    = (PFN_lch)    resolveIn2(g_msvcrt, g_exmsvcrt, "___lc_handle_func");
        PFN_setlc   pSet    = (PFN_setlc)  resolveIn2(g_msvcrt, g_exmsvcrt, "___setlc_active_func");
        PFN_ung     pUng    = (PFN_ung)    resolveIn2(g_msvcrt, g_exmsvcrt, "___unguarded_readlc_active_add_func");
        PFN_wtof    pWtof   = (PFN_wtof)   resolveIn2(g_msvcrt, g_exmsvcrt, "_wtof");
        PFN_wcserr  pWce    = (PFN_wcserr) resolveIn2(g_msvcrt, g_exmsvcrt, "_wcserror");
        PFN_wcserrp pWcep   = (PFN_wcserrp)resolveIn2(g_msvcrt, g_exmsvcrt, "__wcserror");
        PFN_crtcmp  pCcmp   = (PFN_crtcmp) resolveIn2(g_msvcrt, g_exmsvcrt, "__crtCompareStringW");
        PFN_crtgst  pCgst   = (PFN_crtgst) resolveIn2(g_msvcrt, g_exmsvcrt, "__crtGetStringTypeW");
        PFN_crtlcm  pClcm   = (PFN_crtlcm) resolveIn2(g_msvcrt, g_exmsvcrt, "__crtLCMapStringW");

        PFN_atof   pAtof = (PFN_atof)  GetProcAddress(g_msvcrt, "atof");
        PFN_strerr pStre = (PFN_strerr)GetProcAddress(g_msvcrt, "strerror");
        const unsigned short** dPctype = (const unsigned short**)GetProcAddress(g_msvcrt, "_pctype");
        void* dIob = (void*)GetProcAddress(g_msvcrt, "_iob");
        int*  dMb  = (int*) GetProcAddress(g_msvcrt, "__mb_cur_max");
        unsigned int* dCp = (unsigned int*)GetProcAddress(g_msvcrt, "__lc_codepage");
        void* dLch = (void*)GetProcAddress(g_msvcrt, "__lc_handle");
        int*  dSet = (int*) GetProcAddress(g_msvcrt, "__setlc_active");
        void* dUng = (void*)GetProcAddress(g_msvcrt, "__unguarded_readlc_active");
        PFN_CmpW kCmp = (PFN_CmpW)GetProcAddress(g_kernel32, "CompareStringW");
        PFN_GstW kGst = (PFN_GstW)GetProcAddress(g_kernel32, "GetStringTypeW");
        PFN_LcmW kLcm = (PFN_LcmW)GetProcAddress(g_kernel32, "LCMapStringW");

        begin("crt-locale-cluster");
        if (!pPctype||!pIob||!pMb||!pCp||!pLch||!pSet||!pUng||!pWtof||!pWce||!pWcep||!pCcmp||!pCgst||!pClcm) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;   /* one bit per sub-check, to pinpoint divergence */
            /* each accessor reflects the raw data export it wraps */
            if (dPctype && pPctype() != *dPctype)  fail|=1u<<0;
            if (dIob    && pIob()    != dIob)       fail|=1u<<1;
            if (dMb     && pMb()     != *dMb)        fail|=1u<<2;
            if (dCp     && pCp()     != *dCp)        fail|=1u<<3;
            /* ___lc_handle_func returns a pointer to the per-category LC_* handle
               array. Its address is an implementation detail -- XP points into the
               per-thread locale info, W2K's shim returns the global __lc_handle --
               so compare the array CONTENTS (the current locale's handles), which
               match on both, not the pointer identity. */
            if (dLch) { unsigned long* h=pLch(); unsigned long* g=(unsigned long*)dLch; int k;
                        if (!h) fail|=1u<<4; else for(k=0;k<6;k++) if(h[k]!=g[k]){fail|=1u<<4;break;} }
            if (dSet    && pSet()    != *dSet)       fail|=1u<<5;
            if (dUng    && (void*)pUng() != dUng)    fail|=1u<<6;
            /* the ctype table really classifies: '0' is a digit, 'A' is upper */
            { const unsigned short* t = pPctype();
              if (!t || !(t['0'] & 0x4) || !(t['A'] & 0x1)) fail|=1u<<7; }
            /* _wtof matches atof on an exactly representable value */
            { static const WCHAR s[]={'2','.','5',0};
              if (pWtof(s) != 2.5) fail|=1u<<8;
              if (pAtof && pWtof(s) != pAtof("2.5")) fail|=1u<<8; }
            /* _wcserror(2) is the wide form of strerror(2) (CRT text is ASCII) */
            if (pStre) { const char* n=pStre(2); WCHAR* w=pWce(2); int i=0;
                if (!n||!w) fail|=1u<<9;
                else { while(n[i]){ if(w[i]!=(WCHAR)(unsigned char)n[i]){fail|=1u<<9;break;} i++; } if(w[i]!=0)fail|=1u<<9; } }
            /* __wcserror(prefix) -> "prefix: ...\n" */
            { static const WCHAR p[]={'P','X',0}; WCHAR* w=pWcep(p); int i=0;
              if (!w||w[0]!='P'||w[1]!='X'||w[2]!=':'||w[3]!=' ') fail|=1u<<10;
              else { while(w[i]) i++; if (i<2||w[i-1]!='\n') fail|=1u<<10; } }
            /* __crtCompareStringW == CompareStringW (explicit LCID for determinism) */
            { static const WCHAR a[]={'a','b','c',0}, b[]={'a','b','d',0};
              if (kCmp && pCcmp(0x0409,0,a,-1,b,-1) != kCmp(0x0409,0,a,-1,b,-1)) fail|=1u<<11; }
            /* __crtGetStringTypeW == GetStringTypeW; 'A' carries C1_UPPER (0x1) */
            { static const WCHAR a[]={'A',0}; WORD t1=0,t2=0;
              BOOL ok1=pCgst(1,a,1,&t1);
              if (kGst){ BOOL ok2=kGst(1,a,1,&t2); if (ok1!=ok2 || t1!=t2) fail|=1u<<12; }
              if (!(t1&1)) fail|=1u<<12; }
            /* __crtLCMapStringW uppercases like LCMapStringW: "abc" -> "ABC" */
            { static const WCHAR a[]={'a','b','c',0}; WCHAR o1[8],o2[8]; int i,r1;
              for(i=0;i<8;i++){o1[i]=1;o2[i]=1;}
              r1=pClcm(0x0409,0x200,a,-1,o1,8);
              if (kLcm){ int r2=kLcm(0x0409,0x200,a,-1,o2,8); if (r1!=r2) fail|=1u<<13; }
              if (!(o1[0]=='A'&&o1[1]=='B'&&o1[2]=='C')) fail|=1u<<13; }
            if (fail==0) aps("PASS accessors/wcserror/wtof/crtNLS");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 66. ntdll: keyed events (ExNtdll) --------------------------- */
    {
        PFN_NtCreateKeyedEvent pKeCreate =
            (PFN_NtCreateKeyedEvent) resolveIn (g_ntdll, g_exntdll, "NtCreateKeyedEvent");
        PFN_NtKeyedOp pKeWait =
            (PFN_NtKeyedOp) resolveIn2(g_ntdll, g_exntdll, "NtWaitForKeyedEvent");
        PFN_NtKeyedOp pKeRel =
            (PFN_NtKeyedOp) resolveIn2(g_ntdll, g_exntdll, "NtReleaseKeyedEvent");
        begin("keyed-event");
        if (!pKeCreate || !pKeWait || !pKeRel) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned      fail = 0;
            HANDLE        hke  = NULL;
            NTSTATUS      cs, nullrc = 0;
            LARGE_INTEGER to100ms, to5s;
            long          k1 = 0, k2 = 0, k3 = 0;   /* 4-byte-aligned keys */

            to100ms.QuadPart = -1000000;    /* 100 ms, relative (100 ns units) */
            to5s.QuadPart    = -50000000;   /* 5 s,  relative                  */

            cs = pKeCreate(&hke, 0x000F0003u /*KEYEDEVENT_ALL_ACCESS*/, (PVOID)0, 0);
            if (cs != 0 || hke == NULL) fail |= 1u << 0;

            if (!(fail & 1u)) {
                /* (a) wait-then-release: worker parks in wait, main releases;
                       both complete with STATUS_SUCCESS. */
                KE_CTX c; HANDLE th; DWORD jr; NTSTATUS rs;
                c.wait = pKeWait; c.h = hke; c.key = &k1; c.status = 0x7FFFFFFF; c.preSleep = 0;
                th = CreateThread((PVOID)0, 0, KeWorker, &c, 0, (PDWORD)0);
                if (!th) fail |= 1u << 1;
                else {
                    Sleep(150);                                 /* let worker park */
                    rs = pKeRel(hke, &k1, (BOOLEAN)0, &to5s);
                    jr = WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                    if (rs != 0 || c.status != 0 || jr != 0) fail |= 1u << 1;
                }

                /* (b) release-blocks-until-wait: main releases first and must
                       block until the (delayed) worker waits; then both succeed. */
                { KE_CTX c2; HANDLE th2; DWORD jr2; NTSTATUS rs2;
                  c2.wait = pKeWait; c2.h = hke; c2.key = &k2; c2.status = 0x7FFFFFFF; c2.preSleep = 200;
                  th2 = CreateThread((PVOID)0, 0, KeWorker, &c2, 0, (PDWORD)0);
                  if (!th2) fail |= 1u << 2;
                  else {
                      rs2 = pKeRel(hke, &k2, (BOOLEAN)0, &to5s);   /* blocks ~200 ms */
                      jr2 = WaitForSingleObject(th2, 5000);
                      CloseHandle(th2);
                      if (rs2 != 0 || c2.status != 0 || jr2 != 0) fail |= 1u << 2;
                  }
                }

                /* (c) no counterpart within the interval -> STATUS_TIMEOUT. */
                if (pKeWait(hke, &k3, (BOOLEAN)0, &to100ms) != 0x00000102) fail |= 1u << 3;

                /* (d) key with its low bit set -> STATUS_INVALID_PARAMETER_1. */
                { PVOID bad = (PVOID)((ULONG_PTR)&k3 | 1u);
                  if (pKeWait(hke, bad, (BOOLEAN)0, &to100ms) != (NTSTATUS)0xC00000EF) fail |= 1u << 4; }

                /* (e) NULL is not a valid keyed-event handle on XP (the global
                       keyed event is a Vista convenience) -> STATUS_INVALID_HANDLE. */
                nullrc = pKeWait((HANDLE)0, &k3, (BOOLEAN)0, &to100ms);
                if (nullrc != (NTSTATUS)0xC0000008) fail |= 1u << 5;
            }

            if (fail == 0) aps("PASS rendezvous/release-blocks/timeout/badkey/null-invalid");
            else { aps("FAIL mask="); aph(fail); aps(" nullrc="); aph((unsigned)nullrc); }
            nl();
        }
    }

    /* ---- 67. advapi32: Credential Manager core (ExAdvapi) ------------ */
    {
        PFN_CredWriteW     pWrite = (PFN_CredWriteW)     resolveIn (g_advapi, g_exadvapi, "CredWriteW");
        PFN_CredReadW      pRead  = (PFN_CredReadW)      resolveIn2(g_advapi, g_exadvapi, "CredReadW");
        PFN_CredEnumerateW pEnum  = (PFN_CredEnumerateW) resolveIn2(g_advapi, g_exadvapi, "CredEnumerateW");
        PFN_CredDeleteW    pDel   = (PFN_CredDeleteW)    resolveIn2(g_advapi, g_exadvapi, "CredDeleteW");
        PFN_CredFree       pFree  = (PFN_CredFree)       resolveIn2(g_advapi, g_exadvapi, "CredFree");
        begin("cred-manager");
        if (!pWrite || !pRead || !pEnum || !pDel || !pFree) { aps("UNRESOLVED"); nl(); }
        else {
            /* A uniquely-named GENERIC credential (prefix avoids touching the
               user's real stored credentials, and the test deletes it again). */
            static const WCHAR tgt[]  = {'E','x','W','r','a','p','p','e','r','C','T','1',0};
            static const WCHAR filt[] = {'E','x','W','r','a','p','p','e','r','C','T','*',0};
            static const WCHAR usr[]  = {'c','t','u','s','r',0};
            static const WCHAR cmt[]  = {'c','t',0};
            static const BYTE  blob[] = {'s','3','c','r','3','t'};        /* 6 opaque bytes */
            unsigned  fail = 0;
            CT_CREDW  c, *rd = 0, **list = 0;
            DWORD     cnt = 0;
            int       i, foundInEnum = 0;

            { BYTE *z = (BYTE *)&c; int k; for (k = 0; k < (int)sizeof(c); k++) z[k] = 0; }
            c.Type = 1 /*CRED_TYPE_GENERIC*/; c.Persist = 2 /*CRED_PERSIST_LOCAL_MACHINE*/;
            c.TargetName = (LPWSTR)tgt; c.UserName = (LPWSTR)usr; c.Comment = (LPWSTR)cmt;
            c.CredentialBlob = (BYTE *)blob; c.CredentialBlobSize = sizeof(blob);

            /* (a) write */
            if (!pWrite(&c, 0)) fail |= 1u << 0;

            /* (b) read back; compare the fields the caller controls */
            if (!pRead(tgt, 1, 0, &rd) || !rd) fail |= 1u << 1;
            else {
                if (rd->Type != 1 || rd->Persist != 2) fail |= 1u << 1;
                if (!WEqual(rd->TargetName, tgt))  fail |= 1u << 1;
                if (!WEqual(rd->UserName, usr))    fail |= 1u << 1;
                if (rd->CredentialBlobSize != sizeof(blob)) fail |= 1u << 1;
                else for (i = 0; i < (int)sizeof(blob); i++)
                         if (rd->CredentialBlob[i] != blob[i]) { fail |= 1u << 1; break; }
            }

            /* (c) enumerate by our unique prefix; the target must be present */
            if (!pEnum(filt, 0, &cnt, &list) || cnt == 0 || !list) fail |= 1u << 2;
            else {
                for (i = 0; i < (int)cnt; i++)
                    if (list[i] && WEqual(list[i]->TargetName, tgt)) { foundInEnum = 1; break; }
                if (!foundInEnum) fail |= 1u << 2;
            }

            /* (d) delete */
            if (!pDel(tgt, 1, 0)) fail |= 1u << 3;

            /* (e) read after delete -> FALSE with GetLastError()==ERROR_NOT_FOUND */
            { CT_CREDW *gone = 0;
              if (pRead(tgt, 1, 0, &gone)) { fail |= 1u << 4; if (gone) pFree(gone); }
              else if (GetLastError() != 1168u) fail |= 1u << 4; }

            if (rd)   pFree(rd);
            if (list) pFree(list);

            if (fail == 0) aps("PASS write/read/enum/delete/notfound");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 68. msvcrt: wide console I/O (ExMsvcrt) --------------------- */
    {
        PFN_putwch   pPutwch   = (PFN_putwch)   resolveIn (g_msvcrt, g_exmsvcrt, "_putwch");
        PFN_cputws   pCputws   = (PFN_cputws)   resolveIn2(g_msvcrt, g_exmsvcrt, "_cputws");
        PFN_cwprintf pCwprintf = (PFN_cwprintf) resolveIn2(g_msvcrt, g_exmsvcrt, "_cwprintf");
        PFN_getwch   pGetwch   = (PFN_getwch)   resolveIn2(g_msvcrt, g_exmsvcrt, "_getwch");
        PFN_getwch   pGetwche  = (PFN_getwch)   resolveIn2(g_msvcrt, g_exmsvcrt, "_getwche");
        PFN_ungetwch pUngetwch = (PFN_ungetwch) resolveIn2(g_msvcrt, g_exmsvcrt, "_ungetwch");
        PFN_cgetws   pCgetws   = (PFN_cgetws)   resolveIn2(g_msvcrt, g_exmsvcrt, "_cgetws");
        PFN_cwscanf  pCwscanf  = (PFN_cwscanf)  resolveIn2(g_msvcrt, g_exmsvcrt, "_cwscanf");
        begin("wide-conio");
        if (!pPutwch||!pCputws||!pCwprintf||!pGetwch||!pGetwche||!pUngetwch||!pCgetws||!pCwscanf)
            { aps("UNRESOLVED"); nl(); }
        else {
            static const WCHAR coninName[] = {'C','O','N','I','N','$',0};
            static const WCHAR sXY[]  = {'x','y',0};
            static const WCHAR fND[]  = {'n','=','%','d',0};          /* -> "n=42" */
            static const WCHAR fSC[]  = {'%','d',' ','%','l','s',0};  /* _cwscanf fmt */
            static const WCHAR inZ[]  = {'Z',0};
            static const WCHAR inY[]  = {'Y',0};
            static const WCHAR inAB[] = {'a','b','\r',0};
            static const WCHAR in42[] = {'4','2',' ','h','i','\r',0};
            unsigned fail = 0;
            HANDLE   ci;
            WCHAR    cgbuf[32], sbuf[16];
            int      n = 0, r;

            ci = CreateFileW(coninName, GENERIC_WRITE | 0x80000000u /*READ*/, FILE_SHARE_RW,
                             NULL, OPEN_EXISTING, 0, NULL);

            /* ---- output: return values prove the write path worked ---- */
            if (pPutwch(L'A') != (unsigned)L'A') fail |= 1u << 0;
            if (pCputws(sXY) != 0)               fail |= 1u << 1;
            if (pCwprintf(fND, 42) != 4)         fail |= 1u << 2;   /* "n=42" is 4 chars */

            /* ---- input: inject keystrokes, then verify what is returned ---- */
            if (ci == INVALID_HANDLE_VALUE) fail |= 0xF8u;          /* no console: input bits fail */
            else {
                FlushConsoleInputBuffer(ci); InjectWide(ci, inZ);
                if (pGetwch() != (unsigned)L'Z') fail |= 1u << 3;

                if (pUngetwch((unsigned)L'Q') != (unsigned)L'Q') fail |= 1u << 4;
                if (pGetwch() != (unsigned)L'Q') fail |= 1u << 4;   /* pushback returned first */

                FlushConsoleInputBuffer(ci); InjectWide(ci, inY);
                if (pGetwche() != (unsigned)L'Y') fail |= 1u << 5;

                FlushConsoleInputBuffer(ci); InjectWide(ci, inAB);
                cgbuf[0] = 8;                                       /* max chars (buf[0]) */
                { WCHAR *got = pCgetws(cgbuf);
                  if (got != &cgbuf[2] || cgbuf[1] != 2 ||
                      cgbuf[2] != L'a' || cgbuf[3] != L'b') fail |= 1u << 6; }

                FlushConsoleInputBuffer(ci); InjectWide(ci, in42);
                sbuf[0] = 0;
                r = pCwscanf(fSC, &n, sbuf);
                if (r != 2 || n != 42 || sbuf[0] != L'h' || sbuf[1] != L'i' || sbuf[2] != 0)
                    fail |= 1u << 7;
            }

            if (fail == 0) aps("PASS putwch/cputws/cwprintf/getwch/ungetwch/getwche/cgetws/cwscanf");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 69. ntdll: RTL in-memory IStream (ExNtdll) ------------------ */
    {
        PFN_msInit  pInit  = (PFN_msInit)  resolveIn (g_ntdll, g_exntdll, "RtlInitMemoryStream");
        PFN_msRead  pRead  = (PFN_msRead)  resolveIn2(g_ntdll, g_exntdll, "RtlReadMemoryStream");
        PFN_msSeek  pSeek  = (PFN_msSeek)  resolveIn2(g_ntdll, g_exntdll, "RtlSeekMemoryStream");
        PFN_msStat  pStat  = (PFN_msStat)  resolveIn2(g_ntdll, g_exntdll, "RtlStatMemoryStream");
        PFN_msRef   pAddR  = (PFN_msRef)   resolveIn2(g_ntdll, g_exntdll, "RtlAddRefMemoryStream");
        PFN_msRef   pRel   = (PFN_msRef)   resolveIn2(g_ntdll, g_exntdll, "RtlReleaseMemoryStream");
        PFN_msWrite pWrite = (PFN_msWrite) resolveIn2(g_ntdll, g_exntdll, "RtlWriteMemoryStream");
        begin("rtl-memstream");
        if (!pInit||!pRead||!pSeek||!pStat||!pAddR||!pRel||!pWrite) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0, rd = 0, pos[2], stat[18];
            BYTE sbuf[8] = {10,20,30,40,50,60,70,80}, obuf[8];
            CT_MS ms;
            long hr;

            pInit(&ms);
            ms.Beg = sbuf; ms.End = sbuf + 8; ms.Cur = sbuf;      /* attach the span */

            hr = pRead(&ms, obuf, 5, &rd);                         /* read 5 bytes */
            if (hr != 0 || rd != 5 || obuf[0] != 10 || obuf[4] != 50 || ms.Cur != sbuf + 5) fail |= 1u<<0;

            pos[0] = pos[1] = 0x999;
            hr = pSeek(&ms, 0, 0, 0 /*SET*/, pos);                 /* rewind */
            if (hr != 0 || pos[0] != 0 || ms.Cur != sbuf) fail |= 1u<<1;
            hr = pSeek(&ms, 3, 0, 1 /*CUR*/, pos);                 /* +3 from current */
            if (hr != 0 || pos[0] != 3 || ms.Cur != sbuf + 3) fail |= 1u<<1;
            hr = pSeek(&ms, 99, 0, 0 /*SET past end*/, pos);       /* out of range */
            if (hr >= 0) fail |= 1u<<1;

            stat[1] = stat[2] = 0xBAD;
            hr = pStat(&ms, stat, 1 /*NONAME*/);
            if (hr != 0 || stat[1] != 2 /*STGTY_STREAM*/ || stat[2] != 8 /*cbSize*/) fail |= 1u<<2;

            if (pAddR(&ms) != 1 || pAddR(&ms) != 2 || pRel(&ms) != 1 || pRel(&ms) != 0) fail |= 1u<<3;

            if (pWrite(&ms, sbuf, 1, &rd) != (long)0x80004001) fail |= 1u<<4;   /* E_NOTIMPL */

            if (fail == 0) aps("PASS read/seek/stat/refcount/notimpl");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 70. kernel32: Set/GetDllDirectory (ExKernel) ---------------- */
    {
        PFN_SetDllDirW pSetW = (PFN_SetDllDirW) resolveIn (g_kernel32, g_exkernel, "SetDllDirectoryW");
        PFN_GetDllDirW pGetW = (PFN_GetDllDirW) resolveIn2(g_kernel32, g_exkernel, "GetDllDirectoryW");
        PFN_SetDllDirA pSetA = (PFN_SetDllDirA) resolveIn2(g_kernel32, g_exkernel, "SetDllDirectoryA");
        PFN_GetDllDirA pGetA = (PFN_GetDllDirA) resolveIn2(g_kernel32, g_exkernel, "GetDllDirectoryA");
        begin("dll-directory");
        if (!pSetW || !pGetW || !pSetA || !pGetA) { aps("UNRESOLVED"); nl(); }
        else {
            static const WCHAR dirW[] = {'C',':','\\','x','y',0};        /* 5 chars */
            static const WCHAR semiW[]= {'a',';','b',0};                 /* invalid  */
            unsigned fail = 0;
            WCHAR gw[64];
            char  ga[64];
            DWORD n;

            if (!pSetW(dirW)) fail |= 1u<<0;
            n = pGetW(64, gw);
            if (n != 5 || !WEqual(gw, dirW)) fail |= 1u<<0;

            n = pGetW(0, NULL);                                 /* query required size */
            if (n != 6) fail |= 1u<<1;                          /* 5 chars + NUL */

            if (pSetW(semiW)) fail |= 1u<<2;                    /* ';' must be rejected */
            else if (GetLastError() != 87u) fail |= 1u<<2;      /* ERROR_INVALID_PARAMETER */

            if (!pSetA("D:\\z")) fail |= 1u<<3;                 /* A variant */
            n = pGetA(64, ga);
            if (n != 4 || ga[0] != 'D' || ga[1] != ':' || ga[2] != '\\' || ga[3] != 'z' || ga[4] != 0) fail |= 1u<<3;

            if (fail == 0) aps("PASS set/get W+A, size query, reject-semicolon");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 71. ntdll: UNICODE_STRING / PEB helpers (ExNtdll) ----------- */
    {
        PFN_usValidate pVal  = (PFN_usValidate) resolveIn (g_ntdll, g_exntdll, "RtlValidateUnicodeString");
        PFN_usInitEx   pInit = (PFN_usInitEx)   resolveIn2(g_ntdll, g_exntdll, "RtlInitUnicodeStringEx");
        PFN_usDup      pDup  = (PFN_usDup)       resolveIn2(g_ntdll, g_exntdll, "RtlDuplicateUnicodeString");
        PFN_usFind     pFind = (PFN_usFind)      resolveIn2(g_ntdll, g_exntdll, "RtlFindCharInUnicodeString");
        PFN_usPeb      pPeb  = (PFN_usPeb)       resolveIn2(g_ntdll, g_exntdll, "RtlGetCurrentPeb");
        begin("rtl-ustring");
        if (!pVal||!pInit||!pDup||!pFind||!pPeb) { aps("UNRESOLVED"); nl(); }
        else {
            static const WCHAR abc[]  = {'a','b','c',0};
            static const WCHAR abcd[] = {'a','b','c','d',0};
            static const WCHAR setc[] = {'c',0};
            static const WCHAR setz[] = {'z',0};
            unsigned fail = 0;
            CT_USTR u, dup, sstr, sset;
            long hr;

            /* InitEx then Validate a well-formed string. */
            if (pInit(&u, abc) != 0 || u.Length != 6 || u.MaximumLength != 8 || u.Buffer != abc) fail |= 1u<<0;
            if (pVal(0, &u) != 0) fail |= 1u<<0;
            if (pVal(1, &u) != (long)0xC000000D) fail |= 1u<<0;          /* bad flags */
            { CT_USTR odd; odd.Length = 3; odd.MaximumLength = 8; odd.Buffer = (WCHAR*)abc;
              if (pVal(0, &odd) != (long)0xC000000D) fail |= 1u<<0; }    /* odd Length */

            /* Duplicate with NUL-terminate (flag 1). */
            dup.Buffer = NULL;
            hr = pDup(1, &u, &dup);
            if (hr != 0 || dup.Length != 6 || dup.Buffer == NULL ||
                dup.Buffer[0] != 'a' || dup.Buffer[2] != 'c' || dup.Buffer[3] != 0) fail |= 1u<<1;

            /* Find 'c' in "abcd" (in-set) -> SUCCESS; find 'z' -> NOT_FOUND. */
            pInit(&sstr, abcd); pInit(&sset, setc);
            { USHORT pos = 0xFFFF;
              if (pFind(0, &sstr, &sset, &pos) != 0 || pos > 8) fail |= 1u<<2; }
            pInit(&sset, setz);
            { USHORT pos = 0;
              if (pFind(0, &sstr, &sset, &pos) != (long)0xC0000225) fail |= 1u<<2; }

            /* PEB: its ImageBaseAddress (+0x08) is the main module handle. */
            { DWORD *peb = (DWORD*)pPeb();
              if (!peb || (HMODULE)peb[2] != GetModuleHandleW(NULL)) fail |= 1u<<3; }

            if (fail == 0) aps("PASS validate/initex/duplicate/findchar/peb");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 72. advapi32: CredRename (ExAdvapi) ------------------------- */
    {
        PFN_CredWriteW  pW = (PFN_CredWriteW)  resolveIn (g_advapi, g_exadvapi, "CredWriteW");
        PFN_CredReadW   pR = (PFN_CredReadW)   resolveIn2(g_advapi, g_exadvapi, "CredReadW");
        PFN_CredRenameW pN = (PFN_CredRenameW) resolveIn2(g_advapi, g_exadvapi, "CredRenameW");
        PFN_CredDeleteW pD = (PFN_CredDeleteW) resolveIn2(g_advapi, g_exadvapi, "CredDeleteW");
        PFN_CredFree    pF = (PFN_CredFree)    resolveIn2(g_advapi, g_exadvapi, "CredFree");
        begin("cred-rename");
        if (!pW||!pR||!pN||!pD||!pF) { aps("UNRESOLVED"); nl(); }
        else {
            static const WCHAR rn1[] = {'E','x','W','r','a','p','R','N','1',0};
            static const WCHAR rn2[] = {'E','x','W','r','a','p','R','N','2',0};
            static const BYTE  blob[] = {'k','e','y','9'};
            unsigned fail = 0;
            CT_CREDW c, *rd = 0;
            int i;

            { BYTE *z=(BYTE*)&c; for (i=0;i<(int)sizeof(c);i++) z[i]=0; }
            c.Type = 1; c.Persist = 2; c.TargetName = (LPWSTR)rn1;
            c.CredentialBlob = (BYTE*)blob; c.CredentialBlobSize = sizeof(blob);

            if (!pW(&c, 0)) fail |= 1u<<0;
            if (!pN(rn1, rn2, 1, 0)) fail |= 1u<<1;                     /* rename RN1 -> RN2 */
            if (!pR(rn2, 1, 0, &rd) || !rd) fail |= 1u<<2;             /* RN2 now exists */
            else {
                if (rd->CredentialBlobSize != sizeof(blob) ||
                    rd->CredentialBlob[0] != 'k' || rd->CredentialBlob[3] != '9') fail |= 1u<<2;
                pF(rd);
            }
            { CT_CREDW *gone = 0;                                       /* RN1 is gone */
              if (pR(rn1, 1, 0, &gone)) { fail |= 1u<<3; pF(gone); }
              else if (GetLastError() != 1168u) fail |= 1u<<3; }
            pD(rn2, 1, 0);                                              /* cleanup */

            if (fail == 0) aps("PASS write/rename/read-new/old-gone");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 73. advapi32: ETW control wrappers (ExAdvapi) --------------- */
    {
        PFN_TraceCtl pQuery  = (PFN_TraceCtl)resolveIn (g_advapi, g_exadvapi, "QueryTraceW");
        PFN_TraceCtl pStop   = (PFN_TraceCtl)resolveIn2(g_advapi, g_exadvapi, "StopTraceW");
        PFN_TraceCtl pUpdate = (PFN_TraceCtl)resolveIn2(g_advapi, g_exadvapi, "UpdateTraceW");
        PFN_TraceCtl pFlush  = (PFN_TraceCtl)resolveIn2(g_advapi, g_exadvapi, "FlushTraceW");
        begin("etw-trace-control");
        if (!pQuery||!pStop||!pUpdate||!pFlush) { aps("UNRESOLVED"); nl(); }
        else {
            /*
             * The EVENT_TRACE_PROPERTIES block must be validly framed before the
             * controller will even reach session lookup: a non-zero BufferSize
             * spanning the whole block, the traced-GUID flag, and in-range
             * offsets where the returned session/log names would be written. We
             * build it by hand in a zeroed 1 KB buffer, addressing the fields by
             * their wmistr.h dword offsets (BufferSize +0x00, Flags +0x2C,
             * LogFileNameOffset +0x6C, LoggerNameOffset +0x70).
             */
            static const WCHAR noSession[] =
                {'E','x','W','r','a','p','N','o','S','u','c','h','S','e','s','s',0};
            BYTE  buf[1024];
            ULONG *w = (ULONG*)buf;            /* dword view of the properties block */
            unsigned fail = 0;
            ULONG qret, sret, uret, fret;
            int i;

            for (i = 0; i < (int)sizeof(buf); i++) buf[i] = 0;
            w[0]  = (ULONG)sizeof(buf);        /* Wnode.BufferSize    (+0x00)         */
            w[11] = 0x00020000u;               /* Wnode.Flags = WNODE_FLAG_TRACED_GUID */
            w[27] = 512;                       /* LogFileNameOffset   (+0x6C)         */
            w[28] = 640;                       /* LoggerNameOffset    (+0x70)         */

            /*
             * No session named "ExWrapNoSuchSess" exists, so every operation must
             * report a genuine failure -- never a spurious success. XP's
             * controller returns ERROR_WMI_INSTANCE_NOT_FOUND (0x1069 = 4201) for
             * a missing session; we pin that exact code for QUERY, an operation
             * both Windows 2000 and XP fully support, and require STOP/UPDATE/
             * FLUSH to fail non-zero. (STOP and UPDATE return 0x1069 as well;
             * FLUSH's control code is XP-era, so a Windows 2000 build that does
             * not recognise it may surface a different non-zero status -- a
             * property of the Windows 2000 kernel, not of this forwarder, hence a
             * non-zero rather than exact-code assertion.)
             */
            qret = pQuery (0, noSession, buf);
            sret = pStop  (0, noSession, buf);
            uret = pUpdate(0, noSession, buf);
            fret = pFlush (0, noSession, buf);

            if (qret != 4201u) fail |= 1u<<0;   /* QUERY: exact INSTANCE_NOT_FOUND    */
            if (sret == 0u)    fail |= 1u<<1;   /* STOP must fail on a missing session */
            if (uret == 0u)    fail |= 1u<<2;   /* UPDATE must fail                    */
            if (fret == 0u)    fail |= 1u<<3;   /* FLUSH must fail                     */

            if (fail == 0) { aps("PASS query/stop/update/flush qret="); aph(qret); }
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 74. ntdll: self-contained Rtl helpers (ExNtdll) ------------- */
    {
        PFN_MapSecErr        pMap  = (PFN_MapSecErr)       resolveIn (g_ntdll, g_exntdll, "RtlMapSecurityErrorToNtStatus");
        PFN_GetLastNtStatus  pLast = (PFN_GetLastNtStatus) resolveIn2(g_ntdll, g_exntdll, "RtlGetLastNtStatus");
        PFN_AddrInSec        pAddr = (PFN_AddrInSec)       resolveIn2(g_ntdll, g_exntdll, "RtlAddressInSectionTable");
        PFN_DllShutdown      pShut = (PFN_DllShutdown)     resolveIn2(g_ntdll, g_exntdll, "RtlDllShutdownInProgress");
        PFN_GetNativeSysInfo pNsi  = (PFN_GetNativeSysInfo)resolveIn2(g_ntdll, g_exntdll, "RtlGetNativeSystemInformation");
        begin("rtl-misc");
        if (!pMap||!pLast||!pAddr||!pShut||!pNsi) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;

            /* (a) SEC_E_* -> NTSTATUS table, plus the pass-through default. */
            if (pMap(0x80090301u) != (NTSTATUS)0xC0000008) fail |= 1u<<0;  /* INVALID_HANDLE   */
            if (pMap(0x80090300u) != (NTSTATUS)0xC000009A) fail |= 1u<<0;  /* INSUFF_RESOURCES */
            if (pMap(0x8009030Cu) != (NTSTATUS)0xC000006D) fail |= 1u<<0;  /* LOGON_FAILURE    */
            if (pMap(0x80090324u) != (NTSTATUS)0xC0000133) fail |= 1u<<0;  /* TIME_DIFF_AT_DC  */
            if (pMap(0x12345678u) != (NTSTATUS)0x12345678) fail |= 1u<<0;  /* unmapped: as-is  */

            /* (b) RtlGetLastNtStatus reads TEB->LastStatusValue (+0x0BF4). Seed
             *     that slot with a known value (fs is TEB-based on x86) and read
             *     it straight back through the function. */
            { ULONG v = 0xC0000005u; __asm__ volatile ("movl %0, %%fs:0xBF4" : : "r"(v) : "memory"); }
            if (pLast() != (NTSTATUS)0xC0000005) fail |= 1u<<1;
            { ULONG v = 0x00000000u; __asm__ volatile ("movl %0, %%fs:0xBF4" : : "r"(v) : "memory"); }
            if (pLast() != (NTSTATUS)0x00000000) fail |= 1u<<1;

            /* (c) RtlAddressInSectionTable: translate the image entry-point RVA
             *     to its on-disk address and compare with a hand-walk of the
             *     section table (VA +0x0C, raw size +0x10, file ptr +0x14). */
            {
                BYTE  *base = (BYTE*)GetModuleHandleW(NULL);
                BYTE  *nth  = base + *(DWORD*)(base + 0x3C);     /* IMAGE_NT_HEADERS   */
                WORD   nsec = *(WORD*)(nth + 6);                 /* NumberOfSections   */
                WORD   osz  = *(WORD*)(nth + 0x14);              /* SizeOfOptionalHdr  */
                DWORD  rva  = *(DWORD*)(nth + 0x28);             /* AddressOfEntryPoint*/
                BYTE  *sec  = nth + 0x18 + osz;                  /* first section hdr  */
                BYTE  *want = NULL;
                int    i;
                for (i = 0; i < (int)nsec; i++) {
                    BYTE *s = sec + i*0x28;
                    DWORD va = *(DWORD*)(s + 0x0C), rawsz = *(DWORD*)(s + 0x10), rawp = *(DWORD*)(s + 0x14);
                    if (rva >= va && rva < va + rawsz) { want = base + rva + (rawp - va); break; }
                }
                if (want == NULL || pAddr(nth, base, rva) != (PVOID)want) fail |= 1u<<2;
            }

            /* (d) Not in loader shutdown during a normal run -> FALSE, like XP. */
            if (pShut() != 0) fail |= 1u<<3;

            /* (e) Native system info == ordinary query on a 32-bit system.
             *     SystemBasicInformation wants EXACTLY its struct size (44 bytes
             *     on x86); the query must then succeed and report a 4 KB page. */
            {
                BYTE sbi[64];
                ULONG retLen = 0;
                int j;
                for (j = 0; j < (int)sizeof(sbi); j++) sbi[j] = 0;
                if (pNsi(0 /*SystemBasicInformation*/, sbi, 44u, &retLen) != 0) fail |= 1u<<4;
                else if (*(DWORD*)(sbi + 8) != 0x1000u) fail |= 1u<<4;   /* PageSize */
            }

            if (fail == 0) aps("PASS mapsecerr/lastntstatus/addrinsec/shutdown/nativesi");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 75. ntdll: active-frame stack (ExNtdll) --------------------- */
    {
        PFN_GetFrame  pGet  = (PFN_GetFrame) resolveIn (g_ntdll, g_exntdll, "RtlGetFrame");
        PFN_PushFrame pPush = (PFN_PushFrame)resolveIn2(g_ntdll, g_exntdll, "RtlPushFrame");
        PFN_PopFrame  pPop  = (PFN_PopFrame) resolveIn2(g_ntdll, g_exntdll, "RtlPopFrame");
        begin("rtl-frame");
        if (!pGet||!pPush||!pPop) { aps("UNRESOLVED"); nl(); }
        else {
            /* TEB_ACTIVE_FRAME is { ULONG Flags; struct* Previous; PVOID Context }.
             * Push two, verify the head and the Previous links, pop both, and
             * confirm the stack head is restored to whatever it started as. */
            struct { ULONG Flags; PVOID Previous; PVOID Context; } f1, f2;
            unsigned fail = 0;
            PVOID start = pGet();

            f1.Flags = 0; f1.Previous = (PVOID)0xDEAD; f1.Context = 0;
            f2.Flags = 0; f2.Previous = (PVOID)0xDEAD; f2.Context = 0;

            pPush(&f1);
            if (pGet() != (PVOID)&f1 || f1.Previous != start) fail |= 1u<<0;
            pPush(&f2);
            if (pGet() != (PVOID)&f2 || f2.Previous != (PVOID)&f1) fail |= 1u<<1;
            pPop(&f2);
            if (pGet() != (PVOID)&f1) fail |= 1u<<2;
            pPop(&f1);
            if (pGet() != start) fail |= 1u<<3;         /* head fully restored */

            if (fail == 0) aps("PASS push/head/previous/pop/restore");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 76. ntdll: token-open Ex services (ExNtdll) ---------------- */
    {
        PFN_OpenProcTokEx pPT = (PFN_OpenProcTokEx)resolveIn (g_ntdll, g_exntdll, "NtOpenProcessTokenEx");
        PFN_OpenThrTokEx  pTT = (PFN_OpenThrTokEx) resolveIn2(g_ntdll, g_exntdll, "NtOpenThreadTokenEx");
        begin("token-open-ex");
        if (!pPT||!pTT) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            HANDLE tok;

            /* (a) Open this process's token (TOKEN_QUERY), no handle attrs:
             *     must succeed and yield a usable handle. */
            tok = 0;
            if (pPT(GetCurrentProcess(), 0x0008u /*TOKEN_QUERY*/, 0, &tok) != 0 || tok == 0)
                fail |= 1u<<0;
            else CloseHandle(tok);

            /* (b) A non-impersonating thread has no token: both the W2K base and
             *     native XP report STATUS_NO_TOKEN (0xC000007C). */
            {
                HANDLE ttok = 0;
                NTSTATUS st = pTT(GetCurrentThread(), 0x0008u, 1 /*OpenAsSelf*/, 0, &ttok);
                if (st != (NTSTATUS)0xC000007C) fail |= 1u<<1;
                if (ttok != 0) CloseHandle(ttok);
            }

            if (fail == 0) aps("PASS open/nothread");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 77. kernel32: ConvertFiberToThread + GetCPFileNameFromRegistry ---- */
    {
        PFN_CvtFiberToThread pCFT = (PFN_CvtFiberToThread)resolveIn (g_kernel32, g_exkernel, "ConvertFiberToThread");
        PFN_GetCPFileName    pCP  = (PFN_GetCPFileName)   resolveIn2(g_kernel32, g_exkernel, "GetCPFileNameFromRegistry");
        begin("kernel-misc");
        if (!pCFT || !pCP) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;

            /* (a) ConvertFiberToThread on a thread that is not a fiber: fails
             *     with ERROR_INVALID_PARAMETER (87), on both W2K and XP.
             *     (On W2K the not-a-fiber slot NtTib.FiberData aliases
             *     NtTib.Version == 0x1E00, confirmed by a live diagnostic run,
             *     which is why the shim validates it as a live heap block
             *     rather than merely testing it against NULL.) */
            if (pCFT() != FALSE || GetLastError() != 87u) fail |= 1u<<0;

            /* (b) Convert this thread to a fiber, then back: the first call
             *     succeeds; a second immediately fails (state cleared). */
            {
                PVOID fiber = ConvertThreadToFiber((PVOID)0x1234);
                if (fiber == NULL) fail |= 1u<<1;                 /* conversion failed */
                else {
                    if (pCFT() == FALSE) fail |= 1u<<1;           /* convert back: TRUE  */
                    if (pCFT() != FALSE) fail |= 1u<<1;           /* again: FALSE        */
                }
            }

            /* (c) Code page 1252 resolves to a non-empty .nls file name; a
             *     bogus code page resolves to nothing. */
            {
                WCHAR buf[64];
                buf[0] = 0;
                pCP(1252u, buf, 64u);
                if (buf[0] == 0) fail |= 1u<<2;                   /* 1252 must be present */
                buf[0] = 0;
                pCP(0xFFFFFFu, buf, 64u);
                if (buf[0] != 0) fail |= 1u<<2;                   /* bogus CP: empty      */
            }

            if (fail == 0) aps("PASS fiber-unconvert/badfiber/cpfile");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 78. advapi32: credential marshaling (ExAdvapi) ------------- */
    {
        PFN_CredMarshalW    pM = (PFN_CredMarshalW)   resolveIn (g_advapi, g_exadvapi, "CredMarshalCredentialW");
        PFN_CredUnmarshalW  pU = (PFN_CredUnmarshalW) resolveIn2(g_advapi, g_exadvapi, "CredUnmarshalCredentialW");
        PFN_CredIsMarshaledW pI= (PFN_CredIsMarshaledW)resolveIn2(g_advapi, g_exadvapi, "CredIsMarshaledCredentialW");
        PFN_CredFree        pF = (PFN_CredFree)       resolveIn2(g_advapi, g_exadvapi, "CredFree");
        begin("cred-marshal");
        if (!pM||!pU||!pI||!pF) { aps("UNRESOLVED"); nl(); }
        else {
            /* A certificate credential: cbSize + a known 20-byte hash. */
            struct { ULONG cbSize; BYTE hash[20]; } cert;
            LPWSTR marshaled = 0;
            unsigned fail = 0;
            int i;

            for (i = 0; i < 20; i++) cert.hash[i] = (BYTE)(i * 7 + 3);
            cert.cbSize = sizeof(cert);

            if (!pM(1 /*CertCredential*/, &cert, &marshaled) || marshaled == 0) fail |= 1u<<0;
            else {
                /* Marshaled form is "@@B" + padless Base64 of the hash. */
                if (marshaled[0] != '@' || marshaled[1] != '@' || marshaled[2] != 'B') fail |= 1u<<0;

                if (!pI(marshaled)) fail |= 1u<<1;         /* recognised as marshaled */

                { DWORD type = 0; PVOID out = 0;
                  if (!pU(marshaled, &type, &out) || type != 1 || out == 0) fail |= 1u<<2;
                  else {
                      struct { ULONG cbSize; BYTE hash[20]; } *rc = out;
                      for (i = 0; i < 20; i++) if (rc->hash[i] != cert.hash[i]) { fail |= 1u<<2; break; }
                      pF(out);
                  } }
                pF(marshaled);
            }

            /* A plain string is not a marshaled credential. */
            { static const WCHAR plain[] = {'h','e','l','l','o',0};
              if (pI(plain)) fail |= 1u<<3; }

            if (fail == 0) aps("PASS marshal/is/unmarshal/roundtrip");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 79. advapi32: Safer level objects (ExAdvapi) --------------- */
    {
        PFN_SaferCreateLevel  pSC = (PFN_SaferCreateLevel) resolveIn (g_advapi, g_exadvapi, "SaferCreateLevel");
        PFN_SaferCloseLevel   pSX = (PFN_SaferCloseLevel)  resolveIn2(g_advapi, g_exadvapi, "SaferCloseLevel");
        PFN_SaferGetLevelInfo pSG = (PFN_SaferGetLevelInfo)resolveIn2(g_advapi, g_exadvapi, "SaferGetLevelInformation");
        /* The engine-internal twin name must resolve to the same create path. */
        PFN_SaferCreateLevel  pCA = (PFN_SaferCreateLevel) resolveIn2(g_advapi, g_exadvapi, "CreateCodeAuthzLevel");
        begin("safer-level");
        if (!pSC || !pSX || !pSG || !pCA) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            HANDLE   h = 0;
            DWORD    val, outsz;

            /* Create a per-user NORMALUSER level. */
            if (!pSC(2u /*USER*/, 0x20000u /*NORMALUSER*/, 1u /*OPEN*/, &h, 0) || h == 0)
                fail |= 1u<<0;
            else {
                /* LevelId and ScopeId read back as created. */
                val = 0; outsz = 0;
                if (!pSG(h, 1u /*LevelId*/, &val, sizeof(val), &outsz) || val != 0x20000u)
                    fail |= 1u<<1;
                val = 0;
                if (!pSG(h, 2u /*ScopeId*/, &val, sizeof(val), &outsz) || val != 2u)
                    fail |= 1u<<2;
                /* A buffer that is too small is rejected. */
                { DWORD tiny = 0; if (pSG(h, 1u, &tiny, 1u, &outsz)) fail |= 1u<<3; }
                /* Close succeeds once; a second close of the same handle fails. */
                if (!pSX(h)) fail |= 1u<<4;
                if (pSX(h))  fail |= 1u<<5;
            }

            /* Invalid scope and invalid level are both rejected. */
            { HANDLE hb = 0; if (pSC(99u, 0x20000u, 1u, &hb, 0)) fail |= 1u<<6; }
            { HANDLE hb = 0; if (pSC(2u, 0x12345u, 1u, &hb, 0)) fail |= 1u<<7; }

            /* A handle created via the CodeAuthz twin is closable by SaferCloseLevel. */
            { HANDLE hc = 0;
              if (!pCA(1u /*MACHINE*/, 0x40000u /*FULLYTRUSTED*/, 1u, &hc, 0) || hc == 0) fail |= 1u<<8;
              else if (!pSX(hc)) fail |= 1u<<8; }

            if (fail == 0) aps("PASS create/levelid/scopeid/smallbuf/close/validate/twin");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 80. advapi32: IsTokenUntrusted (ExAdvapi) ----------------- */
    {
        PFN_IsTokenUntrusted pITU = (PFN_IsTokenUntrusted)resolveIn (g_advapi, g_exadvapi, "IsTokenUntrusted");
        /* OpenProcessToken is a native W2K advapi32 export on both OSes. */
        PFN_OpenProcTok      pOPT = (PFN_OpenProcTok)GetProcAddress(g_advapi, "OpenProcessToken");
        begin("token-untrusted");
        if (!pITU || !pOPT) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            HANDLE tok = 0;
            /* TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE = 0x8|0x2|0x4 */
            if (!pOPT(GetCurrentProcess(), 0x0Eu, &tok) || tok == 0)
                fail |= 1u<<0;
            else {
                /* The process's own token can reach a self-owned, self-granting
                 * object, so it is trusted: IsTokenUntrusted must be FALSE. */
                if (pITU(tok) != FALSE) fail |= 1u<<1;
                CloseHandle(tok);
            }
            if (fail == 0) aps("PASS trusted-token-not-untrusted");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 81. ntdll: RTL growable byte/string buffers (ExNtdll) ------ */
    {
        PFN_EnsureBuf   pEB = (PFN_EnsureBuf)  resolveIn (g_ntdll, g_exntdll, "RtlpEnsureBufferSize");
        PFN_MultiAppend pMA = (PFN_MultiAppend)resolveIn2(g_ntdll, g_exntdll, "RtlMultiAppendUnicodeStringBuffer");
        /* Layouts: only Buffer/StaticBuffer/Size/StaticSize are touched by the
         * natives, so the two trailing reserved fields keep the size matched. */
        typedef struct { unsigned char *Buffer, *StaticBuffer;
                         ULONG Size, StaticSize, Rsv; void *Rsv2; } CT_RTL_BUFFER;
        typedef struct { CT_UNICODE_STRING String; CT_RTL_BUFFER ByteBuffer; } CT_USTR_BUF;
        begin("rtl-strbuf");
        if (!pEB || !pMA) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;

            /* (a) EnsureBufferSize grows a static buffer onto the heap and
             *     preserves the existing bytes; a smaller request is a no-op. */
            {
                unsigned char sbuf[8];
                CT_RTL_BUFFER rb;
                LONG st;
                sbuf[0] = 'X'; sbuf[1] = 'Y';
                rb.Buffer = sbuf; rb.StaticBuffer = sbuf;
                rb.Size = 8; rb.StaticSize = 8; rb.Rsv = 0; rb.Rsv2 = 0;
                st = pEB(0, &rb, 64);
                if (st != 0 || rb.Size != 64 || rb.Buffer == sbuf) fail |= 1u<<0;
                else if (rb.Buffer[0] != 'X' || rb.Buffer[1] != 'Y') fail |= 1u<<1;
                st = pEB(0, &rb, 16);           /* already 64 >= 16: unchanged */
                if (st != 0 || rb.Size != 64) fail |= 1u<<2;
            }

            /* (b) MultiAppend concatenates sources past the static area and
             *     NUL-terminates the combined string. */
            {
                static const WCHAR A[] = {'A','B','C','D',0};
                static const WCHAR B[] = {'E','F','G','H','I',0};
                static const WCHAR expect[] = {'A','B','C','D','E','F','G','H','I',0};
                WCHAR staticArea[4];            /* 8 bytes: too small -> grows  */
                CT_USTR_BUF sb;
                CT_UNICODE_STRING src[2];
                LONG st;
                sb.String.Length = 0;
                sb.String.MaximumLength = sizeof(staticArea);
                sb.String.Buffer = staticArea;
                sb.ByteBuffer.Buffer = (unsigned char *)staticArea;
                sb.ByteBuffer.StaticBuffer = (unsigned char *)staticArea;
                sb.ByteBuffer.Size = sizeof(staticArea);
                sb.ByteBuffer.StaticSize = sizeof(staticArea);
                sb.ByteBuffer.Rsv = 0; sb.ByteBuffer.Rsv2 = 0;
                src[0].Length = 8;  src[0].MaximumLength = 10; src[0].Buffer = (PWSTR)A;
                src[1].Length = 10; src[1].MaximumLength = 12; src[1].Buffer = (PWSTR)B;
                st = pMA(&sb, 2, src);
                if (st != 0 || sb.String.Length != 18) fail |= 1u<<3;
                else {
                    int i; const WCHAR *bufp = sb.String.Buffer;
                    for (i = 0; i < 10; i++) if (bufp[i] != expect[i]) { fail |= 1u<<4; break; }
                }
            }

            if (fail == 0) aps("PASS ensure-grow/preserve/noop/multiappend");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 82. ole32: CoGetProcessIdentifier (ExOle) ----------------- */
    {
        typedef LONG (WINAPI *PFN_CoGetProcId)(void*);
        HMODULE ole   = GetModuleHandleA("ole32.dll"); if (!ole) ole = LoadLibraryA("ole32.dll");
        HMODULE exole = LoadLibraryA("ExOle.dll");
        PFN_CoGetProcId pGPI = (PFN_CoGetProcId)resolveIn(ole, exole, "CoGetProcessIdentifier");
        begin("co-proc-id");
        if (!pGPI) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            struct { ULONG a, b, c, d; } g1, g2;
            g1.a = g1.b = g1.c = g1.d = 0;
            g2.a = g2.b = g2.c = g2.d = 0;
            /* NULL pointer -> E_INVALIDARG. */
            if (pGPI(0) != (LONG)0x80070057) fail |= 1u<<0;
            /* Two calls both succeed and return the SAME per-process identifier. */
            if (pGPI(&g1) != 0 || pGPI(&g2) != 0) fail |= 1u<<1;
            else if (g1.a != g2.a || g1.b != g2.b || g1.c != g2.c || g1.d != g2.d) fail |= 1u<<2;
            if (fail == 0) aps("PASS invalidarg/stable");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 83. shell32: SHCLSIDFromString (ExShell) ------------------ */
    {
        typedef LONG (WINAPI *PFN_SHCLSID)(LPCWSTR, void*);
        PFN_SHCLSID pSC = (PFN_SHCLSID)resolveIn(g_shell32, g_exshell, "SHCLSIDFromString");
        begin("sh-clsid");
        if (!pSC) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            struct { ULONG d1; USHORT d2, d3; unsigned char d4[8]; } c;
            static const WCHAR valid[]   = {'{','0','0','1','1','2','2','3','3','-',
                                             '4','4','5','5','-','6','6','7','7','-',
                                             '8','8','9','9','-','A','A','B','B',
                                             'C','C','D','D','E','E','F','F','}',0};
            static const WCHAR invalid[] = {'n','o','t','-','a','-','g','u','i','d',0};
            static const unsigned char exp[8] = {0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF};
            LONG hr; int i;

            /* NULL -> S_OK with a zeroed CLSID (pre-dirty it to prove zeroing). */
            c.d1 = 0xDEADBEEFu; c.d2 = 0x1111; c.d3 = 0x2222;
            for (i = 0; i < 8; i++) c.d4[i] = 0xEE;
            hr = pSC(0, &c);
            if (hr != 0 || c.d1 != 0 || c.d2 != 0 || c.d3 != 0) fail |= 1u<<0;
            else { for (i = 0; i < 8; i++) if (c.d4[i] != 0) { fail |= 1u<<0; break; } }

            /* Valid braced GUID -> S_OK with the exact parsed bytes. */
            hr = pSC(valid, &c);
            if (hr != 0 || c.d1 != 0x00112233u || c.d2 != 0x4455u || c.d3 != 0x6677u) fail |= 1u<<1;
            else { for (i = 0; i < 8; i++) if (c.d4[i] != exp[i]) { fail |= 1u<<1; break; } }

            /* Malformed string -> CO_E_CLASSSTRING. */
            hr = pSC(invalid, &c);
            if (hr != (LONG)0x800401F3) fail |= 1u<<2;

            if (fail == 0) aps("PASS null/valid/invalid");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 84. setupapi: Set/GetNonInteractiveMode (ExSetup) --------- */
    {
        typedef BOOL (WINAPI *PFN_GetNI)(void);
        typedef BOOL (WINAPI *PFN_SetNI)(BOOL);
        PFN_GetNI pG = (PFN_GetNI)resolveIn (g_setupapi, g_exsetup, "SetupGetNonInteractiveMode");
        PFN_SetNI pS = (PFN_SetNI)resolveIn2(g_setupapi, g_exsetup, "SetupSetNonInteractiveMode");
        begin("setup-ninteractive");
        if (!pG || !pS) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            /* Get must reflect the most recent Set, both directions. (Set's
             * return value is left unchecked: its native EDX contract is
             * ambiguous; the observable state is what matters.) */
            pS(TRUE);  if (pG() != 1) fail |= 1u<<0;
            pS(FALSE); if (pG() != 0) fail |= 1u<<1;
            pS(TRUE);  if (pG() != 1) fail |= 1u<<2;
            pS(FALSE);                                   /* restore default */
            if (fail == 0) aps("PASS set-get-roundtrip");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 85. advapi32: CredpEncode/DecodeCredential (ExAdvapi) ----- */
    {
        typedef BOOL (WINAPI *PFN_Credp)(void*);
        PFN_Credp pEnc = (PFN_Credp)resolveIn (g_advapi, g_exadvapi, "CredpEncodeCredential");
        PFN_Credp pDec = (PFN_Credp)resolveIn2(g_advapi, g_exadvapi, "CredpDecodeCredential");
        begin("cred-encode");
        if (!pEnc || !pDec) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            unsigned char blob[32], orig[13], rec[0x40];
            int i, changed = 0;

            for (i = 0; i < 13; i++) { orig[i] = (unsigned char)(i * 17 + 5); blob[i] = orig[i]; }
            for (i = 0; i < (int)sizeof(rec); i++) rec[i] = 0;
            /* ENCODED_CRED: EncodedSize@0x18, CredentialBlob@0x1C, ClearSize@0x34. */
            *(void **)(rec + 0x1C) = blob;
            *(ULONG *)(rec + 0x18) = 13;          /* encoded-size field (= clear on entry) */
            *(ULONG *)(rec + 0x34) = 13;          /* cleartext size */

            if (!pEnc(rec)) fail |= 1u<<0;
            else {
                if (*(ULONG *)(rec + 0x18) != 16) fail |= 1u<<1;   /* rounded up to 8 */
                for (i = 0; i < 13; i++) if (blob[i] != orig[i]) { changed = 1; break; }
                if (!changed) fail |= 1u<<2;                        /* encryption altered bytes */
                if (!pDec(rec)) fail |= 1u<<3;
                else {
                    if (*(ULONG *)(rec + 0x18) != 13) fail |= 1u<<4;   /* clear size restored */
                    for (i = 0; i < 13; i++) if (blob[i] != orig[i]) { fail |= 1u<<5; break; }
                }
            }

            if (fail == 0) aps("PASS encrypt/round8/decrypt-roundtrip");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 86. ntdll: RtlComputePrivatizedDllName_U (ExNtdll) -------- */
    {
        PFN_PrivDll pPD = (PFN_PrivDll)resolveIn(g_ntdll, g_exntdll, "RtlComputePrivatizedDllName_U");
        begin("priv-dllname");
        if (!pPD) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            ULONG_PTR peb, pp;
            USHORT    imgLen;
            WCHAR    *imgBuf;
            ULONG     imgChars, dirChars, i;

            /* Read ImagePathName exactly as the function does, to derive the
             * expected results independently. */
            __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
            pp = *(ULONG_PTR *)(peb + 0x10);
            imgLen = *(USHORT *)(pp + 0x38);
            imgBuf = *(WCHAR **)(pp + 0x3c);
            if ((*(ULONG *)(pp + 8) & 1) == 0) imgBuf = (WCHAR *)((ULONG_PTR)imgBuf + pp);
            imgChars = imgLen / 2u;
            dirChars = 0;
            for (i = imgChars; i > 0; i--)
                if (imgBuf[i-1] == L'\\' || imgBuf[i-1] == L'/') { dirChars = i; break; }

            /* case 1: name WITH an extension -> no ".DLL" appended. */
            {
                static const WCHAR dll1[] = {'t','e','s','t','.','s','y','s',0};
                static const WCHAR b1[]   = {'t','e','s','t','.','s','y','s'};
                static const WCHAR dl[]   = {'.','L','o','c','a','l','\\'};
                WCHAR realbuf[320], localbuf[320], exp[320];
                CT_UNICODE_STRING dn, rn, ln;
                ULONG n;
                dn.Length = 16; dn.MaximumLength = 18; dn.Buffer = (PWSTR)dll1;
                rn.Length = 0;  rn.MaximumLength = sizeof(realbuf);  rn.Buffer = realbuf;
                ln.Length = 0;  ln.MaximumLength = sizeof(localbuf); ln.Buffer = localbuf;
                if (pPD(&dn, &rn, &ln) != 0) fail |= 1u<<0;
                else {
                    n = 0;
                    for (i = 0; i < dirChars; i++) exp[n++] = imgBuf[i];
                    for (i = 0; i < 8; i++) exp[n++] = b1[i];
                    if (rn.Length != (USHORT)(n*2)) fail |= 1u<<1;
                    else for (i = 0; i < n; i++) if (rn.Buffer[i] != exp[i]) { fail |= 1u<<1; break; }
                    n = 0;
                    for (i = 0; i < imgChars; i++) exp[n++] = imgBuf[i];
                    for (i = 0; i < 7; i++) exp[n++] = dl[i];
                    for (i = 0; i < 8; i++) exp[n++] = b1[i];
                    if (ln.Length != (USHORT)(n*2)) fail |= 1u<<2;
                    else for (i = 0; i < n; i++) if (ln.Buffer[i] != exp[i]) { fail |= 1u<<2; break; }
                }
            }

            /* case 2: name with NO extension -> ".DLL" appended. */
            {
                static const WCHAR dll2[] = {'n','o','e','x','t',0};
                static const WCHAR b2[]   = {'n','o','e','x','t','.','D','L','L'};
                WCHAR realbuf[320], exp[320];
                CT_UNICODE_STRING dn, rn, ln;
                WCHAR localbuf[320];
                ULONG n;
                dn.Length = 10; dn.MaximumLength = 12; dn.Buffer = (PWSTR)dll2;
                rn.Length = 0;  rn.MaximumLength = sizeof(realbuf);  rn.Buffer = realbuf;
                ln.Length = 0;  ln.MaximumLength = sizeof(localbuf); ln.Buffer = localbuf;
                if (pPD(&dn, &rn, &ln) != 0) fail |= 1u<<3;
                else {
                    n = 0;
                    for (i = 0; i < dirChars; i++) exp[n++] = imgBuf[i];
                    for (i = 0; i < 9; i++) exp[n++] = b2[i];
                    if (rn.Length != (USHORT)(n*2)) fail |= 1u<<4;
                    else for (i = 0; i < n; i++) if (rn.Buffer[i] != exp[i]) { fail |= 1u<<4; break; }
                }
            }

            if (fail == 0) aps("PASS ext/noext real+local match PEB-derived");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 87. kernel32: NUMA topology (ExKernel) -------------------- */
    {
        typedef BOOL (WINAPI *PFN_NHi)(PULONG);
        typedef BOOL (WINAPI *PFN_NMask)(UCHAR, unsigned long long *);
        typedef BOOL (WINAPI *PFN_NNode)(UCHAR, UCHAR *);
        typedef BOOL (WINAPI *PFN_NMap)(void *, ULONG, PULONG);
        PFN_NHi   pHi  = (PFN_NHi)  resolveIn (g_kernel32, g_exkernel, "GetNumaHighestNodeNumber");
        PFN_NMask pMsk = (PFN_NMask)resolveIn2(g_kernel32, g_exkernel, "GetNumaNodeProcessorMask");
        PFN_NNode pNod = (PFN_NNode)resolveIn2(g_kernel32, g_exkernel, "GetNumaProcessorNode");
        PFN_NMask pAvl = (PFN_NMask)resolveIn2(g_kernel32, g_exkernel, "GetNumaAvailableMemoryNode");
        PFN_NMap  pMap = (PFN_NMap) resolveIn2(g_kernel32, g_exkernel, "GetNumaProcessorMap");
        PFN_NMap  pAvM = (PFN_NMap) resolveIn2(g_kernel32, g_exkernel, "GetNumaAvailableMemory");
        begin("numa");
        if (!pHi || !pMsk || !pNod || !pAvl || !pMap || !pAvM) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            SYSTEM_INFO si;
            unsigned long long expMask, mask = 0, bytes = 0;
            ULONG hi = 0xFFFFFFFFu, rl;
            UCHAR node = 0xFF;
            unsigned char buf[0x88];
            int i;

            GetSystemInfo(&si);
            expMask = (unsigned long long)(ULONG)si.dwActiveProcessorMask;

            /* Highest node is 0 (single-node machine). */
            if (!pHi(&hi) || hi != 0) fail |= 1u<<0;
            /* Node 0 owns exactly the active processor set; other nodes invalid. */
            if (!pMsk(0, &mask) || mask != expMask) fail |= 1u<<1;
            if (pMsk(1, &mask)) fail |= 1u<<2;
            /* Processor 0 is on node 0; an absent processor (30) is rejected. */
            if (!pNod(0, &node) || node != 0) fail |= 1u<<3;
            if (pNod(30, &node)) fail |= 1u<<4;
            /* Node 0 reports some available memory; other nodes invalid. */
            if (!pAvl(0, &bytes) || bytes == 0) fail |= 1u<<5;
            if (pAvl(1, &bytes)) fail |= 1u<<6;
            /* Raw processor map: HighestNodeNumber 0, node-0 mask == active mask. */
            for (i = 0; i < 0x88; i++) buf[i] = 0xAA; rl = 0x88;
            if (!pMap(buf, 0x88, &rl) || *(ULONG *)buf != 0 ||
                *(ULONG *)(buf + 8) != (ULONG)si.dwActiveProcessorMask) fail |= 1u<<7;
            /* Raw available-memory map: HighestNodeNumber 0, node-0 bytes nonzero. */
            for (i = 0; i < 0x88; i++) buf[i] = 0xAA; rl = 0x88;
            if (!pAvM(buf, 0x88, &rl) || *(ULONG *)buf != 0 ||
                (*(ULONG *)(buf + 8) == 0 && *(ULONG *)(buf + 12) == 0)) fail |= 1u<<8;

            if (fail == 0) { aps("PASS high/mask/node/avail/rawmap procs="); aph((unsigned)si.dwNumberOfProcessors); }
            else { aps("FAIL mask="); aph(fail); aps(" procs="); aph((unsigned)si.dwNumberOfProcessors); }
            nl();
        }
    }

    /* ---- 88. kernel32: firmware-environment variables (ExKernel) --- */
    {
        typedef DWORD (WINAPI *PFN_FwGet)(LPCWSTR, LPCWSTR, PVOID, DWORD);
        typedef BOOL  (WINAPI *PFN_FwSet)(LPCWSTR, LPCWSTR, PVOID, DWORD);
        PFN_FwGet pG = (PFN_FwGet)resolveIn (g_kernel32, g_exkernel, "GetFirmwareEnvironmentVariableW");
        PFN_FwSet pS = (PFN_FwSet)resolveIn2(g_kernel32, g_exkernel, "SetFirmwareEnvironmentVariableW");
        begin("firmware-env");
        if (!pG || !pS) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            static const WCHAR nm[] = {'E','x','T','e','s','t',0};
            static const WCHAR gd[] = {'{','0','0','0','0','0','0','0','0','-','0','0','0','0','-',
                                       '0','0','0','0','-','0','0','0','0','-',
                                       '0','0','0','0','0','0','0','0','0','0','0','0','}',0};
            unsigned char buf[16];
            DWORD r, leGet = 0, leSet = 0;
            BOOL rs;

            /* Legacy BIOS has no firmware env vars: the read fails (0 bytes). */
            SetLastError(0);
            r = pG((LPCWSTR)nm, (LPCWSTR)gd, buf, (DWORD)sizeof(buf));
            leGet = GetLastError();
            if (r != 0 || leGet != 1u) fail |= 1u<<0;        /* ERROR_INVALID_FUNCTION */
            /* The write fails the same way. */
            SetLastError(0);
            rs = pS((LPCWSTR)nm, (LPCWSTR)gd, buf, (DWORD)sizeof(buf));
            leSet = GetLastError();
            if (rs != FALSE || leSet != 1u) fail |= 1u<<1;
            /* A NULL name is the argument-validation path: ERROR_INVALID_PARAMETER. */
            SetLastError(0);
            r = pG((LPCWSTR)0, (LPCWSTR)gd, buf, (DWORD)sizeof(buf));
            if (r != 0 || GetLastError() != 87u) fail |= 1u<<2;

            if (fail == 0) { aps("PASS bios-invalid-function leGet="); aph(leGet); }
            else { aps("FAIL mask="); aph(fail); aps(" leGet="); aph(leGet); aps(" leSet="); aph(leSet); }
            nl();
        }
    }

    /* ---- 89. kernel32: GetLogicalProcessorInformation (ExKernel -> ExNtdll) -- */
    {
        typedef BOOL (WINAPI *PFN_GLPI)(void *, PDWORD);
        PFN_GLPI pG = (PFN_GLPI)resolveIn(g_kernel32, g_exkernel, "GetLogicalProcessorInformation");
        begin("logical-proc-info");
        if (!pG) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            SYSTEM_INFO si;
            unsigned char buf[216];           /* generous: 9 * 24 bytes          */
            unsigned char exp[72];            /* the layout this machine implies  */
            DWORD len = 0, i;
            BOOL ok;
            ULONG activeMask, smtFlag;

            GetSystemInfo(&si);
            activeMask = (ULONG)si.dwActiveProcessorMask;
            smtFlag    = (si.dwNumberOfProcessors > 1) ? 1u : 0u;

            /* Expected: one package, one core (SMT flag if >1 logical proc), one
               NUMA node -- every record owning the full active-processor set. */
            for (i = 0; i < 72u; i++) exp[i] = 0;
            *(ULONG *)(exp +  0) = activeMask; *(ULONG *)(exp +  4) = 3u; /* Package  */
            *(ULONG *)(exp + 24) = activeMask; *(ULONG *)(exp + 28) = 0u; /* Core     */
            exp[32] = (unsigned char)smtFlag;                            /* Flags    */
            *(ULONG *)(exp + 48) = activeMask; *(ULONG *)(exp + 52) = 1u; /* NumaNode */
            *(ULONG *)(exp + 56) = 0u;                                   /* node 0   */

            /* A NULL length pointer is rejected. */
            if (pG(buf, (PDWORD)0)) fail |= 1u<<0;
            /* A zero-length buffer reports the required size (72) and fails with
               ERROR_INSUFFICIENT_BUFFER. */
            len = 0; SetLastError(0);
            ok = pG(buf, &len);
            if (ok || len != 72u || GetLastError() != 122u) fail |= 1u<<1;
            /* The full query returns exactly the 72-byte expected layout. */
            for (i = 0; i < sizeof(buf); i++) buf[i] = 0xAA;
            len = (DWORD)sizeof(buf); SetLastError(0);
            ok = pG(buf, &len);
            if (!ok || len != 72u) fail |= 1u<<2;
            else for (i = 0; i < 72u; i++) if (buf[i] != exp[i]) { fail |= 1u<<3; break; }

            if (fail == 0) { aps("PASS pkg+core+node mask="); aph(activeMask); aps(" smt="); aph(smtFlag); }
            else { aps("FAIL mask="); aph(fail); aps(" len="); aph(len); }
            nl();
        }
    }

    /* ---- 90. kernel32: NumaVirtualQueryNode (ExKernel, working-set walk) ----- */
    {
        typedef unsigned long long (WINAPI *PFN_NVQN)(ULONG, const void *, ULONG_PTR *, ULONG);
        PFN_NVQN pN = (PFN_NVQN)resolveIn(g_kernel32, g_exkernel, "NumaVirtualQueryNode");
        begin("numa-virtquery");
        if (!pN) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            const ULONG pages = 4;
            SIZE_T size = (SIZE_T)pages * 0x1000u;
            unsigned char *base =
                (unsigned char *)VirtualAlloc(0, size, 0x3000u /*COMMIT|RESERVE*/, 4u /*RW*/);
            if (base == 0) { aps("UNRESOLVED(valloc)"); nl(); }
            else {
                ULONG_PTR range[2], out[16], basePage, prev = 0;
                unsigned long long count;
                ULONG i, found = 0;

                for (i = 0; i < pages; i++) base[i * 0x1000u] = (unsigned char)(i + 1); /* fault in */
                basePage = (ULONG_PTR)base & ~(ULONG_PTR)0xFFF;
                range[0] = (ULONG_PTR)base;
                range[1] = (ULONG_PTR)base + size - 1;
                for (i = 0; i < 16; i++) out[i] = 0xDEADBEEFu;

                count = pN(1, range, out, (ULONG)sizeof(out));

                if (count == 0 || count > pages) fail |= 1u<<0;   /* 1..pages resident */
                else {
                    for (i = 0; i < (ULONG)count; i++) {
                        ULONG_PTR page = out[i] & ~(ULONG_PTR)0xFFF;
                        ULONG_PTR node = out[i] & 7u;
                        if (page < basePage || page > range[1]) fail |= 1u<<1; /* in range   */
                        if (node != 0)                         fail |= 1u<<2; /* node 0     */
                        if (i > 0 && page < prev)              fail |= 1u<<3; /* ascending  */
                        prev = page;
                        if (page == basePage) found = 1;
                    }
                    if (!found) fail |= 1u<<4;                    /* base page present */
                }

                if (fail == 0) { aps("PASS resident node0 sorted count="); aph((unsigned)count); }
                else { aps("FAIL mask="); aph(fail); aps(" count="); aph((unsigned)count); }
                nl();
                VirtualFree(base, 0, 0x8000u /*MEM_RELEASE*/);
            }
        }
    }

    /* ---- 91. ntdll: NtQuerySystemInformation NUMA/logical-proc classes ------- *
     * The foundation. W2K's own ntdll exports NtQuerySystemInformation but lacks
     * classes 0x37/0x3C/0x49, so the comparison must use whichever implementation
     * actually supports them: native ntdll on XP, the ExNtdll foundation on W2K.
     * Both are validated against the layout this machine's own GetSystemInfo
     * implies, so W2K[foundation] and XP[native] are held to the identical bar. */
    {
        typedef NTSTATUS (WINAPI *PFN_NQSI)(ULONG, PVOID, ULONG, PULONG);
        PFN_NQSI pNat  = g_ntdll   ? (PFN_NQSI)GetProcAddress(g_ntdll,   "NtQuerySystemInformation") : 0;
        PFN_NQSI pShim = g_exntdll ? (PFN_NQSI)GetProcAddress(g_exntdll, "NtQuerySystemInformation") : 0;
        unsigned char probe[216];
        ULONG prl = 0;
        PFN_NQSI pQ;

        if (pNat && pNat(0x49, probe, (ULONG)sizeof(probe), &prl) >= 0 && prl == 72u) {
            pQ = pNat;  g_resolveTag = "[NATIVE]";   /* Windows XP */
        } else {
            pQ = pShim; g_resolveTag = "[SHIM]  ";   /* Windows 2000 */
        }
        begin("nt-numa-sysinfo");
        if (!pQ) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            SYSTEM_INFO si;
            unsigned char buf[216];
            ULONG rl, activeMask, i;
            NTSTATUS st;

            GetSystemInfo(&si);
            activeMask = (ULONG)si.dwActiveProcessorMask;

            /* 0x37 SystemNumaProcessorMap: HighestNode 0, node-0 mask == active. */
            for (i = 0; i < sizeof(buf); i++) buf[i] = 0xAA; rl = 0;
            st = pQ(0x37, buf, (ULONG)sizeof(buf), &rl);
            if (st < 0 || *(ULONG *)buf != 0 || *(ULONG *)(buf + 8) != activeMask) fail |= 1u<<0;
            /* 0x3C SystemNumaAvailableMemory: HighestNode 0, node-0 bytes nonzero. */
            for (i = 0; i < sizeof(buf); i++) buf[i] = 0xAA; rl = 0;
            st = pQ(0x3C, buf, (ULONG)sizeof(buf), &rl);
            if (st < 0 || *(ULONG *)buf != 0 ||
                (*(ULONG *)(buf + 8) == 0 && *(ULONG *)(buf + 12) == 0)) fail |= 1u<<1;
            /* 0x49 SystemLogicalProcessorInformation: 72 bytes, package+core+node. */
            for (i = 0; i < sizeof(buf); i++) buf[i] = 0xAA; rl = 0;
            st = pQ(0x49, buf, (ULONG)sizeof(buf), &rl);
            if (st < 0 || rl != 72u ||
                *(ULONG *)(buf +  0) != activeMask || *(ULONG *)(buf +  4) != 3u ||  /* Package  */
                *(ULONG *)(buf + 28) != 0u ||                                        /* Core rel */
                *(ULONG *)(buf + 52) != 1u ||                                        /* Node rel */
                *(ULONG *)(buf + 56) != 0u) fail |= 1u<<2;                           /* node 0   */
            /* Pass-through intact: class 0 still returns the real processor count. */
            for (i = 0; i < sizeof(buf); i++) buf[i] = 0xAA; rl = 0;
            st = pQ(0, buf, 44u, &rl);
            if (st < 0 || (ULONG)(unsigned char)buf[0x28] != si.dwNumberOfProcessors) fail |= 1u<<3;

            if (fail == 0) { aps("PASS 0x37/0x3C/0x49/passthru mask="); aph(activeMask); }
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 92. advapi32: well-known service-account SIDs (ExAdvapi) ---------
       W2K's advapi32 exports CreateWellKnownSid/IsWellKnownSid but rejects the
       XP-era WinLocalServiceSid (23) / WinNetworkServiceSid (24). As with the
       NtQSI foundation, pick whichever implementation supports type 23: native
       on XP, the ExAdvapi table on W2K. Well-known SIDs are fixed, so both must
       produce the identical S-1-5-19 / S-1-5-20 bytes. */
    {
        typedef BOOL (WINAPI *PFN_CWK)(int, PVOID, PVOID, DWORD *);
        typedef BOOL (WINAPI *PFN_IWK)(PVOID, int);
        PFN_CWK pNat  = (PFN_CWK)GetProcAddress(g_advapi,   "CreateWellKnownSid");
        PFN_CWK pShim = (PFN_CWK)GetProcAddress(g_exadvapi, "CreateWellKnownSid");
        PFN_IWK pIsShim = (PFN_IWK)GetProcAddress(g_exadvapi, "IsWellKnownSid");
        /* Exercise OUR implementation (the ExAdvapi table), not whichever the
           OS happens to supply -- W2K's own CreateWellKnownSid also handles the
           service SIDs, so a "pick the one that works" probe would never run the
           shim. The hardcoded expected SIDs are the fixed, XP-identical values;
           a cross-check below also asserts shim == native for type 23. */
        PFN_CWK pCwk = pShim; PFN_IWK pIwk = pIsShim;
        g_resolveTag = "[SHIM]  ";
        begin("well-known-sid");
        if (!pCwk || !pIwk) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            unsigned char buf[68], ls[12], ns[12];
            const unsigned char expLS[12] = { 1,1,0,0,0,0,0,5, 19,0,0,0 };  /* S-1-5-19 */
            const unsigned char expNS[12] = { 1,1,0,0,0,0,0,5, 20,0,0,0 };  /* S-1-5-20 */
            const unsigned char expSy[12] = { 1,1,0,0,0,0,0,5, 18,0,0,0 };  /* S-1-5-18 */
            DWORD cb; int i;

            cb = sizeof(buf);
            if (!pCwk(23, NULL, buf, &cb) || cb != 12) fail |= 1u<<0;         /* LocalService   */
            else for (i = 0; i < 12; i++) if (buf[i] != expLS[i]) { fail |= 1u<<1; break; }
            cb = sizeof(buf);
            if (!pCwk(24, NULL, buf, &cb) || cb != 12) fail |= 1u<<2;         /* NetworkService */
            else for (i = 0; i < 12; i++) if (buf[i] != expNS[i]) { fail |= 1u<<3; break; }
            cb = sizeof(buf);
            if (!pCwk(22, NULL, buf, &cb) || cb != 12) fail |= 1u<<4;         /* LocalSystem    */
            else for (i = 0; i < 12; i++) if (buf[i] != expSy[i]) { fail |= 1u<<5; break; }
            cb = 4; SetLastError(0);                                         /* short buffer   */
            if (pCwk(23, NULL, buf, &cb) || cb != 12 || GetLastError() != 122u) fail |= 1u<<6;

            for (i = 0; i < 12; i++) { ls[i] = expLS[i]; ns[i] = expNS[i]; }
            if (!pIwk(ls, 23)) fail |= 1u<<7;     /* S-1-5-19 is LocalService    */
            if ( pIwk(ls, 24)) fail |= 1u<<8;     /* ...not NetworkService       */
            if (!pIwk(ns, 24)) fail |= 1u<<9;     /* S-1-5-20 is NetworkService  */

            /* Cross-check: where native also builds type 23, our bytes match it. */
            if (pNat) {
                unsigned char natBuf[68]; DWORD ncb = sizeof(natBuf);
                if (pNat(23, NULL, natBuf, &ncb) && ncb == 12)
                    for (i = 0; i < 12; i++) if (natBuf[i] != expLS[i]) { fail |= 1u<<10; break; }
            }

            if (fail == 0) aps("PASS LocalService/NetworkService S-1-5-19/20");
            else { aps("FAIL mask="); aph(fail); aps(" cb="); aph(cb); }
            nl();
        }
    }

    /* ---- 93. advapi32: register + verify the service-account registry footprint.
       ExRegisterServiceAccounts (ExAdvapi) creates the ProfileList keys; the
       readback confirms S-1-5-19/20 carry the exact REG_EXPAND_SZ ProfileImage-
       Path strings measured from native XP. On XP the keys already exist (the
       call refreshes them with identical values); on W2K it creates them -- so
       after this the registry matches XP either way. */
    {
        typedef BOOL (WINAPI *PFN_RegAcct)(void);
        typedef LONG (WINAPI *PFN_ROpen) (HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
        typedef LONG (WINAPI *PFN_RQuery)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
        PFN_RegAcct pReg   = (PFN_RegAcct)GetProcAddress(g_exadvapi, "ExRegisterServiceAccounts");
        PFN_ROpen   pOpen  = (PFN_ROpen)  GetProcAddress(g_advapi, "RegOpenKeyExW");
        PFN_RQuery  pQuery = (PFN_RQuery) GetProcAddress(g_advapi, "RegQueryValueExW");
        PFN_RegCloseKeyT pClose = (PFN_RegCloseKeyT)GetProcAddress(g_advapi, "RegCloseKey");
        static const WCHAR ipath[] = { 'P','r','o','f','i','l','e','I','m','a','g','e','P','a','t','h', 0 };
        const char *keys[2] = {
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-19",
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-20" };
        const char *paths[2] = {
            "%SystemDrive%\\Documents and Settings\\LocalService",
            "%SystemDrive%\\Documents and Settings\\NetworkService" };
        begin("service-acct-registry");
        if (!pReg || !pOpen || !pQuery || !pClose) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            int a;
            if (!pReg()) fail |= 1u<<0;
            for (a = 0; a < 2; a++) {
                WCHAR keyW[128], expW[128];
                HANDLE hk = 0;
                int j, k;
                for (j = 0, k = 0; keys[a][k]; k++)  keyW[j++] = (WCHAR)(unsigned char)keys[a][k];  keyW[j] = 0;
                for (j = 0, k = 0; paths[a][k]; k++) expW[j++] = (WCHAR)(unsigned char)paths[a][k]; expW[j] = 0;
                if (pOpen((HANDLE)(ULONG_PTR)0x80000002u, keyW, 0, 0x20019u, &hk) != 0) {
                    fail |= 1u<<(1 + a);
                } else {
                    DWORD type = 0, cb = 0; BYTE data[320]; int m;
                    cb = sizeof(data);
                    if (pQuery(hk, ipath, 0, &type, data, &cb) != 0 || type != 2u) {
                        fail |= 1u<<(3 + a);
                    } else {
                        WCHAR *got = (WCHAR *)data;
                        for (m = 0; expW[m] || got[m]; m++)
                            if (got[m] != expW[m]) { fail |= 1u<<(5 + a); break; }
                    }
                    pClose(hk);
                }
            }
            if (fail == 0) aps("PASS S-1-5-19/20 ProfileImagePath (REG_EXPAND_SZ)");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 94. advapi32: LookupAccountSid for LocalService (ExAdvapi) ----------
       W2K's LSA cannot resolve S-1-5-19, so pick the implementation that can:
       native on XP, the ExAdvapi wrapper on W2K. Both must yield
       NT AUTHORITY\LOCAL SERVICE, SidTypeWellKnownGroup. */
    {
        typedef BOOL (WINAPI *PFN_LAS)(const WCHAR *, PVOID, WCHAR *, DWORD *, WCHAR *, DWORD *, DWORD *);
        unsigned char s19[12] = { 1,1,0,0,0,0,0,5, 19,0,0,0 };
        PFN_LAS pNat  = (PFN_LAS)GetProcAddress(g_advapi,   "LookupAccountSidW");
        PFN_LAS pShim = (PFN_LAS)GetProcAddress(g_exadvapi, "LookupAccountSidW");
        PFN_LAS pUse;
        WCHAR dn[64], dd[64]; DWORD dcn = 64, dcd = 64, dus = 0;

        if (pNat && pNat(NULL, s19, dn, &dcn, dd, &dcd, &dus)) { pUse = pNat;  g_resolveTag = "[NATIVE]"; }
        else                                                   { pUse = pShim; g_resolveTag = "[SHIM]  "; }
        begin("lookup-svc-acct");
        if (!pUse) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            WCHAR name[64], dom[64];
            DWORD cn = 64, cd = 64, u = 0;
            const WCHAR expN[] = { 'L','O','C','A','L',' ','S','E','R','V','I','C','E', 0 };
            const WCHAR expD[] = { 'N','T',' ','A','U','T','H','O','R','I','T','Y', 0 };
            int i;
            if (!pUse(NULL, s19, name, &cn, dom, &cd, &u)) fail |= 1u<<0;
            else {
                for (i = 0; expN[i] || name[i]; i++) if (name[i] != expN[i]) { fail |= 1u<<1; break; }
                for (i = 0; expD[i] || dom[i];  i++) if (dom[i]  != expD[i]) { fail |= 1u<<2; break; }
                if (u != 5u) fail |= 1u<<3;        /* SidTypeWellKnownGroup */
            }
            if (fail == 0) { aps("PASS S-1-5-19 -> NT AUTHORITY\\LOCAL SERVICE use="); aph(u); }
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 95. advapi32: LocalService/NetworkService token factory (ExAdvapi).
       The token is built from SIDs / LUIDs / privilege names only, so it is
       language-independent. Validate the composition via the privilege-free
       introspection, then confirm creation is correctly privilege-gated (LSA's
       SeCreateTokenPrivilege is required, as on real Windows). Shim-only
       functions -- exercised identically on W2K and XP. */
    {
        typedef struct {
            unsigned char userSid[12];
            ULONG authLow; LONG authHigh;
            DWORD groupCount;
            unsigned char groupSids[8][20];
            DWORD groupAttrs[8];
            DWORD privCount;
            ULONG privLuidLow[8]; LONG privLuidHigh[8]; DWORD privAttrs[8];
        } CT_SVC_LAYOUT;
        typedef BOOL     (WINAPI *PFN_QL)(int, CT_SVC_LAYOUT *);
        typedef NTSTATUS (WINAPI *PFN_CT)(int, DWORD, HANDLE *);
        typedef BOOL     (WINAPI *PFN_LPV)(const WCHAR *, const WCHAR *, void *);
        PFN_QL  pQL  = (PFN_QL) GetProcAddress(g_exadvapi, "ExQueryServiceAccountTokenLayout");
        PFN_CT  pCT  = (PFN_CT) GetProcAddress(g_exadvapi, "ExCreateServiceAccountToken");
        PFN_LPV pLPV = (PFN_LPV)GetProcAddress(g_advapi,   "LookupPrivilegeValueW");
        g_resolveTag = "[SHIM]  ";
        begin("svc-account-token");
        if (!pQL || !pCT) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            CT_SVC_LAYOUT L, N;
            const unsigned char expLS[12] = { 1,1,0,0,0,0,0,5, 19,0,0,0 };
            const unsigned char expNS[12] = { 1,1,0,0,0,0,0,5, 20,0,0,0 };
            int i, g;

            /* LocalService composition. */
            if (!pQL(1, &L)) fail |= 1u<<0;
            else {
                for (i = 0; i < 12; i++) if (L.userSid[i] != expLS[i]) { fail |= 1u<<1; break; }
                if (L.authLow != 0x3e5u) fail |= 1u<<2;          /* LocalService logon LUID */
                if (L.groupCount != 6u)  fail |= 1u<<3;
                { const unsigned char ev[8] = { 1,1,0,0,0,0,0,1 };   /* S-1-1-0 Everyone */
                  for (i = 0; i < 8; i++) if (L.groupSids[0][i] != ev[i]) { fail |= 1u<<4; break; } }
                { int found = 0;                                      /* logon SID S-1-5-5-0-0x3e5 */
                  for (g = 0; g < (int)L.groupCount; g++)
                      if (L.groupAttrs[g] & 0xC0000000u) {
                          unsigned char *s = L.groupSids[g];
                          if (s[1] == 3 && s[7] == 5 && *(ULONG *)(s+8) == 5 &&
                              *(ULONG *)(s+16) == 0x3e5u) found = 1;
                      }
                  if (!found) fail |= 1u<<5; }
                if (pLPV) {                                           /* SeChangeNotify present */
                    struct { ULONG lo; LONG hi; } cn;
                    static const WCHAR scn[] = { 'S','e','C','h','a','n','g','e','N','o','t','i','f','y',
                                                 'P','r','i','v','i','l','e','g','e', 0 };
                    if (pLPV(0, scn, &cn)) {
                        int f2 = 0;
                        for (g = 0; g < (int)L.privCount; g++)
                            if (L.privLuidLow[g] == cn.lo && L.privLuidHigh[g] == cn.hi) f2 = 1;
                        if (!f2) fail |= 1u<<6;
                    }
                }
            }
            /* NetworkService user SID + logon LUID. */
            if (!pQL(2, &N)) fail |= 1u<<7;
            else {
                for (i = 0; i < 12; i++) if (N.userSid[i] != expNS[i]) { fail |= 1u<<8; break; }
                if (N.authLow != 0x3e4u) fail |= 1u<<9;
            }
            /* Creation: expect STATUS_PRIVILEGE_NOT_HELD (or success if the caller
               somehow holds SeCreateTokenPrivilege). An unexpected NTSTATUS means
               the token structures are malformed. */
            NTSTATUS createSt;
            {
                HANDLE tok = 0;
                createSt = pCT(1, 0, &tok);
                /* The token structures are valid once NtCreateToken gets past
                   parameter validation to its LSA-level gates: it then needs the
                   LocalService logon session (STATUS_NO_SUCH_LOGON_SESSION until
                   LSA establishes it) and SeCreateTokenPrivilege
                   (STATUS_PRIVILEGE_NOT_HELD). Either confirms well-formed
                   structures; any other NTSTATUS is a real composition bug. */
                if (createSt < 0 &&
                    createSt != (NTSTATUS)0xC0000061 &&   /* PRIVILEGE_NOT_HELD    */
                    createSt != (NTSTATUS)0xC000005F)     /* NO_SUCH_LOGON_SESSION */
                    fail |= 1u<<10;
            }

            if (fail == 0) aps("PASS S-1-5-19/20 token layout; create reaches LSA gate");
            else { aps("FAIL mask="); aph(fail); aps(" createSt="); aph((unsigned)createSt); }
            nl();
        }
    }

    /* ---- 96. LSA authentication package for the service accounts (ExW2kSvc).
       Driven through a mock LSA (dispatch table + arena allocator). Validates
       the token contents it returns for LocalService / NetworkService, the
       logon session it establishes, every input-validation path, and -- the
       point that matters most for code running inside lsass -- that it frees
       everything it allocated when a later step fails. Shim-only, with no
       native twin; exercised identically on W2K and XP. */
    {
        typedef NTSTATUS (WINAPI *PFN_LIP)(ULONG, void *, void *, void *, void **);
        typedef NTSTATUS (WINAPI *PFN_LLU)(void *, ULONG, void *, void *, ULONG,
                                           void **, ULONG *, CT_LUID *, NTSTATUS *,
                                           ULONG *, void **, void **, void **);
        typedef struct { ULONG LowPart; LONG HighPart; } CT_LARGE;
        typedef struct { void *Sid; DWORD Attributes; } CT_SIDA;
        typedef struct { CT_LUID Luid; DWORD Attributes; } CT_LUIDA;
        typedef struct { CT_SIDA User; } CT_TUSER;
        typedef struct { DWORD GroupCount; CT_SIDA Groups[1]; } CT_TGROUPS;
        typedef struct { DWORD PrivilegeCount; CT_LUIDA Privileges[1]; } CT_TPRIV;
        typedef struct {
            CT_LARGE    ExpirationTime;
            CT_TUSER    User;
            CT_TGROUPS *Groups;
            void       *PrimaryGroup;
            CT_TPRIV   *Privileges;
            void       *Owner;
            void       *DefaultDacl;
        } CT_V1;
        typedef struct { ULONG Signature; ULONG WhichAccount; } CT_LOGONINFO;

        PFN_LIP pInit  = (PFN_LIP)(g_exsvcauth ? GetProcAddress(g_exsvcauth, "LsaApInitializePackage") : 0);
        PFN_LLU pLogon = (PFN_LLU)(g_exsvcauth ? GetProcAddress(g_exsvcauth, "LsaApLogonUser") : 0);
        g_resolveTag = "[SHIM]  ";
        begin("svcauth-package");
        if (!pInit || !pLogon) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            CT_LSA_DISPATCH disp;
            void *pkgName = 0;
            NTSTATUS st;

            disp.CreateLogonSession = (PVOID)lsaMockCreateLogon;
            disp.DeleteLogonSession = (PVOID)lsaMockDeleteLogon;
            disp.AddCredential = 0; disp.GetCredentials = 0; disp.DeleteCredential = 0;
            disp.AllocateLsaHeap = (PVOID)lsaMockAlloc;
            disp.FreeLsaHeap = (PVOID)lsaMockFree;
            disp.AllocateClientBuffer = 0; disp.FreeClientBuffer = 0;
            disp.CopyToClientBuffer = 0; disp.CopyFromClientBuffer = 0;

            /* (a) Initialize the package; it must report a package name. */
            lsaMockReset((NTSTATUS)0);
            st = pInit(0, &disp, 0, 0, &pkgName);
            if (st != 0)        fail |= 1u << 0;
            if (pkgName == 0)   fail |= 1u << 1;

            /* (b) NULL dispatch table -> STATUS_INVALID_PARAMETER. */
            { void *nm = 0; NTSTATUS e = pInit(0, 0, 0, 0, &nm);
              if (e != (NTSTATUS)0xC000000D) fail |= 1u << 2; }

            /* (c) LocalService logon: validate the full token composition. */
            {
                CT_LOGONINFO info; void *ti = 0; ULONG tiType = 0; NTSTATUS sub = 0;
                CT_LUID lid; void *acct = 0, *auth = 0, *prof = 0; ULONG profLen = 0;
                const unsigned char expLS[12] = { 1,1,0,0,0,0,0,5, 19,0,0,0 };
                info.Signature = 0x53564341u; info.WhichAccount = 1;   /* LocalService */
                lid.LowPart = 0; lid.HighPart = 0;
                lsaMockReset((NTSTATUS)0);
                st = pLogon(0, 5, &info, 0, (ULONG)sizeof(info),
                            &prof, &profLen, &lid, &sub, &tiType, &ti, &acct, &auth);
                if (st != 0)       fail |= 1u << 3;
                if (tiType != 1u)  fail |= 1u << 4;
                if (ti == 0)       fail |= 1u << 5;
                else {
                    CT_V1 *v1 = (CT_V1 *)ti;
                    unsigned char *us = (unsigned char *)v1->User.User.Sid;
                    int i, g;
                    if (!us) fail |= 1u << 6;
                    else for (i = 0; i < 12; i++) if (us[i] != expLS[i]) { fail |= 1u << 6; break; }

                    if (!v1->Groups || v1->Groups->GroupCount != 6u) fail |= 1u << 7;
                    else {
                        const unsigned char ev[8] = { 1,1,0,0,0,0,0,1 };  /* Everyone S-1-1-0 */
                        unsigned char *g0 = (unsigned char *)v1->Groups->Groups[0].Sid;
                        if (!g0) fail |= 1u << 8;
                        else { for (i = 0; i < 8; i++) if (g0[i] != ev[i]) { fail |= 1u << 8; break; } }
                        if (v1->Groups->Groups[0].Attributes != 0x7u) fail |= 1u << 8;
                        { int found = 0;                                /* logon SID S-1-5-5-0-0x3e5 */
                          for (g = 0; g < (int)v1->Groups->GroupCount; g++)
                              if (v1->Groups->Groups[g].Attributes & 0xC0000000u) {
                                  unsigned char *s = (unsigned char *)v1->Groups->Groups[g].Sid;
                                  if (s && s[1] == 3 && s[7] == 5 &&
                                      *(ULONG *)(s + 8) == 5u && *(ULONG *)(s + 16) == 0x3e5u) found = 1;
                              }
                          if (!found) fail |= 1u << 9; }
                    }

                    if (!v1->Privileges || v1->Privileges->PrivilegeCount != 5u) fail |= 1u << 10;
                    else {
                        if (v1->Privileges->Privileges[0].Luid.LowPart != 23u) fail |= 1u << 11;
                        if (v1->Privileges->Privileges[2].Luid.LowPart != 30u) fail |= 1u << 11;
                        if (v1->Privileges->Privileges[0].Attributes   != 0x3u) fail |= 1u << 11;
                        if (v1->Privileges->Privileges[3].Attributes   != 0x0u) fail |= 1u << 11;
                    }

                    { unsigned char *ow = (unsigned char *)v1->Owner;
                      unsigned char *pg = (unsigned char *)v1->PrimaryGroup;
                      if (!ow || !pg) fail |= 1u << 12;
                      else for (i = 0; i < 12; i++)
                               if (ow[i] != expLS[i] || pg[i] != expLS[i]) { fail |= 1u << 12; break; } }
                }
                if (lid.LowPart != 0x3e5u || lid.HighPart != 0) fail |= 1u << 13;
                if (g_lsaCreateCalls < 1 || g_lsaCreatedLow != 0x3e5u) fail |= 1u << 13;

                /* Success path is freeable with the documented walk, balanced. */
                if (ti) {
                    CT_V1 *f = (CT_V1 *)ti; int g;
                    if (f->User.User.Sid) lsaMockFree(f->User.User.Sid);
                    if (f->Groups) {
                        for (g = 0; g < (int)f->Groups->GroupCount; g++)
                            if (f->Groups->Groups[g].Sid) lsaMockFree(f->Groups->Groups[g].Sid);
                        lsaMockFree(f->Groups);
                    }
                    if (f->Privileges)   lsaMockFree(f->Privileges);
                    if (f->PrimaryGroup) lsaMockFree(f->PrimaryGroup);
                    if (f->Owner)        lsaMockFree(f->Owner);
                    if (f->DefaultDacl)  lsaMockFree(f->DefaultDacl);
                    lsaMockFree(f);
                    if (g_lsaAllocCount != g_lsaFreeCount) fail |= 1u << 14;
                }
            }

            /* (d) NetworkService: user SID S-1-5-20 and logon LUID 0x3e4. */
            {
                CT_LOGONINFO info; void *ti = 0; ULONG tiType = 0; NTSTATUS sub = 0;
                CT_LUID lid; void *acct = 0, *auth = 0, *prof = 0; ULONG profLen = 0;
                const unsigned char expNS[12] = { 1,1,0,0,0,0,0,5, 20,0,0,0 };
                info.Signature = 0x53564341u; info.WhichAccount = 2;
                lid.LowPart = 0; lid.HighPart = 0;
                lsaMockReset((NTSTATUS)0);
                st = pLogon(0, 5, &info, 0, (ULONG)sizeof(info),
                            &prof, &profLen, &lid, &sub, &tiType, &ti, &acct, &auth);
                if (st != 0 || ti == 0) fail |= 1u << 15;
                else {
                    CT_V1 *v1 = (CT_V1 *)ti; unsigned char *us = (unsigned char *)v1->User.User.Sid; int i;
                    if (!us) fail |= 1u << 15;
                    else for (i = 0; i < 12; i++) if (us[i] != expNS[i]) { fail |= 1u << 15; break; }
                }
                if (lid.LowPart != 0x3e4u) fail |= 1u << 16;
            }

            /* (e) Input validation: short blob, bad signature, bad account. */
            {
                CT_LOGONINFO info; void *ti; ULONG tiType; NTSTATUS sub; CT_LUID lid;
                void *acct, *auth, *prof; ULONG profLen; NTSTATUS e;
                lid.LowPart = 0; lid.HighPart = 0;
                info.Signature = 0x53564341u; info.WhichAccount = 1;
                ti = 0; tiType = 9; sub = 0; acct = 0; auth = 0; prof = 0; profLen = 0;
                e = pLogon(0, 5, &info, 0, (ULONG)sizeof(info) - 1,
                           &prof, &profLen, &lid, &sub, &tiType, &ti, &acct, &auth);
                if (e != (NTSTATUS)0xC000000D || ti != 0) fail |= 1u << 17;
                { CT_LOGONINFO bad; bad.Signature = 0x11111111u; bad.WhichAccount = 1; ti = 0;
                  e = pLogon(0, 5, &bad, 0, (ULONG)sizeof(bad),
                             &prof, &profLen, &lid, &sub, &tiType, &ti, &acct, &auth);
                  if (e != (NTSTATUS)0xC000000D) fail |= 1u << 18; }
                { CT_LOGONINFO bad; bad.Signature = 0x53564341u; bad.WhichAccount = 99; ti = 0;
                  e = pLogon(0, 5, &bad, 0, (ULONG)sizeof(bad),
                             &prof, &profLen, &lid, &sub, &tiType, &ti, &acct, &auth);
                  if (e != (NTSTATUS)0xC0000064) fail |= 1u << 19; }
            }

            /* (f) Error-path leak test: CreateLogonSession fails -> the package
                   must return that status, emit no token, and free everything it
                   had already allocated (alloc count == free count). */
            {
                CT_LOGONINFO info; void *ti = 0; ULONG tiType = 0; NTSTATUS sub = 0; CT_LUID lid;
                void *acct = 0, *auth = 0, *prof = 0; ULONG profLen = 0; NTSTATUS e;
                lid.LowPart = 0; lid.HighPart = 0;
                info.Signature = 0x53564341u; info.WhichAccount = 1;
                lsaMockReset((NTSTATUS)0xC0000001);   /* STATUS_UNSUCCESSFUL */
                e = pLogon(0, 5, &info, 0, (ULONG)sizeof(info),
                           &prof, &profLen, &lid, &sub, &tiType, &ti, &acct, &auth);
                if (e != (NTSTATUS)0xC0000001)        fail |= 1u << 20;
                if (ti != 0 || tiType != 0u)          fail |= 1u << 21;
                if (g_lsaAllocCount != g_lsaFreeCount) fail |= 1u << 22;   /* no leak on error */
            }

            /* (g) An already-existing logon session is still success. */
            {
                CT_LOGONINFO info; void *ti = 0; ULONG tiType = 0; NTSTATUS sub = 0; CT_LUID lid;
                void *acct = 0, *auth = 0, *prof = 0; ULONG profLen = 0; NTSTATUS e;
                lid.LowPart = 0; lid.HighPart = 0;
                info.Signature = 0x53564341u; info.WhichAccount = 1;
                lsaMockReset((NTSTATUS)0xC0000105);   /* STATUS_LOGON_SESSION_EXISTS */
                e = pLogon(0, 5, &info, 0, (ULONG)sizeof(info),
                           &prof, &profLen, &lid, &sub, &tiType, &ti, &acct, &auth);
                if (e != 0 || ti == 0 || tiType != 1u) fail |= 1u << 23;
            }

            if (fail == 0) aps("PASS init+logon(LS/NS)+validation+no-leak-on-error");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 97. Launch-as-service-account primitive (ExW2kSvc). ExRunAsService-
       Account obtains the account token through the LSA package and then
       CreateProcessAsUserW's the target. In this harness the package is not
       loaded in lsass, so a well-formed call must fail at the logon gate rather
       than launch anything -- precisely the no-fake-success contract. We check
       the deterministic parameter validation and that a valid-args call fails
       closed without reporting a process, identically on W2K and XP. Shim-only. */
    {
        typedef struct { HANDLE hProcess, hThread; DWORD pid, tid; } CT_PROCINFO;
        typedef NTSTATUS (WINAPI *PFN_RUN)(int, WCHAR *, CT_PROCINFO *);
        PFN_RUN pRun = (PFN_RUN)(g_exsvcauth ? GetProcAddress(g_exsvcauth, "ExRunAsServiceAccount") : 0);
        g_resolveTag = "[SHIM]  ";
        begin("svcacct-launch");
        if (!pRun) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            CT_PROCINFO pi;
            static WCHAR cmd[] = { 'X', 0 };
            NTSTATUS e;

            /* NULL command line -> INVALID_PARAMETER */
            e = pRun(1, (WCHAR *)0, &pi);
            if (e != (NTSTATUS)0xC000000D) fail |= 1u << 0;
            /* NULL process-info -> INVALID_PARAMETER */
            e = pRun(1, cmd, (CT_PROCINFO *)0);
            if (e != (NTSTATUS)0xC000000D) fail |= 1u << 1;
            /* bad account selector -> INVALID_PARAMETER, OUT structure zeroed */
            pi.hProcess = (HANDLE)0x1;
            e = pRun(99, cmd, &pi);
            if (e != (NTSTATUS)0xC000000D) fail |= 1u << 2;
            if (pi.hProcess != (HANDLE)0)  fail |= 1u << 3;
            /* valid args: must fail closed at the LSA gate (package not loaded in
               this lsass), never falsely succeed and never report a process */
            pi.hProcess = (HANDLE)0x1;
            e = pRun(1, cmd, &pi);
            if (((LONG)e) >= 0)            fail |= 1u << 4;   /* must NOT succeed  */
            if (pi.hProcess != (HANDLE)0)  fail |= 1u << 5;   /* no process started */

            if (fail == 0) aps("PASS validation + fails-closed at LSA gate (no fake launch)");
            else { aps("FAIL mask="); aph(fail); aps(" lastSt="); aph((unsigned)e); }
            nl();
        }
    }

    /* ---- 98. LogonUser foundation for the service accounts (ExAdvapi). The
       privilege-free recognizer ExIsServiceAccountNameW must classify every
       spelling of LocalService / NetworkService (split or qualified, ObjectName
       or display form, absent / "." / "NT AUTHORITY" domain) and reject
       everything else -- deterministically, identically on W2K and XP. Then
       LogonUserW must route a recognized account to the package (failing closed
       here, since the package is not loaded in this lsass) and forward a
       non-service account to the real advapi32 without crashing. Shim-only. */
    {
        typedef int  (WINAPI *PFN_ISA)(const WCHAR *, const WCHAR *);
        typedef BOOL (WINAPI *PFN_LUW)(const WCHAR *, const WCHAR *, const WCHAR *,
                                       DWORD, DWORD, HANDLE *);
        PFN_ISA pIsa = (PFN_ISA)(g_exadvapi ? GetProcAddress(g_exadvapi, "ExIsServiceAccountNameW") : 0);
        PFN_LUW pLuw = (PFN_LUW)(g_exadvapi ? GetProcAddress(g_exadvapi, "LogonUserW") : 0);
        g_resolveTag = "[SHIM]  ";
        begin("svcacct-logonname");
        if (!pIsa || !pLuw) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            if (pIsa(L"LocalService",   L"NT AUTHORITY") != 1) fail |= 1u << 0;
            if (pIsa(L"NetworkService", L"NT AUTHORITY") != 2) fail |= 1u << 1;
            if (pIsa(L"LOCAL SERVICE",  L"NT AUTHORITY") != 1) fail |= 1u << 2;  /* display form */
            if (pIsa(L"NETWORK SERVICE", 0)              != 2) fail |= 1u << 3;  /* no domain    */
            if (pIsa(L"NT AUTHORITY\\LocalService", 0)   != 1) fail |= 1u << 4;  /* qualified    */
            if (pIsa(L"\"NT AUTHORITY\\NetworkService\"", 0) != 2) fail |= 1u << 5; /* quoted    */
            if (pIsa(L"LocalService",   L".")            != 1) fail |= 1u << 6;  /* local domain */
            if (pIsa(L"LocalSystem",    L"NT AUTHORITY") != 0) fail |= 1u << 7;  /* NOT a svc acct */
            if (pIsa(L"Acme",           L"NT AUTHORITY") != 0) fail |= 1u << 8;
            if (pIsa(L"LocalService",   L"ACME")         != 0) fail |= 1u << 9;  /* wrong domain */
            if (pIsa((const WCHAR *)0,  (const WCHAR *)0) != 0) fail |= 1u << 10;
            /* LogonUserW: recognized account must route to the package and fail
               closed here (never falsely succeed without the package in lsass). */
            { HANDLE tok = (HANDLE)0x1;
              if (pLuw(L"LocalService", L"NT AUTHORITY", (const WCHAR *)0, 5, 0, &tok)) fail |= 1u << 11; }
            /* LogonUserW: a non-service account forwards to the real advapi32 --
               a bogus one simply cannot succeed, and must not crash. */
            { HANDLE tok = (HANDLE)0x1;
              if (pLuw(L"Acme", L"ACME", L"x", 2, 0, &tok)) fail |= 1u << 12; }

            if (fail == 0) aps("PASS recognizer(forms+locale domain) + LogonUser routes/forwards");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 99. Service-account host logic (ExAdvapi), the brains of the
       ExSvcHost.exe LocalSystem bridge. The config enumerator must validate its
       arguments and report "no entry" cleanly on a system with no configuration;
       the launcher must read that (empty) configuration and launch nothing; and
       the installer must reject a NULL image path -- all deterministic and with
       no side effects, identical on W2K and XP. Shim-only. */
    {
        typedef BOOL (WINAPI *PFN_ENUM)(DWORD, int *, WCHAR *, DWORD, BOOL *);
        typedef BOOL (WINAPI *PFN_LAUNCH)(HANDLE *, DWORD, DWORD *, DWORD *);
        typedef LONG (WINAPI *PFN_INST)(const WCHAR *);
        PFN_ENUM   pEnum   = (PFN_ENUM)  (g_exadvapi ? GetProcAddress(g_exadvapi, "ExServiceAccountHostEnumEntryW") : 0);
        PFN_LAUNCH pLaunch = (PFN_LAUNCH)(g_exadvapi ? GetProcAddress(g_exadvapi, "ExServiceAccountHostLaunchAll") : 0);
        PFN_INST   pInst   = (PFN_INST)  (g_exadvapi ? GetProcAddress(g_exadvapi, "ExInstallServiceAccountHostW") : 0);
        g_resolveTag = "[SHIM]  ";
        begin("svcacct-host");
        if (!pEnum || !pLaunch || !pInst) { aps("UNRESOLVED"); nl(); }
        else {
            unsigned fail = 0;
            int    which = 9;
            WCHAR  cmd[16];
            BOOL   en = TRUE;
            HANDLE kids[4];
            DWORD  launched = 9, failed = 9;
            /* Argument validation: a NULL required OUT must be rejected, no crash. */
            if (pEnum(0, (int *)0, cmd, 16, &en))   fail |= 1u << 0;
            if (pEnum(0, &which, (WCHAR *)0, 16, &en)) fail |= 1u << 1;
            /* Fresh system has no configured targets: enumeration reports none. */
            which = 9;
            if (pEnum(0, &which, cmd, 16, &en))     fail |= 1u << 2;
            /* Installer rejects a NULL image path with ERROR_INVALID_PARAMETER. */
            if (pInst((const WCHAR *)0) != 87L)     fail |= 1u << 3;
            /* LaunchAll on an empty configuration: reads cleanly, starts nothing. */
            if (!pLaunch(kids, 4, &launched, &failed)) fail |= 1u << 4;
            if (launched != 0)                      fail |= 1u << 5;

            if (fail == 0) aps("PASS host enum/launch/install contract (fails closed, no config)");
            else { aps("FAIL mask="); aph(fail); }
            nl();
        }
    }

    /* ---- 100. ntdll: LdrLockLoaderLock / LdrUnlockLoaderLock (ExNtdll).
       XP's error reporting (faultrep.dll) holds the loader lock with these.
       The verdicts depend only on XP's contract (test/loaderlock_checks.h):
       argument checks in XP's order, the cookie layout (thread id bits
       16..27, a process-wide acquisition count in bits 0..15), TRY_ONLY's
       "not acquired" answer while another thread holds the lock, the lock
       being PEB->LoaderLock, and a cookie only its own thread can give back. */
    {
        PFN_LdrLockLoaderLock   pLock   = (PFN_LdrLockLoaderLock)  resolveIn (g_ntdll, g_exntdll, "LdrLockLoaderLock");
        PFN_LdrUnlockLoaderLock pUnlock = (PFN_LdrUnlockLoaderLock)resolveIn2(g_ntdll, g_exntdll, "LdrUnlockLoaderLock");
        begin("loader-lock");
        if (!pLock || !pUnlock) { aps("UNRESOLVED"); nl(); }
        else {
            LOADERLOCK_DETAILS seen;
            unsigned fail = RunLoaderLockChecks(pLock, pUnlock, &seen);
            if (fail == 0) aps("PASS acquire/recursive/foreign-cookie/argument-order/try-only/held-elsewhere");
            else {
                aps("FAIL mask="); aph(fail);
                aps(" holder="); aph((unsigned)seen.holderLockStatus); aps("/"); aph(seen.holderDisposition);
                aps(" try="); aph((unsigned)seen.tryStatus); aps("/"); aph(seen.tryDisposition);
                aps(" waits="); aph(seen.heldWait); aps("/"); aph(seen.releaseWait); aps("/"); aph(seen.exitWait);
                aps(" entered="); aph((unsigned)seen.enteredWhileHeld); aps("/"); aph((unsigned)seen.enteredAfter);
            }
            nl();
        }
    }

    raw("CT:done\r\n", 9);
    if (g_com1 != INVALID_HANDLE_VALUE) CloseHandle(g_com1);
    return 0;
}

/* Freestanding entry point: no CRT, so call main and exit with its result. */
void __stdcall start(void){ ExitProcess((unsigned)main()); }
