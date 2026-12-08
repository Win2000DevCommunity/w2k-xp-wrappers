/*===========================================================================
  wmiutilstest.c -- the comparative test of Windows XP's WMI utility classes:
  the object path parser (CLSID_WbemDefPath: IWbemPath, IWbemPathKeyList)
  and the WQL query parser (CLSID_WbemQuery: IWbemQuery).

  Usage:   wmiutilstest.exe <wmiutils.dll> <cases.txt> <results.txt> [section]

  The program loads the given DLL directly (LoadLibrary + DllGetClassObject,
  no registration needed), runs every case of the script against it and
  writes one text report. Run once with Windows XP's own wmiutils.dll and once
  with ExWrapper's, the two reports must be identical: that is how ExWrapper's
  implementation (modules/exwmiutils) is held to XP's behaviour. The same
  source is compiled on the build host against ExWrapper's implementation
  (test/host/wmiutils_hosttest.py), which compares with the report XP's DLL
  produced (test/wmiutils_xp_reference.txt).

  The optional section number runs only that section of the script (sections
  are separated by lines starting with "#---", the first is 1; line numbers
  stay those of the whole file). Running the sections as separate processes
  keeps one crash of the DLL under test from losing the rest of the report.

  Script lines (UTF-8; '#' starts a comment):
    P <mode-hex> <path>           new path object, SetText(mode, path), dump
    N                             new path object without SetText, dump
    M <operation> <arguments>     change the current path object, dump
    Q <language> <query>          new query object, Parse, dump the analyses
    E                             a query object's life cycle: the calls
                                  before Parse, the feature methods, repeated
                                  analyses, FreeMemory, a second Parse, Empty
    I                             the interfaces, reference counts and class
                                  factory behaviour of the three objects
  Path operations (M): server <name|->, nsset <i> <name>, nsdel <i>, nsclear,
    scope <i> <class>, scopetext <i> <text>, scopedel <i>, scopeclear,
    class <name|->, classpart <flags> <name>, classdel, key <name|-> <cimtype>
    <value>, key2 <name|-> <vt> <cimtype> <value>, keydel <name|->, keyclear,
    singleton <0|1>.

  Everything printed is derived only from the interfaces' documented
  contracts (return codes, output buffers, the analysis structures of
  wmiutils.idl), so the report is meaningful for any implementation.
===========================================================================*/

#if defined(_WIN32)
#  define WMIUT_WINDOWS 1
#endif

/*---------------------------------------------------------------------------
  Base types. On Windows the program is freestanding (no CRT) and declares the
  few system routines it uses; on the host the test driver supplies them.
---------------------------------------------------------------------------*/
typedef unsigned char       BYTE;
typedef unsigned short      WCHAR;
typedef unsigned short      USHORT;
typedef unsigned short      VARTYPE;
typedef unsigned long       ULONG;
typedef long                LONG;
typedef int                 BOOL;
typedef long                HRESULT;
typedef unsigned long long  ULONGLONG;
typedef long long           LONGLONG;
typedef WCHAR              *BSTR;
typedef void               *HANDLE;

#if WMIUT_WINDOWS
#  define WMIUT_API __stdcall
#else
#  define WMIUT_API __attribute__((stdcall))
#endif

typedef struct WMIUT_GUID { ULONG d1; USHORT d2, d3; BYTE d4[8]; } WMIUT_GUID;

/* VARIANT (oaidl.h), the members the key values use. */
typedef struct WMIUT_VARIANT {
    VARTYPE vt;
    USHORT  reserved1, reserved2, reserved3;
    union {
        LONG      lVal;
        BYTE      bVal;
        short     iVal;
        float     fltVal;
        double    dblVal;
        short     boolVal;
        BSTR      bstrVal;
        LONGLONG  llVal;
        ULONGLONG ullVal;
        ULONG     ulVal;
        void     *byref;
    } u;
} WMIUT_VARIANT;

#define VT_EMPTY  0
#define VT_NULL   1
#define VT_I2     2
#define VT_I4     3
#define VT_R4     4
#define VT_R8     5
#define VT_BSTR   8
#define VT_BOOL   11
#define VT_UI1    17
#define VT_UI2    18
#define VT_UI4    19
#define VT_I8     20
#define VT_UI8    21
#define VT_LPWSTR 31

/*---------------------------------------------------------------------------
  The interfaces under test, as C vtables (wmiutils.idl order).
---------------------------------------------------------------------------*/
typedef struct IWbemPathKeyList IWbemPathKeyList;
typedef struct IWbemPath        IWbemPath;
typedef struct IWbemQuery       IWbemQuery;
typedef struct IClassFactory    IClassFactory;

typedef struct IWbemPathKeyListVtbl {
    HRESULT (WMIUT_API *QueryInterface)(IWbemPathKeyList *self, const WMIUT_GUID *iid, void **out);
    ULONG   (WMIUT_API *AddRef)(IWbemPathKeyList *self);
    ULONG   (WMIUT_API *Release)(IWbemPathKeyList *self);
    HRESULT (WMIUT_API *GetCount)(IWbemPathKeyList *self, ULONG *count);
    HRESULT (WMIUT_API *SetKey)(IWbemPathKeyList *self, const WCHAR *name, ULONG flags, ULONG cimType, void *value);
    HRESULT (WMIUT_API *SetKey2)(IWbemPathKeyList *self, const WCHAR *name, ULONG flags, ULONG cimType, WMIUT_VARIANT *value);
    HRESULT (WMIUT_API *GetKey)(IWbemPathKeyList *self, ULONG index, ULONG flags, ULONG *nameChars, WCHAR *name,
                                ULONG *valueBytes, void *value, ULONG *cimType);
    HRESULT (WMIUT_API *GetKey2)(IWbemPathKeyList *self, ULONG index, ULONG flags, ULONG *nameChars, WCHAR *name,
                                 WMIUT_VARIANT *value, ULONG *cimType);
    HRESULT (WMIUT_API *RemoveKey)(IWbemPathKeyList *self, const WCHAR *name, ULONG flags);
    HRESULT (WMIUT_API *RemoveAllKeys)(IWbemPathKeyList *self, ULONG flags);
    HRESULT (WMIUT_API *MakeSingleton)(IWbemPathKeyList *self, BYTE set);
    HRESULT (WMIUT_API *GetInfo)(IWbemPathKeyList *self, ULONG requested, ULONGLONG *response);
    HRESULT (WMIUT_API *GetText)(IWbemPathKeyList *self, LONG flags, ULONG *chars, WCHAR *text);
} IWbemPathKeyListVtbl;
struct IWbemPathKeyList { const IWbemPathKeyListVtbl *lpVtbl; };

typedef struct IWbemPathVtbl {
    HRESULT (WMIUT_API *QueryInterface)(IWbemPath *self, const WMIUT_GUID *iid, void **out);
    ULONG   (WMIUT_API *AddRef)(IWbemPath *self);
    ULONG   (WMIUT_API *Release)(IWbemPath *self);
    HRESULT (WMIUT_API *SetText)(IWbemPath *self, ULONG mode, const WCHAR *path);
    HRESULT (WMIUT_API *GetText)(IWbemPath *self, LONG flags, ULONG *chars, WCHAR *text);
    HRESULT (WMIUT_API *GetInfo)(IWbemPath *self, ULONG requested, ULONGLONG *response);
    HRESULT (WMIUT_API *SetServer)(IWbemPath *self, const WCHAR *name);
    HRESULT (WMIUT_API *GetServer)(IWbemPath *self, ULONG *chars, WCHAR *name);
    HRESULT (WMIUT_API *GetNamespaceCount)(IWbemPath *self, ULONG *count);
    HRESULT (WMIUT_API *SetNamespaceAt)(IWbemPath *self, ULONG index, const WCHAR *name);
    HRESULT (WMIUT_API *GetNamespaceAt)(IWbemPath *self, ULONG index, ULONG *chars, WCHAR *name);
    HRESULT (WMIUT_API *RemoveNamespaceAt)(IWbemPath *self, ULONG index);
    HRESULT (WMIUT_API *RemoveAllNamespaces)(IWbemPath *self);
    HRESULT (WMIUT_API *GetScopeCount)(IWbemPath *self, ULONG *count);
    HRESULT (WMIUT_API *SetScope)(IWbemPath *self, ULONG index, WCHAR *className);
    HRESULT (WMIUT_API *SetScopeFromText)(IWbemPath *self, ULONG index, WCHAR *text);
    HRESULT (WMIUT_API *GetScope)(IWbemPath *self, ULONG index, ULONG *classChars, WCHAR *className,
                                  IWbemPathKeyList **keyList);
    HRESULT (WMIUT_API *GetScopeAsText)(IWbemPath *self, ULONG index, ULONG *chars, WCHAR *text);
    HRESULT (WMIUT_API *RemoveScope)(IWbemPath *self, ULONG index);
    HRESULT (WMIUT_API *RemoveAllScopes)(IWbemPath *self);
    HRESULT (WMIUT_API *SetClassName)(IWbemPath *self, const WCHAR *name);
    HRESULT (WMIUT_API *GetClassName)(IWbemPath *self, ULONG *chars, WCHAR *name);
    HRESULT (WMIUT_API *GetKeyList)(IWbemPath *self, IWbemPathKeyList **keyList);
    HRESULT (WMIUT_API *CreateClassPart)(IWbemPath *self, LONG flags, const WCHAR *name);
    HRESULT (WMIUT_API *DeleteClassPart)(IWbemPath *self, LONG flags);
    BOOL    (WMIUT_API *IsRelative)(IWbemPath *self, WCHAR *machine, WCHAR *nameSpace);
    BOOL    (WMIUT_API *IsRelativeOrChild)(IWbemPath *self, WCHAR *machine, WCHAR *nameSpace, LONG flags);
    BOOL    (WMIUT_API *IsLocal)(IWbemPath *self, const WCHAR *machine);
    BOOL    (WMIUT_API *IsSameClassName)(IWbemPath *self, const WCHAR *className);
} IWbemPathVtbl;
struct IWbemPath { const IWbemPathVtbl *lpVtbl; };

typedef struct IWbemQueryVtbl {
    HRESULT (WMIUT_API *QueryInterface)(IWbemQuery *self, const WMIUT_GUID *iid, void **out);
    ULONG   (WMIUT_API *AddRef)(IWbemQuery *self);
    ULONG   (WMIUT_API *Release)(IWbemQuery *self);
    HRESULT (WMIUT_API *Empty)(IWbemQuery *self);
    HRESULT (WMIUT_API *SetLanguageFeatures)(IWbemQuery *self, ULONG flags, ULONG count, ULONG *features);
    HRESULT (WMIUT_API *TestLanguageFeatures)(IWbemQuery *self, ULONG flags, ULONG *count, ULONG *features);
    HRESULT (WMIUT_API *Parse)(IWbemQuery *self, const WCHAR *language, const WCHAR *query, ULONG flags);
    HRESULT (WMIUT_API *GetAnalysis)(IWbemQuery *self, ULONG type, ULONG flags, void **analysis);
    HRESULT (WMIUT_API *FreeMemory)(IWbemQuery *self, void *memory);
    HRESULT (WMIUT_API *GetQueryInfo)(IWbemQuery *self, ULONG type, ULONG info, ULONG size, void *buffer);
} IWbemQueryVtbl;
struct IWbemQuery { const IWbemQueryVtbl *lpVtbl; };

typedef struct IClassFactoryVtbl {
    HRESULT (WMIUT_API *QueryInterface)(IClassFactory *self, const WMIUT_GUID *iid, void **out);
    ULONG   (WMIUT_API *AddRef)(IClassFactory *self);
    ULONG   (WMIUT_API *Release)(IClassFactory *self);
    HRESULT (WMIUT_API *CreateInstance)(IClassFactory *self, void *outer, const WMIUT_GUID *iid, void **out);
    HRESULT (WMIUT_API *LockServer)(IClassFactory *self, BOOL lock);
} IClassFactoryVtbl;
struct IClassFactory { const IClassFactoryVtbl *lpVtbl; };

typedef HRESULT (WMIUT_API *PFN_DllGetClassObject)(const WMIUT_GUID *clsid, const WMIUT_GUID *iid, void **out);

/* The analysis structures (wmiutils.idl). */
typedef struct SWbemQueryQualifiedName {
    ULONG          m_uVersion;
    ULONG          m_uTokenType;
    ULONG          m_uNameListSize;
    const WCHAR  **m_ppszNameList;
    BOOL           m_bArraysUsed;
    BOOL          *m_pbArrayElUsed;
    ULONG         *m_puArrayIndex;
} SWbemQueryQualifiedName;

typedef union SWbemRpnConst {
    const WCHAR *m_pszStrVal;
    BOOL         m_bBoolVal;
    LONG         m_lLongVal;
    ULONG        m_uLongVal;
    double       m_dblVal;
    LONGLONG     m_lVal64;
    ULONGLONG    m_uVal64;
} SWbemRpnConst;

typedef struct SWbemRpnQueryToken {
    ULONG                    m_uVersion;
    ULONG                    m_uTokenType;
    ULONG                    m_uSubexpressionShape;
    ULONG                    m_uOperator;
    SWbemQueryQualifiedName *m_pRightIdent;
    SWbemQueryQualifiedName *m_pLeftIdent;
    ULONG                    m_uConstApparentType;
    SWbemRpnConst            m_Const;
    ULONG                    m_uConst2ApparentType;
    SWbemRpnConst            m_Const2;
    const WCHAR             *m_pszRightFunc;
    const WCHAR             *m_pszLeftFunc;
} SWbemRpnQueryToken;

typedef struct SWbemRpnEncodedQuery {
    ULONG                     m_uVersion;
    ULONG                     m_uTokenType;
    ULONGLONG                 m_uParsedFeatureMask;
    ULONG                     m_uDetectedArraySize;
    ULONG                    *m_puDetectedFeatures;
    ULONG                     m_uSelectListSize;
    SWbemQueryQualifiedName **m_ppSelectList;
    ULONG                     m_uFromTargetType;
    const WCHAR              *m_pszOptionalFromPath;
    ULONG                     m_uFromListSize;
    const WCHAR             **m_ppszFromList;
    ULONG                     m_uWhereClauseSize;
    SWbemRpnQueryToken      **m_ppRpnWhereClause;
    double                    m_dblWithinPolling;
    double                    m_dblWithinWindow;
    ULONG                     m_uOrderByListSize;
    const WCHAR             **m_ppszOrderByList;
    ULONG                    *m_uOrderDirectionEl;
} SWbemRpnEncodedQuery;

typedef struct SWbemAssocQueryInf {
    ULONG      m_uVersion;
    ULONG      m_uAnalysisType;
    ULONG      m_uFeatureMask;
    IWbemPath *m_pPath;
    WCHAR     *m_pszPath;
    WCHAR     *m_pszQueryText;
    WCHAR     *m_pszResultClass;
    WCHAR     *m_pszAssocClass;
    WCHAR     *m_pszRole;
    WCHAR     *m_pszResultRole;
    WCHAR     *m_pszRequiredQualifier;
    WCHAR     *m_pszRequiredAssocQualifier;
} SWbemAssocQueryInf;

static const WMIUT_GUID kClsidWbemDefPath = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa } };
static const WMIUT_GUID kClsidWbemQuery   = { 0xeac8a024, 0x21e2, 0x4523, { 0xad, 0x73, 0xa7, 0x1a, 0x0a, 0xa2, 0xf5, 0x6a } };
static const WMIUT_GUID kIidClassFactory  = { 0x00000001, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const WMIUT_GUID kIidWbemPath      = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc } };
static const WMIUT_GUID kIidWbemQuery     = { 0x81166f58, 0xdd98, 0x11d3, { 0xa1, 0x20, 0x00, 0x10, 0x5a, 0x1f, 0x51, 0x5a } };
static const WMIUT_GUID kIidUnknown       = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const WMIUT_GUID kIidMarshal       = { 0x00000003, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const WMIUT_GUID kIidWbemPathKeyList = { 0x9ae62877, 0x7544, 0x4bb0, { 0xaa, 0x26, 0xa1, 0x38, 0x24, 0x65, 0x9e, 0xd6 } };
/* A second interface identifier Windows XP's query object answers with the
   same table (no public name). */
static const WMIUT_GUID kIidWbemQueryXp   = { 0x69a4735b, 0x6328, 0x436b, { 0x8d, 0x7f, 0x0a, 0x64, 0x15, 0x59, 0xc5, 0x85 } };

/*---------------------------------------------------------------------------
  Platform services: the host driver provides the same five routines.
---------------------------------------------------------------------------*/
#if WMIUT_WINDOWS
__declspec(dllimport) HANDLE __stdcall LoadLibraryW(const WCHAR *name);
__declspec(dllimport) void * __stdcall GetProcAddress(HANDLE module, const char *name);
__declspec(dllimport) HANDLE __stdcall CreateFileW(const WCHAR *name, ULONG access, ULONG share, void *security,
                                                   ULONG disposition, ULONG flags, HANDLE templateFile);
__declspec(dllimport) BOOL   __stdcall ReadFile(HANDLE file, void *buffer, ULONG bytes, ULONG *read, void *overlapped);
__declspec(dllimport) BOOL   __stdcall WriteFile(HANDLE file, const void *buffer, ULONG bytes, ULONG *written,
                                                 void *overlapped);
__declspec(dllimport) BOOL   __stdcall CloseHandle(HANDLE handle);
__declspec(dllimport) void * __stdcall GetProcessHeap(void);
__declspec(dllimport) void * __stdcall HeapAlloc(void *heap, ULONG flags, unsigned long bytes);
__declspec(dllimport) BOOL   __stdcall HeapFree(void *heap, ULONG flags, void *memory);
__declspec(dllimport) WCHAR * __stdcall GetCommandLineW(void);
__declspec(dllimport) void   __stdcall ExitProcess(unsigned int code);
__declspec(dllimport) HRESULT __stdcall CoInitializeEx(void *reserved, ULONG model);
__declspec(dllimport) void   __stdcall SysFreeString(BSTR text);
__declspec(dllimport) BSTR   __stdcall SysAllocString(const WCHAR *text);
__declspec(dllimport) HRESULT __stdcall VariantClear(WMIUT_VARIANT *value);

static HANDLE g_output;
static void *WmiutAlloc(unsigned long bytes) { return HeapAlloc(GetProcessHeap(), 8 /*HEAP_ZERO_MEMORY*/, bytes); }
static void  WmiutFree(void *memory) { if (memory) HeapFree(GetProcessHeap(), 0, memory); }
static void  WmiutWrite(const char *text, unsigned long length)
{
    ULONG written;
    WriteFile(g_output, text, length, &written, 0);
}
#else
/* The host driver's stand-ins; the OLE Automation ones keep the Windows
   calling convention, as the module under test calls them too. */
void *WmiutAlloc(unsigned long bytes);
void  WmiutFree(void *memory);
void  WmiutWrite(const char *text, unsigned long length);
void  WMIUT_API SysFreeString(BSTR text);
BSTR  WMIUT_API SysAllocString(const WCHAR *text);
HRESULT WMIUT_API VariantClear(WMIUT_VARIANT *value);
#endif

/*---------------------------------------------------------------------------
  Output: a tiny buffered printer (no CRT).
---------------------------------------------------------------------------*/
static char  g_line[8192];
static unsigned long g_lineLength;

static void Flush(void) { if (g_lineLength) { WmiutWrite(g_line, g_lineLength); g_lineLength = 0; } }
static void PutChar(char c) { if (g_lineLength >= sizeof(g_line) - 1) Flush(); g_line[g_lineLength++] = c; }
static void Put(const char *text) { while (*text) PutChar(*text++); }
static void PutHex(ULONGLONG value, int minimumDigits)
{
    char digits[20]; int count = 0;
    do { digits[count++] = "0123456789abcdef"[value & 15]; value >>= 4; } while (value || count < minimumDigits);
    Put("0x");
    while (count) PutChar(digits[--count]);
}
/* Decimal without 64-bit division (the freestanding Windows build has no
   compiler run-time helpers): subtract powers of ten, largest first. */
static void PutUnsigned(ULONGLONG value)
{
    static const ULONGLONG kPowersOfTen[20] = {
        10000000000000000000ULL, 1000000000000000000ULL, 100000000000000000ULL, 10000000000000000ULL,
        1000000000000000ULL, 100000000000000ULL, 10000000000000ULL, 1000000000000ULL, 100000000000ULL,
        10000000000ULL, 1000000000ULL, 100000000ULL, 10000000ULL, 1000000ULL, 100000ULL, 10000ULL,
        1000ULL, 100ULL, 10ULL, 1ULL };
    int i, started = 0;
    for (i = 0; i < 20; i++) {
        char digit = '0';
        while (value >= kPowersOfTen[i]) { value -= kPowersOfTen[i]; digit++; }
        if (digit != '0' || started || i == 19) { PutChar(digit); started = 1; }
    }
}
static void PutSigned(LONGLONG value)
{
    if (value < 0) { PutChar('-'); PutUnsigned((ULONGLONG)(-(value + 1)) + 1); }
    else PutUnsigned((ULONGLONG)value);
}
static void PutHr(HRESULT hr) { PutHex((ULONG)hr, 8); }
/* A wide string, quoted; NULL prints as -, non-ASCII as \u{hex}. */
static void PutWide(const WCHAR *text)
{
    if (text == 0) { Put("-"); return; }
    PutChar('"');
    for (; *text; text++) {
        if (*text >= 32 && *text < 127 && *text != '\\' && *text != '"') PutChar((char)*text);
        else if (*text == '\\') Put("\\\\");
        else if (*text == '"') Put("\\\"");
        else { Put("\\u{"); PutHex(*text, 1); PutChar('}'); }
    }
    PutChar('"');
}
static void EndLine(void) { PutChar('\r'); PutChar('\n'); }

/*---------------------------------------------------------------------------
  Small string helpers.
---------------------------------------------------------------------------*/
#if WMIUT_WINDOWS                              /* only the Windows entry measures its command line */
static ULONG WideLength(const WCHAR *text) { ULONG n = 0; while (text && text[n]) n++; return n; }
#endif

/* UTF-8 -> UTF-16 (the case files are ASCII except for deliberate escapes). */
static WCHAR *Widen(const char *text, unsigned long length)
{
    WCHAR *wide = (WCHAR *)WmiutAlloc((length + 1) * sizeof(WCHAR));
    unsigned long i = 0, o = 0;
    if (!wide) return 0;
    while (i < length) {
        unsigned char c = (unsigned char)text[i];
        if (c < 0x80) { wide[o++] = c; i++; }
        else if ((c & 0xE0) == 0xC0 && i + 1 < length) {
            wide[o++] = (WCHAR)(((c & 0x1F) << 6) | (text[i + 1] & 0x3F)); i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < length) {
            wide[o++] = (WCHAR)(((c & 0x0F) << 12) | ((text[i + 1] & 0x3F) << 6) | (text[i + 2] & 0x3F)); i += 3;
        } else { wide[o++] = '?'; i++; }
    }
    wide[o] = 0;
    return wide;
}

/* Next whitespace-separated word of *cursor (NUL-terminated in place). */
static char *NextWord(char **cursor)
{
    char *start = *cursor, *end;
    while (*start == ' ' || *start == '\t') start++;
    if (*start == 0) { *cursor = start; return 0; }
    end = start;
    while (*end && *end != ' ' && *end != '\t') end++;
    if (*end) *end++ = 0;
    *cursor = end;
    return start;
}
static char *RestOfLine(char **cursor)
{
    char *start = *cursor;
    while (*start == ' ' || *start == '\t') start++;
    return start;
}
static ULONGLONG ParseNumber(const char *text, int *negative)
{
    ULONGLONG value = 0;
    int base = 10;
    *negative = 0;
    if (*text == '-') { *negative = 1; text++; }
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) { base = 16; text += 2; }
    for (; *text; text++) {
        int digit;
        if (*text >= '0' && *text <= '9') digit = *text - '0';
        else if (*text >= 'a' && *text <= 'f') digit = *text - 'a' + 10;
        else if (*text >= 'A' && *text <= 'F') digit = *text - 'A' + 10;
        else break;
        if (digit >= base) break;
        value = value * base + digit;
    }
    return value;
}
static int Equal(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static unsigned long AsciiLength(const char *text) { unsigned long n = 0; while (text[n]) n++; return n; }

/*---------------------------------------------------------------------------
  Text getters: each queries the size first (NULL buffer), then fetches.
---------------------------------------------------------------------------*/
typedef HRESULT (*TEXT_GETTER)(void *object, LONG flags, ULONG *chars, WCHAR *text);

static void ReportText(const char *label, void *object, LONG flags, TEXT_GETTER getter)
{
    ULONG size = 0, size2;
    HRESULT hr = getter(object, flags, &size, 0), hr2;
    WCHAR *buffer;
    Put("  "); Put(label); Put("="); PutHr(hr);
    if (hr < 0) { EndLine(); return; }
    Put(" size="); PutUnsigned(size);
    if (size > 1) {                            /* one character short: must be refused */
        size2 = size - 1;
        buffer = (WCHAR *)WmiutAlloc((size + 4) * sizeof(WCHAR));
        if (buffer) {
            hr2 = getter(object, flags, &size2, buffer);
            Put(" short="); PutHr(hr2); Put("/"); PutUnsigned(size2);
            WmiutFree(buffer);
        }
    }
    size2 = size;
    buffer = (WCHAR *)WmiutAlloc((size + 4) * sizeof(WCHAR));
    if (buffer) {
        buffer[size] = 0xFFFF;
        hr2 = getter(object, flags, &size2, buffer);
        Put(" get="); PutHr(hr2); Put(" ");
        if (hr2 >= 0) PutWide(buffer);
        WmiutFree(buffer);
    }
    EndLine();
}

static HRESULT PathText(void *p, LONG f, ULONG *c, WCHAR *t)    { return ((IWbemPath *)p)->lpVtbl->GetText((IWbemPath *)p, f, c, t); }
static HRESULT PathServer(void *p, LONG f, ULONG *c, WCHAR *t)  { (void)f; return ((IWbemPath *)p)->lpVtbl->GetServer((IWbemPath *)p, c, t); }
static HRESULT PathClass(void *p, LONG f, ULONG *c, WCHAR *t)   { (void)f; return ((IWbemPath *)p)->lpVtbl->GetClassName((IWbemPath *)p, c, t); }
static HRESULT PathNamespace(void *p, LONG f, ULONG *c, WCHAR *t) { return ((IWbemPath *)p)->lpVtbl->GetNamespaceAt((IWbemPath *)p, (ULONG)f, c, t); }
static HRESULT PathScopeText(void *p, LONG f, ULONG *c, WCHAR *t) { return ((IWbemPath *)p)->lpVtbl->GetScopeAsText((IWbemPath *)p, (ULONG)f, c, t); }
static HRESULT KeyListText(void *p, LONG f, ULONG *c, WCHAR *t) { return ((IWbemPathKeyList *)p)->lpVtbl->GetText((IWbemPathKeyList *)p, f, c, t); }

static void PutVariant(const WMIUT_VARIANT *value)
{
    Put("vt="); PutUnsigned(value->vt); Put(" ");
    switch (value->vt) {
    case VT_EMPTY: case VT_NULL: Put("."); break;
    case VT_BSTR: PutWide(value->u.bstrVal); break;
    case VT_I2: PutSigned(value->u.iVal); break;
    case VT_I4: PutSigned(value->u.lVal); break;
    case VT_UI1: PutUnsigned(value->u.bVal); break;
    case VT_UI2: PutUnsigned((USHORT)value->u.iVal); break;
    case VT_UI4: PutUnsigned(value->u.ulVal); break;
    case VT_I8: PutSigned(value->u.llVal); break;
    case VT_UI8: PutUnsigned(value->u.ullVal); break;
    case VT_BOOL: PutSigned(value->u.boolVal); break;
    default: Put("raw:"); PutHex(value->u.ullVal, 1); break;
    }
}

static void ReportKeyList(const char *indent, IWbemPathKeyList *keys)
{
    ULONG count = 0, i;
    ULONGLONG info = 0;
    HRESULT hr = keys->lpVtbl->GetCount(keys, &count);
    Put(indent); Put("keys="); PutHr(hr); Put(" count="); PutUnsigned(count);
    hr = keys->lpVtbl->GetInfo(keys, 0, &info);
    Put(" info="); PutHr(hr); Put(" "); PutHex(info, 1);
    hr = keys->lpVtbl->GetInfo(keys, 1, &info);
    Put(" info1="); PutHr(hr);
    EndLine();
    ReportText("  keytext0", keys, 0, KeyListText);
    ReportText("  keytext1", keys, 1, KeyListText);
    for (i = 0; i < count + 1; i++) {
        WCHAR name[260];
        ULONG nameChars = 260, cimType = 0xFFFF, valueBytes = 0, valueBytes2;
        WMIUT_VARIANT value;
        BYTE raw[600];
        unsigned int b;
        value.vt = VT_EMPTY; value.u.ullVal = 0;
        name[0] = 0;
        hr = keys->lpVtbl->GetKey2(keys, i, 0, &nameChars, name, &value, &cimType);
        Put(indent); Put("  key2["); PutUnsigned(i); Put("]="); PutHr(hr);
        if (hr >= 0) {
            Put(" name="); PutWide(name); Put(" chars="); PutUnsigned(nameChars); Put(" ");
            PutVariant(&value); Put(" cim="); PutUnsigned(cimType);
            VariantClear(&value);
        }
        EndLine();
        nameChars = 260; cimType = 0xFFFF;
        hr = keys->lpVtbl->GetKey(keys, i, 0, &nameChars, name, &valueBytes, 0, &cimType);
        Put(indent); Put("  key["); PutUnsigned(i); Put("]="); PutHr(hr);
        if (hr >= 0) {
            Put(" bytes="); PutUnsigned(valueBytes);
            valueBytes2 = valueBytes < sizeof(raw) ? valueBytes : sizeof(raw);
            nameChars = 260;
            hr = keys->lpVtbl->GetKey(keys, i, 0, &nameChars, name, &valueBytes2, raw, &cimType);
            Put(" get="); PutHr(hr);
            if (hr >= 0) {
                Put(" name="); PutWide(name); Put(" cim="); PutUnsigned(cimType); Put(" raw=");
                for (b = 0; b < valueBytes2 && b < 64; b++) {
                    PutChar("0123456789abcdef"[raw[b] >> 4]); PutChar("0123456789abcdef"[raw[b] & 15]);
                }
            }
        }
        EndLine();
    }
}

static const WCHAR kDot[] = { '.', 0 };
static const WCHAR kOther[] = { 'O','T','H','E','R','B','O','X', 0 };
static const WCHAR kRootCimv2[] = { 'r','o','o','t','\\','c','i','m','v','2', 0 };
static const WCHAR kRoot[] = { 'r','o','o','t', 0 };
static const WCHAR kWin32Process[] = { 'W','i','n','3','2','_','P','r','o','c','e','s','s', 0 };
static const WCHAR kCimV2[] = { 'R','O','O','T','\\','C','I','M','V','2', 0 };

static void ReportPath(IWbemPath *path)
{
    static const LONG kTextFlags[] = { 0, 1, 2, 4, 8, 0x10, 0x20, 6, 0x24, 0x40 };
    ULONG count = 0, i;
    ULONGLONG info = 0;
    HRESULT hr;
    IWbemPathKeyList *keys = 0;
    for (i = 0; i < sizeof(kTextFlags) / sizeof(kTextFlags[0]); i++) {
        char label[16] = "text";
        label[4] = "0123456789abcdef"[(kTextFlags[i] >> 4) & 15];
        label[5] = "0123456789abcdef"[kTextFlags[i] & 15];
        label[6] = 0;
        ReportText(label, path, kTextFlags[i], PathText);
    }
    hr = path->lpVtbl->GetInfo(path, 0, &info);
    Put("  info="); PutHr(hr); Put(" "); PutHex(info, 1); EndLine();
    ReportText("server", path, 0, PathServer);
    hr = path->lpVtbl->GetNamespaceCount(path, &count);
    Put("  nscount="); PutHr(hr); Put(" "); PutUnsigned(count); EndLine();
    for (i = 0; i < count + 1; i++) {
        char label[8] = "ns[ ]";
        label[3] = (char)('0' + (i % 10));
        ReportText(label, path, (LONG)i, PathNamespace);
    }
    count = 0;
    hr = path->lpVtbl->GetScopeCount(path, &count);
    Put("  scopecount="); PutHr(hr); Put(" "); PutUnsigned(count); EndLine();
    for (i = 0; i < count + 1; i++) {
        WCHAR className[260];
        ULONG chars = 260;
        IWbemPathKeyList *scopeKeys = 0;
        char label[16] = "scopetext[ ]";
        className[0] = 0;
        hr = path->lpVtbl->GetScope(path, i, &chars, className, &scopeKeys);
        Put("  scope["); PutUnsigned(i); Put("]="); PutHr(hr);
        if (hr >= 0) { Put(" class="); PutWide(className); Put(" chars="); PutUnsigned(chars); }
        EndLine();
        if (hr >= 0 && scopeKeys) { ReportKeyList("    ", scopeKeys); scopeKeys->lpVtbl->Release(scopeKeys); }
        label[10] = (char)('0' + (i % 10));
        ReportText(label, path, (LONG)i, PathScopeText);
    }
    ReportText("class", path, 0, PathClass);
    hr = path->lpVtbl->GetKeyList(path, &keys);
    Put("  keylist="); PutHr(hr); EndLine();
    if (hr >= 0 && keys) { ReportKeyList("  ", keys); keys->lpVtbl->Release(keys); }
    Put("  relative(.,root\\cimv2)="); PutSigned(path->lpVtbl->IsRelative(path, (WCHAR *)kDot, (WCHAR *)kRootCimv2));
    Put(" relative(OTHERBOX,root\\cimv2)="); PutSigned(path->lpVtbl->IsRelative(path, (WCHAR *)kOther, (WCHAR *)kRootCimv2));
    Put(" relative(.,ROOT\\CIMV2)="); PutSigned(path->lpVtbl->IsRelative(path, (WCHAR *)kDot, (WCHAR *)kCimV2));
    EndLine();
    Put("  child(.,root,0)="); PutSigned(path->lpVtbl->IsRelativeOrChild(path, (WCHAR *)kDot, (WCHAR *)kRoot, 0));
    Put(" child(.,root\\cimv2,0)="); PutSigned(path->lpVtbl->IsRelativeOrChild(path, (WCHAR *)kDot, (WCHAR *)kRootCimv2, 0));
    Put(" child(OTHERBOX,root,0)="); PutSigned(path->lpVtbl->IsRelativeOrChild(path, (WCHAR *)kOther, (WCHAR *)kRoot, 0));
    EndLine();
    Put("  local(.)="); PutSigned(path->lpVtbl->IsLocal(path, kDot));
    Put(" local(OTHERBOX)="); PutSigned(path->lpVtbl->IsLocal(path, kOther));
    Put(" same(Win32_Process)="); PutSigned(path->lpVtbl->IsSameClassName(path, kWin32Process));
    EndLine();
}

/*---------------------------------------------------------------------------
  The query analyses.
---------------------------------------------------------------------------*/
static void PutQualifiedName(const SWbemQueryQualifiedName *name)
{
    ULONG i;
    if (name == 0) { Put("-"); return; }
    Put("{v="); PutUnsigned(name->m_uVersion); Put(" t="); PutUnsigned(name->m_uTokenType);
    Put(" n="); PutUnsigned(name->m_uNameListSize); Put(" [");
    for (i = 0; i < name->m_uNameListSize; i++) {
        if (i) PutChar(',');
        PutWide(name->m_ppszNameList ? name->m_ppszNameList[i] : 0);
    }
    Put("] arrays="); PutSigned(name->m_bArraysUsed);
    if (name->m_bArraysUsed) {
        Put(" (");
        for (i = 0; i < name->m_uNameListSize; i++) {
            if (i) PutChar(',');
            PutSigned(name->m_pbArrayElUsed ? name->m_pbArrayElUsed[i] : -1); PutChar(':');
            PutUnsigned(name->m_puArrayIndex ? name->m_puArrayIndex[i] : 0);
        }
        Put(")");
    }
    Put("}");
}

static void PutConst(ULONG type, const SWbemRpnConst *value)
{
    PutUnsigned(type); Put(":");
    switch (type) {
    case VT_LPWSTR: case VT_BSTR: PutWide(value->m_pszStrVal); break;
    case VT_I4: PutSigned(value->m_lLongVal); break;
    case VT_UI4: PutUnsigned(value->m_uLongVal); break;
    case VT_BOOL: PutSigned(value->m_bBoolVal); break;
    case VT_I8: PutSigned(value->m_lVal64); break;
    case VT_UI8: PutUnsigned(value->m_uVal64); break;
    case VT_R8: Put("r8:"); PutHex(value->m_uVal64, 16); break;
    default: Put("raw:"); PutHex(value->m_uVal64, 1); break;
    }
}

static void ReportRpn(const SWbemRpnEncodedQuery *q)
{
    ULONG i;
    Put("  rpn v="); PutUnsigned(q->m_uVersion); Put(" t="); PutUnsigned(q->m_uTokenType);
    Put(" features="); PutHex(q->m_uParsedFeatureMask, 1);
    Put(" detected="); PutUnsigned(q->m_uDetectedArraySize); Put(" [");
    for (i = 0; i < q->m_uDetectedArraySize && q->m_puDetectedFeatures; i++) { if (i) PutChar(','); PutUnsigned(q->m_puDetectedFeatures[i]); }
    Put("]"); EndLine();
    Put("  select="); PutUnsigned(q->m_uSelectListSize); EndLine();
    for (i = 0; i < q->m_uSelectListSize; i++) {
        Put("    sel["); PutUnsigned(i); Put("] "); PutQualifiedName(q->m_ppSelectList ? q->m_ppSelectList[i] : 0); EndLine();
    }
    Put("  from type="); PutUnsigned(q->m_uFromTargetType); Put(" path="); PutWide(q->m_pszOptionalFromPath);
    Put(" n="); PutUnsigned(q->m_uFromListSize); Put(" [");
    for (i = 0; i < q->m_uFromListSize; i++) { if (i) PutChar(','); PutWide(q->m_ppszFromList ? q->m_ppszFromList[i] : 0); }
    Put("]"); EndLine();
    Put("  where="); PutUnsigned(q->m_uWhereClauseSize); EndLine();
    for (i = 0; i < q->m_uWhereClauseSize; i++) {
        const SWbemRpnQueryToken *t = q->m_ppRpnWhereClause ? q->m_ppRpnWhereClause[i] : 0;
        Put("    tok["); PutUnsigned(i); Put("] ");
        if (t == 0) { Put("NULL"); EndLine(); continue; }
        Put("v="); PutUnsigned(t->m_uVersion); Put(" type="); PutUnsigned(t->m_uTokenType);
        Put(" shape="); PutHex(t->m_uSubexpressionShape, 1); Put(" op="); PutUnsigned(t->m_uOperator);
        Put(" left="); PutQualifiedName(t->m_pLeftIdent); Put(" right="); PutQualifiedName(t->m_pRightIdent);
        Put(" c1="); PutConst(t->m_uConstApparentType, &t->m_Const);
        Put(" c2="); PutConst(t->m_uConst2ApparentType, &t->m_Const2);
        Put(" lf="); PutWide(t->m_pszLeftFunc); Put(" rf="); PutWide(t->m_pszRightFunc);
        EndLine();
    }
    Put("  within poll="); PutHex(*(const ULONGLONG *)&q->m_dblWithinPolling, 16);
    Put(" window="); PutHex(*(const ULONGLONG *)&q->m_dblWithinWindow, 16); EndLine();
    Put("  orderby="); PutUnsigned(q->m_uOrderByListSize); Put(" [");
    for (i = 0; i < q->m_uOrderByListSize; i++) {
        if (i) PutChar(',');
        PutWide(q->m_ppszOrderByList ? q->m_ppszOrderByList[i] : 0);
        PutChar(':'); PutUnsigned(q->m_uOrderDirectionEl ? q->m_uOrderDirectionEl[i] : 99);
    }
    Put("]"); EndLine();
}

static void ReportAssoc(const SWbemAssocQueryInf *a)
{
    Put("  assoc v="); PutUnsigned(a->m_uVersion); Put(" type="); PutUnsigned(a->m_uAnalysisType);
    Put(" features="); PutHex(a->m_uFeatureMask, 1); EndLine();
    Put("  assoc path="); PutWide(a->m_pszPath); Put(" text="); PutWide(a->m_pszQueryText); EndLine();
    Put("  assoc resultclass="); PutWide(a->m_pszResultClass); Put(" assocclass="); PutWide(a->m_pszAssocClass);
    Put(" role="); PutWide(a->m_pszRole); Put(" resultrole="); PutWide(a->m_pszResultRole);
    Put(" reqqual="); PutWide(a->m_pszRequiredQualifier); Put(" reqassocqual="); PutWide(a->m_pszRequiredAssocQualifier);
    EndLine();
    if (a->m_pPath) {
        Put("  assoc pathobject:"); EndLine();
        ReportText("pathtext0", a->m_pPath, 0, PathText);
    }
}

static void ReportQuery(IWbemQuery *query)
{
    void *analysis = 0;
    HRESULT hr = query->lpVtbl->GetAnalysis(query, 1, 0, &analysis);
    Put("  analysis1="); PutHr(hr); EndLine();
    if (hr >= 0 && analysis) {
        ReportRpn((const SWbemRpnEncodedQuery *)analysis);
        hr = query->lpVtbl->FreeMemory(query, analysis);
        Put("  free1="); PutHr(hr); EndLine();
    }
    analysis = 0;
    hr = query->lpVtbl->GetAnalysis(query, 2, 0, &analysis);
    Put("  analysis2="); PutHr(hr); EndLine();
    if (hr >= 0 && analysis) {
        ReportAssoc((const SWbemAssocQueryInf *)analysis);
        hr = query->lpVtbl->FreeMemory(query, analysis);
        Put("  free2="); PutHr(hr); EndLine();
    }
    analysis = 0;
    hr = query->lpVtbl->GetAnalysis(query, 4, 0, &analysis);
    Put("  analysis4="); PutHr(hr);
    if (hr >= 0 && analysis) {
        Put(" "); PutWide((const WCHAR *)analysis);
        hr = query->lpVtbl->FreeMemory(query, analysis);
        Put(" free4="); PutHr(hr);
    }
    EndLine();
    hr = query->lpVtbl->GetAnalysis(query, 3, 0, &analysis);
    Put("  analysis3="); PutHr(hr);
    hr = query->lpVtbl->GetAnalysis(query, 9, 0, &analysis);
    Put(" analysis9="); PutHr(hr);
    hr = query->lpVtbl->FreeMemory(query, (void *)kDot);
    Put(" freebogus="); PutHr(hr);
    EndLine();
}

/*---------------------------------------------------------------------------
  The interpreter.
---------------------------------------------------------------------------*/
static IClassFactory *g_pathFactory, *g_queryFactory;
static IWbemPath     *g_path;
static IWbemPath     *NewPath(void);

/* The three IUnknown methods every interface here starts with. */
typedef struct UNKNOWN_OBJECT UNKNOWN_OBJECT;
typedef struct UNKNOWN_OBJECT_VTBL {
    HRESULT (WMIUT_API *QueryInterface)(UNKNOWN_OBJECT *self, const WMIUT_GUID *iid, void **out);
    ULONG   (WMIUT_API *AddRef)(UNKNOWN_OBJECT *self);
    ULONG   (WMIUT_API *Release)(UNKNOWN_OBJECT *self);
} UNKNOWN_OBJECT_VTBL;
struct UNKNOWN_OBJECT { const UNKNOWN_OBJECT_VTBL *lpVtbl; };

/* QueryInterface for every interface of interest: the result, and whether the
   pointer returned is the object itself ("same") or another one ("other",
   e.g. an aggregated free-threaded marshaler); then AddRef/Release counts. */
static void ReportInterfaces(const char *label, void *objectPointer)
{
    static const struct { const char *name; const WMIUT_GUID *iid; } kInterfaces[] = {
        { "IUnknown", &kIidUnknown }, { "IClassFactory", &kIidClassFactory }, { "IMarshal", &kIidMarshal },
        { "IWbemPath", &kIidWbemPath }, { "IWbemPathKeyList", &kIidWbemPathKeyList },
        { "IWbemQuery", &kIidWbemQuery }, { "IWbemQuery-XP", &kIidWbemQueryXp } };
    UNKNOWN_OBJECT *object = (UNKNOWN_OBJECT *)objectPointer;
    unsigned int i;
    ULONG added, released;
    Put("  "); Put(label); Put(":");
    for (i = 0; i < sizeof(kInterfaces) / sizeof(kInterfaces[0]); i++) {
        void *out = (void *)kDot;                 /* must be cleared on failure */
        HRESULT hr = object->lpVtbl->QueryInterface(object, kInterfaces[i].iid, &out);
        Put(" "); Put(kInterfaces[i].name); Put("="); PutHr(hr);
        if (hr >= 0 && out) {
            Put(out == objectPointer ? "/same" : "/other");
            ((UNKNOWN_OBJECT *)out)->lpVtbl->Release((UNKNOWN_OBJECT *)out);
        } else if (out != 0) {
            Put("/not-cleared");
        }
    }
    added = object->lpVtbl->AddRef(object);
    released = object->lpVtbl->Release(object);
    Put(" addref="); PutUnsigned(added); Put(" release="); PutUnsigned(released);
    EndLine();
}

/* The class factories, then each object's interfaces. */
static void RunInterfaceCase(void)
{
    static const WMIUT_GUID *const kFactoryIids[] = { &kIidUnknown, &kIidClassFactory, &kIidMarshal, &kIidWbemPath };
    IClassFactory *factories[2];
    unsigned int f, i;
    IWbemPath *path = 0;
    IWbemPathKeyList *keys = 0;
    IWbemQuery *query = 0;
    factories[0] = g_pathFactory; factories[1] = g_queryFactory;
    for (f = 0; f < 2; f++) {
        IClassFactory *factory = factories[f];
        void *out;
        HRESULT hr;
        Put(f == 0 ? "  factory(path):" : "  factory(query):");
        for (i = 0; i < sizeof(kFactoryIids) / sizeof(kFactoryIids[0]); i++) {
            out = 0;
            hr = factory->lpVtbl->QueryInterface(factory, kFactoryIids[i], &out);
            Put(" qi"); PutUnsigned(i); Put("="); PutHr(hr);
            if (hr >= 0 && out) { Put(out == (void *)factory ? "/same" : "/other"); ((UNKNOWN_OBJECT *)out)->lpVtbl->Release((UNKNOWN_OBJECT *)out); }
        }
        out = (void *)kDot;
        hr = factory->lpVtbl->CreateInstance(factory, (void *)kDot, f == 0 ? &kIidWbemPath : &kIidWbemQuery, &out);
        Put(" aggregate="); PutHr(hr); Put(out ? "/set" : "/null");
        out = (void *)kDot;
        hr = factory->lpVtbl->CreateInstance(factory, 0, &kIidClassFactory, &out);
        Put(" wrongiid="); PutHr(hr); Put(out ? "/set" : "/null");
        if (hr >= 0 && out) ((UNKNOWN_OBJECT *)out)->lpVtbl->Release((UNKNOWN_OBJECT *)out);
        hr = factory->lpVtbl->LockServer(factory, 1);
        Put(" lock="); PutHr(hr);
        hr = factory->lpVtbl->LockServer(factory, 0);
        Put(" unlock="); PutHr(hr);
        EndLine();
    }
    path = NewPath();
    if (path) {
        static const WCHAR kKeyed[] = { 'A','.','B','=','1', 0 };
        ReportInterfaces("path", path);
        if (path->lpVtbl->SetText(path, 4, kKeyed) >= 0 && path->lpVtbl->GetKeyList(path, &keys) >= 0 && keys) {
            ReportInterfaces("keylist", keys);
            keys->lpVtbl->Release(keys);
        }
        path->lpVtbl->Release(path);
    }
    if (g_queryFactory->lpVtbl->CreateInstance(g_queryFactory, 0, &kIidWbemQuery, (void **)&query) >= 0 && query) {
        ReportInterfaces("query", query);
        query->lpVtbl->Release(query);
    }
}

/* A query object through its life: what the calls give before any Parse, the
   language feature methods, two analyses of one parse and their release, the
   object's own reserved analysis, a second Parse on the same object, Empty. */
static void RunQueryLifecycle(void)
{
    static const WCHAR kWql[] = { 'W','Q','L', 0 };
    static const WCHAR kSql[] = { 's','q','l', 0 };
    static const WCHAR kEmpty[] = { 0 };
    static const WCHAR kFirstQuery[] = { 'S','E','L','E','C','T',' ','a',' ','F','R','O','M',' ','b', 0 };
    static const WCHAR kSecondQuery[] = { 's','e','l','e','c','t',' ','c',',','d',' ','f','r','o','m',' ','e',' ',
                                          'w','h','e','r','e',' ','f',' ','=',' ','1', 0 };
    IWbemQuery *query = 0;
    void *first = 0, *second = 0, *reserved = 0, *unused = 0;
    ULONG features[2] = { 1, 2 }, count = 2;
    HRESULT hr, hr2;
    hr = g_queryFactory->lpVtbl->CreateInstance(g_queryFactory, 0, &kIidWbemQuery, (void **)&query);
    if (hr < 0 || !query) { Put("  CreateInstance(query)="); PutHr(hr); EndLine(); return; }
    Put("  before: analysis1="); PutHr(query->lpVtbl->GetAnalysis(query, 1, 0, &unused));
    Put(" analysis2="); PutHr(query->lpVtbl->GetAnalysis(query, 2, 0, &unused));
    Put(" analysis4="); PutHr(query->lpVtbl->GetAnalysis(query, 4, 0, &unused));
    Put(" analysis9="); PutHr(query->lpVtbl->GetAnalysis(query, 9, 0, &unused));
    Put(" empty="); PutHr(query->lpVtbl->Empty(query)); EndLine();
    Put("  features: set="); PutHr(query->lpVtbl->SetLanguageFeatures(query, 0, 2, features));
    Put(" test="); PutHr(query->lpVtbl->TestLanguageFeatures(query, 0, &count, features));
    Put(" info="); PutHr(query->lpVtbl->GetQueryInfo(query, 1, 0, 0, 0)); EndLine();
    hr = query->lpVtbl->Parse(query, kWql, kFirstQuery, 0);
    Put("  parse="); PutHr(hr); EndLine();
    if (hr >= 0) {
        hr = query->lpVtbl->GetAnalysis(query, 1, 0, &first);
        hr2 = query->lpVtbl->GetAnalysis(query, 1, 0, &second);
        Put("  twice="); PutHr(hr); Put(","); PutHr(hr2);
        Put(first && second && first != second ? " distinct" : " not-distinct");
        if (hr >= 0) { Put(" free="); PutHr(query->lpVtbl->FreeMemory(query, first));
                       Put(" again="); PutHr(query->lpVtbl->FreeMemory(query, first)); }
        if (hr2 >= 0) { Put(" free2="); PutHr(query->lpVtbl->FreeMemory(query, second)); }
        hr = query->lpVtbl->GetAnalysis(query, 0x8000000, 0, &reserved);
        Put(" reserved="); PutHr(hr); Put(reserved ? "/set" : "/null");
        if (hr >= 0) { Put(" freereserved="); PutHr(query->lpVtbl->FreeMemory(query, reserved)); }
        EndLine();
    }
    hr = query->lpVtbl->Parse(query, kSql, kSecondQuery, 0);
    Put("  reparse="); PutHr(hr); EndLine();
    if (hr >= 0) ReportQuery(query);
    Put("  empty="); PutHr(query->lpVtbl->Empty(query));
    Put(" after: analysis1="); PutHr(query->lpVtbl->GetAnalysis(query, 1, 0, &unused));
    Put(" analysis4="); PutHr(query->lpVtbl->GetAnalysis(query, 4, 0, &unused));
    Put(" parse-empty-text="); PutHr(query->lpVtbl->Parse(query, kWql, kEmpty, 0));
    Put(" parse-null-text="); PutHr(query->lpVtbl->Parse(query, kWql, 0, 0));
    EndLine();
    query->lpVtbl->Release(query);
}

static IWbemPath *NewPath(void)
{
    IWbemPath *path = 0;
    HRESULT hr = g_pathFactory->lpVtbl->CreateInstance(g_pathFactory, 0, &kIidWbemPath, (void **)&path);
    if (hr < 0) { Put("  CreateInstance(path)="); PutHr(hr); EndLine(); return 0; }
    return path;
}

static void SetCurrentPath(IWbemPath *path)
{
    if (g_path) g_path->lpVtbl->Release(g_path);
    g_path = path;
}

static void RunPathOperation(char *operation, char *cursor)
{
    HRESULT hr = 0x7FFFFFFF;
    IWbemPathKeyList *keys = 0;
    char *arg1, *arg2, *arg3;
    WCHAR *wide1 = 0, *wide3 = 0;
    int negative;
    if (!g_path) { Put("  no current path"); EndLine(); return; }
    if (Equal(operation, "server")) {
        arg1 = RestOfLine(&cursor);
        wide1 = Equal(arg1, "-") ? 0 : Widen(arg1, AsciiLength(arg1));
        hr = g_path->lpVtbl->SetServer(g_path, wide1);
    } else if (Equal(operation, "nsset")) {
        arg1 = NextWord(&cursor); arg2 = RestOfLine(&cursor);
        wide1 = Equal(arg2, "-") ? 0 : Widen(arg2, AsciiLength(arg2));
        hr = g_path->lpVtbl->SetNamespaceAt(g_path, (ULONG)ParseNumber(arg1, &negative), wide1);
    } else if (Equal(operation, "nsdel")) {
        arg1 = NextWord(&cursor);
        hr = g_path->lpVtbl->RemoveNamespaceAt(g_path, (ULONG)ParseNumber(arg1, &negative));
    } else if (Equal(operation, "nsclear")) {
        hr = g_path->lpVtbl->RemoveAllNamespaces(g_path);
    } else if (Equal(operation, "scope") || Equal(operation, "scopetext")) {
        arg1 = NextWord(&cursor); arg2 = RestOfLine(&cursor);
        wide1 = Equal(arg2, "-") ? 0 : Widen(arg2, AsciiLength(arg2));
        if (Equal(operation, "scope"))
            hr = g_path->lpVtbl->SetScope(g_path, (ULONG)ParseNumber(arg1, &negative), wide1);
        else
            hr = g_path->lpVtbl->SetScopeFromText(g_path, (ULONG)ParseNumber(arg1, &negative), wide1);
    } else if (Equal(operation, "scopedel")) {
        arg1 = NextWord(&cursor);
        hr = g_path->lpVtbl->RemoveScope(g_path, (ULONG)ParseNumber(arg1, &negative));
    } else if (Equal(operation, "scopeclear")) {
        hr = g_path->lpVtbl->RemoveAllScopes(g_path);
    } else if (Equal(operation, "class")) {
        arg1 = RestOfLine(&cursor);
        wide1 = Equal(arg1, "-") ? 0 : Widen(arg1, AsciiLength(arg1));
        hr = g_path->lpVtbl->SetClassName(g_path, wide1);
    } else if (Equal(operation, "classpart")) {
        arg1 = NextWord(&cursor); arg2 = RestOfLine(&cursor);
        wide1 = Equal(arg2, "-") ? 0 : Widen(arg2, AsciiLength(arg2));
        hr = g_path->lpVtbl->CreateClassPart(g_path, (LONG)ParseNumber(arg1, &negative), wide1);
    } else if (Equal(operation, "classdel")) {
        hr = g_path->lpVtbl->DeleteClassPart(g_path, 0);
    } else {
        HRESULT keyHr = g_path->lpVtbl->GetKeyList(g_path, &keys);
        if (keyHr < 0 || !keys) { Put("  keylist="); PutHr(keyHr); EndLine(); return; }
        if (Equal(operation, "key") || Equal(operation, "key2")) {
            ULONG type;
            arg1 = NextWord(&cursor); arg2 = NextWord(&cursor); arg3 = RestOfLine(&cursor);
            if (!arg1 || !arg2) { keys->lpVtbl->Release(keys); return; }
            wide1 = Equal(arg1, "-") ? 0 : Widen(arg1, AsciiLength(arg1));
            type = (ULONG)ParseNumber(arg2, &negative);
            if (Equal(operation, "key")) {
                union { LONG l; ULONG u; LONGLONG ll; ULONGLONG ull; short s; BYTE b; BOOL bo; } number;
                ULONGLONG parsed = ParseNumber(arg3, &negative);
                void *value;
                number.ull = negative ? (ULONGLONG)(-(LONGLONG)parsed) : parsed;
                if (type == 8 || type == 102 || type == 101 || type == 103) {
                    wide3 = Widen(arg3, AsciiLength(arg3));
                    value = Equal(arg3, "-") ? 0 : wide3;
                } else if (type == 20 || type == 21) { value = &number.ll; }
                else if (type == 11) { number.bo = (BOOL)parsed; value = &number.bo; }
                else { LONG l = (LONG)number.ll; number.l = l; value = &number.l; }
                hr = keys->lpVtbl->SetKey(keys, wide1, 0, type, value);
            } else {                          /* key2 <name> <vt> <cimtype> <value> */
                WMIUT_VARIANT v;
                ULONG cim;
                char *valueCursor = arg3;
                char *cimText = NextWord(&valueCursor);
                cim = cimText ? (ULONG)ParseNumber(cimText, &negative) : 0;
                v.vt = (VARTYPE)type; v.u.ullVal = 0;
                arg3 = RestOfLine(&valueCursor);
                if (type == VT_BSTR) { wide3 = Widen(arg3, AsciiLength(arg3)); v.u.bstrVal = SysAllocString(wide3); }
                else { ULONGLONG parsed = ParseNumber(arg3, &negative); v.u.ullVal = negative ? (ULONGLONG)(-(LONGLONG)parsed) : parsed;
                       if (type == VT_I4 || type == VT_UI4) { ULONG low = (ULONG)v.u.ullVal; v.u.ullVal = 0; v.u.ulVal = low; }
                       else if (type == VT_BOOL) { v.u.ullVal = 0; v.u.boolVal = parsed ? (short)-1 : 0; } }
                hr = keys->lpVtbl->SetKey2(keys, wide1, 0, cim, &v);
                VariantClear(&v);
            }
        } else if (Equal(operation, "keydel")) {
            arg1 = RestOfLine(&cursor);
            wide1 = Equal(arg1, "-") ? 0 : Widen(arg1, AsciiLength(arg1));
            hr = keys->lpVtbl->RemoveKey(keys, wide1, 0);
        } else if (Equal(operation, "keyclear")) {
            hr = keys->lpVtbl->RemoveAllKeys(keys, 0);
        } else if (Equal(operation, "singleton")) {
            arg1 = NextWord(&cursor);
            hr = keys->lpVtbl->MakeSingleton(keys, (BYTE)ParseNumber(arg1 ? arg1 : "1", &negative));
        } else {
            Put("  unknown operation "); Put(operation); EndLine();
        }
        keys->lpVtbl->Release(keys);
    }
    Put("  op="); PutHr(hr); EndLine();
    WmiutFree(wide1); WmiutFree(wide3);
    ReportPath(g_path);
}

static void RunLine(char *line, unsigned long number)
{
    char *cursor = line, *command;
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    if (*cursor == 0 || *cursor == '#') return;
    command = NextWord(&cursor);
    Put("["); PutUnsigned(number); Put("] "); Put(command); Put(" "); Put(cursor); EndLine();
    if (Equal(command, "P")) {
        char *modeText = NextWord(&cursor), *text = RestOfLine(&cursor);
        int negative;
        ULONG mode = (ULONG)ParseNumber(modeText ? modeText : "4", &negative);
        WCHAR *wide = Equal(text, "(null)") ? 0 : Widen(text, AsciiLength(text));
        IWbemPath *path = NewPath();
        if (path) {
            HRESULT hr = path->lpVtbl->SetText(path, mode, wide);
            Put("  settext="); PutHr(hr); EndLine();
            ReportPath(path);
            SetCurrentPath(path);
        }
        WmiutFree(wide);
    } else if (Equal(command, "N")) {
        IWbemPath *path = NewPath();
        if (path) { ReportPath(path); SetCurrentPath(path); }
    } else if (Equal(command, "M")) {
        char *operation = NextWord(&cursor);
        if (operation) RunPathOperation(operation, cursor);
    } else if (Equal(command, "E")) {
        RunQueryLifecycle();
    } else if (Equal(command, "I")) {
        RunInterfaceCase();
    } else if (Equal(command, "Q")) {
        char *language = NextWord(&cursor), *text = RestOfLine(&cursor);
        WCHAR *wideLanguage = Equal(language, "-") ? 0 : Widen(language, AsciiLength(language));
        WCHAR *wideText = Equal(text, "(null)") ? 0 : Widen(text, AsciiLength(text));
        IWbemQuery *query = 0;
        HRESULT hr = g_queryFactory->lpVtbl->CreateInstance(g_queryFactory, 0, &kIidWbemQuery, (void **)&query);
        if (hr < 0) { Put("  CreateInstance(query)="); PutHr(hr); EndLine(); }
        else {
            hr = query->lpVtbl->Parse(query, wideLanguage, wideText, 0);
            Put("  parse="); PutHr(hr); EndLine();
            if (hr >= 0) ReportQuery(query);
            query->lpVtbl->Release(query);
        }
        WmiutFree(wideLanguage); WmiutFree(wideText);
    } else {
        Put("  unknown command"); EndLine();
    }
    Flush();
}

/* Run the lines of a script held in memory: all of them (onlySection 0) or
   those of one section (sections begin at lines starting "#---", numbered
   from 1; lines before the first header belong to section 0 and only run in
   a full run). Line numbers are always those of the whole file. */
static void RunScript(char *script, unsigned long length, unsigned long onlySection)
{
    unsigned long start = 0, i, number = 0, section = 0;
    for (i = 0; i <= length; i++) {
        if (i == length || script[i] == '\n') {
            unsigned long end = i;
            char *line = script + start;
            if (end > start && script[end - 1] == '\r') end--;
            script[end] = 0;
            number++;
            if (line[0] == '#' && line[1] == '-' && line[2] == '-' && line[3] == '-') section++;
            if (onlySection == 0 || section == onlySection) RunLine(line, number);
            start = i + 1;
        }
    }
}

/* Get the two factories from DllGetClassObject. */
static int OpenFactories(PFN_DllGetClassObject getClassObject)
{
    HRESULT hr = getClassObject(&kClsidWbemDefPath, &kIidClassFactory, (void **)&g_pathFactory);
    Put("factory(path)="); PutHr(hr); EndLine();
    if (hr < 0) return 0;
    hr = getClassObject(&kClsidWbemQuery, &kIidClassFactory, (void **)&g_queryFactory);
    Put("factory(query)="); PutHr(hr); EndLine();
    return hr >= 0;
}

#if WMIUT_WINDOWS
/* argv[i] of the command line (quotes honoured). */
static WCHAR *Argument(WCHAR *commandLine, int wanted)
{
    int index = 0;
    WCHAR *cursor = commandLine;
    while (*cursor) {
        WCHAR *start, *out;
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        if (!*cursor) break;
        start = out = cursor;
        if (*cursor == '"') {
            cursor++;
            while (*cursor && *cursor != '"') *out++ = *cursor++;
            if (*cursor) cursor++;
        } else {
            while (*cursor && *cursor != ' ' && *cursor != '\t') *out++ = *cursor++;
        }
        if (index == wanted) { *out = 0; return start; }
        if (*cursor) cursor++;
        *out = 0;
        index++;
    }
    return 0;
}

void start(void)
{
    WCHAR *commandLine = GetCommandLineW();
    WCHAR *copy, *dllPath, *casesPath, *resultsPath, *sectionText;
    ULONG length = WideLength(commandLine), i, size = 0, read = 0, onlySection = 0;
    HANDLE module, cases;
    char *script;
    PFN_DllGetClassObject getClassObject;

    copy = (WCHAR *)WmiutAlloc((length + 1) * 4 * sizeof(WCHAR));
    if (!copy) ExitProcess(1);
    /* four independent copies, one per argument (Argument terminates in place) */
    for (i = 0; i <= length; i++) {
        copy[i] = commandLine[i];
        copy[length + 1 + i] = commandLine[i];
        copy[2 * (length + 1) + i] = commandLine[i];
        copy[3 * (length + 1) + i] = commandLine[i];
    }
    dllPath = Argument(copy, 1);
    casesPath = Argument(copy + length + 1, 2);
    resultsPath = Argument(copy + 2 * (length + 1), 3);
    sectionText = Argument(copy + 3 * (length + 1), 4);
    if (!dllPath || !casesPath || !resultsPath) ExitProcess(2);
    for (; sectionText && *sectionText >= '0' && *sectionText <= '9'; sectionText++)
        onlySection = onlySection * 10 + (ULONG)(*sectionText - '0');

    g_output = CreateFileW(resultsPath, 0x40000000 /*GENERIC_WRITE*/, 1, 0, 2 /*CREATE_ALWAYS*/, 0x80, 0);
    if (g_output == (HANDLE)(long)-1) ExitProcess(3);
    CoInitializeEx(0, 0 /*COINIT_MULTITHREADED*/);

    module = LoadLibraryW(dllPath);
    getClassObject = module ? (PFN_DllGetClassObject)GetProcAddress(module, "DllGetClassObject") : 0;
    if (!module) { Put("dll NOT LOADED"); EndLine(); }
    if (!getClassObject || !OpenFactories(getClassObject)) { Flush(); CloseHandle(g_output); ExitProcess(4); }

    cases = CreateFileW(casesPath, 0x80000000 /*GENERIC_READ*/, 1, 0, 3 /*OPEN_EXISTING*/, 0x80, 0);
    if (cases == (HANDLE)(long)-1) { Put("cannot open cases"); EndLine(); Flush(); ExitProcess(5); }
    script = (char *)WmiutAlloc(1 << 20);
    if (script) { ReadFile(cases, script, (1 << 20) - 1, &read, 0); size = read; }
    CloseHandle(cases);
    if (script) RunScript(script, size, onlySection);
    SetCurrentPath(0);
    Put("end"); EndLine();
    Flush();
    CloseHandle(g_output);
    ExitProcess(0);
}
#else
/* Host entry: the driver hands over DllGetClassObject, the script and the
   section to run (0 = all). */
int WmiutilsTestRun(PFN_DllGetClassObject getClassObject, char *script, unsigned long length,
                    unsigned long onlySection)
{
    if (!OpenFactories(getClassObject)) { Flush(); return 4; }
    RunScript(script, length, onlySection);
    SetCurrentPath(0);
    Put("end"); EndLine();
    Flush();
    /* The host process lives on (leak checking): give the factories back. */
    g_pathFactory->lpVtbl->Release(g_pathFactory);
    g_queryFactory->lpVtbl->Release(g_queryFactory);
    g_pathFactory = g_queryFactory = 0;
    return 0;
}
#endif
