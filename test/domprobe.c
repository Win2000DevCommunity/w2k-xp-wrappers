/*===========================================================================
  domprobe.c -- runtime verification that MSXML 6.0 (DOMDocument60) is usable
                on the target Windows 2000 machine.

  Office 2010's setup controller (osetup.dll) parses its Setup configuration
  file by creating the MSXML 6.0 DOM parser, CLSID_DOMDocument60. On a stock
  Windows 2000 that coclass does not exist, so osetup reports the config file
  as "not valid". This probe isolates that single dependency from the whole
  Office setup machinery so we can tell, unambiguously, whether our deployed +
  registered msxml6.dll satisfies it.

  It performs three escalating checks and writes a plain-text verdict to both
  C:\DOMPROBE.TXT (for offline retrieval) and COM1 (for live serial capture):

    1. LoadLibraryA("msxml6.dll")            -- can the DLL even load on W2K
                                                (all static imports resolvable)?
    2. resolve CoInitialize/CoCreateInstance -- COM runtime available.
    3. CoCreateInstance(CLSID_DOMDocument60) -- is the coclass registered AND
                                                instantiable (the exact thing
                                                osetup does)?

  Process exit code is 0 when the DOM object is created (S_OK), else 1, so the
  launching batch can branch/annotate on %ERRORLEVEL%.

  The probe deliberately uses no C runtime and resolves the COM entry points
  dynamically, so it links against kernel32 alone and perturbs nothing in the
  shim import libraries.
===========================================================================*/
#include "excore.h"

/* --- kernel32 (the only statically imported module) --------------------- */
__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);

#define GENERIC_WRITE        0x40000000UL
#define CREATE_ALWAYS        2UL
#define OPEN_EXISTING        3UL
#define FILE_ATTR_NORMAL     0x80UL
#define CLSCTX_INPROC_SERVER 0x1UL

/* --- the minimum COM surface, declared locally (no COM headers) --------- */
typedef struct _CGUID {         /* a COM GUID in its canonical byte layout */
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
} CGUID;

typedef LONG HRESULT;
#define S_OK ((HRESULT)0)

typedef HRESULT (WINAPI *PFN_CoInitialize)(LPVOID);
typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const CGUID*, LPVOID, DWORD, const CGUID*, LPVOID*);
typedef VOID    (WINAPI *PFN_CoUninitialize)(VOID);

/* CLSID_DOMDocument60 = {88d96a05-f192-11d4-a65f-0040963251e5} (osetup.dll) */
static const CGUID CLSID_DOMDocument60 =
    { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
/* CLSID_DOMDocument30 = {f5078f32-c551-11d3-89b9-0000f81fe221} (setup.exe) */
static const CGUID CLSID_DOMDocument30 =
    { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
/* IID_IUnknown = {00000000-0000-0000-C000-000000000046} */
static const CGUID IID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
/* IID_IXMLDOMDocument2 = {2933BF95-7B36-11d2-B20E-00C04F983E60}.
   This is the interface that exposes setProperty("SelectionLanguage","XPath");
   obtaining it from the coclass proves the parser supports the XPath mode that
   Office's setup.exe requires (MSXML 2.5 does NOT implement this interface). */
static const CGUID IID_IXMLDOMDocument2 =
    { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };

/* --- tiny freestanding string helpers ----------------------------------- */
static DWORD slen(const char *s) { DWORD n = 0; while (s[n]) n++; return n; }

static char *put(char *d, const char *s) { while (*s) *d++ = *s++; return d; }

/* append "0x" + 8 hex digits of v */
static char *puthex(char *d, DWORD v)
{
    static const char H[] = "0123456789abcdef";
    int i;
    d = put(d, "0x");
    for (i = 28; i >= 0; i -= 4)
        *d++ = H[(v >> i) & 0xF];
    return d;
}

/* --- emit a line to C:\DOMPROBE.TXT (append) and COM1 ------------------- */
static HANDLE g_file = INVALID_HANDLE_VALUE;
static HANDLE g_com  = INVALID_HANDLE_VALUE;

static void emit(const char *s)
{
    DWORD wr;
    DWORD n = slen(s);
    if (g_file != INVALID_HANDLE_VALUE) WriteFile(g_file, s, n, &wr, 0);
    if (g_com  != INVALID_HANDLE_VALUE) WriteFile(g_com,  s, n, &wr, 0);
}

void start(void)
{
    char line[256];
    char *p;
    UINT exit_code = 1;

    /* C:\DOMPROBE.TXT is recreated each run; COM1 is the live serial port. */
    g_file = CreateFileA("C:\\DOMPROBE.TXT", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTR_NORMAL, 0);
    g_com  = CreateFileA("COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);

    emit("=== DOMPROBE: MSXML 6.0 / DOMDocument60 check ===\r\n");

    /* 1. Can msxml6.dll load at all (all static imports satisfiable on W2K)? */
    HMODULE hMsxml = LoadLibraryA("msxml6.dll");
    if (!hMsxml) {
        p = put(line, "LoadLibrary(msxml6.dll) FAILED, GetLastError=");
        p = puthex(p, GetLastError());
        p = put(p, "\r\n");
        *p = 0; emit(line);
        emit("=== VERDICT: msxml6.dll will not load ===\r\n");
        ExitProcess(2);
    }
    emit("LoadLibrary(msxml6.dll) OK\r\n");

    /* 2. Resolve the COM runtime entry points. */
    HMODULE hOle = LoadLibraryA("ole32.dll");
    PFN_CoInitialize     pCoInitialize     = (PFN_CoInitialize)     GetProcAddress(hOle, "CoInitialize");
    PFN_CoCreateInstance pCoCreateInstance = (PFN_CoCreateInstance) GetProcAddress(hOle, "CoCreateInstance");
    PFN_CoUninitialize   pCoUninitialize   = (PFN_CoUninitialize)   GetProcAddress(hOle, "CoUninitialize");
    if (!pCoInitialize || !pCoCreateInstance) {
        emit("ole32 entry points unavailable\r\n");
        ExitProcess(3);
    }

    pCoInitialize(0);

    /* 3a. What setup.exe (the bootstrapper) does: create the MSXML 3.0 parser
     *     via the XPath-capable IXMLDOMDocument2 interface. Success here means
     *     msxml3.dll is registered and exposes the SelectionLanguage=XPath
     *     feature that MSXML 2.5 lacks -- the piece setup.exe's config parse
     *     needs. */
    LPVOID pdoc3 = 0;
    HRESULT hr3 = pCoCreateInstance(&CLSID_DOMDocument30, 0, CLSCTX_INPROC_SERVER,
                                    &IID_IXMLDOMDocument2, &pdoc3);
    p = put(line, "CoCreateInstance(CLSID_DOMDocument30, IXMLDOMDocument2) hr=");
    p = puthex(p, (DWORD)hr3);
    p = put(p, "\r\n");
    *p = 0; emit(line);

    /* 3b. What osetup.dll does: create the MSXML 6.0 DOM parser coclass. */
    LPVOID punk = 0;
    HRESULT hr6 = pCoCreateInstance(&CLSID_DOMDocument60, 0, CLSCTX_INPROC_SERVER,
                                    &IID_IUnknown, &punk);
    p = put(line, "CoCreateInstance(CLSID_DOMDocument60, IUnknown)            hr=");
    p = puthex(p, (DWORD)hr6);
    p = put(p, "\r\n");
    *p = 0; emit(line);

    if (hr3 == S_OK && hr6 == S_OK) {
        emit("=== VERDICT: MSXML3 (setup.exe) + MSXML6 (osetup) both OK ===\r\n");
        exit_code = 0;
    } else if (hr3 != S_OK) {
        emit("=== VERDICT: DOMDocument30 FAILED -- setup.exe config parse will fail ===\r\n");
    } else {
        emit("=== VERDICT: DOMDocument60 FAILED -- osetup will fail ===\r\n");
    }

    if (pCoUninitialize) pCoUninitialize();
    if (g_file != INVALID_HANDLE_VALUE) CloseHandle(g_file);
    if (g_com  != INVALID_HANDLE_VALUE) CloseHandle(g_com);
    ExitProcess(exit_code);
}
