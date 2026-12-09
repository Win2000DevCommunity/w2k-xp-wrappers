/*===========================================================================
  catverify.c -- a tiny Windows 2000 diagnostic that answers, for one file, the
  three questions that decide whether Windows File Protection will accept an
  ExWrapper-augmented system DLL through our catalog:

    1. What Authenticode hash does Windows itself compute for the file
       (CryptCATAdminCalcHashFromFileHandle)?  -- must equal the hash our
       catalog lists.
    2. Does Windows find a catalog that contains that hash
       (CryptCATAdminEnumCatalogFromHash)?     -- confirms the catalog is
       installed and indexed.
    3. Does WinVerifyTrust accept the file against that catalog
       (WINTRUST_ACTION_GENERIC_VERIFY_V2)?    -- confirms the catalog's
       signature chains to a trusted root (our certificate).

  The answers are shown in a message box (console output is awkward to capture in
  this environment). Pass the file to check as the first argument; it defaults to
  the augmented ntdll on the setup media.

  Freestanding / CRT-free (entry "start"), like the rest of the suite.
===========================================================================*/
#include "excore.h"

/* ---- imports (resolved from plain Windows 2000 DLLs) ---- */
__declspec(dllimport) HANDLE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) LPWSTR WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) void  *WINAPI GetProcAddress(HANDLE, const char *);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT);
__declspec(dllimport) UINT   WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) int    WINAPI MessageBoxW(HANDLE, LPCWSTR, LPCWSTR, UINT);

#define GENERIC_READ_         0x80000000u
#define FILE_SHARE_READ_      0x00000001u
#define OPEN_EXISTING_        3u

/* The Windows 2000 system catalog store subsystem GUID. */
typedef struct { DWORD d1; WORD d2, d3; BYTE d4[8]; } CVGUID;
static const CVGUID kDriverGuid =
    { 0xF750E6C3, 0x38EE, 0x11D1, { 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

typedef BOOL   (WINAPI *PFN_Acquire)(HANDLE *, const CVGUID *, DWORD);
typedef BOOL   (WINAPI *PFN_CalcHash)(HANDLE, DWORD *, BYTE *, DWORD);
typedef HANDLE (WINAPI *PFN_EnumCat)(HANDLE, BYTE *, DWORD, DWORD, HANDLE *);
typedef BOOL   (WINAPI *PFN_RelCat)(HANDLE, HANDLE, DWORD);
typedef BOOL   (WINAPI *PFN_RelCtx)(HANDLE, DWORD);

/* CryptCATCatalogInfoFromContext fills the catalog's file path from an HCATINFO. */
typedef struct { DWORD cbStruct; WCHAR wszCatalogFile[260]; } CATALOG_INFO_;
typedef BOOL (WINAPI *PFN_CatInfo)(HANDLE, CATALOG_INFO_ *, DWORD);

/* WinVerifyTrust against a catalog (Windows 2000 layout). */
typedef struct {
    DWORD   cbStruct;
    DWORD   dwCatalogVersion;
    LPCWSTR pcwszCatalogFilePath;
    LPCWSTR pcwszMemberTag;
    LPCWSTR pcwszMemberFilePath;
    HANDLE  hMemberFile;
} WT_CATALOG_INFO;
typedef struct {
    DWORD   cbStruct;
    void   *pPolicyCallbackData;
    void   *pSIPClientData;
    DWORD   dwUIChoice;
    DWORD   fdwRevocationChecks;
    DWORD   dwUnionChoice;
    void   *pUnion;              /* pCatalog */
    DWORD   dwStateAction;
    HANDLE  hWVTStateData;
    WCHAR  *pwszURLReference;
    DWORD   dwProvFlags;
    DWORD   dwUIContext;
} WT_DATA;
typedef LONG (WINAPI *PFN_WVT)(HANDLE, CVGUID *, void *);
/* WINTRUST_FILE_INFO: lets us verify the catalog file's OWN SignedData signature
   and certificate chain directly, which disambiguates the catalog-member error:
     0x800B0100 TRUST_E_NOSIGNATURE  -> signature not found/parsed in the catalog
     0x800B0109 CERT_E_UNTRUSTEDROOT -> signature OK but our root is not trusted
     0x80096010 TRUST_E_BAD_DIGEST   -> signed content digest mismatch
     0          -> catalog fully trusted */
typedef struct {
    DWORD        cbStruct;
    LPCWSTR      pcwszFilePath;
    HANDLE       hFile;
    const CVGUID *pgKnownSubject;
} WT_FILE_INFO;
#define WTD_UI_NONE_        2
#define WTD_REVOKE_NONE_    0
#define WTD_CHOICE_FILE_    1
#define WTD_CHOICE_CATALOG_ 2
#define WTD_STATEACTION_VERIFY_ 1
#define WTD_STATEACTION_CLOSE_  2
/* WINTRUST_ACTION_GENERIC_VERIFY_V2 */
static CVGUID kVerifyV2 =
    { 0x00AAC56B, 0xCD44, 0x11D0, { 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

/* Minimal wide-string helpers. */
static void SCat(WCHAR *d,ULONG *p,const WCHAR *s){while(*s)d[(*p)++]=*s++;d[*p]=0;}
static void SCatHex(WCHAR *d,ULONG *p,BYTE b){
    static const WCHAR h[]=L"0123456789ABCDEF";
    d[(*p)++]=h[b>>4]; d[(*p)++]=h[b&0xF]; d[*p]=0;
}

static WCHAR g_msg[2048];

void start(void)
{
    WCHAR *cmd = GetCommandLineW();
    static WCHAR path[600];
    ULONG p = 0, i;
    HANDLE wintrust, hCatAdmin = 0, hFile, hCat;
    PFN_Acquire  pAcq;
    PFN_CalcHash pCalc;
    PFN_EnumCat  pEnum;
    BYTE hash[64];
    DWORD cbHash = sizeof(hash);

    /* Parse an optional quoted/space-delimited argument as the file path; else
       default to this system's installed ntdll.dll, in the system folder that
       GetSystemDirectoryW names (no drive or Windows folder name is assumed). */
    {
        WCHAR *q = cmd; WCHAR *arg = 0;
        /* skip program name (handle a leading quoted token) */
        if (*q == L'"') { q++; while (*q && *q != L'"') q++; if (*q) q++; }
        else { while (*q && *q != L' ') q++; }
        while (*q == L' ') q++;
        if (*q) { if (*q == L'"') q++; arg = q; {WCHAR*e=arg; while(*e&&*e!=L'"')e++; *e=0;} }
        if (arg && *arg) { ULONG a=0; SCat(path,&a,arg); }
        else {
            ULONG a = GetSystemDirectoryW(path, 400);
            if (a == 0 || a >= 400) { MessageBoxW(0, L"system folder unknown", L"catverify", 0); ExitProcess(1); }
            SCat(path, &a, L"\\ntdll.dll");
        }
    }

    wintrust = LoadLibraryW(L"wintrust.dll");
    if (!wintrust) { MessageBoxW(0, L"wintrust.dll not found", L"catverify", 0); ExitProcess(1); }
    pAcq  = (PFN_Acquire) GetProcAddress(wintrust, "CryptCATAdminAcquireContext");
    pCalc = (PFN_CalcHash)GetProcAddress(wintrust, "CryptCATAdminCalcHashFromFileHandle");
    pEnum = (PFN_EnumCat) GetProcAddress(wintrust, "CryptCATAdminEnumCatalogFromHash");
    if (!pAcq || !pCalc || !pEnum) { MessageBoxW(0, L"CryptCATAdmin* exports missing", L"catverify", 0); ExitProcess(1); }

    SCat(g_msg, &p, L"File: ");
    SCat(g_msg, &p, path);
    SCat(g_msg, &p, L"\n\n");

    hFile = CreateFileW(path, GENERIC_READ_, FILE_SHARE_READ_, 0, OPEN_EXISTING_, 0, 0);
    if (hFile == (HANDLE)(LONG_PTR)-1) { SCat(g_msg,&p,L"could not open file"); MessageBoxW(0,g_msg,L"catverify",0); ExitProcess(1); }

    if (!pCalc(hFile, &cbHash, hash, 0)) {
        SCat(g_msg,&p,L"CalcHashFromFileHandle FAILED, err=");
        { DWORD e=GetLastError(); WCHAR t[16]; ULONG q=0,n=0; DWORD v=e; WCHAR r[16];
          if(!v){t[n++]=L'0';} while(v){r[n++]=(WCHAR)(L'0'+v%10);v/=10;} while(n){t[q++]=r[--n];} t[q]=0; SCat(g_msg,&p,t);}
        CloseHandle(hFile); MessageBoxW(0,g_msg,L"catverify",0); ExitProcess(1);
    }
    CloseHandle(hFile);

    SCat(g_msg, &p, L"Windows-computed hash (");
    { DWORD v=cbHash; WCHAR t[8]; ULONG q=0,n=0; WCHAR r[8]; if(!v)t[n++]=L'0'; while(v){r[n++]=(WCHAR)(L'0'+v%10);v/=10;} while(n)t[q++]=r[--n]; t[q]=0; SCat(g_msg,&p,t); }
    SCat(g_msg, &p, L" bytes):\n");
    for (i = 0; i < cbHash; i++) SCatHex(g_msg, &p, hash[i]);
    SCat(g_msg, &p, L"\n\n");

    if (!pAcq(&hCatAdmin, &kDriverGuid, 0)) {
        SCat(g_msg,&p,L"AcquireContext FAILED"); MessageBoxW(0,g_msg,L"catverify",0); ExitProcess(1);
    }
    hCat = pEnum(hCatAdmin, hash, cbHash, 0, 0);
    if (!hCat) {
        SCat(g_msg, &p, L"Catalog containing this hash: NOT FOUND\n(WFP has no catalog -> it will restore the file)");
        MessageBoxW(0, g_msg, L"catverify", 0);
        ExitProcess(2);
    }
    SCat(g_msg, &p, L"Catalog containing this hash: FOUND\n\n");

    /* Now the decisive check: does WinVerifyTrust accept the file against that
       catalog (i.e. does the catalog's signature chain to a trusted root)? */
    {
        PFN_CatInfo pCatInfo = (PFN_CatInfo)GetProcAddress(wintrust, "CryptCATCatalogInfoFromContext");
        PFN_WVT     pWVT      = (PFN_WVT)    GetProcAddress(wintrust, "WinVerifyTrust");
        static CATALOG_INFO_ ci;
        static WCHAR tag[64];
        WT_CATALOG_INFO wci;
        WT_DATA wd;
        LONG rc;
        ULONG t = 0; DWORD k;

        if (!pCatInfo || !pWVT) {
            SCat(g_msg, &p, L"(CryptCATCatalogInfoFromContext/WinVerifyTrust missing)");
            MessageBoxW(0, g_msg, L"catverify", 0); ExitProcess(0);
        }
        ci.cbStruct = sizeof(ci);
        if (!pCatInfo(hCat, &ci, 0)) { SCat(g_msg,&p,L"CatalogInfoFromContext failed"); MessageBoxW(0,g_msg,L"catverify",0); ExitProcess(0); }

        /* member tag = the hash as an uppercase hex string */
        for (k = 0; k < cbHash; k++) SCatHex(tag, &t, hash[k]);

        hFile = CreateFileW(path, GENERIC_READ_, FILE_SHARE_READ_, 0, OPEN_EXISTING_, 0, 0);

        wci.cbStruct = sizeof(wci);
        wci.dwCatalogVersion = 0;
        wci.pcwszCatalogFilePath = ci.wszCatalogFile;
        wci.pcwszMemberTag = tag;
        wci.pcwszMemberFilePath = path;
        wci.hMemberFile = hFile;

        wd.cbStruct = sizeof(wd);
        wd.pPolicyCallbackData = 0;
        wd.pSIPClientData = 0;
        wd.dwUIChoice = WTD_UI_NONE_;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE_;
        wd.dwUnionChoice = WTD_CHOICE_CATALOG_;
        wd.pUnion = &wci;
        wd.dwStateAction = WTD_STATEACTION_VERIFY_;
        wd.hWVTStateData = 0;
        wd.pwszURLReference = 0;
        wd.dwProvFlags = 0;
        wd.dwUIContext = 0;

        rc = pWVT(0, &kVerifyV2, &wd);
        wd.dwStateAction = WTD_STATEACTION_CLOSE_;
        pWVT(0, &kVerifyV2, &wd);
        if (hFile != (HANDLE)(LONG_PTR)-1) CloseHandle(hFile);

        SCat(g_msg, &p, L"Catalog: ");
        SCat(g_msg, &p, ci.wszCatalogFile);
        SCat(g_msg, &p, L"\n\nMEMBER verify (catalog mode): ");
        if (rc == 0) {
            SCat(g_msg, &p, L"0  TRUSTED\n(WFP would ACCEPT this file)");
        } else {
            DWORD u = (DWORD)rc; WCHAR hx[12]; ULONG q = 0; int sh;
            SCat(g_msg, &p, L"0x");
            for (sh = 28; sh >= 0; sh -= 4) hx[q++] = L"0123456789ABCDEF"[(u >> sh) & 0xF];
            hx[q] = 0; SCat(g_msg, &p, hx);
            SCat(g_msg, &p, L"  NOT trusted");
        }

        /* Diagnostic: verify the catalog FILE's own signature + chain directly.
           This separates "signature structurally rejected" (NOSIGNATURE) from
           "signature valid but root untrusted" (UNTRUSTEDROOT). */
        {
            WT_FILE_INFO wfi;
            WT_DATA wdf;
            HANDLE hCatFile = CreateFileW(ci.wszCatalogFile, GENERIC_READ_,
                                          FILE_SHARE_READ_, 0, OPEN_EXISTING_, 0, 0);
            LONG rcf; int sh; DWORD u; WCHAR hx[12]; ULONG q;

            wfi.cbStruct = sizeof(wfi);
            wfi.pcwszFilePath = ci.wszCatalogFile;
            wfi.hFile = (hCatFile == (HANDLE)(LONG_PTR)-1) ? 0 : hCatFile;
            wfi.pgKnownSubject = 0;

            wdf.cbStruct = sizeof(wdf);
            wdf.pPolicyCallbackData = 0;
            wdf.pSIPClientData = 0;
            wdf.dwUIChoice = WTD_UI_NONE_;
            wdf.fdwRevocationChecks = WTD_REVOKE_NONE_;
            wdf.dwUnionChoice = WTD_CHOICE_FILE_;
            wdf.pUnion = &wfi;
            wdf.dwStateAction = WTD_STATEACTION_VERIFY_;
            wdf.hWVTStateData = 0;
            wdf.pwszURLReference = 0;
            wdf.dwProvFlags = 0;
            wdf.dwUIContext = 0;

            rcf = pWVT(0, &kVerifyV2, &wdf);
            wdf.dwStateAction = WTD_STATEACTION_CLOSE_;
            pWVT(0, &kVerifyV2, &wdf);
            if (hCatFile != (HANDLE)(LONG_PTR)-1) CloseHandle(hCatFile);

            SCat(g_msg, &p, L"\n\nCATALOG FILE verify (signature+chain): ");
            if (rcf == 0) { SCat(g_msg, &p, L"0  catalog fully trusted"); }
            else {
                u = (DWORD)rcf; q = 0;
                SCat(g_msg, &p, L"0x");
                for (sh = 28; sh >= 0; sh -= 4) hx[q++] = L"0123456789ABCDEF"[(u >> sh) & 0xF];
                hx[q] = 0; SCat(g_msg, &p, hx);
                if (u == 0x800B0100u) SCat(g_msg, &p, L"  TRUST_E_NOSIGNATURE");
                else if (u == 0x800B0109u) SCat(g_msg, &p, L"  CERT_E_UNTRUSTEDROOT");
                else if (u == 0x80096010u) SCat(g_msg, &p, L"  TRUST_E_BAD_DIGEST");
                else if (u == 0x800B0001u) SCat(g_msg, &p, L"  TRUST_E_PROVIDER_UNKNOWN");
                else if (u == 0x80096019u) SCat(g_msg, &p, L"  TRUST_E_SUBJECT_FORM_UNKNOWN");
            }
        }
        MessageBoxW(0, g_msg, L"catverify", 0);
        ExitProcess(rc == 0 ? 0 : 3);
    }
}
