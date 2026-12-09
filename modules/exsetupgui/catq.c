/*===========================================================================
  catq.c -- decode the ExWrapper catalog as a raw PKCS#7 SignedData with Windows
  2000's own crypt32 and verify its signature cryptographically, to find out why
  WinVerifyTrust reports TRUST_E_NOSIGNATURE for a catalog that is byte-structurally
  identical to a Microsoft catalog and whose signature verifies on the host.

  Steps (all with W2K's crypt32):
    1. Read the catalog bytes.
    2. CryptMsgOpenToDecode + CryptMsgUpdate  -> parse as a PKCS#7 message.
    3. CMSG_SIGNER_COUNT_PARAM                 -> confirm a SignerInfo parsed.
    4. CMSG_CERT_PARAM (index 0)               -> pull the embedded signer cert.
    5. CryptMsgControl(CMSG_CTRL_VERIFY_SIGNATURE, cert's public key)
                                               -> the decisive check: does W2K's
          RSA verify accept the signature?  OK  => signature is valid on W2K, so
          NOSIGNATURE is a certificate-chain / trust issue.  FAIL => W2K rejects
          the signature bytes themselves (digest/attrs/padding).

  Pass the catalog path as argv[1]; defaults to the installed ExWrapper catalog
  (exwrapsys.cat in the system folder's CatRoot store).
  Freestanding / CRT-free (entry "start"), like the rest of the suite.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) LPWSTR WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) void  *WINAPI GetProcAddress(HANDLE, const char *);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT);
__declspec(dllimport) int    WINAPI MessageBoxW(HANDLE, LPCWSTR, LPCWSTR, UINT);
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) UINT   WINAPI GetSystemDirectoryW(LPWSTR, UINT);

#define GENERIC_READ_     0x80000000u
#define FILE_SHARE_READ_  1u
#define OPEN_EXISTING_    3u

typedef HANDLE (WINAPI *PFN_MsgOpenDecode)(DWORD, DWORD, DWORD, void *, void *, void *);
typedef BOOL   (WINAPI *PFN_MsgUpdate)(HANDLE, const BYTE *, DWORD, BOOL);
typedef BOOL   (WINAPI *PFN_MsgGetParam)(HANDLE, DWORD, DWORD, void *, DWORD *);
typedef BOOL   (WINAPI *PFN_MsgControl)(HANDLE, DWORD, DWORD, const void *);
typedef BOOL   (WINAPI *PFN_MsgClose)(HANDLE);
typedef const void * (WINAPI *PFN_CertCreateCtx)(DWORD, const BYTE *, DWORD);
typedef BOOL   (WINAPI *PFN_CertFreeCtx)(const void *);
typedef HANDLE (WINAPI *PFN_CertOpenStore)(const char *, DWORD, void *, DWORD, const void *);
typedef const void * (WINAPI *PFN_CertEnumCerts)(HANDLE, const void *);
typedef BOOL   (WINAPI *PFN_CertCloseStore)(HANDLE, DWORD);
typedef BOOL   (WINAPI *PFN_CertGetChain)(HANDLE, const void *, void *, HANDLE, void *, DWORD, void *, const void **);
typedef void   (WINAPI *PFN_CertFreeChain)(const void *);

#define CERT_STORE_PROV_SYSTEM_W_   ((const char *)10)
#define CERT_SYSTEM_STORE_LOCAL_MACHINE_ 0x00020000
/* CERT_CONTEXT: pbCertEncoded at +4, cbCertEncoded at +8 (Win32). */
#define CERTCTX_PBENC_OFF   4
#define CERTCTX_CBENC_OFF   8

#define X509_ASN_ENCODING_          0x00000001
#define PKCS_7_ASN_ENCODING_        0x00010000
#define CMSG_SIGNER_COUNT_PARAM     5
#define CMSG_CERT_PARAM             12
#define CMSG_CTRL_VERIFY_SIGNATURE  1
/* CERT_CONTEXT.pCertInfo at +12; CERT_INFO.SubjectPublicKeyInfo at +56 (Win32). */
#define CERTCTX_PCERTINFO_OFF   12
#define CERTINFO_SPKI_OFF       56

static WCHAR g_msg[2048];
static BYTE  g_file[65536];
static BYTE  g_cert[8192];

static void SCat(WCHAR *d, ULONG *p, const WCHAR *s){ while(*s) d[(*p)++]=*s++; d[*p]=0; }
static void SDec(WCHAR *d, ULONG *p, DWORD v){
    WCHAR r[16]; ULONG n=0; if(!v)r[n++]=L'0'; while(v){r[n++]=(WCHAR)(L'0'+v%10);v/=10;}
    while(n) d[(*p)++]=r[--n]; d[*p]=0;
}
static void SHex(WCHAR *d, ULONG *p, DWORD u){
    int sh; SCat(d,p,L"0x");
    for(sh=28;sh>=0;sh-=4) d[(*p)++]=L"0123456789ABCDEF"[(u>>sh)&0xF]; d[*p]=0;
}

void start(void)
{
    WCHAR *cmd = GetCommandLineW();
    static WCHAR path[600];
    ULONG p = 0;
    HANDLE crypt32, hFile, hMsg;
    PFN_MsgOpenDecode pOpen;
    PFN_MsgUpdate     pUpd;
    PFN_MsgGetParam   pGet;
    PFN_MsgControl    pCtrl;
    PFN_MsgClose      pClose;
    PFN_CertCreateCtx pMkCert;
    PFN_CertFreeCtx   pFreeCert;
    DWORD cbRead = 0;
    DWORD certLen = 0;        /* length of the embedded signer cert (carried below) */

    {
        WCHAR *q=cmd, *arg=0;
        if(*q==L'"'){q++;while(*q&&*q!=L'"')q++;if(*q)q++;} else {while(*q&&*q!=L' ')q++;}
        while(*q==L' ')q++;
        if(*q){if(*q==L'"')q++;arg=q;{WCHAR*e=arg;while(*e&&*e!=L'"')e++;*e=0;}}
        /* No argument: this installation's catalog in the catalog store of the
           system folder, which GetSystemDirectoryW names on every drive and
           Windows folder (WINNT, Windows, ...). */
        {ULONG a=0; if(arg&&*arg) SCat(path,&a,arg);
         else { a = GetSystemDirectoryW(path, 400);
                if (a == 0 || a >= 400) { MessageBoxW(0,L"system folder unknown",L"catq",0); ExitProcess(1); }
                SCat(path,&a,L"\\CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\exwrapsys.cat"); }}
    }

    crypt32 = LoadLibraryW(L"crypt32.dll");
    if(!crypt32){ MessageBoxW(0,L"crypt32.dll not found",L"catq",0); ExitProcess(1); }
    pOpen     = (PFN_MsgOpenDecode)GetProcAddress(crypt32,"CryptMsgOpenToDecode");
    pUpd      = (PFN_MsgUpdate)    GetProcAddress(crypt32,"CryptMsgUpdate");
    pGet      = (PFN_MsgGetParam)  GetProcAddress(crypt32,"CryptMsgGetParam");
    pCtrl     = (PFN_MsgControl)   GetProcAddress(crypt32,"CryptMsgControl");
    pClose    = (PFN_MsgClose)     GetProcAddress(crypt32,"CryptMsgClose");
    pMkCert   = (PFN_CertCreateCtx)GetProcAddress(crypt32,"CertCreateCertificateContext");
    pFreeCert = (PFN_CertFreeCtx)  GetProcAddress(crypt32,"CertFreeCertificateContext");
    if(!pOpen||!pUpd||!pGet||!pCtrl||!pMkCert){ MessageBoxW(0,L"crypt32 exports missing",L"catq",0); ExitProcess(1); }

    SCat(g_msg,&p,L"Catalog: "); SCat(g_msg,&p,path); SCat(g_msg,&p,L"\n\n");

    hFile = CreateFileW(path, GENERIC_READ_, FILE_SHARE_READ_, 0, OPEN_EXISTING_, 0, 0);
    if(hFile==(HANDLE)(LONG_PTR)-1){ SCat(g_msg,&p,L"cannot open catalog file"); MessageBoxW(0,g_msg,L"catq",0); ExitProcess(2); }
    ReadFile(hFile, g_file, sizeof(g_file), &cbRead, 0);
    CloseHandle(hFile);
    SCat(g_msg,&p,L"read "); SDec(g_msg,&p,cbRead); SCat(g_msg,&p,L" bytes\n");

    hMsg = pOpen(X509_ASN_ENCODING_|PKCS_7_ASN_ENCODING_, 0, 0, 0, 0, 0);
    if(!hMsg){ SCat(g_msg,&p,L"CryptMsgOpenToDecode FAILED err="); SHex(g_msg,&p,GetLastError());
               MessageBoxW(0,g_msg,L"catq",0); ExitProcess(3); }
    if(!pUpd(hMsg, g_file, cbRead, 1)){
        SCat(g_msg,&p,L"CryptMsgUpdate FAILED err="); SHex(g_msg,&p,GetLastError());
        SCat(g_msg,&p,L"\n(W2K's PKCS#7 parser rejects the catalog structure)");
        MessageBoxW(0,g_msg,L"catq",0); ExitProcess(3);
    }
    SCat(g_msg,&p,L"CryptMsgUpdate OK (parsed as PKCS#7)\n");

    {
        DWORD signers=0, cb=sizeof(signers);
        if(pGet(hMsg, CMSG_SIGNER_COUNT_PARAM, 0, &signers, &cb))
            { SCat(g_msg,&p,L"signer count = "); SDec(g_msg,&p,signers); SCat(g_msg,&p,L"\n"); }
        else { SCat(g_msg,&p,L"SIGNER_COUNT FAILED err="); SHex(g_msg,&p,GetLastError()); SCat(g_msg,&p,L"\n"); }
    }

    /* pull embedded cert[0] and verify the signature against its public key */
    {
        DWORD cbCert = sizeof(g_cert);
        if(pGet(hMsg, CMSG_CERT_PARAM, 0, g_cert, &cbCert)){
            const void *certCtx = pMkCert(X509_ASN_ENCODING_|PKCS_7_ASN_ENCODING_, g_cert, cbCert);
            certLen = cbCert;        /* carry to the ROOT-store presence check */
            SCat(g_msg,&p,L"embedded cert[0] = "); SDec(g_msg,&p,cbCert); SCat(g_msg,&p,L" bytes\n");
            if(certCtx){
                /* CMSG_CTRL_VERIFY_SIGNATURE takes the signer's CERT_INFO pointer
                   (issuer+serial identify the signer; its SubjectPublicKeyInfo
                   verifies the signature) -- i.e. pCertContext->pCertInfo. */
                BYTE *pCertInfo = *(BYTE **)((BYTE *)certCtx + CERTCTX_PCERTINFO_OFF);
                BOOL ok = pCtrl(hMsg, 0, CMSG_CTRL_VERIFY_SIGNATURE, pCertInfo);
                SCat(g_msg,&p,L"\nVERIFY_SIGNATURE = ");
                if(ok) SCat(g_msg,&p,L"OK\n>> signature is VALID on W2K crypto.\n"
                                     L">> NOSIGNATURE is a CERT-CHAIN / trust issue.");
                else { DWORD e=GetLastError(); SCat(g_msg,&p,L"FAILED err="); SHex(g_msg,&p,e);
                       if(e==0x80090006u) SCat(g_msg,&p,L" NTE_BAD_SIGNATURE");
                       else if(e==0x80091004u) SCat(g_msg,&p,L" CRYPT_E_BAD_MSG");
                       else if(e==0x8009100eu) SCat(g_msg,&p,L" CRYPT_E_NO_SIGNER");
                       else if(e==0x80090004u) SCat(g_msg,&p,L" NTE_BAD_DATA");
                       SCat(g_msg,&p,L"\n>> W2K REJECTS the signature bytes themselves."); }
                if(pFreeCert) pFreeCert(certCtx);
            } else { SCat(g_msg,&p,L"CertCreateCertificateContext FAILED err="); SHex(g_msg,&p,GetLastError()); }
        } else { SCat(g_msg,&p,L"CMSG_CERT_PARAM FAILED err="); SHex(g_msg,&p,GetLastError());
                 SCat(g_msg,&p,L"\n(no embedded cert reachable)"); }
    }

    if(pClose) pClose(hMsg);

    /* Is our signer certificate actually present in the machine ROOT store?
       (If not, the chain cannot be trusted regardless of signature validity.) */
    {
        PFN_CertOpenStore  pOpenSt = (PFN_CertOpenStore) GetProcAddress(crypt32,"CertOpenStore");
        PFN_CertEnumCerts  pEnum   = (PFN_CertEnumCerts) GetProcAddress(crypt32,"CertEnumCertificatesInStore");
        PFN_CertCloseStore pCloseSt= (PFN_CertCloseStore)GetProcAddress(crypt32,"CertCloseStore");
        DWORD cbCert = certLen;   /* g_cert still holds the embedded cert bytes */
        if(pOpenSt && pEnum && cbCert){
            HANDLE hRoot = pOpenSt(CERT_STORE_PROV_SYSTEM_W_, 0, 0,
                                   CERT_SYSTEM_STORE_LOCAL_MACHINE_, L"ROOT");
            SCat(g_msg,&p,L"\n\nROOT store: ");
            if(!hRoot){ SCat(g_msg,&p,L"open FAILED err="); SHex(g_msg,&p,GetLastError()); }
            else {
                const void *c = 0; int found = 0, total = 0;
                while((c = pEnum(hRoot, c)) != 0){
                    DWORD cb = *(DWORD *)((BYTE *)c + CERTCTX_CBENC_OFF);
                    BYTE *pb = *(BYTE **)((BYTE *)c + CERTCTX_PBENC_OFF);
                    total++;
                    if(cb == cbCert){ DWORD k=0; while(k<cb && pb[k]==g_cert[k]) k++; if(k==cb){found=1;} }
                }
                SCat(g_msg,&p, found ? L"our cert IS present " : L"our cert NOT present ");
                SCat(g_msg,&p,L"(of "); SDec(g_msg,&p,(DWORD)total); SCat(g_msg,&p,L" roots)");
                if(pCloseSt) pCloseSt(hRoot, 0);
            }
        }
    }

    /* Build the signer cert's chain and report its trust status. The catalog
       policy provider maps a chain that will not build/trust to NOSIGNATURE, so
       dwErrorStatus tells us the real reason (untrusted root, partial chain,
       bad usage, not-time-valid...). */
    {
        PFN_CertGetChain  pChain = (PFN_CertGetChain) GetProcAddress(crypt32,"CertGetCertificateChain");
        PFN_CertFreeChain pFreeCh= (PFN_CertFreeChain)GetProcAddress(crypt32,"CertFreeCertificateChain");
        if(pChain && certLen){
            const void *certCtx = pMkCert(X509_ASN_ENCODING_|PKCS_7_ASN_ENCODING_, g_cert, certLen);
            if(certCtx){
                /* CERT_CHAIN_PARA: cbSize + RequestedUsage(CERT_USAGE_MATCH).
                   16 bytes, zeroed => match any usage. */
                DWORD chainPara[4]; const void *ctx = 0;
                chainPara[0]=16; chainPara[1]=0; chainPara[2]=0; chainPara[3]=0;
                if(pChain(0, certCtx, 0, 0, chainPara, 0, 0, &ctx) && ctx){
                    DWORD errStatus = *(DWORD *)((BYTE *)ctx + 4);   /* TrustStatus.dwErrorStatus */
                    SCat(g_msg,&p,L"\nchain dwErrorStatus = "); SHex(g_msg,&p,errStatus);
                    if(errStatus==0) SCat(g_msg,&p,L"  (chain OK/trusted)");
                    else {
                        if(errStatus & 0x00000001u) SCat(g_msg,&p,L" NOT_TIME_VALID");
                        if(errStatus & 0x00000008u) SCat(g_msg,&p,L" NOT_SIG_VALID");
                        if(errStatus & 0x00000010u) SCat(g_msg,&p,L" NOT_VALID_FOR_USAGE");
                        if(errStatus & 0x00000020u) SCat(g_msg,&p,L" UNTRUSTED_ROOT");
                        if(errStatus & 0x00000040u) SCat(g_msg,&p,L" REVOCATION_UNKNOWN");
                        if(errStatus & 0x00000100u) SCat(g_msg,&p,L" IS_CYCLIC");
                        if(errStatus & 0x00010000u) SCat(g_msg,&p,L" PARTIAL_CHAIN");
                    }
                    if(pFreeCh) pFreeCh(ctx);
                } else { SCat(g_msg,&p,L"\nCertGetCertificateChain FAILED err="); SHex(g_msg,&p,GetLastError()); }
                if(pFreeCert) pFreeCert(certCtx);
            }
        }
    }

    MessageBoxW(0,g_msg,L"catq",0);
    ExitProcess(0);
}
