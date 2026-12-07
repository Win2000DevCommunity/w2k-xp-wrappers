/*===========================================================================
  slpop.c -- reproduce, in isolation, the Office 2010 "Installing PIDKEY"
  failure (setup error 25004 / SL_E_INVALID_PRODUCT_KEY 0xC004F050) that the
  real installer hits inside its CAInstallLicenses custom action.

  WHY THIS EXISTS
  ---------------
  The full Office setup takes ~50 minutes and is flaky under the qemu gdb stub
  (it frequently never reaches the license-install step before the debug
  window closes). But the failing operation is a single Software Licensing
  client call -- SLInstallProofOfPurchase -- that RPCs into the already-running
  osppsvc, where OSPPOBJS.DLL runs the handler at RVA 0x64591 (base
  0x6f000000). The SPP token store on this machine is ALREADY populated
  (TOKENS.DAT ~2.4 MB, containing the pkeyconfig and all product licenses),
  so we do not need setup at all to reproduce the failure: we just open an
  SPP handle and install the product key ourselves, in well under a second.

  This makes the failure reproducible on demand and fast enough to capture
  under a hardware-breakpoint debugger without the VM's execution slowdown
  mattering.

  WHAT IT DOES
  ------------
    1. LoadLibrary OSPPC.DLL (SL* client API) and OSPPCEXT.DLL (SLInitialize).
       Both are resolved at run time -- this EXE imports only kernel32, so it
       is freestanding and needs no CRT.
    2. SLInitialize(), then SLOpen() to obtain the SPP context handle. (On this
       build SLOpen now succeeds "asis": osppsvc runs as the real S-1-5-20 and
       the ExRpcrt4 port-security shim lets the authenticated bind through.)
    3. For each candidate product key, call:
         - SLInstallProofOfPurchase(h, "msft:rm/algorithm/pkey/2005", key,...)
           -- the exact call setup makes; the one that returns 0xC004F050.
         - SLGetPKeyId(...) on the same key, which only DECODES the key to its
           PKey GUID without matching it against the pkeyconfig. Comparing the
           two separates "key cannot be parsed/decoded" (both fail the same
           way) from "key decodes fine but matches no installed pkeyconfig
           entry" (SLGetPKeyId succeeds, SLInstallProofOfPurchase returns
           0xC004F050) -- the latter being the degenerate empty-match path we
           traced in OSPPOBJS.

  Candidate keys:
    - VYBBJ-TRJPB-QFQRF-QFT4D-H3GVB : the published Office 2010 Professional
      Plus KMS client setup key (what a no-PIDKEY volume config installs).
    - GW7DD-7JXDP-6QPP4-6VBVB-6FBT6 : the key present in this image's
      OICONFIG.XML, kept as a cross-check.

  All results (HRESULTs and the returned PKey GUIDs) go to COM1 and to
  C:\SLPOP.TXT. Nothing here is Windows-2000-version specific; paths are the
  fixed install location of the Office SPP binaries.
===========================================================================*/
#include "excore.h"

/* --- the few kernel32 primitives we need, imported directly --------------- */
__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI FlushFileBuffers(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE,LPVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE,PDWORD);
#ifdef SLPOP_PKEY_PAUSE
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
/* Set by an attached debugger (`set var g_slGdbRelease=1`) to end the pre-call pause early. */
static volatile LONG g_slGdbRelease = 0;
#endif

#define GENERIC_READ  0x80000000UL
#define OPEN_EXISTING 3UL

#define GENERIC_WRITE 0x40000000UL
#define CREATE_ALWAYS 2UL
#define FILE_SHARE_RW 3UL
#define OSPP_DIR "C:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\"

/* A SLID is a 16-byte GUID; the PKey ID is returned as one. */
typedef struct { BYTE b[16]; } SLID;

static HANDLE g_log, g_com;

static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static void emit(const char*s){DWORD w;
    if(g_log){WriteFile(g_log,s,slen(s),&w,0);FlushFileBuffers(g_log);}
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)WriteFile(g_com,s,slen(s),&w,0);}
static char* putdec(char*p,DWORD v){char t[12];int i=10;t[11]=0;if(!v){*p++='0';return p;}
    while(v&&i>=0){t[i--]="0123456789"[v%10];v/=10;}while(t[++i])*p++=t[i];return p;}
static char* puthex(char*p,DWORD v){int i;*p++='0';*p++='x';
    for(i=28;i>=0;i-=4)*p++="0123456789abcdef"[(v>>i)&0xf];return p;}
static char* putwstr(char* p,const WCHAR* w){int n=0;
    while(w[n]&&n<64){WCHAR c=w[n++];*p++=(char)((c>=32&&c<127)?c:'?');}return p;}
static char* putguid(char* p,const SLID* g){int i;
    for(i=0;i<16;i++){*p++="0123456789abcdef"[(g->b[i]>>4)&0xf];*p++="0123456789abcdef"[g->b[i]&0xf];
        if(i==3||i==5||i==7||i==9)*p++='-';}return p;}

/* SL* client entry points (all __stdcall). */
typedef LONG (WINAPI *PFN_SLInitialize)(VOID);
typedef LONG (WINAPI *PFN_SLOpen)(PVOID*);
typedef LONG (WINAPI *PFN_SLKeyCall)(PVOID hSLC, PCWSTR pwszAlg, PCWSTR pwszKey,
                                     UINT cbData, const BYTE* pbData, SLID* pPKeyId);
/* SLInstallLicense(hSLC, cbLicenseBlob, pbLicenseBlob, &slidLicense): installs an XrML
   license token (.xrm-ms) -- used to (re)register the SPP pkey-algorithm plugin manifest
   and the pkeyconfig so the osppsvc we created standalone can resolve the pkey algorithm,
   exactly as the installer's CAInstallLicenses does before it calls proof-of-purchase. */
typedef LONG (WINAPI *PFN_SLInstallLicense)(PVOID hSLC, UINT cb, const BYTE* pb, SLID* pId);
/* SLRegisterPlugin(hSLC, pPluginId, pPluginType): the SPP client call that writes the
   HKLM\...\OfficeSoftwareProtectionPlatform\Plugins registration so osppsvc loads the pkey
   algorithm plugin (osppobjs.dll). OSPPC.DLL's stub is __stdcall with ret 0xc -> exactly three
   args, the two trailing ones both SLIDs (no DLL path; the installed signed manifest already
   names osppobjs.dll + its SHA-256). This is what the installer's CAInstallSppPlugin uses;
   installing the manifest license alone does NOT create the registry registration. */
typedef LONG (WINAPI *PFN_SLRegisterPlugin)(PVOID hSLC, const SLID* pPluginId, const SLID* pPluginType);

/* A license-install input: a file path on the target plus a human label for the log. */
typedef struct { const char* path; const char* label; } LICFILE;

#define PKEY_ALG L"msft:rm/algorithm/pkey/2005"

/* Candidate product keys, NUL-terminated list. */
static const WCHAR* const g_keys[] = {
    L"VYBBJ-TRJPB-QFQRF-QFT4D-H3GVB",
    L"GW7DD-7JXDP-6QPP4-6VBVB-6FBT6",
    0
};

static void logcall(const char* label, LONG hr, const SLID* id, int haveId){
    char line[160]; char* p = line;
    while(*label)*p++=*label++;
    {const char* s=" => "; while(*s)*p++=*s++;}
    p=puthex(p,(DWORD)hr);
    if(haveId){const char* s="  pkeyId="; while(*s)*p++=*s++; p=putguid(p,id);}
    *p++='\r';*p++='\n';*p=0; emit(line);
}

/* Read a .xrm-ms license file and (re)install it via SLInstallLicense; log the HRESULT.
   Used to restore the SPP pkey-algorithm plugin registration that CLRSPP.REG wipes, so the
   standalone-created osppsvc can resolve "msft:rm/algorithm/pkey/2005" the way the running
   installer can. */
static void install_lic(PFN_SLInstallLicense fn, PVOID h, const LICFILE* lf, SLID* outId)
{
    /* Big enough for the largest blob we install: pkeyconfig-office.xrm-ms is ~700 KB
       (the plugin manifest is only ~11 KB). A short read would truncate the signed blob
       and SLInstallLicense would reject it, so the buffer must exceed the whole file. */
    static BYTE buf[786432];            /* 768 KB: covers the ~716 KB pkeyconfig with margin */
    HANDLE f; DWORD sz, rd = 0; SLID id; int b; LONG r;
    char line[192]; char* p; const char* s;
    if (!fn) { emit("  SLInstallLicense export not found\r\n"); return; }
    f = CreateFileA(lf->path, GENERIC_READ, FILE_SHARE_RW, 0, OPEN_EXISTING, 0, 0);
    if (f == (HANDLE)(LONG_PTR)-1) {
        p = line; s = "  license OPEN FAILED: "; while (*s) *p++ = *s++;
        s = lf->label; while (*s) *p++ = *s++; *p++='\r'; *p++='\n'; *p=0; emit(line); return;
    }
    sz = GetFileSize(f, 0); if (sz > sizeof(buf)) sz = sizeof(buf);
    ReadFile(f, buf, sz, &rd, 0); CloseHandle(f);
    for (b = 0; b < 16; b++) id.b[b] = 0;
    r = fn(h, rd, buf, &id);
    p = line; s = "  SLInstallLicense("; while (*s) *p++ = *s++;
    s = lf->label; while (*s) *p++ = *s++; *p++=','; *p++=' ';
    p = putdec(p, rd); s = " bytes) => "; while (*s) *p++ = *s++;
    p = puthex(p, (DWORD)r);
    { const char* t = "  installedSLID="; while (*t) *p++ = *t++; p = putguid(p, &id); }
    *p++='\r'; *p++='\n'; *p=0; emit(line);
    if (outId) { for (b = 0; b < 16; b++) outId->b[b] = id.b[b]; }
}

void start(void)
{
    HMODULE oc, oe;
    PFN_SLInitialize slinit;
    PFN_SLOpen       slopen;
    PFN_SLKeyCall    slpop, slgetid;
    PVOID h=0; LONG r; int ki;

    g_com=CreateFileA("COM1",GENERIC_WRITE,0,0,3,0,0);
    g_log=CreateFileA("C:\\SLPOP.TXT",GENERIC_WRITE,FILE_SHARE_RW,0,CREATE_ALWAYS,0,0);
    emit("=== SLInstallProofOfPurchase reproduction (slpop) ===\r\n");

    oc=LoadLibraryA(OSPP_DIR "OSPPC.DLL");
    oe=LoadLibraryA(OSPP_DIR "OSPPCEXT.DLL");
    if(!oc||!oe){emit("osppc/osppcext load failed\r\n");
        if(g_log)CloseHandle(g_log);ExitProcess(1);}

    slinit =(PFN_SLInitialize)GetProcAddress(oe,"SLInitialize");
    slopen =(PFN_SLOpen)      GetProcAddress(oc,"SLOpen");
    slpop  =(PFN_SLKeyCall)   GetProcAddress(oc,"SLInstallProofOfPurchase");
    slgetid=(PFN_SLKeyCall)   GetProcAddress(oc,"SLGetPKeyId");

    if(slinit){r=slinit(); logcall("SLInitialize", r, 0, 0);}
    if(!slopen){emit("SLOpen not found\r\n"); if(g_log)CloseHandle(g_log); ExitProcess(2);}
    r=slopen(&h); logcall("SLOpen", r, 0, 0);
    if(r<0 || !h){emit("SLOpen failed -- cannot continue\r\n");
        if(g_log)CloseHandle(g_log); ExitProcess(3);}

    /* (Re)register the SPP pkey-algorithm plugin before the pkey calls. Between runs the
       reset step deletes HKLM\...\OfficeSoftwareProtectionPlatform, which drops the plugin
       registration, so a standalone osppsvc cannot resolve the pkey algorithm and the key
       calls fail client-side (0xC004F016 / 0xC004F014) without ever reaching the match
       handler. Re-installing the signed plugin manifest restores that registration -- the
       same effect the installer's CAInstallSppPlugin/CAInstallLicenses have. */
    {
        PFN_SLInstallLicense slil = (PFN_SLInstallLicense)GetProcAddress(oc,"SLInstallLicense");
        static const LICFILE manifest =
            { OSPP_DIR "osppobjs-spp-plugin-manifest-signed.xrm-ms", "plugin-manifest" };
        SLID manifestInstalledId;
        emit("-- (re)installing SPP pkey plugin manifest --\r\n");
        install_lic(slil, h, &manifest, &manifestInstalledId);

        /* Install the product-key configuration (pkeyconfig-office.xrm-ms) from the Office
           source, which this run mounts as E:. The plugin manifest above registers the pkey
           ALGORITHM, but the client still cannot DECODE a product key to its PKey GUID
           (SLGetPKeyId => 0xC004F014, "pkey not available") until the signed pkeyconfig -- the
           table of key ranges -> SKU IDs -- is installed into the store. That is the other
           half of what the installer's CAInstallLicenses does before proof-of-purchase. With
           both present, the key calls should reach the osppsvc match handler (OSPPOBJS RVA
           0x64591) instead of failing client-side -- which is exactly the server-side path we
           want to reproduce and capture. The blob is ~700 KB; install_lic's buffer is sized
           for it. */
        {
            static const LICFILE pkeycfg =
                { "E:\\OFF\\ProPlus.WW\\pkeyconfig-office.xrm-ms", "pkeyconfig" };
            emit("-- installing pkeyconfig (key ranges) from Office source E: --\r\n");
            install_lic(slil, h, &pkeycfg, 0);
        }

        /* Register the pkey-algorithm plugin so osppsvc loads osppobjs.dll. Installing the
           manifest license (above) does NOT create the HKLM\...\Plugins registration -- that is
           SLRegisterPlugin's job. The call takes two SLIDs whose roles we probe here: the plugin
           module id from the manifest ({ba38975c-...}), the manifest's XrML license id
           ({c57bd9f9-...}), and the SLID the store returned when the manifest was installed. We
           try the plausible (pPluginId, pPluginType) orderings and log each HRESULT; a 0x0 means
           the plugin is now registered and the pkey calls below should reach the match handler. */
        {
            PFN_SLRegisterPlugin slreg = (PFN_SLRegisterPlugin)GetProcAddress(oc,"SLRegisterPlugin");
            /* GUIDs in little-endian in-memory (GUID) byte order. */
            static const SLID pluginModuleId =        /* {ba38975c-7786-44bc-b924-147c77920328} */
                {{0x5c,0x97,0x38,0xba, 0x86,0x77, 0xbc,0x44, 0xb9,0x24,0x14,0x7c,0x77,0x92,0x03,0x28}};
            static const SLID manifestLicenseId =     /* {c57bd9f9-4e60-4648-80c8-a9552aed04d1} */
                {{0xf9,0xd9,0x7b,0xc5, 0x60,0x4e, 0x48,0x46, 0x80,0xc8,0xa9,0x55,0x2a,0xed,0x04,0xd1}};
            if (!slreg) emit("  SLRegisterPlugin export not found\r\n");
            else {
                struct { const char* label; const SLID* a; const SLID* b; } probe[] = {
                    { "(moduleId, installedSLID)", &pluginModuleId, &manifestInstalledId },
                    { "(moduleId, licenseId)",     &pluginModuleId, &manifestLicenseId },
                    { "(installedSLID, moduleId)", &manifestInstalledId, &pluginModuleId },
                    { "(licenseId, moduleId)",     &manifestLicenseId, &pluginModuleId },
                };
                int i;
                for (i = 0; i < 4; i++) {
                    LONG rr = slreg(h, probe[i].a, probe[i].b);
                    char ln[96]; char* q = ln; const char* s = "  SLRegisterPlugin";
                    while(*s)*q++=*s++; s=probe[i].label; while(*s)*q++=*s++;
                    s=" => "; while(*s)*q++=*s++; q=puthex(q,(DWORD)rr);
                    *q++='\r';*q++='\n';*q=0; emit(ln);
                    if (rr == 0) { emit("  ^ SLRegisterPlugin SUCCEEDED\r\n"); break; }
                }
            }
        }
    }

#ifdef SLPOP_PKEY_PAUSE
    /* Debug window: pause right before the proof-of-purchase call so an external gdb (attached
       to the qemu stub) can arm hardware breakpoints on the OSPPOBJS match handler
       (base 0x6f000000: 0x6f064591 et al). By now osppsvc has already loaded OSPPOBJS to
       process the license installs above, so that code is mapped and the breakpoints will
       fire on the SLInstallProofOfPurchase call below -- without the TB-chaining slowdown
       affecting anything but the handler itself. The capture harness polls COM1 for the READY
       marker, attaches gdb, then releases us (or we fall through after the timeout). */
    emit("SLPOP-PKEY-READY (attach gdb now)\r\n");
    { int i; for(i=0;i<80 && g_slGdbRelease==0;i++) Sleep(500); }   /* up to ~40s */
    emit("SLPOP-PKEY-GO\r\n");
#endif

    for(ki=0; g_keys[ki]; ki++){
        SLID id; int b;
        char hdr[96]; char* p=hdr; const char* s="-- key ";
        while(*s)*p++=*s++; p=putwstr(p,g_keys[ki]); *p++=' ';*p++='-';*p++='-';
        *p++='\r';*p++='\n';*p=0; emit(hdr);

        /* The exact call the installer makes (and the one that fails 0xC004F050). */
        for(b=0;b<16;b++) id.b[b]=0;
        if(slpop){ r=slpop(h, PKEY_ALG, g_keys[ki], 0, 0, &id);
                   logcall("  SLInstallProofOfPurchase", r, &id, 1); }
        else emit("  SLInstallProofOfPurchase not found\r\n");

        /* Decode-only comparison: does the key parse to a PKey GUID at all? */
        for(b=0;b<16;b++) id.b[b]=0;
        if(slgetid){ r=slgetid(h, PKEY_ALG, g_keys[ki], 0, 0, &id);
                     logcall("  SLGetPKeyId", r, &id, 1); }
        else emit("  SLGetPKeyId not found\r\n");
    }

    emit("=== done ===\r\n");
    if(g_log)CloseHandle(g_log);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)CloseHandle(g_com);
    ExitProcess(0);
}
