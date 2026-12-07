/*===========================================================================
  sddltest.c -- determine why Office 2010's osppcext.dll!SLInitialize fails on
  Windows 2000 with 0x80070057 (E_INVALIDARG).

  SLInitialize builds the security descriptors for the SPP token store and its
  policy-cache registry key from three SDDL strings embedded in osppcext.dll:

     D:PAI(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)(A;OICI;KA;;;S-1-5-20)(A;OICI;GR;;;WD)
     D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;SDGRGW;;;S-1-5-20)(A;OICI;GR;;;WD)
     D:PAI(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)(A;OICI;KA;;;S-1-5-20)(A;OICI;KR;;;WD)

  The DACL control flags are "PAI" = P (SE_DACL_PROTECTED) + AI
  (SE_DACL_AUTO_INHERITED). The "AI" (and "AR") flags were introduced to SDDL in
  Windows XP; Windows 2000's ConvertStringSecurityDescriptorToSecurityDescriptorW
  understands only "P". This test confirms, on the running system, exactly which
  token the W2K parser rejects and that dropping "AI" yields an accepted string
  with an identical DACL -- the basis for the ExWrapper SDDL-compatibility shim.

  Reports each case ("ret", and GetLastError on failure) to COM1 and
  C:\SDDLTEST.TXT. Freestanding, no CRT.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE);

#define GENERIC_WRITE 0x40000000UL
#define CREATE_ALWAYS 2UL
#define FILE_SHARE_RW 3UL
#define SDDL_REVISION_1 1UL

/* ConvertStringSecurityDescriptorToSecurityDescriptorW -- present on Windows
   2000, resolved at run time so this test needs no advapi32 import. */
typedef BOOL (WINAPI *PFN_Convert)(const WCHAR*, DWORD, PVOID*, PULONG);

static HANDLE g_log, g_com;
static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static void emit(const char*s){
    DWORD w;
    if(g_log)WriteFile(g_log,s,slen(s),&w,0);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)WriteFile(g_com,s,slen(s),&w,0);
}
static char* putnum(char*p, DWORD v){
    char t[12]; int i=10; t[11]=0;
    if(!v){*p++='0';return p;}
    while(v&&i>=0){t[i--]="0123456789"[v%10];v/=10;}
    while(t[++i]) *p++=t[i];
    return p;
}
static char* puthex(char*p, DWORD v){
    int i; *p++='0'; *p++='x';
    for(i=28;i>=0;i-=4)*p++="0123456789abcdef"[(v>>i)&0xf];
    return p;
}

/* Run one SDDL string through the parser and report the outcome. */
static void test_one(PFN_Convert convert, const char* label, const WCHAR* sddl)
{
    char line[160]; char* p = line;
    PVOID sd = 0; ULONG sz = 0;
    BOOL ok = convert(sddl, SDDL_REVISION_1, &sd, &sz);
    DWORD gle = ok ? 0 : GetLastError();

    const char* c = label;
    while(*c) *p++ = *c++;
    *p++=':'; *p++=' ';
    if(ok){
        const char* s="OK (accepted)"; while(*s)*p++=*s++;
        if(sd) LocalFree((HANDLE)sd);
    } else {
        const char* s="FAILED gle="; while(*s)*p++=*s++;
        p = putnum(p, gle);
        *p++=' '; *p++='('; p = puthex(p, 0x80070000UL | (gle & 0xffff)); *p++=')';
    }
    *p++='\r'; *p++='\n'; *p=0;
    emit(line);
}

void start(void)
{
    HMODULE adv;
    PFN_Convert convert;

    g_com = CreateFileA("COM1", GENERIC_WRITE, 0, 0, 3 /*OPEN_EXISTING*/, 0, 0);
    g_log = CreateFileA("C:\\SDDLTEST.TXT", GENERIC_WRITE, FILE_SHARE_RW, 0,
                        CREATE_ALWAYS, 0, 0);

    emit("=== ConvertStringSecurityDescriptorToSecurityDescriptorW on W2K ===\r\n");

    adv = LoadLibraryA("advapi32.dll");
    convert = adv ? (PFN_Convert)GetProcAddress(adv,
                 "ConvertStringSecurityDescriptorToSecurityDescriptorW") : 0;
    if(!convert){ emit("convert API not found\r\n"); if(g_log)CloseHandle(g_log); ExitProcess(1); }

    /* The three SDDLs exactly as osppcext.dll uses them. */
    test_one(convert, "sddl1 full  (D:PAI KA)",
        L"D:PAI(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)(A;OICI;KA;;;S-1-5-20)(A;OICI;GR;;;WD)");
    test_one(convert, "sddl2 full  (D:PAI FA)",
        L"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;SDGRGW;;;S-1-5-20)(A;OICI;GR;;;WD)");
    test_one(convert, "sddl3 full  (D:PAI KR)",
        L"D:PAI(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)(A;OICI;KA;;;S-1-5-20)(A;OICI;KR;;;WD)");

    /* Isolate the DACL control flags: P only vs PAI vs AI only. */
    test_one(convert, "flags P    only",      L"D:P(A;OICI;KA;;;SY)");
    test_one(convert, "flags PAI",            L"D:PAI(A;OICI;KA;;;SY)");
    test_one(convert, "flags AI   only",      L"D:AI(A;OICI;KA;;;SY)");
    test_one(convert, "flags (none)",         L"D:(A;OICI;KA;;;SY)");

    /* Isolate the trustee form: explicit NetworkService SID vs the XP "NS" alias. */
    test_one(convert, "trustee S-1-5-20",     L"D:P(A;OICI;KA;;;S-1-5-20)");
    test_one(convert, "trustee NS alias",     L"D:P(A;OICI;KA;;;NS)");

    /* The proposed fix: sddl1 with the AI flag dropped (DACL is identical). */
    test_one(convert, "sddl1 fixed (D:P KA)",
        L"D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)(A;OICI;KA;;;S-1-5-20)(A;OICI;GR;;;WD)");

    emit("=== done ===\r\n");
    if(g_log)CloseHandle(g_log);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)CloseHandle(g_com);
    ExitProcess(0);
}
