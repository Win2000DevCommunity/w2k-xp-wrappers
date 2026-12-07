/*===========================================================================
  grantsvc.c -- grant the Service-logon right (SeServiceLogonRight) to the
                built-in service accounts LocalService (S-1-5-19) and
                NetworkService (S-1-5-20) in the local LSA policy.

  The augmented MSV1_0 authentication package mints a LocalService /
  NetworkService logon token, but Windows 2000's LSA still enforces the
  per-account Service-logon right before it will honour a service logon: without
  SeServiceLogonRight the logon is rejected and StartService returns 1069
  (ERROR_SERVICE_LOGON_FAILED). Windows XP grants this right to both accounts
  when the OS is installed; Windows 2000 never created the accounts, so it must
  be granted. This is the operational counterpart to the MSV1_0 augmentation and
  needs to run once per machine (the grant persists in the LSA policy).

  Freestanding, no CRT; every API is resolved dynamically from advapi32. Reports
  to COM1 and C:\GRANTSVC.TXT.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);

#define GENERIC_WRITE  0x40000000UL
#define CREATE_ALWAYS  2UL
#define OPEN_EXISTING  3UL
#define POLICY_CREATE_ACCOUNT  0x00000010UL
#define POLICY_LOOKUP_NAMES    0x00000800UL

/* Minimal LSA / SID shapes (layout-compatible with the SDK). */
typedef PVOID LSA_HANDLE;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } LSA_UNICODE_STRING;
typedef struct { ULONG Length; PVOID RootDirectory, ObjectName; ULONG Attributes;
                 PVOID SecurityDescriptor, SecurityQualityOfService; } LSA_OBJECT_ATTRIBUTES;
typedef struct { BYTE Revision, SubAuthorityCount; BYTE IdentifierAuthority[6];
                 DWORD SubAuthority[8]; } SID_FIXED;

typedef LONG (WINAPI *PFN_LsaOpenPolicy)(PVOID, LSA_OBJECT_ATTRIBUTES*, ULONG, LSA_HANDLE*);
typedef LONG (WINAPI *PFN_LsaAddAccountRights)(LSA_HANDLE, PVOID, LSA_UNICODE_STRING*, ULONG);
typedef LONG (WINAPI *PFN_LsaClose)(LSA_HANDLE);

static HANDLE g_file = INVALID_HANDLE_VALUE, g_com = INVALID_HANDLE_VALUE;
static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static char* put(char*d,const char*s){while(*s)*d++=*s++;return d;}
static char* putu(char*d,DWORD v){char t[11];int i=0;if(!v){*d++='0';return d;}while(v){t[i++]=(char)('0'+v%10);v/=10;}while(i)*d++=t[--i];return d;}
static char* puthex(char*d,DWORD v){static const char H[]="0123456789abcdef";int i;d=put(d,"0x");for(i=28;i>=0;i-=4)*d++=H[(v>>i)&0xF];return d;}
static void  emit(const char*s){DWORD w,n=slen(s);if(g_file!=INVALID_HANDLE_VALUE)WriteFile(g_file,s,n,&w,0);if(g_com!=INVALID_HANDLE_VALUE)WriteFile(g_com,s,n,&w,0);}
static DWORD wlen(const WCHAR*s){DWORD n=0;while(s[n])n++;return n;}

/* Build an S-1-5-<rid> SID (NT authority, single sub-authority). */
static void MakeNtSid(SID_FIXED *sid, DWORD rid)
{
    int i;
    sid->Revision = 1; sid->SubAuthorityCount = 1;
    for (i = 0; i < 6; i++) sid->IdentifierAuthority[i] = 0;
    sid->IdentifierAuthority[5] = 5;   /* SECURITY_NT_AUTHORITY */
    sid->SubAuthority[0] = rid;
}

void start(void)
{
    static const WCHAR kRight[] = { 'S','e','S','e','r','v','i','c','e','L','o','g','o','n','R','i','g','h','t',0 };
    HMODULE adv;
    PFN_LsaOpenPolicy       pOpen;
    PFN_LsaAddAccountRights pAdd;
    PFN_LsaClose            pClose;
    LSA_OBJECT_ATTRIBUTES   oa;
    LSA_UNICODE_STRING      right;
    LSA_HANDLE              pol = 0;
    SID_FIXED               sid;
    LONG                    st;
    DWORD                   rid;
    char                    line[160], *p, *z;

    g_file = CreateFileA("C:\\GRANTSVC.TXT", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0x80, 0);
    g_com  = CreateFileA("COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    emit("=== GRANTSVC: grant SeServiceLogonRight to LocalService + NetworkService ===\r\n");

    adv   = LoadLibraryA("advapi32.dll");
    pOpen  = (PFN_LsaOpenPolicy)      GetProcAddress(adv, "LsaOpenPolicy");
    pAdd   = (PFN_LsaAddAccountRights)GetProcAddress(adv, "LsaAddAccountRights");
    pClose = (PFN_LsaClose)           GetProcAddress(adv, "LsaClose");
    if (!pOpen || !pAdd) { emit("LSA policy APIs missing\r\n"); ExitProcess(2); }

    for (z = (char*)&oa; z < (char*)&oa + sizeof(oa); z++) *z = 0;
    oa.Length = sizeof(oa);
    st = pOpen(0, &oa, POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES, &pol);
    if (st != 0 || !pol) {
        p = put(line, "LsaOpenPolicy FAILED NTSTATUS="); p = puthex(p, (DWORD)st);
        p = put(p, "\r\n"); *p = 0; emit(line); ExitProcess(3);
    }

    right.Buffer = (WCHAR*)kRight;
    right.Length = (USHORT)(wlen(kRight) * sizeof(WCHAR));
    right.MaximumLength = (USHORT)(right.Length + sizeof(WCHAR));

    for (rid = 19; rid <= 20; rid++) {
        MakeNtSid(&sid, rid);
        st = pAdd(pol, &sid, &right, 1);
        p = put(line, "  S-1-5-"); p = putu(p, rid);
        p = put(p, " SeServiceLogonRight NTSTATUS="); p = puthex(p, (DWORD)st);
        p = put(p, (st == 0) ? "  [OK]\r\n" : "  [FAIL]\r\n"); *p = 0; emit(line);
    }

    if (pClose) pClose(pol);
    emit("=== GRANTSVC DONE ===\r\n");
    if (g_file != INVALID_HANDLE_VALUE) CloseHandle(g_file);
    if (g_com  != INVALID_HANDLE_VALUE) CloseHandle(g_com);
    ExitProcess(0);
}
