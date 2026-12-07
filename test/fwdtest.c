/*===========================================================================
 * fwdtest.c -- prove that the forwarder exports added to the *system*
 *              kernel32.dll (by tools/extend_pe_exports.py) actually resolve,
 *              at run time, to the ExWrapper implementations.
 *
 * This is the end-to-end counterpart to the static llvm-readobj check. Adding a
 * forwarder export "GetModuleHandleExW -> ExKernel.GetModuleHandleExW" to
 * kernel32 is only useful if the Windows 2000 loader, when a program imports
 * kernel32!GetModuleHandleExW, follows the forwarder into ExKernel.dll and binds
 * our function. Office 2010's setup chain depends on exactly that behaviour for a
 * handful of XP-only APIs that Windows 2000's kernel32/ntdll do not natively
 * export.
 *
 * The test resolves each forwarded name with GetProcAddress against the loaded
 * system kernel32 -- the same resolution the loader performs for a static import
 * -- and then proves two things for every one of them:
 *
 *   (1) the returned entry point is non-NULL, and
 *   (2) it lies *inside the image* of our ExKernel.dll / ExNtdll.dll (not inside
 *       kernel32 itself), which is only possible if the forwarder was followed.
 *
 * Finally it *calls* each function and checks the result is sane, so we know the
 * bound code actually runs. All output goes to COM1 with an "FWD:" prefix, so the
 * existing serial-capture harness picks it up exactly like comptest.
 *
 * Built as a tiny console EXE (no CRT) by build.sh, run from the Startup folder.
 *===========================================================================*/

typedef unsigned short     WORD;
typedef unsigned long      DWORD;
typedef int                BOOL;
typedef void              *HANDLE;
typedef void              *HMODULE;
typedef const char        *LPCSTR;
typedef const unsigned short *LPCWSTR;
typedef char              *LPSTR;
typedef unsigned char      BYTE;
typedef DWORD             *PDWORD;
typedef void              *LPVOID;
typedef const void        *LPCVOID;
typedef unsigned int       UINT;
typedef unsigned long      ULONG;
typedef unsigned short     USHORT;

#define WINAPI    __stdcall
#define INVALID_HANDLE_VALUE ((HANDLE)(long)-1)
#define GENERIC_WRITE 0x40000000UL
#define FILE_SHARE_RW 0x00000003UL
#define OPEN_EXISTING 3
#define NULL ((void*)0)

/* Only functions Windows 2000's kernel32 genuinely exports are imported here. */
__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(LPCSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) void   *WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) void    WINAPI ExitProcess(UINT);

/* ---- the XP-only prototypes we expect to reach through the forwarders ---- */
typedef BOOL  (WINAPI *PFN_GetModuleHandleExW)(DWORD, LPCWSTR, HMODULE*);
typedef BOOL  (WINAPI *PFN_IsWow64Process)(HANDLE, BOOL*);
typedef USHORT(WINAPI *PFN_RtlCaptureStackBackTrace)(ULONG, ULONG, void**, ULONG*);

/* A minimal SLIST_HEADER (8 bytes on x86) and entry, matching the OS layout. */
typedef struct _SLIST_ENTRY { struct _SLIST_ENTRY *Next; } SLIST_ENTRY;
typedef union  _SLIST_HEADER { unsigned __int64 Alignment; struct { SLIST_ENTRY *Next; WORD Depth; WORD Seq; } u; } SLIST_HEADER;
typedef void   (WINAPI *PFN_InitializeSListHead)(SLIST_HEADER*);
typedef SLIST_ENTRY*(WINAPI *PFN_InterlockedPushEntrySList)(SLIST_HEADER*, SLIST_ENTRY*);
typedef SLIST_ENTRY*(WINAPI *PFN_InterlockedPopEntrySList)(SLIST_HEADER*);
typedef WORD   (WINAPI *PFN_QueryDepthSList)(SLIST_HEADER*);

/* ---- tiny COM1 line buffer (same scheme as comptest) --------------------- */
static HANDLE g_com1;
static char   g_lb[512];
static int    g_ln;
static int    g_pass, g_fail;

static void emit(const char *s, int n){ DWORD w; if(g_com1!=INVALID_HANDLE_VALUE) WriteFile(g_com1,s,(DWORD)n,&w,NULL); }
static int  slen(const char*s){ int n=0; while(s[n]) n++; return n; }
static void aps(const char*s){ int n=slen(s); int i=0; while(i<n && g_ln<(int)sizeof(g_lb)-1) g_lb[g_ln++]=s[i++]; }
static void nl(void){ g_lb[g_ln++]='\r'; g_lb[g_ln++]='\n'; emit(g_lb,g_ln); g_ln=0; }
static void apshex(DWORD v){ static const char*h="0123456789abcdef"; char b[11]; int i; b[0]='0';b[1]='x'; for(i=0;i<8;i++) b[2+i]=h[(v>>((7-i)*4))&0xF]; b[10]=0; aps(b); }

/* Report one check: name, and whether it passed, with a short note. */
static void check(const char *name, int ok, const char *note)
{
    aps("FWD:  "); aps(name); aps(ok?"  -> PASS  ":"  -> FAIL  "); aps(note); nl();
    if(ok) g_pass++; else g_fail++;
}

/*
 * Return 1 iff code pointer p lies within the loaded image of module `mod`
 * (read SizeOfImage straight out of its PE header). This is what proves the
 * forwarder was followed: a kernel32 export that resolves into ExKernel's image
 * can only have got there via the forwarder string we planted.
 */
static int ptr_in_module(void *p, HMODULE mod)
{
    BYTE *base = (BYTE*)mod;
    DWORD e_lfanew, sizeOfImage;
    if(!p || !mod) return 0;
    e_lfanew    = *(DWORD*)(base + 0x3C);
    sizeOfImage = *(DWORD*)(base + e_lfanew + 24 + 56); /* OptionalHeader.SizeOfImage */
    return (BYTE*)p >= base && (BYTE*)p < base + sizeOfImage;
}

static const unsigned short W_KERNEL32[] = {'k','e','r','n','e','l','3','2','.','d','l','l',0};

void __stdcall start(void)
{
    HMODULE hK32, hExKernel, hExNtdll;
    void *p;

    g_com1 = CreateFileA("COM1", GENERIC_WRITE, FILE_SHARE_RW, NULL, OPEN_EXISTING, 0, NULL);
    aps("FWD:begin forwarder-resolution test"); nl();

    hK32 = GetModuleHandleW(W_KERNEL32);
    /* ExKernel/ExNtdll are the forwarder targets; load them so we can read their
     * image bounds. The loader will already have mapped them when it bound the
     * first forwarded import, but LoadLibrary is idempotent and keeps us robust
     * if this EXE is the very first consumer. */
    hExKernel = LoadLibraryA("ExKernel.dll");
    hExNtdll  = LoadLibraryA("ExNtdll.dll");
    aps("FWD:kernel32="); apshex((DWORD)hK32);
    aps(" ExKernel=");    apshex((DWORD)hExKernel);
    aps(" ExNtdll=");     apshex((DWORD)hExNtdll); nl();

    if(!hK32 || !hExKernel || !hExNtdll){
        check("module-load", 0, "a required module did not load");
        aps("FWD:done"); nl(); CloseHandle(g_com1); ExitProcess(1); return;
    }

    /* ---- (1) GetModuleHandleExW : forwarded to ExKernel --------------------*/
    p = GetProcAddress(hK32, "GetModuleHandleExW");
    check("GetModuleHandleExW/resolves-into-ExKernel", ptr_in_module(p, hExKernel),
          "kernel32 export binds inside ExKernel image");
    if(p){
        PFN_GetModuleHandleExW fn = (PFN_GetModuleHandleExW)p;
        HMODULE got = NULL;
        /* flag 0, name = kernel32.dll -> must hand back kernel32's own base. */
        BOOL ok = fn(0, W_KERNEL32, &got);
        check("GetModuleHandleExW/call", ok && got==hK32, "returns kernel32 base by name");
    }

    /* ---- (2) IsWow64Process : forwarded to ExKernel -----------------------*/
    p = GetProcAddress(hK32, "IsWow64Process");
    check("IsWow64Process/resolves-into-ExKernel", ptr_in_module(p, hExKernel),
          "kernel32 export binds inside ExKernel image");
    if(p){
        PFN_IsWow64Process fn = (PFN_IsWow64Process)p;
        BOOL wow = 1;
        BOOL ok = fn(GetCurrentProcess(), &wow);
        /* Native W2K/x86 is never WOW64, so the flag must come back FALSE. */
        check("IsWow64Process/call", ok && wow==0, "native process reported not-WOW64");
    }

    /* ---- (3) the interlocked SList family : forwarded to ExKernel ----------*/
    {
        PFN_InitializeSListHead       pInit = (PFN_InitializeSListHead)      GetProcAddress(hK32,"InitializeSListHead");
        PFN_InterlockedPushEntrySList pPush = (PFN_InterlockedPushEntrySList)GetProcAddress(hK32,"InterlockedPushEntrySList");
        PFN_InterlockedPopEntrySList  pPop  = (PFN_InterlockedPopEntrySList) GetProcAddress(hK32,"InterlockedPopEntrySList");
        PFN_QueryDepthSList           pDepth= (PFN_QueryDepthSList)          GetProcAddress(hK32,"QueryDepthSList");
        int resolved = ptr_in_module((void*)pInit,hExKernel) && ptr_in_module((void*)pPush,hExKernel)
                    && ptr_in_module((void*)pPop ,hExKernel) && ptr_in_module((void*)pDepth,hExKernel);
        check("SList-family/resolves-into-ExKernel", resolved, "Init/Push/Pop/QueryDepth all bind in ExKernel");
        if(resolved){
            SLIST_HEADER head; SLIST_ENTRY a, b; int ok;
            pInit(&head);
            pPush(&head, &a);
            pPush(&head, &b);
            ok  = (pDepth(&head)==2);          /* two entries pushed */
            ok &= (pPop(&head)==&b);            /* LIFO: b comes back first */
            ok &= (pPop(&head)==&a);            /* then a */
            ok &= (pDepth(&head)==0);           /* now empty */
            check("SList-family/call", ok, "push/push/pop/pop observes LIFO + depth");
        }
    }

    /* ---- (4) RtlCaptureStackBackTrace : forwarded to ExNtdll --------------*/
    p = GetProcAddress(hK32, "RtlCaptureStackBackTrace");
    check("RtlCaptureStackBackTrace/resolves-into-ExNtdll", ptr_in_module(p, hExNtdll),
          "kernel32 export binds inside ExNtdll image");
    if(p){
        PFN_RtlCaptureStackBackTrace fn = (PFN_RtlCaptureStackBackTrace)p;
        void *frames[8]; ULONG hash=0;
        USHORT n = fn(0, 4, frames, &hash);
        check("RtlCaptureStackBackTrace/call", n>0, "captured at least one frame");
    }

    aps("FWD:summary pass="); apshex((DWORD)g_pass); aps(" fail="); apshex((DWORD)g_fail); nl();
    aps("FWD:done"); nl();
    CloseHandle(g_com1);
    ExitProcess(g_fail?1:0);
}
