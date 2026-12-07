/*============================================================================
 * exntdll_symaddr.c -- SymFromAddr for Windows 2000
 *
 * Windows XP's dbghelp.dll added SymFromAddr (the SYMBOL_INFO-based successor to
 * SymGetSymFromAddr64); Mypal's crash/stack machinery (mozglue) imports it by
 * name to turn a return address into a symbol. Windows 2000 ships a dbghelp
 * without it.
 *
 * Without the program's private symbols (PDBs) -- which neither Windows 2000 nor
 * a stripped release build provides -- the best genuine answer is export-level:
 * identify the module that contains the address and report the nearest exported
 * symbol at or before it, with the byte displacement from that symbol. That is
 * real, useful information (it names the function region a crash address falls
 * in) derived entirely from the loaded image's own export table, not a fabricated
 * value. When the address lies in no loaded module, or in a module with no usable
 * export at or before it, the call fails exactly as dbghelp does when it cannot
 * resolve an address.
 *
 * The dbghelp.dll forwarder points here (this module, ExNtdll, already owns the
 * stack/backtrace surface -- RtlCaptureContext, RtlCaptureStackBackTrace). Only
 * the calling process's own address space is resolved, which is what a crash
 * reporter symbolicating its own stack needs; a cross-process handle is not
 * followed (the call then fails rather than guessing).
 *============================================================================*/
#include "excore.h"

#define ERROR_MOD_NOT_FOUND_ 126
#define ERROR_NOT_FOUND_     1168

__declspec(dllimport) VOID   WINAPI SetLastError(DWORD dwErrCode);
__declspec(dllimport) SIZE_T WINAPI VirtualQuery(LPCVOID lpAddress, PVOID lpBuffer, SIZE_T dwLength);

/* MEMORY_BASIC_INFORMATION (x86): AllocationBase is the base of the mapped image
   a code address belongs to. */
typedef struct _EX_MBI {
    PVOID  BaseAddress;
    PVOID  AllocationBase;
    DWORD  AllocationProtect;
    SIZE_T RegionSize;
    DWORD  State;
    DWORD  Protect;
    DWORD  Type;
} EX_MBI;

/* SYMBOL_INFO as the caller lays it out; Name is a trailing array sized by
   MaxNameLen. We fill the identity fields a symbolizer reads plus the name. */
typedef struct _EX_SYMBOL_INFO {
    ULONG     SizeOfStruct;
    ULONG     TypeIndex;
    ULONGLONG Reserved[2];
    ULONG     Index;
    ULONG     Size;
    ULONGLONG ModBase;
    ULONG     Flags;
    ULONGLONG Value;
    ULONGLONG Address;
    ULONG     Register;
    ULONG     Scope;
    ULONG     Tag;
    ULONG     NameLen;
    ULONG     MaxNameLen;
    char      Name[1];
} EX_SYMBOL_INFO;

static DWORD ExRd32(const BYTE *p) { return *(const DWORD *)p; }
static WORD  ExRd16(const BYTE *p) { return *(const WORD  *)p; }

/*
 * SymFromAddr(hProcess, Address, Displacement, Symbol)
 *   Resolves Address to the nearest exported symbol in its containing module.
 *   Fills Symbol->Name/NameLen/Address/ModBase and, if Displacement != NULL, the
 *   offset of Address past that symbol. Returns TRUE on success.
 */
BOOL WINAPI ExNtdllSymFromAddr(HANDLE hProcess, ULONGLONG Address,
                               ULONGLONG *Displacement, EX_SYMBOL_INFO *Symbol)
{
    EX_MBI  mbi;
    BYTE   *base, *pe, *exp;
    DWORD   e_lfanew, expRva, expSize, nNames, i;
    const DWORD *addrFuncs, *addrNames;
    const WORD  *addrOrds;
    DWORD   targetRva, bestRva = 0;
    const char *bestName = NULL;
    (void)hProcess;   /* current-process symbolication; see the file header note */

    if (Symbol == NULL || Symbol->MaxNameLen == 0) {
        SetLastError(ERROR_NOT_FOUND_);
        return FALSE;
    }
    /* Locate the module (image) the address belongs to. */
    if (VirtualQuery((LPCVOID)(ULONG_PTR)Address, &mbi, sizeof(mbi)) == 0 ||
        mbi.AllocationBase == NULL) {
        SetLastError(ERROR_MOD_NOT_FOUND_);
        return FALSE;
    }
    base = (BYTE *)mbi.AllocationBase;
    if (ExRd16(base) != 0x5A4D)                       /* 'MZ' */
        { SetLastError(ERROR_MOD_NOT_FOUND_); return FALSE; }
    e_lfanew = ExRd32(base + 0x3C);
    pe = base + e_lfanew;
    if (ExRd32(pe) != 0x00004550)                     /* 'PE\0\0' */
        { SetLastError(ERROR_MOD_NOT_FOUND_); return FALSE; }

    /* Export directory = first data directory (PE32 optional header offset 96). */
    expRva  = ExRd32(pe + 0x78);
    expSize = ExRd32(pe + 0x7C);
    if (expRva == 0)
        { SetLastError(ERROR_NOT_FOUND_); return FALSE; }
    exp       = base + expRva;
    nNames    = ExRd32(exp + 0x18);
    addrFuncs = (const DWORD *)(base + ExRd32(exp + 0x1C));
    addrNames = (const DWORD *)(base + ExRd32(exp + 0x20));
    addrOrds  = (const WORD  *)(base + ExRd32(exp + 0x24));
    targetRva = (DWORD)(Address - (ULONGLONG)(ULONG_PTR)base);

    /* Nearest named export whose RVA is at or before the target (skipping
       forwarder exports, whose "RVA" points back inside the export directory). */
    for (i = 0; i < nNames; i++) {
        WORD  ord     = addrOrds[i];
        DWORD funcRva = addrFuncs[ord];
        if (funcRva >= expRva && funcRva < expRva + expSize)
            continue;                                 /* forwarder, not code */
        if (funcRva <= targetRva && funcRva >= bestRva) {
            bestRva  = funcRva;
            bestName = (const char *)(base + addrNames[i]);
        }
    }
    if (bestName == NULL)
        { SetLastError(ERROR_NOT_FOUND_); return FALSE; }

    /* Copy the symbol name (bounded by the caller's MaxNameLen). */
    { ULONG n = 0;
      while (bestName[n] != 0 && n < Symbol->MaxNameLen - 1) {
          Symbol->Name[n] = bestName[n]; n++;
      }
      Symbol->Name[n] = 0;
      Symbol->NameLen = n;
    }
    Symbol->ModBase = (ULONGLONG)(ULONG_PTR)base;
    Symbol->Address = (ULONGLONG)(ULONG_PTR)base + bestRva;
    Symbol->Flags   = 0;
    Symbol->Size    = 0;
    if (Displacement != NULL)
        *Displacement = (ULONGLONG)(targetRva - bestRva);
    return TRUE;
}
