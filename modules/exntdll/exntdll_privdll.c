/*============================================================================
 * exntdll_privdll.c -- RtlComputePrivatizedDllName_U for Windows 2000
 *
 * Windows XP's ntdll added RtlComputePrivatizedDllName_U, the helper behind
 * ".local" DLL redirection: given a DLL name it produces the two paths the
 * loader probes for a private copy of that DLL beside the application image.
 * Windows 2000's ntdll has no such export.
 *
 * Behaviour recovered by RE (XP ntdll, 0x514cb):
 *   - The application image path is taken from
 *     PEB->ProcessParameters->ImagePathName (handling the denormalized case
 *     where the string buffer is an offset from the parameter block).
 *   - The DLL name is reduced to its last path element (its base name), and
 *     whether that base name already carries an extension is noted.
 *   - RealName  receives  "<image directory>\<base name>"
 *   - LocalName receives  "<full image path>.Local\<base name>"
 *     where, in BOTH outputs, ".DLL" is appended when the input base name has
 *     no extension of its own.
 * Each output is grown (from the process heap) only when the caller's buffer is
 * too small, otherwise written in place; the strings are NUL-terminated and the
 * UNICODE_STRING lengths updated. STATUS_NAME_TOO_LONG is returned if a result
 * would not fit a 16-bit length.
 *
 * This is pure PEB + string logic, identical on every language edition.
 *============================================================================*/
#include "excore.h"

#define STATUS_SUCCESS_           ((NTSTATUS)0x00000000)
#define STATUS_NO_MEMORY_         ((NTSTATUS)0xC0000017)
#define STATUS_NAME_TOO_LONG_     ((NTSTATUS)0xC0000106)

typedef struct _UNICODE_STRING {
    USHORT Length;          /* bytes in use (excludes the NUL) */
    USHORT MaximumLength;   /* bytes available in Buffer        */
    PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID hHeap, DWORD dwFlags, SIZE_T dwBytes);

/* RTL_USER_PROCESS_PARAMETERS offsets (x86): Flags, then ImagePathName. */
#define EX_PP_FLAGS_OFFSET       0x08
#define EX_PP_IMAGEPATH_OFFSET   0x38       /* UNICODE_STRING ImagePathName */
#define EX_PP_NORMALIZED_FLAG    0x00000001

/* Ensure out->Buffer can hold needBytes (including the NUL); grow from the heap
 * only when the caller's buffer is too small. Returns 0 on success. */
static NTSTATUS ExPrivEnsure(PUNICODE_STRING out, ULONG needBytes)
{
    PWSTR grown;
    if (out->MaximumLength >= needBytes)
        return STATUS_SUCCESS_;
    grown = (PWSTR)HeapAlloc(GetProcessHeap(), 0, needBytes);
    if (grown == NULL)
        return STATUS_NO_MEMORY_;
    out->Buffer = grown;
    out->MaximumLength = (USHORT)needBytes;
    return STATUS_SUCCESS_;
}

/* Append srcChars WCHARs from src at *pos; advance *pos. */
static void ExPrivPut(PWSTR dst, ULONG *pos, const WCHAR *src, ULONG srcChars)
{
    ULONG i;
    for (i = 0; i < srcChars; i++) dst[*pos + i] = src[i];
    *pos += srcChars;
}

NTSTATUS WINAPI ExNtdllRtlComputePrivatizedDllName_U(PUNICODE_STRING DllName,
                                                     PUNICODE_STRING RealName,
                                                     PUNICODE_STRING LocalName)
{
    static const WCHAR kDotLocalBack[7] = { L'.', L'L', L'o', L'c', L'a', L'l', L'\\' };
    static const WCHAR kDotDll[4]       = { L'.', L'D', L'L', L'L' };

    ULONG_PTR peb, pp;
    USHORT    imgLen;
    PWSTR     imgBuf, dllBuf;
    ULONG     imgChars, dirChars, baseChars, dllChars, baseStart, i, pos;
    int       hasExt;
    ULONG     realChars, realBytes, localChars, localBytes;
    NTSTATUS  st;

    /* --- Application image path from the PEB. --- */
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    pp = *(ULONG_PTR *)(peb + 0x10);
    imgLen = *(USHORT *)(pp + EX_PP_IMAGEPATH_OFFSET);
    imgBuf = *(PWSTR *)(pp + EX_PP_IMAGEPATH_OFFSET + 4);
    if ((*(ULONG *)(pp + EX_PP_FLAGS_OFFSET) & EX_PP_NORMALIZED_FLAG) == 0)
        imgBuf = (PWSTR)((ULONG_PTR)imgBuf + pp);   /* denormalized: offset -> pointer */
    imgChars = (ULONG)(imgLen / sizeof(WCHAR));

    /* Directory = everything up to and including the last separator. */
    dirChars = 0;
    for (i = imgChars; i > 0; i--) {
        if (imgBuf[i - 1] == L'\\' || imgBuf[i - 1] == L'/') { dirChars = i; break; }
    }

    /* --- Reduce the DLL name to its base element; note any extension. --- */
    dllBuf   = DllName->Buffer;
    dllChars = (ULONG)(DllName->Length / sizeof(WCHAR));
    baseStart = 0;
    hasExt = 0;
    for (i = dllChars; i > 1; i--) {
        WCHAR c = dllBuf[i - 1];
        if (c == L'.') { hasExt = 1; }               /* a '.' after the last separator */
        else if (c == L'\\' || c == L'/') { baseStart = i; break; }
    }
    baseChars = dllChars - baseStart;

    /* --- RealName = <dir><base>[.DLL] --- */
    realChars = dirChars + baseChars + (hasExt ? 0u : 4u);
    realBytes = (realChars + 1) * sizeof(WCHAR);
    if (realBytes > 0xFFFEu) return STATUS_NAME_TOO_LONG_;
    st = ExPrivEnsure(RealName, realBytes);
    if (st < 0) return st;
    pos = 0;
    ExPrivPut(RealName->Buffer, &pos, imgBuf, dirChars);
    ExPrivPut(RealName->Buffer, &pos, dllBuf + baseStart, baseChars);
    if (!hasExt) ExPrivPut(RealName->Buffer, &pos, kDotDll, 4);
    RealName->Buffer[pos] = 0;
    RealName->Length = (USHORT)(realChars * sizeof(WCHAR));

    /* --- LocalName = <full image path>.Local\<base>[.DLL] --- */
    localChars = imgChars + 7u + baseChars + (hasExt ? 0u : 4u);
    localBytes = (localChars + 1) * sizeof(WCHAR);
    if (localBytes > 0xFFFEu) return STATUS_NAME_TOO_LONG_;
    st = ExPrivEnsure(LocalName, localBytes);
    if (st < 0) return st;
    pos = 0;
    ExPrivPut(LocalName->Buffer, &pos, imgBuf, imgChars);
    ExPrivPut(LocalName->Buffer, &pos, kDotLocalBack, 7);
    ExPrivPut(LocalName->Buffer, &pos, dllBuf + baseStart, baseChars);
    if (!hasExt) ExPrivPut(LocalName->Buffer, &pos, kDotDll, 4);
    LocalName->Buffer[pos] = 0;
    LocalName->Length = (USHORT)(localChars * sizeof(WCHAR));

    return STATUS_SUCCESS_;
}
