/*===========================================================================
  excrypt_private.h -- declarations shared by the ExCrypt module
                       (crypt32.dll additions for Windows 2000).

  ExCrypt brings the behaviour of Windows XP's crypt32 (5.131.2600.5512,
  reverse-engineered) to Windows 2000. The augmented crypt32.dll that
  ExWrapper installs (tools/augment_sysrepl_office.py, CRYPT32_*) REDIRECTS
  some of its existing exports here; each genuine Windows 2000 routine stays
  reachable at an ordinal-only alias of crypt32, which this module calls
  (excrypt.c, ExCryptNativeRoutine).

  Contents:
    * excrypt.c        -- the module, its entry point and the resolver of the
                          genuine Windows 2000 crypt32 routines;
    * excrypt_dpapi.c  -- CryptProtectData (Data Protection API) with Windows
                          XP's optional description;
    * excrypt_strings.c -- CryptBinaryToStringA/W and CryptStringToBinaryA/W,
                          the binary <-> text (Base64, hex dump) conversions
                          Windows XP added.
===========================================================================*/
#ifndef EXCRYPT_PRIVATE_H
#define EXCRYPT_PRIVATE_H

#include "excore.h"

/*---------------------------------------------------------------------------
  Data Protection API types (wincrypt.h / dpapi.h).
---------------------------------------------------------------------------*/
typedef struct _CRYPTOAPI_BLOB {
    DWORD cbData;            /* number of bytes at pbData */
    BYTE *pbData;
} DATA_BLOB, *PDATA_BLOB;

typedef struct _CRYPTPROTECT_PROMPTSTRUCT {
    DWORD   cbSize;          /* sizeof(CRYPTPROTECT_PROMPTSTRUCT) */
    DWORD   dwPromptFlags;   /* CRYPTPROTECT_PROMPT_* */
    HANDLE  hwndApp;         /* owner window of the prompt (HWND) */
    LPCWSTR szPrompt;        /* text of the prompt */
} CRYPTPROTECT_PROMPTSTRUCT, *PCRYPTPROTECT_PROMPTSTRUCT;

typedef BOOL (WINAPI *PFN_CryptProtectData)(DATA_BLOB *dataIn, LPCWSTR description,
                                            DATA_BLOB *optionalEntropy, PVOID reserved,
                                            CRYPTPROTECT_PROMPTSTRUCT *promptStruct, DWORD flags,
                                            DATA_BLOB *dataOut);

/*---------------------------------------------------------------------------
  The genuine Windows 2000 crypt32 routines behind the redirected exports.

  The ORDER of EX_NATIVE_CRYPT32_ROUTINE is a contract with
  tools/augment_sysrepl_office.py (CRYPT32_REDIRECTS): the original of
  redirected entry N stays reachable at crypt32 ordinal
  EX_CRYPT32_FIRST_ALIAS_ORDINAL + N. Never reorder; append only, in both
  places. (Windows 2000's crypt32 uses ordinals 1..268, so 1100 and up are
  free.)
---------------------------------------------------------------------------*/
#define EX_CRYPT32_FIRST_ALIAS_ORDINAL 1100

typedef enum _EX_NATIVE_CRYPT32_ROUTINE {
    ExNativeCryptProtectData = 0,               /* alias 1100 */
    ExNativeCrypt32RoutineCount
} EX_NATIVE_CRYPT32_ROUTINE;

/* The genuine routine, or NULL when it cannot be reached safely (a crypt32
   that forwards the name here but has no alias). */
void *ExCryptNativeRoutine(EX_NATIVE_CRYPT32_ROUTINE routine);

/* Resolve every genuine routine once, at process attach (from DllEntry). */
void ExCryptNativeInitialize(HMODULE thisModule);

/* The module's own entry points that the augmented crypt32 forwards to (the
   resolver must never take one of them for a genuine routine). */
BOOL WINAPI ExCryptProtectData(DATA_BLOB *dataIn, LPCWSTR description, DATA_BLOB *optionalEntropy,
                               PVOID reserved, CRYPTPROTECT_PROMPTSTRUCT *promptStruct, DWORD flags,
                               DATA_BLOB *dataOut);

BOOL WINAPI ExCryptBinaryToStringA(const BYTE *binary, DWORD binarySize, DWORD flags, LPSTR string,
                                   DWORD *stringLength);
BOOL WINAPI ExCryptBinaryToStringW(const BYTE *binary, DWORD binarySize, DWORD flags, LPWSTR string,
                                   DWORD *stringLength);
BOOL WINAPI ExCryptStringToBinaryA(LPCSTR string, DWORD stringLength, DWORD flags, BYTE *binary,
                                   DWORD *binarySize, DWORD *skip, DWORD *formatUsed);
BOOL WINAPI ExCryptStringToBinaryW(LPCWSTR string, DWORD stringLength, DWORD flags, BYTE *binary,
                                   DWORD *binarySize, DWORD *skip, DWORD *formatUsed);

#endif /* EXCRYPT_PRIVATE_H */
