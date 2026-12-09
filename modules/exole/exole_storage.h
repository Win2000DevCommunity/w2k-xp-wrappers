/*============================================================================
 * exole_storage.h -- ExOle's structured-storage support (Windows XP's
 *                    STGOPTIONS version 2): the definitions shared by
 *                    exole_storage.c (the StgCreateStorageEx /
 *                    StgOpenStorageEx front ends) and exole_stgcheck.c (Windows
 *                    XP's argument checks, kept free of Win32 calls so the host
 *                    test can run them beside XP's own code).
 *============================================================================*/
#ifndef EXOLE_STORAGE_H
#define EXOLE_STORAGE_H

#include "excore.h"

/* COM's result type (a signed 32-bit status; negative = failure). */
typedef LONG EX_HRESULT;

/* The HRESULTs these checks return (winerror.h values). */
#define EX_S_OK                   ((EX_HRESULT)0x00000000L)
#define EX_STG_E_INVALIDFUNCTION  ((EX_HRESULT)0x80030001L)
#define EX_STG_E_INVALIDPOINTER   ((EX_HRESULT)0x80030009L)
#define EX_STG_E_INVALIDPARAMETER ((EX_HRESULT)0x80030057L)
#define EX_STG_E_INVALIDNAME      ((EX_HRESULT)0x800300FCL)
#define EX_STG_E_INVALIDFLAG      ((EX_HRESULT)0x800300FFL)

/* Storage formats (STGFMT_*, objbase.h). */
#define EX_STGFMT_STORAGE  0u
#define EX_STGFMT_FILE     3u
#define EX_STGFMT_ANY      4u
#define EX_STGFMT_DOCFILE  5u

/* Access-mode flags (STGM_*, objbase.h) the checks look at. */
#define EX_STGM_ACCESS_MASK      0x00000003u    /* STGM_READ / WRITE / READWRITE   */
#define EX_STGM_READ             0x00000000u
#define EX_STGM_WRITE            0x00000001u
#define EX_STGM_READWRITE        0x00000002u
#define EX_STGM_SHARE_MASK       0x00000070u
#define EX_STGM_SHARE_EXCLUSIVE  0x00000010u
#define EX_STGM_SHARE_DENY_WRITE 0x00000020u
#define EX_STGM_SHARE_DENY_NONE  0x00000040u
#define EX_STGM_CREATE           0x00001000u
#define EX_STGM_TRANSACTED       0x00010000u
#define EX_STGM_CONVERT          0x00020000u
#define EX_STGM_PRIORITY         0x00040000u
#define EX_STGM_NOSCRATCH        0x00100000u
#define EX_STGM_NOSNAPSHOT       0x00200000u
#define EX_STGM_DIRECT_SWMR      0x00400000u
#define EX_STGM_DELETEONRELEASE  0x04000000u
#define EX_STGM_SIMPLE           0x08000000u
/* Every bit outside the documented STGM_* set (ole32's own mask). */
#define EX_STGM_UNDEFINED_BITS   0xF388EF8Cu
/* The only simple-mode combinations ole32 accepts. */
#define EX_STGM_SIMPLE_CREATE    (EX_STGM_SIMPLE | EX_STGM_CREATE | EX_STGM_SHARE_EXCLUSIVE | EX_STGM_READWRITE)
#define EX_STGM_SIMPLE_OPEN_RW   (EX_STGM_SIMPLE | EX_STGM_SHARE_EXCLUSIVE | EX_STGM_READWRITE)
#define EX_STGM_SIMPLE_OPEN_READ (EX_STGM_SIMPLE | EX_STGM_SHARE_EXCLUSIVE | EX_STGM_READ)

/* The one file attribute StgCreateStorageEx accepts for a docfile. */
#define EX_FILE_FLAG_NO_BUFFERING 0x20000000u

/* The longest name a storage function accepts, terminator excluded (MAX_PATH). */
#define EX_STORAGE_NAME_LIMIT 260u

/* The two sector sizes a compound file may have. */
#define EX_DOCFILE_SECTOR_512   512u
#define EX_DOCFILE_SECTOR_4096  4096u

/* STGOPTIONS (objbase.h). Version 1 (Windows 2000) ends after ulSectorSize;
   version 2 (Windows XP) adds pwcsTemplateFile: a file whose EFS encryption
   the new compound file takes over. */
typedef struct _EX_STGOPTIONS {
    USHORT  usVersion;          /* 1 or 2                                  */
    USHORT  reserved;           /* must be 0                               */
    ULONG   ulSectorSize;       /* 512 or 4096 (4096: docfiles only)       */
    LPCWSTR pwcsTemplateFile;   /* version 2 only; may be NULL             */
} EX_STGOPTIONS;
#define EX_STGOPTIONS_VERSION_2000 1
#define EX_STGOPTIONS_VERSION_XP   2

/* --- Windows XP SP3's argument checks (exole_stgcheck.c) ----------------- */

/* Whether `address` can be read for `length` bytes. Windows 2000 builds use
   kernel32's IsBadReadPtr; the host test supplies its own. */
BOOL ExOleStorageCanRead(const void *address, ULONG length);

EX_HRESULT ExOleStorageVerifyAttributes(DWORD grfAttrs, DWORD stgfmt);
EX_HRESULT ExOleStorageVerifyMode(DWORD grfMode, BOOL creating);
EX_HRESULT ExOleStorageVerifySharing(DWORD grfMode, BOOL rootStorage);
EX_HRESULT ExOleStorageVerifyOptions(const EX_STGOPTIONS *options, DWORD stgfmt, BOOL creating);

#endif /* EXOLE_STORAGE_H */
