/*============================================================================
 * exole_stgcheck.c -- Windows XP's argument checks for StgCreateStorageEx and
 *                     StgOpenStorageEx, reproduced from Windows XP SP3's ole32
 *                     (5.1.2600.5512).
 *
 * exole_storage.c runs these, in Windows XP's order, before it hands a call
 * with XP's STGOPTIONS version 2 to Windows 2000's own routine, so a call
 * with several faults gets the answer Windows XP gives. Windows 2000's ole32
 * (5.0.2195.7034) carries the same checks for the attributes, the access
 * mode and the sharing mode (its routines at 0x7CE3CA90 and 0x7CE3DCC9 are
 * those of XP below, rule for rule); only the STGOPTIONS check differs --
 * Windows 2000 knows version 1 alone (0x7CE2AF93).
 *
 * The functions use no Win32 call (pointer probing goes through
 * ExOleStorageCanRead), so test/host/exole_storage_hosttest.py compiles them
 * on the build host and holds them to XP's own code, run in an emulator.
 *============================================================================*/
#include "exole_storage.h"

/*----------------------------------------------------------------------------
 * The file attributes a new storage may be given (XP 0x7753AB34).
 *
 * StgCreateStorageEx takes no file attributes, except that a compound file
 * (STGFMT_DOCFILE) may ask for unbuffered I/O (FILE_FLAG_NO_BUFFERING).
 *----------------------------------------------------------------------------*/
EX_HRESULT ExOleStorageVerifyAttributes(DWORD grfAttrs, DWORD stgfmt)
{
    if (stgfmt == EX_STGFMT_DOCFILE)
        grfAttrs &= ~EX_FILE_FLAG_NO_BUFFERING;
    return grfAttrs == 0 ? EX_S_OK : EX_STG_E_INVALIDFLAG;
}

/*----------------------------------------------------------------------------
 * The access mode's own rules (XP 0x7753AB58), for creating (TRUE) or for
 * opening (FALSE) a root storage:
 *   - no undefined bit;
 *   - a new storage must be writable;
 *   - STGM_DELETEONRELEASE and STGM_CONVERT exclude each other;
 *   - simple mode exists in exactly three forms: create read/write, open
 *     read/write, open read-only -- always exclusive;
 *   - an existing storage cannot be deleted on release
 *     (STG_E_INVALIDFUNCTION) nor be opened with STGM_CREATE / STGM_CONVERT
 *     (STG_E_INVALIDPARAMETER).
 *----------------------------------------------------------------------------*/
EX_HRESULT ExOleStorageVerifyMode(DWORD grfMode, BOOL creating)
{
    if (grfMode & EX_STGM_UNDEFINED_BITS)
        return EX_STG_E_INVALIDFLAG;
    if (creating && (grfMode & EX_STGM_ACCESS_MASK) == EX_STGM_READ)
        return EX_STG_E_INVALIDFLAG;
    if ((grfMode & (EX_STGM_DELETEONRELEASE | EX_STGM_CONVERT)) ==
        (EX_STGM_DELETEONRELEASE | EX_STGM_CONVERT))
        return EX_STG_E_INVALIDFLAG;
    if (grfMode & EX_STGM_SIMPLE) {
        if (creating) {
            if (grfMode != EX_STGM_SIMPLE_CREATE)
                return EX_STG_E_INVALIDFLAG;
        } else if (grfMode != EX_STGM_SIMPLE_OPEN_RW && grfMode != EX_STGM_SIMPLE_OPEN_READ) {
            return EX_STG_E_INVALIDFLAG;
        }
    }
    if (creating)
        return EX_S_OK;
    if (grfMode & EX_STGM_DELETEONRELEASE)
        return EX_STG_E_INVALIDFUNCTION;
    if (grfMode & (EX_STGM_CREATE | EX_STGM_CONVERT))
        return EX_STG_E_INVALIDPARAMETER;
    return EX_S_OK;
}

/*----------------------------------------------------------------------------
 * The sharing and transaction rules (XP 0x775036CA). `rootStorage` is TRUE
 * for a root storage (what StgCreateStorageEx and StgOpenStorageEx create
 * and open; both pass TRUE):
 *   - a defined access value and sharing value, no undefined bit;
 *   - STGM_PRIORITY is read-only and never transacted;
 *   - STGM_CREATE and STGM_CONVERT exclude each other;
 *   - direct mode (neither transacted nor priority) shares only as follows:
 *     exclusively; read-only with others' writing denied; and -- for a root
 *     storage in single-writer/multiple-reader mode (STGM_DIRECT_SWMR) --
 *     read-only shared with everyone, or written with others' writing
 *     denied;
 *   - STGM_NOSCRATCH and STGM_NOSNAPSHOT are for root storages: NOSCRATCH
 *     needs write access and transacted mode; NOSNAPSHOT needs transacted
 *     mode, sharing for writing, no NOSCRATCH, and an existing storage
 *     (neither STGM_CREATE nor STGM_CONVERT).
 *----------------------------------------------------------------------------*/
EX_HRESULT ExOleStorageVerifySharing(DWORD grfMode, BOOL rootStorage)
{
    DWORD access = grfMode & EX_STGM_ACCESS_MASK;
    DWORD sharing = grfMode & EX_STGM_SHARE_MASK;

    if (access > EX_STGM_READWRITE || sharing > EX_STGM_SHARE_DENY_NONE ||
        (grfMode & EX_STGM_UNDEFINED_BITS))
        return EX_STG_E_INVALIDFLAG;

    if (grfMode & EX_STGM_PRIORITY) {
        if (access != EX_STGM_READ || (grfMode & EX_STGM_TRANSACTED))
            return EX_STG_E_INVALIDFLAG;
    }
    if ((grfMode & (EX_STGM_CREATE | EX_STGM_CONVERT)) == (EX_STGM_CREATE | EX_STGM_CONVERT))
        return EX_STG_E_INVALIDFLAG;

    if ((grfMode & (EX_STGM_TRANSACTED | EX_STGM_PRIORITY)) == 0 && sharing != EX_STGM_SHARE_EXCLUSIVE) {
        BOOL singleWriter = rootStorage && (grfMode & EX_STGM_DIRECT_SWMR) != 0;
        BOOL allowed;
        if (access == EX_STGM_READ)
            allowed = sharing == EX_STGM_SHARE_DENY_WRITE ||
                      (singleWriter && sharing == EX_STGM_SHARE_DENY_NONE);
        else
            allowed = singleWriter && sharing == EX_STGM_SHARE_DENY_WRITE;
        if (!allowed)
            return EX_STG_E_INVALIDFLAG;
    }

    if (!rootStorage && (grfMode & (EX_STGM_NOSCRATCH | EX_STGM_NOSNAPSHOT)))
        return EX_STG_E_INVALIDFLAG;
    if (grfMode & EX_STGM_NOSCRATCH) {
        if (access == EX_STGM_READ || !(grfMode & EX_STGM_TRANSACTED))
            return EX_STG_E_INVALIDFLAG;
    }
    if (grfMode & EX_STGM_NOSNAPSHOT) {
        if (sharing == EX_STGM_SHARE_EXCLUSIVE || sharing == EX_STGM_SHARE_DENY_WRITE ||
            !(grfMode & EX_STGM_TRANSACTED) || (grfMode & EX_STGM_NOSCRATCH) ||
            (grfMode & (EX_STGM_CREATE | EX_STGM_CONVERT)))
            return EX_STG_E_INVALIDFLAG;
    }
    return EX_S_OK;
}

/*----------------------------------------------------------------------------
 * STGOPTIONS (XP 0x7753BB01) -- where Windows XP and Windows 2000 part:
 *   - the version is 1 or 2 (Windows 2000: 1 only) and `reserved` is 0;
 *   - opening: the options apply to compound files only, and a template
 *     file means nothing there (version 2 must leave it NULL);
 *   - creating: 512-byte sectors for any format, 4096-byte sectors for a
 *     compound file; version 2 is for compound files only, and its template
 *     file name, when given, must be readable.
 * Windows XP probes the two pointers only when its pointer-validation
 * compatibility flag is set for the program; Windows 2000 always probes the
 * structure, and so does this check (STG_E_INVALIDPOINTER).
 *----------------------------------------------------------------------------*/
EX_HRESULT ExOleStorageVerifyOptions(const EX_STGOPTIONS *options, DWORD stgfmt, BOOL creating)
{
    USHORT version;

    if (options == NULL || !ExOleStorageCanRead(options, sizeof(USHORT) * 2))
        return EX_STG_E_INVALIDPOINTER;
    version = options->usVersion;
    if (version == 0 || version > EX_STGOPTIONS_VERSION_XP || options->reserved != 0)
        return EX_STG_E_INVALIDPARAMETER;

    if (!creating) {
        if (stgfmt != EX_STGFMT_DOCFILE)
            return EX_STG_E_INVALIDPARAMETER;
        if (version >= EX_STGOPTIONS_VERSION_XP && options->pwcsTemplateFile != NULL)
            return EX_STG_E_INVALIDPARAMETER;
        return EX_S_OK;
    }

    if (options->ulSectorSize != EX_DOCFILE_SECTOR_512) {
        if (stgfmt != EX_STGFMT_DOCFILE || options->ulSectorSize != EX_DOCFILE_SECTOR_4096)
            return EX_STG_E_INVALIDPARAMETER;
    }
    if (version < EX_STGOPTIONS_VERSION_XP)
        return EX_S_OK;
    if (stgfmt != EX_STGFMT_DOCFILE)
        return EX_STG_E_INVALIDPARAMETER;
    if (options->pwcsTemplateFile != NULL && !ExOleStorageCanRead(options->pwcsTemplateFile, sizeof(DWORD)))
        return EX_STG_E_INVALIDPOINTER;
    return EX_S_OK;
}
