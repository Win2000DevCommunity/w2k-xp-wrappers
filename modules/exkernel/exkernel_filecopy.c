/*============================================================================
 * exkernel_filecopy.c -- CopyFileExW / CopyFileExA with Windows XP's copy
 *                        flags, for every program on Windows 2000.
 *
 * WHAT WINDOWS XP CHANGED
 * -----------------------
 * CopyFileEx takes a set of COPY_FILE_* flags. Windows 2000 publishes three:
 *
 *     COPY_FILE_FAIL_IF_EXISTS        0x00000001
 *     COPY_FILE_RESTARTABLE           0x00000002
 *     COPY_FILE_OPEN_SOURCE_FOR_WRITE 0x00000004
 *
 * Windows XP added a fourth one, COPY_FILE_ALLOW_DECRYPTED_DESTINATION
 * (0x00000008), and Office 2010 uses it: the Office document cache CSI.DLL,
 * which MSO.DLL loads into SharePoint Workspace (GROOVE.EXE), Word, Excel,
 * OneNote and the rest, copies files into its cache with
 * CopyFileExW(..., COPY_FILE_ALLOW_DECRYPTED_DESTINATION [| FAIL_IF_EXISTS]).
 * On Windows 2000 the call fails with ERROR_INVALID_PARAMETER; CSI.DLL turns
 * that into a C++ exception (MsoCF::CErrorException carrying error 87 and the
 * name of the file it was creating), and SharePoint Workspace, which opens
 * the cache at start-up, catches it and ends itself with
 * TerminateProcess(GetCurrentProcess(), -5). Traced with gdb on Windows 2000
 * (harness/capture_licensetrace.py with probes on CSI.DLL's error throwers).
 *
 * Reverse-engineered (Ghidra) from the two kernels:
 *
 *   Windows 2000 SP4 Rollup 1, kernel32 5.0.2195 -- BasepCopyFileExW (the
 *   worker behind CopyFileExW, CopyFileExA, CopyFileW, CopyFileA and
 *   PrivCopyFileExW) begins with
 *         if (copyFlags & 0xFFFFFFF8 || privateFlags & 0xFFFFFC07)
 *             fail with STATUS_INVALID_PARAMETER;
 *         flags = copyFlags | privateFlags;
 *   Bit 0x8 belongs to the PRIVATE flags of Windows 2000 (PrivCopyFileExW,
 *   used by backup tools): it makes the copy engine open the destination
 *   with WRITE_DAC and copy the source's DACL. So the public entry points
 *   must reject it -- and a caller's 0x8 must never reach the engine.
 *
 *   Windows XP SP3, kernel32 5.1.2600.5512 -- the same worker checks
 *         if (copyFlags & 0xFFFFFFF0 || privateFlags & 0xFFFFF80F) fail;
 *   (every private flag moved up one bit to make room for the new public
 *   one). Its only use of COPY_FILE_ALLOW_DECRYPTED_DESTINATION is in the
 *   check the engine runs once the destination exists (kernel32 0x7c8285ae):
 *   when the source is encrypted (FILE_ATTRIBUTE_ENCRYPTED) and the
 *   destination came out unencrypted -- its file system cannot encrypt (FAT,
 *   most network redirectors) -- XP deletes the destination and fails with
 *   ERROR_ENCRYPTION_FAILED, UNLESS
 *     * the caller passed COPY_FILE_ALLOW_DECRYPTED_DESTINATION, or
 *     * the destination is on a remote device and the machine policy
 *       HKLM\Software\Policies\Microsoft\Windows\System
 *       CopyFileAllowDecryptedRemoteDestination (REG_DWORD 1) allows it, or
 *     * a PrivCopyFileExW caller's progress callback accepts the loss
 *       (Explorer's "Confirm Encryption Loss" dialog).
 *   A destination that cannot even be created (NtCreateFile fails) fails the
 *   copy with or without the flag, on XP as on Windows 2000.
 *
 * HOW THE FLAG IS HONOURED HERE
 * -----------------------------
 * Windows 2000's copy engine has no such check at all: it creates the
 * destination with the source's attributes and, where the file system
 * cannot encrypt, keeps the decrypted copy (there is no
 * ERROR_ENCRYPTION_FAILED anywhere in its copy code). A decrypted
 * destination is therefore exactly what Windows 2000 already produces, and
 * what COPY_FILE_ALLOW_DECRYPTED_DESTINATION asks for. So these entry
 * points
 *   1. validate the flags against Windows XP's public set: any other bit --
 *      Vista's later COPY_FILE_COPY_SYMLINK / COPY_FILE_NO_BUFFERING too --
 *      fails with ERROR_INVALID_PARAMETER, exactly as on XP;
 *   2. remove COPY_FILE_ALLOW_DECRYPTED_DESTINATION, whose meaning is the
 *      engine's built-in behaviour and whose bit means something else to
 *      the Windows 2000 engine;
 *   3. run the genuine Windows 2000 copy with the remaining flags, which keep
 *      their meaning, progress routine and cancel flag included.
 *
 * A copy WITHOUT the flag keeps Windows 2000's own result as well (an
 * encrypted file copied to FAT arrives decrypted instead of failing with
 * ERROR_ENCRYPTION_FAILED). That is deliberate: on XP the refusal is one
 * half of a pair whose other half is the shell's "Confirm Encryption Loss"
 * dialog, which retries with the flag; Windows 2000's Explorer and every
 * Windows 2000 program have no such dialog and do not know
 * ERROR_ENCRYPTION_FAILED, so adding the refusal would make encrypted files
 * impossible to copy to a diskette or a share from Explorer.
 *
 * HOW PROGRAMS REACH THESE ENTRY POINTS
 * -------------------------------------
 * The augmented kernel32 that ExWrapper installs forwards its CopyFileExW
 * and CopyFileExA exports here (tools/augment_sysrepl_office.py,
 * KERNEL32_REDIRECTS), so every program and DLL that imports them, or looks
 * them up with GetProcAddress, gets XP's flag set. Inside kernel32,
 * CopyFileW, CopyFileA and CopyFileExA call the genuine CopyFileExW code
 * directly, and MoveFile* and PrivCopyFileExW call the worker directly, so
 * none of them is affected (none of them passes the XP flag; CopyFileExA is
 * redirected for its own callers). The genuine routines stay at
 * ordinal-only aliases of kernel32 (ordinals 1100 and 1101 -- a contract with
 * that tool), which add no name to kernel32's export table;
 * exkernel_native.c finds them (on a plain Windows 2000 kernel32 the names
 * themselves are the genuine routines, and a forwarding kernel32 without its
 * aliases is detected and refused instead of recursing).
 *
 * The ANSI form converts nothing itself: the genuine CopyFileExA converts
 * the names with the code page the process's file APIs use (ANSI or OEM,
 * see SetFileApisToOEM), on every language edition of Windows 2000. No path
 * and no module file name is involved anywhere.
 *============================================================================*/
#include "excore.h"
#include "exkernel_native.h"

/*---------------------------------------------------------------------------
  The COPY_FILE_* flags of Windows XP (winbase.h).
---------------------------------------------------------------------------*/
#define COPY_FILE_FAIL_IF_EXISTS               0x00000001UL
#define COPY_FILE_RESTARTABLE                  0x00000002UL
#define COPY_FILE_OPEN_SOURCE_FOR_WRITE        0x00000004UL
#define COPY_FILE_ALLOW_DECRYPTED_DESTINATION  0x00000008UL

/* Every flag Windows XP's CopyFileEx accepts; it refuses all other bits. */
#define XP_PUBLIC_COPY_FLAGS  (COPY_FILE_FAIL_IF_EXISTS | COPY_FILE_RESTARTABLE | \
                               COPY_FILE_OPEN_SOURCE_FOR_WRITE | COPY_FILE_ALLOW_DECRYPTED_DESTINATION)

#define ERROR_PROC_NOT_FOUND  127UL

/* The progress callback CopyFileEx calls (winbase.h LPPROGRESS_ROUTINE).
   It is only passed through, never called here. */
typedef DWORD (WINAPI *LPPROGRESS_ROUTINE)(LARGE_INTEGER totalFileSize, LARGE_INTEGER totalBytesTransferred,
                                           LARGE_INTEGER streamSize, LARGE_INTEGER streamBytesTransferred,
                                           DWORD streamNumber, DWORD callbackReason, HANDLE sourceFile,
                                           HANDLE destinationFile, LPVOID data);

typedef BOOL (WINAPI *PFN_CopyFileExW)(LPCWSTR existingFileName, LPCWSTR newFileName,
                                       LPPROGRESS_ROUTINE progressRoutine, LPVOID progressData,
                                       BOOL *cancel, DWORD copyFlags);
typedef BOOL (WINAPI *PFN_CopyFileExA)(LPCSTR existingFileName, LPCSTR newFileName,
                                       LPPROGRESS_ROUTINE progressRoutine, LPVOID progressData,
                                       BOOL *cancel, DWORD copyFlags);

__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);

BOOL WINAPI ExKernelCopyFileExW(LPCWSTR existingFileName, LPCWSTR newFileName,
                                LPPROGRESS_ROUTINE progressRoutine, LPVOID progressData,
                                BOOL *cancel, DWORD copyFlags);
BOOL WINAPI ExKernelCopyFileExA(LPCSTR existingFileName, LPCSTR newFileName,
                                LPPROGRESS_ROUTINE progressRoutine, LPVOID progressData,
                                BOOL *cancel, DWORD copyFlags);

/*---------------------------------------------------------------------------
  Windows XP's flag check, then the flags the Windows 2000 engine is given.
  Returns FALSE (with ERROR_INVALID_PARAMETER set) for a flag XP refuses.
---------------------------------------------------------------------------*/
static BOOL TranslateXpCopyFlags(DWORD xpCopyFlags, DWORD *engineCopyFlags)
{
    if ((xpCopyFlags & ~XP_PUBLIC_COPY_FLAGS) != 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* A decrypted destination is what the Windows 2000 engine always allows,
       and bit 0x8 is one of its private flags: never pass it on. */
    *engineCopyFlags = xpCopyFlags & ~COPY_FILE_ALLOW_DECRYPTED_DESTINATION;
    return TRUE;
}

/*===========================================================================
  CopyFileExW / CopyFileExA -- same signatures and contracts as Windows XP's.
===========================================================================*/
BOOL WINAPI ExKernelCopyFileExW(LPCWSTR existingFileName, LPCWSTR newFileName,
                                LPPROGRESS_ROUTINE progressRoutine, LPVOID progressData,
                                BOOL *cancel, DWORD copyFlags)
{
    PFN_CopyFileExW nativeCopyFileExW;
    DWORD engineCopyFlags;

    if (!TranslateXpCopyFlags(copyFlags, &engineCopyFlags)) return FALSE;
    nativeCopyFileExW = (PFN_CopyFileExW)ExKernelNativeKernel32Routine(ExNativeCopyFileExW);
    if (nativeCopyFileExW == NULL) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    return nativeCopyFileExW(existingFileName, newFileName, progressRoutine, progressData, cancel,
                             engineCopyFlags);
}

BOOL WINAPI ExKernelCopyFileExA(LPCSTR existingFileName, LPCSTR newFileName,
                                LPPROGRESS_ROUTINE progressRoutine, LPVOID progressData,
                                BOOL *cancel, DWORD copyFlags)
{
    PFN_CopyFileExA nativeCopyFileExA;
    DWORD engineCopyFlags;

    if (!TranslateXpCopyFlags(copyFlags, &engineCopyFlags)) return FALSE;
    nativeCopyFileExA = (PFN_CopyFileExA)ExKernelNativeKernel32Routine(ExNativeCopyFileExA);
    if (nativeCopyFileExA == NULL) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    return nativeCopyFileExA(existingFileName, newFileName, progressRoutine, progressData, cancel,
                             engineCopyFlags);
}
