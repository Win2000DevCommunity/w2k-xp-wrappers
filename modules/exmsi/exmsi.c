/*===========================================================================
  exmsi.c -- ExMsi, the msi.dll (Windows Installer) extension module for
             Windows 2000.

  Windows 2000 ships Windows Installer 2.0, whose msi.dll exports ordinals 1
  through 240. Windows Installer 3.0 (Windows XP SP2 era) added the per-user /
  per-machine "source list" management family, including MsiSourceListEnumSources
  at ordinal 264. Office 2010's setup engine (osetup.dll) imports that ordinal
  statically, so on Windows 2000 osetup.dll fails to load outright ("a required
  OSETUP.DLL cannot be loaded") -- not because the installer logic needs the
  function, but because the import cannot be bound.

  This module supplies the missing export so osetup.dll binds and loads. The
  build adds a forwarder at ordinal 264 of the system msi.dll pointing here.

  MsiSourceListEnumSourcesW enumerates the registered installation sources of a
  product or patch. Windows Installer 2.0 keeps no source list in the 3.0 format,
  and during a fresh Office installation the product is not yet registered, so
  the correct answer is that the product has no such source list -- which the API
  reports as ERROR_UNKNOWN_PRODUCT. (Parameter validation matches the real API:
  a NULL product/patch code is ERROR_INVALID_PARAMETER.) This lets the setup
  engine see "no existing per-user/per-machine source for this product" and
  proceed, exactly as it would on a machine where the product is not installed.
  It is a faithful answer for the Windows 2000 installer, not a blind stub.
===========================================================================*/
#include "excore.h"

#define ERROR_INVALID_PARAMETER_ 87
#define ERROR_UNKNOWN_PRODUCT_   1605

/*
 * MsiSourceListEnumSourcesW (msi.dll ordinal 264, Windows Installer 3.0+).
 *
 *   szProductCodeOrPatchCode  product/patch GUID whose sources are enumerated
 *   szUserSid, dwContext      which installation context to look in
 *   dwOptions                 MSISOURCETYPE_* selector
 *   dwIndex                   zero-based source index to return
 *   szSource / pcchSource     output buffer + its length in/out
 *
 * Returns a Win32 error code (this family returns the code directly, not via
 * SetLastError).
 */
UINT WINAPI ExMsiSourceListEnumSourcesW(LPCWSTR szProductCodeOrPatchCode,
                                        LPCWSTR szUserSid,
                                        DWORD   dwContext,
                                        DWORD   dwOptions,
                                        DWORD   dwIndex,
                                        LPWSTR  szSource,
                                        LPDWORD pcchSource)
{
    (void)szUserSid; (void)dwContext; (void)dwOptions; (void)dwIndex;
    (void)szSource;  (void)pcchSource;

    /* The real API rejects a missing product/patch code outright. */
    if (szProductCodeOrPatchCode == NULL)
        return ERROR_INVALID_PARAMETER_;

    /* Windows Installer 2.0 maintains no Installer-3.0 source list, and a
     * product being freshly installed is not yet registered, so it genuinely has
     * no enumerable source: report it as an unknown product, the same result the
     * real API gives for a product it has no record of. */
    return ERROR_UNKNOWN_PRODUCT_;
}

/*===========================================================================
  MsiMessageBoxExW (msi.dll ordinal 280, Windows Installer 3.0+).

  The Windows Installer 3.x msiexec.exe deployed on this image imports this
  function from msi.dll by ordinal (280). On a genuine Windows 2000 the system
  msi.dll is Windows Installer 2.0 and exports no such function, so msiexec fails
  to load outright ("The ordinal 280 could not be located in the dynamic link
  library msi.dll"). A forwarder added to the system msi.dll at ordinal 280
  points here so msiexec binds and loads.

  MsiMessageBoxExW is Windows Installer's internal interactive message-box UI:
  disassembling the Windows XP implementation shows it drives the installer's own
  record/format machinery (not a plain user32 MessageBox) to present an authored
  dialog and returns the button the user chose; it is a __stdcall function of
  seven arguments (it ends in `ret 0x1C`), the fourth of which is the message-box
  style word (its button-group nibble, style & 0xF, and icon nibble, style &
  0xF00, are decoded exactly as MessageBox does). It is reached only while the
  installer is showing a user interface.

  Office is installed on this image unattended (UI level "none", modal dialogs
  suppressed), so the UI layer never calls it. This implementation therefore
  supplies what an unattended install needs -- a resolvable export with the exact
  stdcall footprint, so the import binds and the callee balances the stack -- and,
  should it ever be reached, returns the dialog's default affirmative response so
  the installation proceeds without blocking, exactly as a suppressed modal dialog
  resolves. It reads only the by-value style word to pick that default and
  dereferences none of the pointer arguments, so it cannot fault.
===========================================================================*/

/* Standard dialog results (winuser.h). */
#define IDOK_       1
#define IDRETRY_    4
#define IDIGNORE_   5
#define IDYES_      6

/* Message-box button-group selector (low nibble of the style word). */
#define MB_TYPEMASK_         0x0000000F
#define MB_OK_               0x00000000
#define MB_OKCANCEL_         0x00000001
#define MB_ABORTRETRYIGNORE_ 0x00000002
#define MB_YESNOCANCEL_      0x00000003
#define MB_YESNO_            0x00000004
#define MB_RETRYCANCEL_      0x00000005

INT WINAPI ExMsiMessageBoxExW(PVOID hInstallerWindow, LPCWSTR szMessage, LPCWSTR szCaption,
                              UINT uStyle, DWORD dwMessageId, DWORD dwLanguageId, PVOID pReserved)
{
    (void)hInstallerWindow; (void)szMessage; (void)szCaption;
    (void)dwMessageId; (void)dwLanguageId; (void)pReserved;

    /* The default affirmative response for each button group -- what a suppressed
       modal dialog resolves to during an unattended installation. */
    switch (uStyle & MB_TYPEMASK_) {
        case MB_ABORTRETRYIGNORE_: return IDIGNORE_;   /* skip the error, continue   */
        case MB_YESNOCANCEL_:
        case MB_YESNO_:            return IDYES_;
        case MB_RETRYCANCEL_:      return IDRETRY_;
        case MB_OK_:
        case MB_OKCANCEL_:
        default:                   return IDOK_;
    }
}

/*===========================================================================
  DllEntry.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
