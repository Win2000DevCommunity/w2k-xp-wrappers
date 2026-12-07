/*===========================================================================
  resource.h -- control/resource IDs for the ExWrapper setup program.

  The installer and the uninstaller are the SAME program (one binary), driven
  into uninstall mode by a "/uninstall" command line. They share one dialog:
  a heading, an explanatory paragraph, a multi-line log/includes area, a
  progress bar, and two buttons (a primary action and a secondary one). All of
  the visible text is set at run time from exlang.h in the running Windows'
  language, so the template text below is only a placeholder.
===========================================================================*/
#ifndef EXWRAPSETUP_RESOURCE_H
#define EXWRAPSETUP_RESOURCE_H

#define IDD_MAIN        100
#define IDI_APP         101    /* application icon (optional resource)         */

#ifndef IDOK
#  define IDOK          1
#endif
#ifndef IDCANCEL
#  define IDCANCEL      2
#endif

#define IDC_HEAD        1001   /* heading line (larger font)                   */
#define IDC_BODY        1002   /* explanatory paragraph                        */
#define IDC_LOG         1003   /* multi-line log / includes list               */
#define IDC_PROGRESS    1004   /* progress bar (msctls_progress32)             */
#define IDC_ACTION      1005   /* primary button: Install / Uninstall / Restart*/
#define IDC_ACTION2     1006   /* secondary button: Cancel / Restart later     */

#endif /* EXWRAPSETUP_RESOURCE_H */
