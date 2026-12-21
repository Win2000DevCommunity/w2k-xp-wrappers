/*===========================================================================
  resource.h -- resource and control identifiers shared between ExWerFault's
  dialog resource (exwerfault.rc) and its code (exwerfault_recovery.c).
===========================================================================*/
#ifndef EXWERFAULT_RESOURCE_H
#define EXWERFAULT_RESOURCE_H

/* The progress window shown while a crashed program's recovery callback
   saves the user's work. */
#define IDD_RECOVERY            100

/* Standard dialog return ID (as in the Windows SDK). */
#ifndef IDCANCEL
#  define IDCANCEL              2
#endif

#define IDC_RECOVERY_ICON       1001    /* the crashed program's icon            */
#define IDC_RECOVERY_TEXT       1002    /* "<program> is attempting to recover..." */
#define IDC_RECOVERY_PROGRESS   1003    /* the moving progress bar               */

#endif /* EXWERFAULT_RESOURCE_H */
