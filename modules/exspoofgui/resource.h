/*===========================================================================
  resource.h -- control and resource identifiers shared between the ExSpoof GUI
  dialog resource (exspoofgui.rc) and its code (exspoofgui.c).
===========================================================================*/
#ifndef EXSPOOFGUI_RESOURCE_H
#define EXSPOOFGUI_RESOURCE_H

#define IDD_MAIN            100   /* the main dialog                           */

/* Standard dialog return IDs (as in the Windows SDK). */
#ifndef IDOK
#  define IDOK              1
#endif
#ifndef IDCANCEL
#  define IDCANCEL          2
#endif

/* Controls. */
#define IDC_EDIT_PATH       1001  /* program path edit box                     */
#define IDC_BTN_BROWSE      1002  /* "Browse..." button                        */
#define IDC_TXT_ANALYSIS    1003  /* multi-line analysis / recommendation text */
#define IDC_CMB_VERSION     1004  /* "Pretend to be" version combo             */
#define IDC_CHK_RELAX       1005  /* "Relax the loader version gate" checkbox  */
#define IDC_RAD_RUN         1006  /* "Run it now" radio                        */
#define IDC_RAD_SAVE        1007  /* "Remember it" radio                       */
#define IDC_CHK_ENABLE      1008  /* "Enable the resident" checkbox            */
#define IDC_TXT_RESIDENT    1009  /* resident-state label                      */
#define IDC_LIST_SAVED      1010  /* list of remembered programs               */
#define IDC_BTN_REMOVE      1011  /* "Remove" button                           */
#define IDC_BTN_REFRESH     1012  /* "Refresh" button                          */
#define IDC_EDIT_ARGS       1013  /* optional command-line arguments edit box  */

/* Static labels and group boxes. These carry real IDs (not IDC_STATIC) so the
   code can localize their captions at run time from exlang.h. */
#define IDC_GRP_APP         1020  /* "Application" group box                   */
#define IDC_LBL_PROGRAM     1021  /* "Program:" label                          */
#define IDC_GRP_ANALYSIS    1022  /* "What this program needs" group box       */
#define IDC_GRP_COMPAT      1023  /* "Compatibility" group box                 */
#define IDC_LBL_PRETEND     1024  /* "Pretend to be:" label                    */
#define IDC_LBL_APPLYBY     1025  /* "Apply by:" label                         */
#define IDC_GRP_SAVED       1026  /* "Remembered programs" group box           */
#define IDC_LBL_RESIDENT    1027  /* "Resident:" static label                  */
#define IDC_LBL_ARGS        1028  /* "Arguments:" label                        */

#endif /* EXSPOOFGUI_RESOURCE_H */
