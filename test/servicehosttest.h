/*===========================================================================
  servicehosttest.h -- what SVCHTEST.EXE (test/servicehosttest.c) and the
                       service DLLs it registers (test/servicehosttest_service.c)
                       agree on.
===========================================================================*/
#ifndef SERVICEHOSTTEST_H
#define SERVICEHOSTTEST_H

/* The group of services svchost.exe is started for, and its services. */
#define TEST_GROUP_NAME             L"ExWrapperHostTest"
#define PLAIN_SERVICE_NAME          L"SvcHostTestPlain"         /* made for Windows 2000's host; it keeps the process */
#define XP_SERVICE_NAME             L"SvcHostTestXp"            /* made for Windows XP's host                          */
#define OTHER_MAIN_SERVICE_NAME     L"SvcHostTestOtherMain"     /* its ServiceMain has another name                    */
#define NO_DLL_SERVICE_NAME         L"SvcHostTestNoDll"         /* its DLL is not there                                */
#define NO_MAIN_SERVICE_NAME        L"SvcHostTestNoMain"        /* its DLL has no such ServiceMain                     */

/* A service writes what it found under its own registration, Parameters\Results:
   one REG_DWORD for each check, 1 when it holds, 0 when not. The values below are
   numbers the program judges or shows. */
#define RESULTS_KEY_NAME            L"Results"
#define VALUE_PROCESS_ID            L"number-process"           /* of the host                                         */
#define VALUE_STARTS_OF_THIS_DLL    L"number-starts"            /* since the DLL was loaded: its data is fresh at 1    */
#define VALUE_NETBIOS_RESET         L"number-netbios-reset"     /* the error, as this machine's network has it         */
#define NUMBER_PREFIX               L"number-"

#endif
