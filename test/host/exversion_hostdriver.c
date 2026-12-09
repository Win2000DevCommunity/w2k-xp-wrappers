/*===========================================================================
  exversion_hostdriver.c -- line-driven host driver for Windows XP's version
  rules as ExVersion and ExCompat carry them (modules/exversion/
  exversion_verify.c), used by test/host/exversion_hosttest.py.

  One command per line on stdin, one answer per line on stdout:

    verify <requested> <typeMask> <conditionLow> <conditionHigh> <current>
        where <requested> and <current> are each eight numbers:
        major minor build platform servicePackMajor servicePackMinor
        suiteMask productType
        -> "status=<hex NTSTATUS> result=<0|1> error=<decimal>"
           (ExvVerifyVersionInfo, then ExvVerifyResult)
    hide <suiteMask> <productType>
        -> "suite=<hex>"                     (ExvHideTerminalSuiteOnWorkstation)
    pack <major> <minor> <build> <platform>
        -> "packed=<hex>"                    (ExvPackVersion)

  Numbers may be given in decimal or with a 0x prefix. Built 32-bit (the
  i386 data model) under AddressSanitizer and UndefinedBehaviorSanitizer.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "exversion_verify.h"

static unsigned long Number(const char *token)
{
    return strtoul(token, NULL, 0);
}

/* Fill the members RtlVerifyVersionInfo reads from eight tokens. The rest of
   the structure is set to a pattern: the rules must never read it. */
static void ReadVersion(char **tokens, EXV_OSVERSIONINFOEXW *version)
{
    memset(version, 0xA5, sizeof(*version));
    version->dwOSVersionInfoSize = EXV_OSVERSIONINFOEXW_SIZE;
    version->dwMajorVersion      = Number(tokens[0]);
    version->dwMinorVersion      = Number(tokens[1]);
    version->dwBuildNumber       = Number(tokens[2]);
    version->dwPlatformId        = Number(tokens[3]);
    version->wServicePackMajor   = (WORD)Number(tokens[4]);
    version->wServicePackMinor   = (WORD)Number(tokens[5]);
    version->wSuiteMask          = (WORD)Number(tokens[6]);
    version->wProductType        = (BYTE)Number(tokens[7]);
}

int main(void)
{
    char line[1024];

    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *tokens[32];
        int   count = 0;
        char *token = strtok(line, " \t\r\n");

        while (token != NULL && count < 32) {
            tokens[count++] = token;
            token = strtok(NULL, " \t\r\n");
        }
        if (count == 0) continue;

        if (strcmp(tokens[0], "verify") == 0 && count == 20) {
            EXV_OSVERSIONINFOEXW requested, current;
            ULONGLONG            conditionMask;
            NTSTATUS             status;
            DWORD                error;
            BOOL                 result;

            /* tokens: 1..8 requested, 9 type mask, 10 / 11 the condition mask's
               low / high half, 12..19 current */
            ReadVersion(&tokens[1], &requested);
            conditionMask = ((ULONGLONG)Number(tokens[11]) << 32) | Number(tokens[10]);
            ReadVersion(&tokens[12], &current);
            status = ExvVerifyVersionInfo(&requested, (ULONG)Number(tokens[9]), conditionMask, &current);
            result = ExvVerifyResult(status, &error);
            printf("status=%08lX result=%d error=%lu\n", (unsigned long)(ULONG)status, result,
                   (unsigned long)error);
        } else if (strcmp(tokens[0], "hide") == 0 && count == 3) {
            EXV_OSVERSIONINFOEXW version;
            memset(&version, 0, sizeof(version));
            version.wSuiteMask   = (WORD)Number(tokens[1]);
            version.wProductType = (BYTE)Number(tokens[2]);
            ExvHideTerminalSuiteOnWorkstation(&version);
            printf("suite=%04X\n", version.wSuiteMask);
        } else if (strcmp(tokens[0], "pack") == 0 && count == 5) {
            printf("packed=%08lX\n", (unsigned long)ExvPackVersion(Number(tokens[1]), Number(tokens[2]),
                                                                   (WORD)Number(tokens[3]),
                                                                   Number(tokens[4])));
        } else {
            printf("error: bad command\n");
        }
        fflush(stdout);
    }
    return 0;
}
