/*===========================================================================
  exspoof_needs_hostdriver.c -- host driver for "which Windows does this program
  need" (modules/exspoof/exspoof_needs.c), used by exspoof_needs_hosttest.py.

  usage: exspoof_needs_hostdriver <folder>
      <folder>/C stands for drive C:. One Windows path per line on stdin, one
      answer line on stdout:
          unreadable | dos | other-processor
          windows header=<major>.<minor> needs=<major>.<minor> by=<library>!<function>
      ("by=-" when the file header decides).

  Built with gcc -m32 under AddressSanitizer and UndefinedBehaviorSanitizer; the
  files come through win32_fileshim.c.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "exspoof_needs.h"

void HostSetWindowsRoot(const char *root);

/* What the module and the file shim use of kernel32 besides files. */
VOID   SetLastError(DWORD error) { (void)error; }
HANDLE GetProcessHeap(void) { return (HANDLE)1; }
PVOID  HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes) { (void)heap; (void)flags; return calloc(1, bytes); }
BOOL   HeapFree(HANDLE heap, DWORD flags, PVOID memory) { (void)heap; (void)flags; free(memory); return TRUE; }
DWORD  GetTickCount(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (DWORD)(now.tv_sec * 1000 + now.tv_nsec / 1000000);
}

int main(int argc, char **argv)
{
    static const char *const kinds[] = { "unreadable", "dos", "other-processor" };
    static char  line[2000];
    static WCHAR path[2000];
    EXS_PROGRAM_NEEDS needs;
    size_t i;

    if (argc != 2) return 2;
    HostSetWindowsRoot(argv[1]);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        line[strcspn(line, "\r\n")] = 0;
        for (i = 0; line[i] != 0; i++) path[i] = (WCHAR)(unsigned char)line[i];
        path[i] = 0;
        ExsAnalyzeProgram(path, &needs);
        if (needs.Kind != ExsProgramForWindows) {
            printf("%s\n", kinds[needs.Kind]);
        } else {
            printf("windows header=%lu.%lu needs=%lu.%lu by=", (unsigned long)needs.HeaderMajor,
                   (unsigned long)needs.HeaderMinor, (unsigned long)needs.Major, (unsigned long)needs.Minor);
            if (needs.Library[0] == 0) printf("-\n");
            else printf("%s!%s\n", needs.Library, needs.Function);
        }
        fflush(stdout);
    }
    return 0;
}
