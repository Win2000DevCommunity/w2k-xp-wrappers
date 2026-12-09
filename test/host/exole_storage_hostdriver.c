/*===========================================================================
  exole_storage_hostdriver.c -- runs ExOle's argument checks for
  StgCreateStorageEx / StgOpenStorageEx (modules/exole/exole_stgcheck.c) on
  the build host, for test/host/exole_storage_hosttest.py.

  The checks probe the caller's memory through ExOleStorageCanRead, which
  this driver plays: the address 0x1 (where nothing is ever mapped in a
  Windows process) is unreadable, every other address readable -- the model
  the Python suite gives Windows XP's IsBadReadPtr.

  One command per line on stdin, one reply line on stdout (the HRESULT as
  eight hex digits):
      attributes <grfAttrs> <stgfmt>
      mode <grfMode> <creating 0|1>
      sharing <grfMode> <rootStorage 0|1>
      options <block> <version> <reserved> <sectorSize> <template> <stgfmt> <creating 0|1>
  Numbers are hex. <block>: 0 = NULL, 1 = a readable block, 2 = an
  unreadable one; <template>: 0 = NULL, 1 = a readable name, 2 = an
  unreadable one.
===========================================================================*/
#include <stdio.h>
#include <string.h>

#include "../../modules/exole/exole_storage.h"

#define UNREADABLE_ADDRESS ((const void *)(unsigned long)0x1)

BOOL ExOleStorageCanRead(const void *address, ULONG length)
{
    (void)length;
    return address != NULL && address != UNREADABLE_ADDRESS;
}

static const WCHAR kTemplateName[] = { 't', '.', 't', 'x', 't', 0 };

int main(void)
{
    char line[256], command[32];
    unsigned long a, b, c, d, e, f, g;

    while (fgets(line, sizeof(line), stdin) != NULL) {
        EX_HRESULT hr = (EX_HRESULT)0xDEADBEEFL;
        if (sscanf(line, "%31s", command) != 1) continue;
        if (strcmp(command, "attributes") == 0 && sscanf(line, "%*s %lx %lx", &a, &b) == 2) {
            hr = ExOleStorageVerifyAttributes((DWORD)a, (DWORD)b);
        } else if (strcmp(command, "mode") == 0 && sscanf(line, "%*s %lx %lx", &a, &b) == 2) {
            hr = ExOleStorageVerifyMode((DWORD)a, (BOOL)b);
        } else if (strcmp(command, "sharing") == 0 && sscanf(line, "%*s %lx %lx", &a, &b) == 2) {
            hr = ExOleStorageVerifySharing((DWORD)a, (BOOL)b);
        } else if (strcmp(command, "options") == 0 &&
                   sscanf(line, "%*s %lx %lx %lx %lx %lx %lx %lx", &a, &b, &c, &d, &e, &f, &g) == 7) {
            EX_STGOPTIONS block;
            const EX_STGOPTIONS *argument;
            block.usVersion = (USHORT)b;
            block.reserved = (USHORT)c;
            block.ulSectorSize = (ULONG)d;
            block.pwcsTemplateFile = e == 0 ? NULL : e == 1 ? kTemplateName : (LPCWSTR)UNREADABLE_ADDRESS;
            argument = a == 0 ? NULL : a == 1 ? &block : (const EX_STGOPTIONS *)UNREADABLE_ADDRESS;
            hr = ExOleStorageVerifyOptions(argument, (DWORD)f, (BOOL)g);
        } else {
            printf("ERROR unknown command\n");
            fflush(stdout);
            continue;
        }
        printf("%08lx\n", (unsigned long)(DWORD)hr);
        fflush(stdout);
    }
    return 0;
}
