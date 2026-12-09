/*===========================================================================
  exwsock_bestinterface_hostdriver.c -- runs ExWsock's GetBestInterfaceEx
  (modules/exwsock/exwsock_bestinterface.c) on the build host, for
  test/host/exwsock_bestinterface_hosttest.py.

  It stands in for what the routine asks of Windows:
      LoadLibraryW / GetProcAddress   iphlpapi.dll and its GetBestInterface,
                                      a recording fake (the suite sees which
                                      IPv4 address and index pointer it got);
                                      "noiphlpapi" makes the load fail
      IsBadReadPtr / IsBadWritePtr    answered from the regions this driver
                                      declares readable / writable

  One command per line on stdin, one reply line on stdout:
      call <hex bytes of the address|null> <readable bytes> <index: ok|null|readonly>
          -> "result=<decimal> called=<0|1> address=<hex> index=<same|null|other> out=<hex>"
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "excore.h"

DWORD WINAPI ExWsockGetBestInterfaceEx(PVOID pDestAddr, PDWORD pdwBestIfIndex);

/* The regions the probes accept. */
static const BYTE *g_readableStart;
static size_t g_readableBytes;
static const DWORD *g_writableIndex;

BOOL WINAPI IsBadReadPtr(const VOID *pointer, ULONG_PTR bytes)
{
    const BYTE *at = (const BYTE *)pointer;
    if (at == NULL) return TRUE;
    if (at == (const BYTE *)g_writableIndex && bytes <= sizeof(DWORD)) return FALSE;
    return !(at >= g_readableStart && at + bytes <= g_readableStart + g_readableBytes);
}

BOOL WINAPI IsBadWritePtr(LPVOID pointer, ULONG_PTR bytes)
{
    return pointer == NULL || pointer != (LPVOID)g_writableIndex || bytes > sizeof(DWORD);
}

/* iphlpapi with a recording GetBestInterface. */
static BOOL g_noIphlpapi;
static int g_called;
static ULONG g_calledAddress;
static PDWORD g_calledIndex;
static DWORD WINAPI FakeGetBestInterface(ULONG destination, PDWORD bestInterfaceIndex)
{
    g_called++;
    g_calledAddress = destination;
    g_calledIndex = bestInterfaceIndex;
    if (bestInterfaceIndex == NULL) return ERROR_INVALID_PARAMETER;
    *bestInterfaceIndex = 0x1000 + (destination & 0xFF);
    return 0;
}

HMODULE WINAPI LoadLibraryW(LPCWSTR name)
{
    static const WCHAR expected[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    int index;
    if (g_noIphlpapi) return NULL;
    for (index = 0; expected[index] != 0; index++)
        if (name[index] != expected[index]) return NULL;
    return (HMODULE)0x76D60000;
}

FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name)
{
    if (module != (HMODULE)0x76D60000 || strcmp(name, "GetBestInterface") != 0) return NULL;
    return (FARPROC)FakeGetBestInterface;
}

int main(int argc, char **argv)
{
    char line[512];
    if (argc > 1 && !strcmp(argv[1], "noiphlpapi")) g_noIphlpapi = TRUE;
    while (fgets(line, sizeof(line), stdin)) {
        static BYTE address[64];
        static DWORD index, readOnlyIndex;
        char hex[256], indexMode[16];
        unsigned readable, length = 0, position;
        PDWORD indexPointer;
        DWORD result;
        BOOL nullAddress;
        if (sscanf(line, "call %255s %u %15s", hex, &readable, indexMode) != 3) { printf("bad command\n"); continue; }
        memset(address, 0xCC, sizeof(address));
        nullAddress = !strcmp(hex, "null");
        if (!nullAddress)
            for (position = 0; hex[position] && hex[position + 1] && length < sizeof(address); position += 2) {
                unsigned value;
                sscanf(hex + position, "%2x", &value);
                address[length++] = (BYTE)value;
            }
        g_readableStart = address;
        g_readableBytes = readable;
        index = 0xDEADBEEF;
        g_writableIndex = &index;
        indexPointer = !strcmp(indexMode, "ok") ? &index : !strcmp(indexMode, "readonly") ? &readOnlyIndex : NULL;
        g_called = 0;
        g_calledAddress = 0;
        g_calledIndex = NULL;
        result = ExWsockGetBestInterfaceEx(nullAddress ? NULL : address, indexPointer);
        printf("result=%lu called=%d address=%08lx index=%s out=%08lx\n", (unsigned long)result, g_called,
               (unsigned long)g_calledAddress,
               g_calledIndex == NULL ? "null" : g_calledIndex == indexPointer ? "same" : "other",
               (unsigned long)index);
        fflush(stdout);
    }
    return 0;
}
