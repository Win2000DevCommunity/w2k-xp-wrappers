/*===========================================================================
  xpcontrolcodestest_security.c -- /security of XPCODES.EXE: the requests to the
                                   security support driver (\Device\KsecDD) that
                                   encrypt memory, under Windows XP's numbers.

  A block is encrypted and decrypted where it stands, for this process, for all
  processes and for this logon; what one way encrypts the other way's functions
  of advapi32 (SystemFunction040, 041: RtlEncryptMemory, RtlDecryptMemory) must
  decrypt; lengths that are no multiple of eight are refused; and what the
  caller's input does not reach is set to zero first.
===========================================================================*/
#include "xpcontrolcodestest.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) PVOID   WINAPI GetProcAddress(HMODULE, LPCSTR);

#define ENCRYPT_FOR_PROCESS             0x0039000EUL    /* DECRYPT_xxx is 4 more */
#define ENCRYPT_FOR_ALL_PROCESSES       0x00390016UL
#define ENCRYPT_FOR_LOGON               0x0039001EUL
#define TO_DECRYPT                      4u
#define BLOCK_BYTES                     64u

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } NAME;
typedef struct { DWORD Length; HANDLE Root; NAME *Name; DWORD Attributes; PVOID Descriptor, Quality; } ATTRIBUTES;
typedef LONG (WINAPI *NT_OPEN_FILE)(HANDLE *file, DWORD access, ATTRIBUTES *attributes, ULONG_PTR ioStatus[2], DWORD share, DWORD options);
typedef LONG (WINAPI *PROTECT_MEMORY)(PVOID memory, DWORD bytes, DWORD option);

/* The device has no name in the Win32 name space. */
static HANDLE OpenSecurityDriver(void)
{
    static WCHAR name[] = L"\\Device\\KsecDD";
    NT_OPEN_FILE openFile = (NT_OPEN_FILE)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtOpenFile");
    NAME objectName;
    ATTRIBUTES attributes;
    ULONG_PTR ioStatus[2];
    HANDLE device = NULL;
    LONG status;
    objectName.Buffer = name;
    objectName.Length = (USHORT)(sizeof(name) - sizeof(WCHAR));
    objectName.MaximumLength = sizeof(name);
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.Name = &objectName;
    status = openFile(&device, 0x00100003UL, &attributes, ioStatus, 3, 0x20);   /* read, write, wait; synchronous */
    return status >= 0 ? device : INVALID_HANDLE_VALUE_;
}

static void Fill(BYTE *block)
{
    DWORD index;
    for (index = 0; index < BLOCK_BYTES; index++) block[index] = (BYTE)(index * 7 + 1);
}

static void TestPair(HANDLE device, DWORD encrypt, DWORD option, const char *name)
{
    PROTECT_MEMORY encryptMemory = (PROTECT_MEMORY)GetProcAddress(LoadLibraryW(L"advapi32.dll"), "SystemFunction040");
    PROTECT_MEMORY decryptMemory = (PROTECT_MEMORY)GetProcAddress(LoadLibraryW(L"advapi32.dll"), "SystemFunction041");
    BYTE plain[BLOCK_BYTES], block[BLOCK_BYTES], encrypted[BLOCK_BYTES];
    DWORD returned, index, length;

    g_prefix = name;
    Fill(plain);
    memcpy(block, plain, sizeof(block));
    Same("encrypt", Ask(device, encrypt, block, sizeof(block), block, sizeof(block), &returned), 0);
    Same("encrypt-length", returned, BLOCK_BYTES);
    Check(!SameBytes(block, plain, 8) && !SameBytes(block + BLOCK_BYTES - 8, plain + BLOCK_BYTES - 8, 8), "encrypted", 0);
    memcpy(encrypted, block, sizeof(encrypted));
    Same("decrypt", Ask(device, encrypt + TO_DECRYPT, block, sizeof(block), block, sizeof(block), &returned), 0);
    Same("decrypt-length", returned, BLOCK_BYTES);
    Check(SameBytes(block, plain, sizeof(plain)), "decrypted", 0);

    /* the functions and the codes have one key */
    if (Check(encryptMemory != NULL && decryptMemory != NULL, "functions", 0)) {
        Same("function-decrypts", (DWORD)decryptMemory(encrypted, sizeof(encrypted), option), 0);
        Check(SameBytes(encrypted, plain, sizeof(plain)), "function-decrypted", 0);
        Same("function-encrypts", (DWORD)encryptMemory(block, sizeof(block), option), 0);
        Same("decrypt-function's", Ask(device, encrypt + TO_DECRYPT, block, sizeof(block), block, sizeof(block), &returned), 0);
        Check(SameBytes(block, plain, sizeof(plain)), "decrypted-function's", 0);
    }

    /* half an input: the other half is encrypted as zeros */
    Same("encrypt-half", Ask(device, encrypt, block, BLOCK_BYTES / 2, block, sizeof(block), &returned), 0);
    Same("decrypt-whole", Ask(device, encrypt + TO_DECRYPT, block, sizeof(block), block, sizeof(block), &returned), 0);
    for (index = BLOCK_BYTES / 2; index < BLOCK_BYTES && block[index] == 0; index++) ;
    Check(SameBytes(block, plain, BLOCK_BYTES / 2) && index == BLOCK_BYTES, "half-is-zero", index);

    for (length = 1; length < 24; length++) {
        DWORD error = Ask(device, encrypt, block, length, block, length, &returned);
        if (error == (length % 8 == 0 ? 0 : ERROR_INVALID_PARAMETER_) && returned == (error == 0 ? length : 0)) continue;
        Check(FALSE, "odd-length", length << 16 | (WORD)error);
        break;
    }
    if (length == 24) Check(TRUE, "odd-lengths", 0);
    Same("nothing", Ask(device, encrypt, NULL, 0, NULL, 0, &returned), ERROR_INVALID_PARAMETER_);
    Same("input-only", Ask(device, encrypt, plain, 8, NULL, 0, &returned), 0);
    Same("input-only-length", returned, 0);
    g_prefix = "";
}

void TestSecurityDriver(void)
{
    HANDLE device = OpenSecurityDriver();
    DWORD round, returned, wrong = 0;
    static BYTE large[0x10000], plain[0x10000];
    if (!Check(device != INVALID_HANDLE_VALUE_, "security-driver", GetLastError())) return;
    TestPair(device, ENCRYPT_FOR_PROCESS, 0, "process ");
    TestPair(device, ENCRYPT_FOR_ALL_PROCESSES, 1, "all-processes ");
    TestPair(device, ENCRYPT_FOR_LOGON, 2, "logon ");
    for (round = 0; round < sizeof(plain); round++) plain[round] = (BYTE)(round ^ round >> 8);
    for (round = 0; round < 200; round++) {
        DWORD length = (round * 331 % (sizeof(large) / 8) + 1) * 8;
        memcpy(large, plain, length);
        if (Ask(device, ENCRYPT_FOR_PROCESS, large, length, large, length, &returned) != 0 || returned != length ||
            SameBytes(large, plain, length) ||
            Ask(device, ENCRYPT_FOR_PROCESS + TO_DECRYPT, large, length, large, length, &returned) != 0 ||
            !SameBytes(large, plain, length))
            wrong++;
    }
    Same("security-large-and-small", wrong, 0);
    CloseHandle(device);
}
