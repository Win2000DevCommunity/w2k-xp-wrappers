/*===========================================================================
  exadvapi_credp_hostdriver.c -- runs ExAdvapi's Credential Manager helpers
  (modules/exadvapi/exadvapi_credp.c: CredpConvertCredential,
  CredpConvertTargetInfo, CredpEncodeCredential, CredpDecodeCredential) on the
  build host, for test/host/exadvapi_credp_hosttest.py.

  The caller's structures are laid out by the test in an "arena" image: a byte
  string in which some 32-bit words are arena offsets that this driver turns
  into real pointers (the relocations). Parts of the arena can be declared
  unreadable ("holes"), so the code's reads of caller memory can be made to
  fail exactly where Windows XP's __try would catch an access violation.

  What the module asks of Windows is played by this driver:
      LocalAlloc / LocalFree          calloc / free, every block recorded (its
                                      flags and size) and tracked while live;
                                      "failalloc" makes LocalAlloc fail
      IsBadReadPtr / IsBadWritePtr /  answered from the arena (minus holes),
      IsBadStringPtrW / A             the live blocks and the driver's own
                                      result variables -- nothing else is
                                      readable or writable
      SystemFunction040 / 041         RtlEncryptMemory / RtlDecryptMemory:
                                      a recorded XOR transform that, like the
                                      real routines, refuses a length that is
                                      not a multiple of 8; "failencrypt" makes
                                      the encryption fail
      ExCoreGetNtRoutine              ntdll's counted-string routines over a
                                      synthetic code page (below) and the
                                      NlsMbCodePageTag flag; "missing=<name>"
                                      hides one routine; "failconvert=<hex>"
                                      makes the next conversion return that
                                      NTSTATUS; RtlNtStatusToDosError records
                                      what it translates

  The synthetic code page (mirrored by the Python model):
      single-byte (NlsMbCodePageTag clear): a character below 0x100 is that
          byte, any other is '?'; every byte is the character of that value
      double-byte (NlsMbCodePageTag set): a character below 0x80 is that byte,
          any other is the two bytes 0x81, (character & 0xFF); a byte of 0x81
          or more leads a pair whose character is 0x3000 | trail byte (a lead
          byte without a trail is '?')
  The counted-string routines follow Windows 2000's ntdll: the size routines
  count the terminator; the conversions set Length to the size minus the
  terminator, return STATUS_INVALID_PARAMETER_2 when the size exceeds 0xFFFF
  and STATUS_BUFFER_OVERFLOW when Length does not fit below MaximumLength,
  and terminate what they write.

  One command per line on stdin, one reply line on stdout:
      cred <conversion> <handling> <mbcs> <image> <relocations> <source> <holes> <options>
      target <conversion> <mbcs> <image> <relocations> <source> <holes> <options>
      encode <image> <relocations> <offset>
      decode <image> <relocations> <offset>
  <image> is hex ("-" for none); <relocations> and <holes> are comma lists
  ("-" for none) of arena offsets and offset:length pairs; <source> is an
  arena offset or "null" or "garbage" (an address nothing maps); <options> is
  a comma list ("-" for none) of failalloc, failencrypt, failconvert=<hex>,
  missing=<routine>, outbad, sizenull, sizebad.

  Replies:
      cred/target: status=<dec> result=<untouched|null|block|other> base=<hex>
                   block=<hex|-> live=<n> allocations=<flags>:<size>;...
                   crypt=<op>:<offset>:<length>:<option>;...
                   doserror=<hex>;... size=<dec|untouched>
      encode/decode: result=<0|1> image=<hex> crypt=...
  crypt offsets are relative to the block (cred/target) or the arena
  (encode/decode).
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "excore.h"

DWORD WINAPI ExAdvapiCredpConvertCredential(ULONG, ULONG, const void *, void **);
DWORD WINAPI ExAdvapiCredpConvertTargetInfo(ULONG, const void *, void **, ULONG *);
BOOL WINAPI ExAdvapiCredpEncodeCredential(void *);
BOOL WINAPI ExAdvapiCredpDecodeCredential(void *);

#define ARENA_BYTES        0x40000
#define MAX_HOLES          16
#define MAX_BLOCKS         64
#define MAX_RECORDS        64
#define LARGEST_FAKE_BLOCK 0x1000000      /* LocalAlloc refuses anything larger */

/* An address no region contains: a pointer the code must never touch. */
#define GARBAGE_ADDRESS    ((BYTE *)(ULONG_PTR)0x00000010u)

/*---------------------------------------------------------------------------
  Memory the probes accept
---------------------------------------------------------------------------*/
static BYTE g_arena[ARENA_BYTES] __attribute__((aligned(16)));
static size_t g_arenaBytes;
static struct { size_t offset, length; } g_holes[MAX_HOLES];
static int g_holeCount;

static struct { BYTE *start; size_t bytes; } g_blocks[MAX_BLOCKS];   /* live LocalAlloc blocks */
static void *g_result;                 /* the converted structure's pointer   */
static ULONG g_resultSize;             /* CredpConvertTargetInfo's size output */

static int InHole(const BYTE *at)
{
    int index;
    for (index = 0; index < g_holeCount; index++)
        if (at >= g_arena + g_holes[index].offset &&
            at < g_arena + g_holes[index].offset + g_holes[index].length)
            return 1;
    return 0;
}

/* One byte the code may read. */
static int ByteReadable(const BYTE *at)
{
    int index;
    if (at >= g_arena && at < g_arena + g_arenaBytes)
        return !InHole(at);
    for (index = 0; index < MAX_BLOCKS; index++)
        if (g_blocks[index].start != NULL && at >= g_blocks[index].start &&
            at < g_blocks[index].start + g_blocks[index].bytes)
            return 1;
    if (at >= (const BYTE *)&g_result && at < (const BYTE *)&g_result + sizeof(g_result))
        return 1;
    if (at >= (const BYTE *)&g_resultSize && at < (const BYTE *)&g_resultSize + sizeof(g_resultSize))
        return 1;
    return 0;
}

/* A range the code may write: a live block or a result variable. */
static int RangeWritable(const BYTE *at, size_t bytes)
{
    int index;
    for (index = 0; index < MAX_BLOCKS; index++)
        if (g_blocks[index].start != NULL && at >= g_blocks[index].start &&
            at + bytes <= g_blocks[index].start + g_blocks[index].bytes)
            return 1;
    if (at == (const BYTE *)&g_result && bytes <= sizeof(g_result)) return 1;
    if (at == (const BYTE *)&g_resultSize && bytes <= sizeof(g_resultSize)) return 1;
    return 0;
}

BOOL WINAPI IsBadReadPtr(const void *pointer, ULONG_PTR bytes)
{
    const BYTE *at = (const BYTE *)pointer;
    ULONG_PTR index;
    if (bytes == 0) return FALSE;
    if ((ULONG_PTR)at + bytes < (ULONG_PTR)at) return TRUE;      /* wraps around */
    for (index = 0; index < bytes; index++)
        if (!ByteReadable(at + index)) return TRUE;
    return FALSE;
}

BOOL WINAPI IsBadWritePtr(PVOID pointer, ULONG_PTR bytes)
{
    if (bytes == 0) return FALSE;
    return !RangeWritable((const BYTE *)pointer, bytes);
}

BOOL WINAPI IsBadStringPtrW(LPCWSTR string, ULONG_PTR maximumCharacters)
{
    const BYTE *at = (const BYTE *)string;
    ULONG_PTR count;
    if (maximumCharacters == 0) return FALSE;
    for (count = 0; count < maximumCharacters; count++, at += 2) {
        if (!ByteReadable(at) || !ByteReadable(at + 1)) return TRUE;
        if (at[0] == 0 && at[1] == 0) return FALSE;
    }
    return FALSE;
}

BOOL WINAPI IsBadStringPtrA(LPCSTR string, ULONG_PTR maximumCharacters)
{
    const BYTE *at = (const BYTE *)string;
    ULONG_PTR count;
    if (maximumCharacters == 0) return FALSE;
    for (count = 0; count < maximumCharacters; count++, at++) {
        if (!ByteReadable(at)) return TRUE;
        if (*at == 0) return FALSE;
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  LocalAlloc / LocalFree
---------------------------------------------------------------------------*/
static int g_failAllocation;
static char g_allocations[2048];      /* "<flags>:<size>;" per call */
static ULONG_PTR g_lastBlockAddress;  /* the latest block LocalAlloc returned */

PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes)
{
    BYTE *block;
    int index;
    snprintf(g_allocations + strlen(g_allocations), sizeof(g_allocations) - strlen(g_allocations),
             "%x:%lu;", flags, (unsigned long)bytes);
    if (g_failAllocation || bytes > LARGEST_FAKE_BLOCK) return NULL;
    block = (BYTE *)malloc(bytes ? bytes : 1);
    if (block == NULL) return NULL;
    /* Not zeroed unless asked: the code must not rely on what it did not request. */
    memset(block, (flags & 0x40) ? 0x00 : 0xCD, bytes ? bytes : 1);
    for (index = 0; index < MAX_BLOCKS; index++)
        if (g_blocks[index].start == NULL) {
            g_blocks[index].start = block;
            g_blocks[index].bytes = bytes;
            g_lastBlockAddress = (ULONG_PTR)block;
            return block;
        }
    fprintf(stderr, "driver: too many live blocks\n");
    exit(2);
}

PVOID WINAPI LocalFree(PVOID memory)
{
    int index;
    if (memory == NULL) return NULL;
    for (index = 0; index < MAX_BLOCKS; index++)
        if (g_blocks[index].start == (BYTE *)memory) {
            g_blocks[index].start = NULL;
            free(memory);
            return NULL;
        }
    fprintf(stderr, "driver: LocalFree of an unknown block %p\n", memory);
    exit(2);
}

static int LiveBlockCount(void)
{
    int index, count = 0;
    for (index = 0; index < MAX_BLOCKS; index++)
        if (g_blocks[index].start != NULL) count++;
    return count;
}

static int BlockIndexOf(const void *pointer)
{
    int index;
    for (index = 0; index < MAX_BLOCKS; index++)
        if (g_blocks[index].start != NULL && g_blocks[index].start == (const BYTE *)pointer)
            return index;
    return -1;
}

static void FreeAllBlocks(void)
{
    int index;
    for (index = 0; index < MAX_BLOCKS; index++)
        if (g_blocks[index].start != NULL) {
            free(g_blocks[index].start);
            g_blocks[index].start = NULL;
        }
}

/*---------------------------------------------------------------------------
  SystemFunction040 / 041 (RtlEncryptMemory / RtlDecryptMemory)
---------------------------------------------------------------------------*/
static int g_failEncryption;
static struct { char operation[4]; ULONG_PTR address; ULONG length, option; } g_crypt[MAX_RECORDS];
static int g_cryptCount;

static void RecordCrypt(const char *operation, const void *memory, ULONG length, ULONG option)
{
    if (g_cryptCount == MAX_RECORDS) { fprintf(stderr, "driver: too many crypt calls\n"); exit(2); }
    snprintf(g_crypt[g_cryptCount].operation, sizeof(g_crypt[0].operation), "%s", operation);
    g_crypt[g_cryptCount].address = (ULONG_PTR)memory;
    g_crypt[g_cryptCount].length = length;
    g_crypt[g_cryptCount].option = option;
    g_cryptCount++;
}

/* The crypt calls, each address given relative to base. */
static void PrintCrypt(const void *base)
{
    int index;
    if (g_cryptCount == 0) { printf("-"); return; }
    for (index = 0; index < g_cryptCount; index++)
        printf("%s:%ld:%lu:%lu;", g_crypt[index].operation,
               (long)(g_crypt[index].address - (ULONG_PTR)base),
               (unsigned long)g_crypt[index].length, (unsigned long)g_crypt[index].option);
}

static NTSTATUS XorTransform(BYTE *memory, ULONG length)
{
    ULONG index;
    if (length % 8 != 0) return (NTSTATUS)0xC000000D;               /* STATUS_INVALID_PARAMETER */
    if (!RangeWritable(memory, length)) {
        fprintf(stderr, "driver: crypt over memory that is not a block\n");
        exit(2);
    }
    for (index = 0; index < length; index++)
        memory[index] ^= (BYTE)(0xA5 + index);
    return 0;
}

NTSTATUS WINAPI SystemFunction040(PVOID memory, ULONG length, ULONG option)
{
    RecordCrypt("enc", memory, length, option);
    if (g_failEncryption) return (NTSTATUS)0xC0000001;              /* STATUS_UNSUCCESSFUL */
    return XorTransform((BYTE *)memory, length);
}

NTSTATUS WINAPI SystemFunction041(PVOID memory, ULONG length, ULONG option)
{
    RecordCrypt("dec", memory, length, option);
    return XorTransform((BYTE *)memory, length);
}

/*---------------------------------------------------------------------------
  ntdll's counted strings over the synthetic code page
---------------------------------------------------------------------------*/
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } HOST_UNICODE_STRING;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } HOST_ANSI_STRING;

static BOOLEAN g_multiByteCodePage;
static NTSTATUS g_nextConversionFailure;
static char g_missingRoutine[64];
static char g_dosErrorRecord[512];

#define STATUS_INVALID_PARAMETER_2_  ((NTSTATUS)0xC00000F0)
#define STATUS_BUFFER_OVERFLOW_      ((NTSTATUS)0x80000005)

static void WINAPI HostRtlInitUnicodeString(HOST_UNICODE_STRING *string, const WCHAR *text)
{
    size_t length = 0;
    string->Buffer = (WCHAR *)text;
    if (text == NULL) { string->Length = string->MaximumLength = 0; return; }
    while (text[length] != 0) length++;
    string->Length = (USHORT)(length * 2);
    string->MaximumLength = (USHORT)(length * 2 + 2);
}

static void WINAPI HostRtlInitAnsiString(HOST_ANSI_STRING *string, const char *text)
{
    size_t length;
    string->Buffer = (char *)text;
    if (text == NULL) { string->Length = string->MaximumLength = 0; return; }
    length = strlen(text);
    string->Length = (USHORT)length;
    string->MaximumLength = (USHORT)(length + 1);
}

/* Bytes one character becomes. */
static ULONG AnsiBytesOf(WCHAR character)
{
    return (g_multiByteCodePage && character >= 0x80) ? 2 : 1;
}

static ULONG WINAPI HostRtlxUnicodeStringToAnsiSize(const HOST_UNICODE_STRING *string)
{
    ULONG index, bytes = 1;
    for (index = 0; index < string->Length / 2u; index++)
        bytes += AnsiBytesOf(string->Buffer[index]);
    return bytes;
}

/* Characters the ANSI bytes [0, length) make. */
static ULONG CharactersOf(const BYTE *bytes, ULONG length)
{
    ULONG index = 0, count = 0;
    while (index < length) {
        index += (g_multiByteCodePage && bytes[index] >= 0x81 && index + 1 < length) ? 2 : 1;
        count++;
    }
    return count;
}

static ULONG WINAPI HostRtlxAnsiStringToUnicodeSize(const HOST_ANSI_STRING *string)
{
    return CharactersOf((const BYTE *)string->Buffer, string->Length) * 2 + 2;
}

static NTSTATUS WINAPI HostRtlUnicodeStringToAnsiString(HOST_ANSI_STRING *target,
                                                        const HOST_UNICODE_STRING *source,
                                                        BOOLEAN allocate)
{
    ULONG size, index, written = 0;
    if (allocate) { fprintf(stderr, "driver: allocation requested\n"); exit(2); }
    if (g_nextConversionFailure != 0) {
        NTSTATUS failure = g_nextConversionFailure;
        g_nextConversionFailure = 0;
        return failure;
    }
    size = g_multiByteCodePage ? HostRtlxUnicodeStringToAnsiSize(source) : (source->Length + 2u) / 2u;
    if (size > 0xFFFF) return STATUS_INVALID_PARAMETER_2_;
    target->Length = (USHORT)(size - 1);
    if (target->Length >= target->MaximumLength) return STATUS_BUFFER_OVERFLOW_;
    for (index = 0; index < source->Length / 2u; index++) {
        WCHAR character = source->Buffer[index];
        if (!g_multiByteCodePage) {
            target->Buffer[written++] = (char)(character < 0x100 ? character : '?');
        } else if (character < 0x80) {
            target->Buffer[written++] = (char)character;
        } else {
            target->Buffer[written++] = (char)0x81;
            target->Buffer[written++] = (char)(character & 0xFF);
        }
    }
    target->Buffer[written] = 0;
    return 0;
}

static NTSTATUS WINAPI HostRtlAnsiStringToUnicodeString(HOST_UNICODE_STRING *target,
                                                        const HOST_ANSI_STRING *source,
                                                        BOOLEAN allocate)
{
    ULONG size, index = 0, written = 0;
    const BYTE *bytes = (const BYTE *)source->Buffer;
    if (allocate) { fprintf(stderr, "driver: allocation requested\n"); exit(2); }
    if (g_nextConversionFailure != 0) {
        NTSTATUS failure = g_nextConversionFailure;
        g_nextConversionFailure = 0;
        return failure;
    }
    size = g_multiByteCodePage ? HostRtlxAnsiStringToUnicodeSize(source) : source->Length * 2u + 2u;
    if (size > 0xFFFF) return STATUS_INVALID_PARAMETER_2_;
    target->Length = (USHORT)(size - 2);
    if (target->Length >= target->MaximumLength) return STATUS_BUFFER_OVERFLOW_;
    while (index < source->Length) {
        if (g_multiByteCodePage && bytes[index] >= 0x81) {
            if (index + 1 < source->Length) {
                target->Buffer[written++] = (WCHAR)(0x3000 | bytes[index + 1]);
                index += 2;
            } else {
                target->Buffer[written++] = '?';
                index++;
            }
        } else {
            target->Buffer[written++] = bytes[index++];
        }
    }
    target->Buffer[written] = 0;
    return 0;
}

static ULONG WINAPI HostRtlNtStatusToDosError(NTSTATUS status)
{
    snprintf(g_dosErrorRecord + strlen(g_dosErrorRecord),
             sizeof(g_dosErrorRecord) - strlen(g_dosErrorRecord), "%08x;", (unsigned)status);
    switch ((unsigned)status) {
    case 0xC00000F0u: return 87;      /* STATUS_INVALID_PARAMETER_2 -> ERROR_INVALID_PARAMETER */
    case 0x80000005u: return 234;     /* STATUS_BUFFER_OVERFLOW     -> ERROR_MORE_DATA         */
    case 0xC0000017u: return 8;       /* STATUS_NO_MEMORY           -> ERROR_NOT_ENOUGH_MEMORY */
    default:          return 317;     /* ERROR_MR_MID_NOT_FOUND                                */
    }
}

FARPROC WINAPI ExCoreGetNtRoutine(LPCSTR name)
{
    static const struct { const char *name; FARPROC routine; } routines[] = {
        { "RtlInitUnicodeString",         (FARPROC)HostRtlInitUnicodeString },
        { "RtlInitAnsiString",            (FARPROC)HostRtlInitAnsiString },
        { "RtlUnicodeStringToAnsiString", (FARPROC)HostRtlUnicodeStringToAnsiString },
        { "RtlAnsiStringToUnicodeString", (FARPROC)HostRtlAnsiStringToUnicodeString },
        { "RtlxUnicodeStringToAnsiSize",  (FARPROC)HostRtlxUnicodeStringToAnsiSize },
        { "RtlxAnsiStringToUnicodeSize",  (FARPROC)HostRtlxAnsiStringToUnicodeSize },
        { "RtlNtStatusToDosError",        (FARPROC)HostRtlNtStatusToDosError },
        { "NlsMbCodePageTag",             (FARPROC)&g_multiByteCodePage },
    };
    size_t index;
    if (strcmp(name, g_missingRoutine) == 0) return NULL;
    for (index = 0; index < sizeof(routines) / sizeof(routines[0]); index++)
        if (strcmp(name, routines[index].name) == 0) return routines[index].routine;
    fprintf(stderr, "driver: unexpected ntdll routine %s\n", name);
    exit(2);
}

/*---------------------------------------------------------------------------
  Command parsing
---------------------------------------------------------------------------*/
static int g_relocations[256];
static int g_relocationCount;

static void LoadImage(const char *hex)
{
    size_t index, length;
    memset(g_arena, 0xEE, sizeof(g_arena));
    g_arenaBytes = 0;
    if (strcmp(hex, "-") == 0) return;
    length = strlen(hex) / 2;
    if (length > ARENA_BYTES) { fprintf(stderr, "driver: image too large\n"); exit(2); }
    for (index = 0; index < length; index++) {
        unsigned value;
        sscanf(hex + 2 * index, "%2x", &value);
        g_arena[index] = (BYTE)value;
    }
    g_arenaBytes = length;
}

/* Turn every relocated word (an arena offset) into a pointer. */
static void ApplyRelocations(const char *list)
{
    char copy[2048], *item, *rest;
    g_relocationCount = 0;
    if (strcmp(list, "-") == 0) return;
    snprintf(copy, sizeof(copy), "%s", list);
    for (item = strtok_r(copy, ",", &rest); item != NULL; item = strtok_r(NULL, ",", &rest)) {
        int offset = (int)strtol(item, NULL, 0);
        ULONG value;
        memcpy(&value, g_arena + offset, 4);
        value = (ULONG)(ULONG_PTR)(g_arena + value);
        memcpy(g_arena + offset, &value, 4);
        g_relocations[g_relocationCount++] = offset;
    }
}

/* Turn the relocated words back into arena offsets (0 stays 0: no data is
   ever placed at arena offset 0). */
static void UndoRelocations(void)
{
    int index;
    for (index = 0; index < g_relocationCount; index++) {
        ULONG value;
        memcpy(&value, g_arena + g_relocations[index], 4);
        if (value != 0) value = (ULONG)((BYTE *)(ULONG_PTR)value - g_arena);
        memcpy(g_arena + g_relocations[index], &value, 4);
    }
}

static void LoadHoles(const char *list)
{
    char copy[512], *item, *rest;
    g_holeCount = 0;
    if (strcmp(list, "-") == 0) return;
    snprintf(copy, sizeof(copy), "%s", list);
    for (item = strtok_r(copy, ",", &rest); item != NULL && g_holeCount < MAX_HOLES;
         item = strtok_r(NULL, ",", &rest)) {
        g_holes[g_holeCount].offset = (size_t)strtol(item, &item, 0);
        g_holes[g_holeCount].length = (size_t)strtol(item + 1, NULL, 0);
        g_holeCount++;
    }
}

static const void *SourceAddress(const char *token)
{
    if (strcmp(token, "null") == 0) return NULL;
    if (strcmp(token, "garbage") == 0) return GARBAGE_ADDRESS;
    return g_arena + strtol(token, NULL, 0);
}

static int g_outBad, g_sizeNull, g_sizeBad;

static void LoadOptions(const char *list)
{
    char copy[512], *item, *rest;
    g_failAllocation = g_failEncryption = 0;
    g_nextConversionFailure = 0;
    g_missingRoutine[0] = 0;
    g_outBad = g_sizeNull = g_sizeBad = 0;
    if (strcmp(list, "-") == 0) return;
    snprintf(copy, sizeof(copy), "%s", list);
    for (item = strtok_r(copy, ",", &rest); item != NULL; item = strtok_r(NULL, ",", &rest)) {
        if (strcmp(item, "failalloc") == 0) g_failAllocation = 1;
        else if (strcmp(item, "failencrypt") == 0) g_failEncryption = 1;
        else if (strncmp(item, "failconvert=", 12) == 0)
            g_nextConversionFailure = (NTSTATUS)strtoul(item + 12, NULL, 16);
        else if (strncmp(item, "missing=", 8) == 0)
            snprintf(g_missingRoutine, sizeof(g_missingRoutine), "%s", item + 8);
        else if (strcmp(item, "outbad") == 0) g_outBad = 1;
        else if (strcmp(item, "sizenull") == 0) g_sizeNull = 1;
        else if (strcmp(item, "sizebad") == 0) g_sizeBad = 1;
        else { fprintf(stderr, "driver: unknown option %s\n", item); exit(2); }
    }
}

static void ResetRecords(void)
{
    g_allocations[0] = 0;
    g_lastBlockAddress = 0;
    g_cryptCount = 0;
    g_dosErrorRecord[0] = 0;
}

static void PrintHex(const BYTE *bytes, size_t length)
{
    size_t index;
    if (length == 0) { printf("-"); return; }
    for (index = 0; index < length; index++) printf("%02x", bytes[index]);
}

/* The reply for cred/target: what came back through the result pointer. */
static void ReportConversion(DWORD status, int sizeWritten)
{
    const char *kind = "other";
    int block = -1;
    if (g_result == (void *)GARBAGE_ADDRESS) kind = "untouched";
    else if (g_result == NULL) kind = "null";
    else if ((block = BlockIndexOf(g_result)) >= 0) kind = "block";
    printf("status=%lu result=%s base=%lx block=", (unsigned long)status, kind,
           (unsigned long)(ULONG_PTR)g_result);
    if (block >= 0) PrintHex(g_blocks[block].start, g_blocks[block].bytes);
    else printf("-");
    printf(" live=%d allocations=%s crypt=", LiveBlockCount(),
           g_allocations[0] ? g_allocations : "-");
    PrintCrypt((const void *)g_lastBlockAddress);    /* the block being built, freed or not */
    printf(" doserror=%s size=", g_dosErrorRecord[0] ? g_dosErrorRecord : "-");
    if (sizeWritten) printf("%lu\n", (unsigned long)g_resultSize);
    else printf("untouched\n");
}

int main(void)
{
    static char line[ARENA_BYTES * 2 + 4096];
    while (fgets(line, sizeof(line), stdin)) {
        char *tokens[12], *rest, *token;
        int count = 0;
        for (token = strtok_r(line, " \r\n", &rest); token != NULL && count < 12;
             token = strtok_r(NULL, " \r\n", &rest))
            tokens[count++] = token;
        if (count == 0) continue;
        ResetRecords();

        if (strcmp(tokens[0], "cred") == 0 && count == 9) {
            ULONG conversion = strtoul(tokens[1], NULL, 0), handling = strtoul(tokens[2], NULL, 0);
            DWORD status;
            g_multiByteCodePage = (BOOLEAN)atoi(tokens[3]);
            LoadImage(tokens[4]);
            ApplyRelocations(tokens[5]);
            LoadHoles(tokens[7]);
            LoadOptions(tokens[8]);
            g_result = (void *)GARBAGE_ADDRESS;              /* "untouched" sentinel */
            status = ExAdvapiCredpConvertCredential(conversion, handling, SourceAddress(tokens[6]),
                                                    g_outBad ? (void **)GARBAGE_ADDRESS : &g_result);
            ReportConversion(status, 0);
        } else if (strcmp(tokens[0], "target") == 0 && count == 8) {
            ULONG conversion = strtoul(tokens[1], NULL, 0);
            DWORD status;
            ULONG *sizeOut;
            g_multiByteCodePage = (BOOLEAN)atoi(tokens[2]);
            LoadImage(tokens[3]);
            ApplyRelocations(tokens[4]);
            LoadHoles(tokens[6]);
            LoadOptions(tokens[7]);
            g_result = (void *)GARBAGE_ADDRESS;
            g_resultSize = 0xFEEDFACEu;                     /* "untouched" sentinel */
            sizeOut = g_sizeNull ? NULL : g_sizeBad ? (ULONG *)GARBAGE_ADDRESS : &g_resultSize;
            status = ExAdvapiCredpConvertTargetInfo(conversion, SourceAddress(tokens[5]),
                                                    &g_result, sizeOut);
            ReportConversion(status, g_resultSize != 0xFEEDFACEu);
        } else if ((strcmp(tokens[0], "encode") == 0 || strcmp(tokens[0], "decode") == 0) &&
                   count == 4) {
            BOOL result;
            int slot;
            LoadImage(tokens[1]);
            ApplyRelocations(tokens[2]);
            LoadHoles("-");
            LoadOptions("-");
            /* The arena is written in place: let the crypt fake accept it. */
            for (slot = 0; slot < MAX_BLOCKS && g_blocks[slot].start != NULL; slot++) {}
            g_blocks[slot].start = g_arena;
            g_blocks[slot].bytes = g_arenaBytes;
            if (tokens[0][0] == 'e')
                result = ExAdvapiCredpEncodeCredential(g_arena + strtol(tokens[3], NULL, 0));
            else
                result = ExAdvapiCredpDecodeCredential(g_arena + strtol(tokens[3], NULL, 0));
            g_blocks[slot].start = NULL;
            UndoRelocations();
            printf("result=%d image=", result ? 1 : 0);
            PrintHex(g_arena, g_arenaBytes);
            printf(" crypt=");
            PrintCrypt(g_arena);
            printf("\n");
        } else {
            printf("error=bad-command\n");
        }
        FreeAllBlocks();
        fflush(stdout);
    }
    return 0;
}
