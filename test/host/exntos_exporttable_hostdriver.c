/*===========================================================================
  exntos_exporttable_hostdriver.c -- ExNtos.sys's extension of a loaded
  module's export table (modules/exntos/exntos_exporttable.c) run on the build
  host, built for 32-bit x86 with the address and undefined behaviour
  sanitizers; exntos_exporttable_hosttest.py builds and drives it.

  Commands, one a line, one reply line each:
    image FILE SIZE       a module as it lies in memory: FILE's bytes, SIZE of
                          them its image (the loaded-module list's figure)
    add NAME RVA          a name to add (they come in the loader's order)
    gone PAGE             the page of the image with this number is not mapped
    failpool N            the Nth request for pool memory from here on fails
    extend PRESENT        ExnExtendModuleExports; PRESENT: 1 when the
                          relocations are said to be in memory. Replies
                          "RESULT PLACE", PLACE one of image, pool, none
    find NAME             the RVA the header's table has for NAME
    table FILE            the pool block's bytes; replies its RVA (modulo 2^32)
    bytes FILE            the image's bytes now
    withdraw              ExnWithdrawModuleExports
    end                   gives everything back; replies the blocks left

  Every store into the image goes through the two routines below. After each
  one a loader on another processor may bind a driver, so the header of that
  moment has to lead to a whole table in which every export the module came
  with is the routine or the forwarder it always was; "extend" and "withdraw"
  answer BROKEN when it did not.
===========================================================================*/
#include "exntos.h"
#include "exntos_exporttable.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PAGE_BYTES          0x1000u
#define NAMES_AT_MOST       512
#define PAGES_AT_MOST       4096

static UCHAR *g_image;
static ULONG g_imageSize, g_mappedBytes;
static UCHAR g_pageGone[PAGES_AT_MOST];
static EXN_NEW_EXPORT g_additions[NAMES_AT_MOST];
static ULONG g_additionCount;
static EXN_PUBLISHED_TABLE g_published;
static int g_blocks, g_failAt;
static ULONG g_lastPoolBytes;

/* What the module exported when it was read: name, and where it led. */
typedef struct _ORIGINAL_EXPORT {
    char   *Name;
    PVOID   Routine;            /* NULL for a forwarder */
    char   *Forwarder;
} ORIGINAL_EXPORT;
static ORIGINAL_EXPORT *g_originals;
static ULONG g_originalCount;
static int g_loaderSawBrokenTable;

/*----------------------------------------------------------------------------
 * The kernel's part.
 *--------------------------------------------------------------------------*/
PVOID __stdcall ExAllocatePoolWithTag(int poolType, ULONG bytes, ULONG tag)
{
    PVOID block;
    (void)poolType; (void)tag;
    if (g_failAt != 0 && --g_failAt == 0) return NULL;
    block = malloc(bytes);
    memset(block, 0xCC, bytes);             /* pool memory is not zero */
    g_blocks++;
    g_lastPoolBytes = bytes;
    return block;
}

void __stdcall ExFreePool(PVOID block)
{
    g_blocks--;
    free(block);
}

BOOLEAN __stdcall MmIsAddressValid(PVOID address)
{
    ULONG offset = (ULONG)((UCHAR *)address - g_image);
    return offset < g_mappedBytes && !g_pageGone[offset / PAGE_BYTES];
}

/* The loader's view of one name through the header as it is now: the routine,
   or the forwarder's text. */
static BOOLEAN ResolveNow(const char *name, PVOID *routine, const char **forwarder)
{
    const UCHAR *headers = g_image + *(ULONG *)(g_image + 0x3C);
    const IMAGE_DATA_DIRECTORY *entry = (const IMAGE_DATA_DIRECTORY *)(headers + 0x78);
    const IMAGE_EXPORT_DIRECTORY *directory = (const IMAGE_EXPORT_DIRECTORY *)((ULONG)g_image + entry->VirtualAddress);
    const ULONG *functions = (const ULONG *)((ULONG)g_image + directory->AddressOfFunctions);
    const ULONG *names = (const ULONG *)((ULONG)g_image + directory->AddressOfNames);
    const USHORT *ordinals = (const USHORT *)((ULONG)g_image + directory->AddressOfNameOrdinals);
    LONG low = 0, high = (LONG)directory->NumberOfNames - 1;
    while (low <= high) {
        LONG middle = (low + high) >> 1;
        int order = strcmp(name, (const char *)((ULONG)g_image + names[middle]));
        if (order < 0) { high = middle - 1; continue; }
        if (order > 0) { low = middle + 1; continue; }
        if (ordinals[middle] >= directory->NumberOfFunctions) return FALSE;
        *routine = (PVOID)((ULONG)g_image + functions[ordinals[middle]]);
        *forwarder = functions[ordinals[middle]] - entry->VirtualAddress < entry->Size ? (const char *)*routine : NULL;
        return TRUE;
    }
    return FALSE;
}

static void LoaderLooks(void)
{
    ULONG index;
    for (index = 0; index < g_originalCount; index++) {
        const ORIGINAL_EXPORT *original = &g_originals[index];
        PVOID routine = NULL;
        const char *forwarder = NULL;
        if (!ResolveNow(original->Name, &routine, &forwarder) || (forwarder == NULL) != (original->Forwarder == NULL) ||
            (forwarder == NULL ? routine != original->Routine : strcmp(forwarder, original->Forwarder) != 0)) {
            g_loaderSawBrokenTable = 1;
            return;
        }
    }
}

void ExnStoreIntoReadOnlyKernelWord(volatile ULONG *word, ULONG value)
{
    *word = value;
    LoaderLooks();
}

void ExnCopyIntoReadOnlyKernelMemory(PVOID destination, const void *source, ULONG bytes)
{
    memcpy(destination, source, bytes);
    LoaderLooks();
}

/*----------------------------------------------------------------------------
 * The commands.
 *--------------------------------------------------------------------------*/
static void ForgetImage(void)
{
    ULONG index;
    for (index = 0; index < g_originalCount; index++) {
        free(g_originals[index].Name);
        free(g_originals[index].Forwarder);
    }
    free(g_originals);
    for (index = 0; index < g_additionCount; index++) free((char *)g_additions[index].Name);
    free(g_image);
    g_originals = NULL;
    g_image = NULL;
    g_originalCount = g_additionCount = 0;
    g_failAt = g_loaderSawBrokenTable = 0;
    memset(g_pageGone, 0, sizeof(g_pageGone));
    memset(&g_published, 0, sizeof(g_published));
}

static void ReadImage(const char *path, ULONG imageSize)
{
    FILE *file = fopen(path, "rb");
    EXN_MODULE_EXPORTS module;
    ULONG index;
    ForgetImage();
    fseek(file, 0, SEEK_END);
    g_mappedBytes = (ULONG)ftell(file);
    rewind(file);
    g_image = (UCHAR *)aligned_alloc(PAGE_BYTES, g_mappedBytes);
    if (fread(g_image, 1, g_mappedBytes, file) != g_mappedBytes) abort();
    fclose(file);
    g_imageSize = imageSize;
    if (!ExnOpenModuleExports(g_image, imageSize, &module)) {
        puts("no table");
        return;
    }
    g_originalCount = module.Directory->NumberOfNames;
    g_originals = (ORIGINAL_EXPORT *)calloc(g_originalCount + 1, sizeof(*g_originals));
    for (index = 0; index < g_originalCount; index++) {
        ULONG rva = module.Functions[module.NameOrdinals[index]];
        g_originals[index].Name = strdup((const char *)g_image + module.Names[index]);
        g_originals[index].Routine = g_image + rva;
        g_originals[index].Forwarder = ExnIsForwardedExport(&module, rva) ? strdup((const char *)g_image + rva) : NULL;
    }
    printf("%lu exports\n", (unsigned long)g_originalCount);
}

static void WriteBytes(const char *path, const void *bytes, ULONG count)
{
    FILE *file = fopen(path, "wb");
    if (count != 0) fwrite(bytes, 1, count, file);
    fclose(file);
}

int main(void)
{
    static char line[4096], text[4096];
    unsigned long number;
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        if (sscanf(line, "image %4095s %lu", text, &number) == 2) {
            ReadImage(text, (ULONG)number);
        } else if (sscanf(line, "add %4095s %lu", text, &number) == 2) {
            g_additions[g_additionCount].Name = strdup(text);
            g_additions[g_additionCount].FunctionRva = (ULONG)number;
            g_additions[g_additionCount].EntryIndex = g_additionCount;
            g_additionCount++;
            puts("ok");
        } else if (sscanf(line, "gone %lu", &number) == 1) {
            g_pageGone[number] = 1;
            puts("ok");
        } else if (sscanf(line, "failpool %lu", &number) == 1) {
            g_failAt = (int)number;
            puts("ok");
        } else if (sscanf(line, "extend %lu", &number) == 1) {
            EXN_MODULE_EXPORTS module;
            BOOLEAN extended = ExnOpenModuleExports(g_image, g_imageSize, &module) &&
                               ExnExtendModuleExports(&module, g_additions, g_additionCount, (BOOLEAN)number, &g_published);
            printf("%s %s\n", g_loaderSawBrokenTable ? "BROKEN" : extended ? "extended" : "refused",
                   !extended ? "none" : g_published.PoolBlock != NULL ? "pool" : "image");
        } else if (sscanf(line, "find %4095s", text) == 1) {
            EXN_MODULE_EXPORTS module;
            printf("%lu\n", ExnOpenModuleExports(g_image, g_imageSize, &module) ?
                            (unsigned long)ExnFindModuleExport(&module, text) : 0ul);
        } else if (sscanf(line, "table %4095s", text) == 1) {
            WriteBytes(text, g_published.PoolBlock, g_published.PoolBlock != NULL ? g_lastPoolBytes : 0);
            printf("%lu\n", (unsigned long)((ULONG)g_published.PoolBlock - (ULONG)g_image));
        } else if (sscanf(line, "bytes %4095s", text) == 1) {
            WriteBytes(text, g_image, g_mappedBytes);
            puts("ok");
        } else if (strncmp(line, "withdraw", 8) == 0) {
            ExnWithdrawModuleExports(&g_published);
            printf("%s\n", g_loaderSawBrokenTable ? "BROKEN" : "withdrawn");
        } else if (strncmp(line, "end", 3) == 0) {
            ForgetImage();
            printf("%d\n", g_blocks);
        } else {
            puts("?");
        }
    }
    ForgetImage();
    return 0;
}
