/*===========================================================================
  exlayers_hostdriver.c -- host driver for include/exlayers.h (Windows XP's
  version layers and its reading of __COMPAT_LAYER), used by
  test/host/exlayers_hosttest.py.

  One command per line on stdin, one answer line on stdout. Wide strings
  travel as hex of their UTF-16LE bytes ("-" = empty / NULL as noted):

    read HEX                 -> "flags=<!><#> layer=<name|->"  (flags "--" = none),
                                and " newer" after it when NEWERNT is a name of it
    version MAJ MIN BUILD SP -> canonical layer name, or "-"
    kept HEX                 -> "1" / "0"   (HEX "-" = no inherited variable)
    propagate BANG HASH NAME NEWER
                             -> hex of the value a layered process writes
                                (NAME "-" = no layer applied)
    program NAME MAJ MIN     -> the layer ExLayerForProgram makes of an inherited
                                one for a program made for MAJ.MIN
    indir PATH DIR DIRECTLY  -> "1" / "0"   (ExLayerPathIsInDirectory)
    decide PATH SYSDIR WINDIR INHERITED SAVED
                             -> "apply=<0|1> write=<0|1> remove=<0|1> layer=<name|->",
                                and " newer" when the program may see a newer one
                                (INHERITED / SAVED "-" = none)
    cmd PATH SYSDIR          -> "1" / "0"   (ExLayerPathIsCommandProcessor)
    installer PATH SYSDIR    -> "1" / "0"   (ExLayerPathIsWindowsInstaller)
    removeenv BLOCKHEX LIMIT -> "removed=<0|1> block=<hex>": the Unicode block
                                after ExLayerRemoveFromUnicodeBlock, whole
    setenv BLOCKHEX LIMIT VALUE CAPACITY
                             -> "needed=<n> copy=<hex|->": ExLayerSetInUnicodeBlock;
                                block and copy in buffers of exactly their size,
                                the copy filled with 0xAAAA before
    findenv UNICODE BLOCKHEX LIMIT CAPACITY
                             -> "found=<0|1> value=<hex|->"; the block's bytes
                                are copied into a buffer exactly their size, so
                                any read past LIMIT characters is caught by
                                AddressSanitizer.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exlayers.h"

#define LINE_CAPACITY   200000
#define WIDE_CAPACITY   100000

static unsigned short g_wideA[WIDE_CAPACITY], g_wideB[WIDE_CAPACITY], g_wideC[WIDE_CAPACITY];

/* Decode hex into bytes; returns the byte count (0 for "-"). */
static size_t DecodeHex(const char *hex, unsigned char *out, size_t capacity)
{
    size_t length = 0;
    if (strcmp(hex, "-") == 0) return 0;
    while (hex[0] && hex[1] && length < capacity) {
        unsigned value;
        sscanf(hex, "%2x", &value);
        out[length++] = (unsigned char)value;
        hex += 2;
    }
    return length;
}

/* Hex of UTF-16LE text into a NUL-terminated WCHAR string; NULL for "-". */
static unsigned short *DecodeWide(const char *hex, unsigned short *out)
{
    static unsigned char bytes[WIDE_CAPACITY * 2];
    size_t length, i;
    if (strcmp(hex, "-") == 0) return NULL;
    length = DecodeHex(hex, bytes, sizeof(bytes) - 2);
    for (i = 0; i + 1 < length; i += 2) out[i / 2] = (unsigned short)(bytes[i] | (bytes[i + 1] << 8));
    out[length / 2] = 0;
    return out;
}

static void PrintWideHex(const unsigned short *text)
{
    size_t i;
    if (text == NULL || text[0] == 0) { printf("-"); return; }
    for (i = 0; text[i] != 0; i++) printf("%02x%02x", text[i] & 0xFF, text[i] >> 8);
}

int main(void)
{
    static char line[LINE_CAPACITY];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char command[32], a[LINE_CAPACITY / 4], b[LINE_CAPACITY / 4], c[LINE_CAPACITY / 4], d[64];
        int fields;
        line[strcspn(line, "\r\n")] = 0;
        a[0] = b[0] = c[0] = d[0] = 0;
        fields = sscanf(line, "%31s %49999s %49999s %49999s %63s", command, a, b, c, d);
        if (fields < 1) { printf("ERR empty\n"); fflush(stdout); continue; }

        if (strcmp(command, "read") == 0) {
            EX_LAYER_REQUEST request;
            ExLayerReadString(DecodeWide(a, g_wideA), &request);
            printf("flags=%c%c layer=%s%s\n", request.databaseFixesOff ? '!' : '-',
                   request.systemPrograms ? '#' : '-',
                   request.versionLayer ? request.versionLayer->name : "-", request.newerNt ? " newer" : "");
        } else if (strcmp(command, "version") == 0) {
            const EX_VERSION_LAYER *layer = ExLayerForVersion((unsigned)atoi(a), (unsigned)atoi(b),
                                                              (unsigned)atoi(c), (unsigned)atoi(d));
            printf("%s\n", layer ? layer->name : "-");
        } else if (strcmp(command, "kept") == 0) {
            printf("%d\n", ExLayerInheritedValueIsKept(DecodeWide(a, g_wideA)) ? 1 : 0);
        } else if (strcmp(command, "propagate") == 0) {
            EX_LAYER_REQUEST flags;
            const EX_VERSION_LAYER *applied = NULL;
            unsigned short value[EX_LAYER_STRING_CAPACITY];
            int index;
            flags.databaseFixesOff = atoi(a);
            flags.systemPrograms   = atoi(b);
            flags.newerNt          = atoi(d);
            flags.versionLayer     = NULL;
            for (index = 0; index < EX_VERSION_LAYER_COUNT; index++)
                if (strcmp(kExVersionLayers[index].name, c) == 0) applied = &kExVersionLayers[index];
            ExLayerBuildPropagatedValue(&flags, applied, value, EX_LAYER_STRING_CAPACITY);
            PrintWideHex(value);
            printf("\n");
        } else if (strcmp(command, "program") == 0) {
            const EX_VERSION_LAYER *inherited = NULL, *layer;
            int index;
            for (index = 0; index < EX_VERSION_LAYER_COUNT; index++)
                if (strcmp(kExVersionLayers[index].name, a) == 0) inherited = &kExVersionLayers[index];
            layer = ExLayerForProgram(inherited, (unsigned)atoi(b), (unsigned)atoi(c));
            printf("%s\n", layer ? layer->name : "-");
        } else if (strcmp(command, "indir") == 0) {
            printf("%d\n", ExLayerPathIsInDirectory(DecodeWide(a, g_wideA), DecodeWide(b, g_wideB),
                                                     atoi(c)) ? 1 : 0);
        } else if (strcmp(command, "decide") == 0) {
            /* decide PATH SYSDIR WINDIR INHERITED SAVED (five tokens: read again) */
            static char t1[LINE_CAPACITY / 6], t2[LINE_CAPACITY / 6], t3[LINE_CAPACITY / 6],
                        t4[LINE_CAPACITY / 6], t5[LINE_CAPACITY / 6];
            static unsigned short inherited[WIDE_CAPACITY], saved[WIDE_CAPACITY];
            EX_LAYER_OUTCOME outcome;
            if (sscanf(line, "%*s %33332s %33332s %33332s %33332s %33332s", t1, t2, t3, t4, t5) != 5) {
                printf("ERR decide\n");
            } else {
                ExLayerDecide(DecodeWide(t1, g_wideA), DecodeWide(t2, g_wideB), DecodeWide(t3, g_wideC),
                              DecodeWide(t4, inherited), DecodeWide(t5, saved), &outcome);
                printf("apply=%d write=%d remove=%d layer=%s%s\n", outcome.applyVersion, outcome.writeVariable,
                       outcome.removeVariable, outcome.layer ? outcome.layer->name : "-",
                       outcome.mayBeNewer ? " newer" : "");
            }
        } else if (strcmp(command, "cmd") == 0) {
            printf("%d\n", ExLayerPathIsCommandProcessor(DecodeWide(a, g_wideA),
                                                          DecodeWide(b, g_wideB)) ? 1 : 0);
        } else if (strcmp(command, "installer") == 0) {
            printf("%d\n", ExLayerPathIsWindowsInstaller(DecodeWide(a, g_wideA),
                                                          DecodeWide(b, g_wideB)) ? 1 : 0);
        } else if (strcmp(command, "findenv") == 0) {
            /* findenv UNICODE BLOCKHEX LIMIT CAPACITY: the block in a heap
               buffer of exactly its own size. */
            static unsigned char bytes[LINE_CAPACITY];
            int isUnicode = atoi(a);
            size_t length = DecodeHex(b, bytes, sizeof(bytes));
            unsigned long limit = strtoul(c, NULL, 10);
            unsigned long capacity = strtoul(d, NULL, 10);
            unsigned char *block = malloc(length ? length : 1);
            unsigned short *value = malloc((capacity ? capacity : 1) * sizeof(unsigned short));
            int found;
            memcpy(block, bytes, length);
            found = ExLayerFindInEnvironmentBlock(length ? block : NULL, isUnicode, limit, value, capacity);
            printf("found=%d value=", found ? 1 : 0);
            if (capacity) PrintWideHex(value); else printf("-");
            printf("\n");
            free(value);
            free(block);
        } else if (strcmp(command, "removeenv") == 0) {
            /* removeenv BLOCKHEX LIMIT: a Unicode block in a heap buffer of
               exactly its size; answers the whole buffer afterwards. */
            static unsigned char bytes[LINE_CAPACITY];
            size_t length = DecodeHex(a, bytes, sizeof(bytes)), i;
            unsigned long limit = strtoul(b, NULL, 10);
            unsigned short *block = malloc(length ? length : 2);
            int removed;
            memcpy(block, bytes, length);
            removed = ExLayerRemoveFromUnicodeBlock(length ? block : NULL, limit);
            printf("removed=%d block=", removed ? 1 : 0);
            for (i = 0; i + 1 < length; i += 2) printf("%02x%02x", block[i / 2] & 0xFF, block[i / 2] >> 8);
            if (length == 0) printf("-");
            printf("\n");
            free(block);
        } else if (strcmp(command, "setenv") == 0) {
            /* setenv BLOCKHEX LIMIT VALUE CAPACITY: a copy of a Unicode block
               with the variable set to VALUE. */
            static unsigned char bytes[LINE_CAPACITY];
            size_t length = DecodeHex(a, bytes, sizeof(bytes));
            unsigned long limit = strtoul(b, NULL, 10), capacity = strtoul(d, NULL, 10), needed, i;
            unsigned short *block = malloc(length ? length : 2), *value = DecodeWide(c, g_wideC);
            unsigned short *copy = malloc((capacity ? capacity : 1) * sizeof(unsigned short));
            static const unsigned short kEmpty[] = { 0 };
            memcpy(block, bytes, length);
            memset(copy, 0xAA, (capacity ? capacity : 1) * sizeof(unsigned short));
            needed = ExLayerSetInUnicodeBlock(length ? block : NULL, limit, value ? value : kEmpty, copy, capacity);
            printf("needed=%lu copy=", needed);
            for (i = 0; i < capacity; i++) printf("%02x%02x", copy[i] & 0xFF, copy[i] >> 8);
            if (capacity == 0) printf("-");
            printf("\n");
            free(copy);
            free(block);
        } else {
            printf("ERR unknown %s\n", command);
        }
        fflush(stdout);
    }
    return 0;
}
