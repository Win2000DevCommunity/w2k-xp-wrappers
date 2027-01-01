/*===========================================================================
  infmodels_hostdriver.c -- host-side driver for the choice of a manufacturer's
  models section (modules/exsetup/exsetup_infmodels.c), used by
  infmodels_hosttest.py. One command per line, one answer per line:

    text <encoding> <systems> <hex>
        ExsChooseModelsInText on the bytes. <encoding> is "ansi", "unicode", or the
        ranges of lead bytes of a code page with two-byte characters ("81-9f,e0-fc").
        <systems> is a list of major.minor.producttype.suites, decimal, with commas.
    compiled <systems> <hex>
        ExsChooseModelsInCompiledInf on the bytes.

  Answer: "<needed> <hex>": whether another section was needed, and the bytes as they
  were left. Every command runs three times: once to see only, which must not change
  a byte; once to apply, which must answer the same; and once more to see, which must
  then find nothing to do ("BAD ..." otherwise).

  Built with gcc -m32 under AddressSanitizer and UndefinedBehaviorSanitizer; the bytes
  are in a block of exactly their size, so a step beyond them ends the run.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exsetup_infmodels.h"

#define LINE_BYTES      (4u * 1024u * 1024u)
#define SYSTEMS_MOST    4u

static BYTE g_leadBytes[256];

static int read_encoding(const char *text, EXS_TEXT_ENCODING *encoding)
{
    unsigned first, last;
    int      used;

    encoding->IsUnicode = strcmp(text, "unicode") == 0;
    encoding->LeadBytes = NULL;
    if (encoding->IsUnicode || strcmp(text, "ansi") == 0) return 1;
    memset(g_leadBytes, 0, sizeof(g_leadBytes));
    while (sscanf(text, "%2x-%2x%n", &first, &last, &used) == 2) {
        for (; first <= last; first++) g_leadBytes[first] = 1;
        text += used;
        if (*text != ',') break;
        text++;
    }
    encoding->LeadBytes = g_leadBytes;
    return *text == 0;
}

static int read_systems(const char *text, EXS_DRIVER_SYSTEM *described, EXS_DRIVER_SYSTEMS *systems)
{
    unsigned major, minor, type, suites;
    int      used;

    systems->Systems = described;
    systems->Count = 0;
    while (systems->Count < SYSTEMS_MOST && sscanf(text, "%u.%u.%u.%u%n", &major, &minor, &type, &suites, &used) == 4) {
        described[systems->Count].MajorVersion = major;
        described[systems->Count].MinorVersion = minor;
        described[systems->Count].ProductType = type;
        described[systems->Count].SuiteMask = suites;
        systems->Count++;
        text += used;
        if (*text != ',') break;
        text++;
    }
    return *text == 0 && systems->Count != 0;
}

static unsigned hex_digit(char digit)
{
    return (unsigned)(digit <= '9' ? digit - '0' : digit - 'a' + 10);
}

int main(void)
{
    static char line[LINE_BYTES];
    char *word[4], *at;
    EXS_TEXT_ENCODING  encoding;
    EXS_DRIVER_SYSTEM  described[SYSTEMS_MOST];
    EXS_DRIVER_SYSTEMS systems;
    BYTE *bytes, *before;
    size_t count, i;
    int isText, words, seen, applied, again;

    while (fgets(line, sizeof(line), stdin) != NULL) {
        for (words = 0, at = strtok(line, " \r\n"); at != NULL && words < 4; at = strtok(NULL, " \r\n")) word[words++] = at;
        isText = words == 4 && strcmp(word[0], "text") == 0;
        if (!isText && !(words == 3 && strcmp(word[0], "compiled") == 0)) { puts("BAD command"); fflush(stdout); continue; }
        if ((isText && !read_encoding(word[1], &encoding)) || !read_systems(word[words - 2], described, &systems)) {
            puts("BAD argument"); fflush(stdout); continue;
        }
        at = word[words - 1];
        count = strcmp(at, "-") == 0 ? 0 : strlen(at) / 2;
        bytes = malloc(count != 0 ? count : 1);
        before = malloc(count != 0 ? count : 1);
        for (i = 0; i < count; i++) before[i] = bytes[i] = (BYTE)(hex_digit(at[2 * i]) << 4 | hex_digit(at[2 * i + 1]));
#define CHOOSE(apply) (isText ? ExsChooseModelsInText(bytes, (DWORD)count, &encoding, &systems, apply) \
                              : ExsChooseModelsInCompiledInf(bytes, (DWORD)count, &systems, apply))
        seen = CHOOSE(FALSE);
        if (memcmp(before, bytes, count) != 0) puts("BAD changed while only looking");
        else if ((applied = CHOOSE(TRUE)) != seen) puts("BAD another answer when applied");
        else if (!applied && memcmp(before, bytes, count) != 0) puts("BAD changed without need");
        else if ((again = CHOOSE(FALSE)) != 0) puts("BAD not settled");
        else {
            printf("%d ", applied);
            if (count == 0) putchar('-');
            for (i = 0; i < count; i++) { putchar("0123456789abcdef"[bytes[i] >> 4]); putchar("0123456789abcdef"[bytes[i] & 15]); }
            putchar('\n');
        }
        fflush(stdout);
        free(bytes);
        free(before);
    }
    return 0;
}
