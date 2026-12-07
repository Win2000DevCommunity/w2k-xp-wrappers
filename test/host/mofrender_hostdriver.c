/*===========================================================================
  mofrender_hostdriver.c -- host-side driver for ExCompat's MOF renderer
  (modules/excompat/exc_mofrender.c), used by mofrender_hosttest.py.

  usage: mofrender_hostdriver <input.mof> <output.mof>
  Reads the input, runs ExcMofDescribe + ExcMofFindHostingModelAssignments,
  writes the rendering (or an exact copy when there is nothing to remove) to
  the output, and prints one line:
      spans=<n> wide=<0|1> in=<bytes> out=<bytes> [<first>-<end> ...]
  Built with gcc under AddressSanitizer + UndefinedBehaviorSanitizer, so any
  out-of-bounds read in the scanner aborts the run.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include "exc_mofrender.h"

int main(int argc, char **argv)
{
    FILE *in, *out;
    long size;
    BYTE *content, *output;
    EXC_MOF_TEXT text;
    EXC_MOF_SPAN spans[EXC_MOF_MAX_REMOVALS];
    ULONG spanCount, outputBytes, i;

    if (argc != 3) { fprintf(stderr, "usage: %s <in> <out>\n", argv[0]); return 2; }
    in = fopen(argv[1], "rb");
    if (in == NULL) { perror(argv[1]); return 2; }
    fseek(in, 0, SEEK_END);
    size = ftell(in);
    fseek(in, 0, SEEK_SET);
    /* Exact-size buffers (at least one byte), so ASan catches any overrun. */
    content = (BYTE *)malloc(size > 0 ? (size_t)size : 1);
    output  = (BYTE *)malloc(size > 0 ? (size_t)size : 1);
    if (content == NULL || output == NULL) return 2;
    if (size > 0 && fread(content, 1, (size_t)size, in) != (size_t)size) return 2;
    fclose(in);

    ExcMofDescribe(&text, content, (ULONG)size);
    spanCount = ExcMofFindHostingModelAssignments(&text, spans);
    if (spanCount != 0) {
        outputBytes = ExcMofRender(&text, spans, spanCount, output);
    } else {
        for (i = 0; i < (ULONG)size; i++) output[i] = content[i];
        outputBytes = (ULONG)size;
    }
    out = fopen(argv[2], "wb");
    if (out == NULL) { perror(argv[2]); return 2; }
    if (outputBytes > 0) fwrite(output, 1, outputBytes, out);
    fclose(out);

    printf("spans=%lu wide=%d in=%ld out=%lu", (unsigned long)spanCount, text.wide ? 1 : 0, size,
           (unsigned long)outputBytes);
    for (i = 0; i < spanCount; i++)
        printf(" %lu-%lu", (unsigned long)spans[i].first, (unsigned long)spans[i].end);
    printf("\n");
    free(content);
    free(output);
    return 0;
}
