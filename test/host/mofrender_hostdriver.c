/*===========================================================================
  mofrender_hostdriver.c -- host-side driver for ExCompat's MOF renderer
  (modules/excompat/exc_mofrender.c), used by mofrender_hosttest.py.

  usage: mofrender_hostdriver <input.mof> <output.mof>
  Reads the input, runs ExcMofDescribe + ExcMofFindEdits,
  writes the rendering (or an exact copy when there is nothing to remove) to
  the output, and prints one line:
      edits=<n> wide=<0|1> in=<bytes> out=<bytes> [<first>-<end> ...]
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
    EXC_MOF_EDIT edits[EXC_MOF_MAX_EDITS];
    ULONG editCount, outputBytes, i;

    if (argc != 3) { fprintf(stderr, "usage: %s <in> <out>\n", argv[0]); return 2; }
    in = fopen(argv[1], "rb");
    if (in == NULL) { perror(argv[1]); return 2; }
    fseek(in, 0, SEEK_END);
    size = ftell(in);
    fseek(in, 0, SEEK_SET);
    /* Exact-size buffers (at least one byte), so ASan catches any overrun. */
    content = (BYTE *)malloc(size > 0 ? (size_t)size : 1);
    if (content == NULL) return 2;
    if (size > 0 && fread(content, 1, (size_t)size, in) != (size_t)size) return 2;
    fclose(in);

    ExcMofDescribe(&text, content, (ULONG)size);
    editCount = ExcMofFindEdits(&text, edits);
    i = editCount != 0 ? ExcMofRenderingBytes(&text, edits, editCount) : (ULONG)size;
    output = (BYTE *)malloc(i > 0 ? i : 1);
    if (output == NULL) return 2;
    if (editCount != 0) {
        outputBytes = ExcMofRender(&text, edits, editCount, output);
        if (outputBytes > i) return 3;
    } else {
        for (i = 0; i < (ULONG)size; i++) output[i] = content[i];
        outputBytes = (ULONG)size;
    }
    out = fopen(argv[2], "wb");
    if (out == NULL) { perror(argv[2]); return 2; }
    if (outputBytes > 0) fwrite(output, 1, outputBytes, out);
    fclose(out);

    printf("edits=%lu wide=%d in=%ld out=%lu", (unsigned long)editCount, text.wide ? 1 : 0, size,
           (unsigned long)outputBytes);
    for (i = 0; i < editCount; i++)
        printf(" %lu-%lu", (unsigned long)edits[i].first, (unsigned long)edits[i].end);
    printf("\n");
    free(content);
    free(output);
    return 0;
}
