/*===========================================================================
  exmsi_transform_hostdriver.c -- host-side driver for the transform that
  tells a package its Windows version (modules/exmsi/exmsi_transform.c), used
  by exmsi_transform_hosttest.py.

  One command per line on stdin, one answer line on stdout:
    build SEQUENCE MAJOR MINOR BUILD SERVICEPACK
        -> "OK <name>:<data> ..." for the transform's streams, both in hex
           (the name as UTF-16LE), or "NO"
    names SEQUENCE
        -> the sequence's table and the action it is recognised by

  Built with gcc -m32 (the i386 data model the module is written for) under
  AddressSanitizer + UndefinedBehaviorSanitizer; the streams are allocated at
  their exact size.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exmsi_private.h"

static void PrintHex(const void *data, size_t bytes)
{
    size_t i;
    for (i = 0; i < bytes; i++) printf("%02x", ((const unsigned char *)data)[i]);
}

int main(void)
{
    char line[256];

    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        int sequence, major, minor, build, servicePack;
        if (sscanf(line, "build %d %d %d %d %d", &sequence, &major, &minor, &build, &servicePack) == 5) {
            EXM_TRANSFORM_STREAM *streams = malloc(EXM_TRANSFORM_STREAMS * sizeof(*streams));
            unsigned i;
            memset(streams, 0xEE, EXM_TRANSFORM_STREAMS * sizeof(*streams));
            if (!ExmBuildTransform((EXM_SEQUENCE)sequence, ExmPackVersion(major, minor, build, servicePack), streams)) {
                printf("NO\n");
            } else {
                printf("OK");
                for (i = 0; i < EXM_TRANSFORM_STREAMS; i++) {
                    size_t length = 0;
                    while (streams[i].Name[length] != 0) length++;
                    printf(" ");
                    PrintHex(streams[i].Name, length * sizeof(streams[i].Name[0]));
                    printf(":");
                    PrintHex(streams[i].Data, streams[i].Bytes);
                }
                printf("\n");
            }
            free(streams);
        } else if (sscanf(line, "names %d", &sequence) == 1) {
            printf("%s %s\n", ExmSequenceTable((EXM_SEQUENCE)sequence), ExmSequenceAction((EXM_SEQUENCE)sequence));
        } else {
            printf("ERR\n");
        }
    }
    return 0;
}
