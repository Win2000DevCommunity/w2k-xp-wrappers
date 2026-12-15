/*===========================================================================
  exaugment_hostdriver.c -- run the installer's system-DLL augmenter
  (modules/exsetupgui/exaugment.c) on the build host.

    exaugment_hostdriver IMAGE RECIPE DLLNAME OUTPUT
        applies the recipe block DLLNAME to IMAGE and writes OUTPUT; prints
        one line: "status=N added=.. native=.. moved=.. redirects=.. aliases=..
        names=.. namesnative=.. entries=.. entriesnative=.. routines=.. size=..
        message=..." (status 0 = EXA_OK).
    exaugment_hostdriver --list RECIPE
        prints the DLL names of the recipe's blocks, one per line.
    exaugment_hostdriver --is-augmented IMAGE
        prints "augmented=N" (ExAugmentIsAugmented: 1, 0 or -1).
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exaugment.h"

static unsigned char *ReadWhole(const char *path, unsigned int *size)
{
    FILE *file = fopen(path, "rb");
    unsigned char *data;
    long length;
    if (!file) return NULL;
    fseek(file, 0, SEEK_END);
    length = ftell(file);
    fseek(file, 0, SEEK_SET);
    data = malloc((size_t)length + 1);
    if (!data || fread(data, 1, (size_t)length, file) != (size_t)length) { fclose(file); free(data); return NULL; }
    fclose(file);
    *size = (unsigned int)length;
    return data;
}

int main(int argc, char **argv)
{
    unsigned int imageSize, recipeSize, outputSize = 0, capacity;
    unsigned char *image, *recipe, *output;
    EXA_REPORT report;
    EXA_STATUS status;
    FILE *file;

    if (argc == 3 && strcmp(argv[1], "--is-augmented") == 0) {
        image = ReadWhole(argv[2], &imageSize);
        if (!image) return 2;
        printf("augmented=%d\n", ExAugmentIsAugmented(image, imageSize));
        free(image);
        return 0;
    }
    if (argc == 3 && argv[1][0] == '-') {
        char name[64];
        unsigned int index;
        recipe = ReadWhole(argv[2], &recipeSize);
        if (!recipe) return 2;
        for (index = 0; ExAugmentRecipeDll((const char *)recipe, recipeSize, index, name, sizeof(name)); index++)
            printf("%s\n", name);
        free(recipe);
        return 0;
    }
    if (argc != 5) { fprintf(stderr, "usage: exaugment_hostdriver IMAGE RECIPE DLLNAME OUTPUT\n"); return 2; }
    image = ReadWhole(argv[1], &imageSize);
    recipe = ReadWhole(argv[2], &recipeSize);
    if (!image || !recipe) { fprintf(stderr, "cannot read the inputs\n"); return 2; }
    capacity = imageSize + 0x80000;
    output = malloc(capacity);
    status = ExAugmentApply(image, imageSize, (const char *)recipe, recipeSize, argv[3],
                            output, capacity, &outputSize, &report);
    printf("status=%d added=%u native=%u moved=%u redirects=%u aliases=%u names=%u namesnative=%u "
           "entries=%u entriesnative=%u reroutes=%u routines=%u size=%u message=%s\n",
           (int)status, report.forwardersAdded, report.forwardersNative, report.forwardersMoved,
           report.redirects, report.aliases, report.namesAdded, report.namesNative,
           report.entriesAdded, report.entriesNative, report.reroutes, report.routinesPlaced, outputSize,
           report.message[0] ? report.message : "-");
    if (status == EXA_OK) {
        file = fopen(argv[4], "wb");
        if (!file || fwrite(output, 1, outputSize, file) != outputSize) return 2;
        fclose(file);
    }
    free(image); free(recipe); free(output);
    return 0;
}
