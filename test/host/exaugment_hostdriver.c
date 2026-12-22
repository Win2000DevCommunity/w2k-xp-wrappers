/*===========================================================================
  exaugment_hostdriver.c -- run the installer's system-DLL augmenter
  (modules/exsetupgui/exaugment.c) on the build host.

    exaugment_hostdriver IMAGE RECIPE DLLNAME OUTPUT
        applies the recipe block DLLNAME to IMAGE and writes OUTPUT; prints
        one line: "status=N added=.. native=.. moved=.. redirects=.. aliases=..
        names=.. namesnative=.. entries=.. entriesnative=.. routines=..
        synonyms=.. synonymsnative=.. size=.. message=..." (status 0 = EXA_OK).
    exaugment_hostdriver --list RECIPE
        prints the DLL names of the recipe's blocks, one per line.
    exaugment_hostdriver --is-augmented IMAGE
        prints "augmented=N" (ExAugmentIsAugmented: 1, 0 or -1).
    exaugment_hostdriver --range IMAGE
        prints "found=1 base=0x... size=0x..." (ExAugmentImageRange), or
        "found=0".
    exaugment_hostdriver --rebase IMAGE NEWBASE OUTPUT
        moves IMAGE to NEWBASE (hex) with ExAugmentRebase; prints "status=N
        message=..." and, on EXA_OK, writes OUTPUT. With OUTPUT "-" the image
        is checked to be unchanged after a refused move ("unchanged=1/0").
    exaugment_hostdriver --choose SIZE PREFERRED LOWEST HIGHEST [START-END ...]
        ExAugmentChooseBase over the occupied ranges given (all hex); prints
        "found=1 base=0x..." or "found=0".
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

    if (argc == 3 && strcmp(argv[1], "--range") == 0) {
        unsigned int base = 0, size = 0;
        int found;
        image = ReadWhole(argv[2], &imageSize);
        if (!image) return 2;
        found = ExAugmentImageRange(image, imageSize, &base, &size);
        if (found) printf("found=1 base=0x%08X size=0x%08X\n", base, size);
        else printf("found=0\n");
        free(image);
        return 0;
    }
    if (argc == 5 && strcmp(argv[1], "--rebase") == 0) {
        unsigned int newBase = (unsigned int)strtoul(argv[3], NULL, 16);
        unsigned char *copy;
        image = ReadWhole(argv[2], &imageSize);
        if (!image) return 2;
        copy = malloc(imageSize ? imageSize : 1);
        if (!copy) return 2;
        memcpy(copy, image, imageSize);
        status = ExAugmentRebase(image, imageSize, newBase, &report);
        printf("status=%d message=%s", (int)status, report.message[0] ? report.message : "-");
        if (status != EXA_OK) printf(" unchanged=%d", memcmp(copy, image, imageSize) == 0);
        printf("\n");
        if (status == EXA_OK && strcmp(argv[4], "-") != 0) {
            file = fopen(argv[4], "wb");
            if (!file || fwrite(image, 1, imageSize, file) != imageSize) return 2;
            fclose(file);
        }
        free(copy); free(image);
        return 0;
    }
    if (argc >= 6 && strcmp(argv[1], "--choose") == 0) {
        static EXA_RANGE occupied[4096];
        unsigned int count = 0, base = 0;
        int i, found;
        for (i = 6; i < argc && count < 4096; i++) {
            char *dash = strchr(argv[i], '-');
            if (!dash) return 2;
            occupied[count].start = (unsigned int)strtoul(argv[i], NULL, 16);
            occupied[count].end = (unsigned int)strtoul(dash + 1, NULL, 16);
            count++;
        }
        found = ExAugmentChooseBase(occupied, count, (unsigned int)strtoul(argv[2], NULL, 16),
                                    (unsigned int)strtoul(argv[3], NULL, 16),
                                    (unsigned int)strtoul(argv[4], NULL, 16),
                                    (unsigned int)strtoul(argv[5], NULL, 16), &base);
        if (found) printf("found=1 base=0x%08X\n", base);
        else printf("found=0\n");
        return 0;
    }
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
           "entries=%u entriesnative=%u reroutes=%u routines=%u synonyms=%u synonymsnative=%u size=%u "
           "message=%s\n",
           (int)status, report.forwardersAdded, report.forwardersNative, report.forwardersMoved,
           report.redirects, report.aliases, report.namesAdded, report.namesNative,
           report.entriesAdded, report.entriesNative, report.reroutes, report.routinesPlaced,
           report.synonymsAdded, report.synonymsNative, outputSize,
           report.message[0] ? report.message : "-");
    if (status == EXA_OK) {
        file = fopen(argv[4], "wb");
        if (!file || fwrite(output, 1, outputSize, file) != outputSize) return 2;
        fclose(file);
    }
    free(image); free(recipe); free(output);
    return 0;
}
