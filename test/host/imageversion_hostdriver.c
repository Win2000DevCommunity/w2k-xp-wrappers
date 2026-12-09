/*===========================================================================
  imageversion_hostdriver.c -- host-side driver for ExCompat's image product-
  version reader (modules/excompat/exc_imageversion.c), used by
  imageversion_hosttest.py.

  usage:
    imageversion_hostdriver image <pe-file>
        Map the file the way the Windows loader maps an image -- one buffer of
        SizeOfImage rounded up to whole pages (at least the header page), the
        headers at offset 0 and every section's raw data at its RVA -- then run
        ExcImageProductMajor on it through ExcReadMappedImage and print
        "product=<n>", "none" (no well-formed version resource) or "skip" (the
        file is not a PE image the loader could map).
    imageversion_hostdriver entry <text>
        Print "product=<n>" for ExcEntryRequiredProduct(<text>) (0 = none).
    imageversion_hostdriver version <text>
        Print "version=<major>.<minor>.<build>.<servicepack>" for
        ExcEntryVersion(<text>), or "none" when it refuses the text.

  Built with gcc -m32 (the i386 data model the module is written for) under
  AddressSanitizer + UndefinedBehaviorSanitizer. The mapping buffer is
  allocated at its exact size, so any read the parser makes beyond the image
  aborts the run.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exc_imageversion.h"

#define PAGE_SIZE_BYTES   0x1000u
#define MAX_IMAGE_BYTES   (512u * 1024u * 1024u)  /* refuse absurd SizeOfImage values */

static unsigned long load32(const unsigned char *p)
{
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
           ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}
static unsigned load16(const unsigned char *p) { return (unsigned)(p[0] | (p[1] << 8)); }

/* Copy file[offset, offset+length) to image[rva, ...), clipped to both buffers. */
static void place(unsigned char *image, size_t imageSize, unsigned long rva,
                  const unsigned char *file, size_t fileSize, unsigned long offset, unsigned long length)
{
    if (offset >= fileSize || rva >= imageSize) return;
    if (length > fileSize - offset) length = (unsigned long)(fileSize - offset);
    if (length > imageSize - rva)   length = (unsigned long)(imageSize - rva);
    memcpy(image + rva, file + offset, length);
}

static int command_image(const char *path)
{
    FILE *in = fopen(path, "rb");
    long fileSize;
    unsigned char *file, *image;
    unsigned long peOffset, sizeOfImage, sizeOfHeaders, sectionTable, i;
    unsigned sectionCount, optionalSize;
    size_t imageSize;
    ULONG productMajor = 0;

    if (in == NULL) { perror(path); return 2; }
    fseek(in, 0, SEEK_END);
    fileSize = ftell(in);
    fseek(in, 0, SEEK_SET);
    file = (unsigned char *)malloc(fileSize > 0 ? (size_t)fileSize : 1);
    if (file == NULL) return 2;
    if (fileSize > 0 && fread(file, 1, (size_t)fileSize, in) != (size_t)fileSize) return 2;
    fclose(in);

    /* What the loader needs before it can map anything at all. */
    if (fileSize < 0x40 || load16(file) != 0x5A4D) { puts("skip"); free(file); return 0; }
    peOffset = load32(file + 0x3C);
    if (peOffset > (unsigned long)fileSize || (unsigned long)fileSize - peOffset < 24 + 96) {
        puts("skip"); free(file); return 0;
    }
    sectionCount  = load16(file + peOffset + 6);
    optionalSize  = load16(file + peOffset + 20);
    sizeOfImage   = load32(file + peOffset + 24 + 56);
    sizeOfHeaders = load32(file + peOffset + 24 + 60);
    if (sizeOfImage == 0 || sizeOfImage > MAX_IMAGE_BYTES) { puts("skip"); free(file); return 0; }

    imageSize = ((size_t)sizeOfImage + PAGE_SIZE_BYTES - 1) & ~(size_t)(PAGE_SIZE_BYTES - 1);
    image = (unsigned char *)calloc(1, imageSize);           /* exact size: ASan guards it */
    if (image == NULL) return 2;

    place(image, imageSize, 0, file, (size_t)fileSize, 0, sizeOfHeaders);
    sectionTable = peOffset + 24 + optionalSize;
    for (i = 0; i < sectionCount && i < 96; i++) {
        unsigned long header = sectionTable + i * 40;
        if (header > (unsigned long)fileSize || (unsigned long)fileSize - header < 40) break;
        place(image, imageSize, load32(file + header + 12),                 /* VirtualAddress   */
              file, (size_t)fileSize, load32(file + header + 20),           /* PointerToRawData */
              load32(file + header + 16));                                  /* SizeOfRawData    */
    }

    if (ExcImageProductMajor(ExcReadMappedImage, NULL, image, &productMajor))
        printf("product=%lu\n", (unsigned long)productMajor);
    else
        puts("none");
    free(image);
    free(file);
    return 0;
}

static int command_entry(const char *text)
{
    size_t length = strlen(text), i;
    WCHAR *wide = (WCHAR *)malloc((length + 1) * sizeof(WCHAR));      /* exact size */
    if (wide == NULL) return 2;
    for (i = 0; i < length; i++) wide[i] = (WCHAR)(unsigned char)text[i];
    wide[length] = 0;
    printf("product=%lu\n", (unsigned long)ExcEntryRequiredProduct(wide));
    free(wide);
    return 0;
}

static int command_version(const char *text)
{
    size_t length = strlen(text), i;
    WCHAR *wide = (WCHAR *)malloc((length + 1) * sizeof(WCHAR));      /* exact size */
    EXC_VERSION version;
    if (wide == NULL) return 2;
    for (i = 0; i < length; i++) wide[i] = (WCHAR)(unsigned char)text[i];
    wide[length] = 0;
    if (ExcEntryVersion(wide, &version))
        printf("version=%lu.%lu.%u.%u\n", (unsigned long)version.major, (unsigned long)version.minor,
               (unsigned)version.build, (unsigned)version.servicePack);
    else
        puts("none");
    free(wide);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "image") == 0)   return command_image(argv[2]);
    if (argc == 3 && strcmp(argv[1], "entry") == 0)   return command_entry(argv[2]);
    if (argc == 3 && strcmp(argv[1], "version") == 0) return command_version(argv[2]);
    fprintf(stderr, "usage: %s image <pe-file> | entry <text> | version <text>\n", argv[0]);
    return 2;
}
