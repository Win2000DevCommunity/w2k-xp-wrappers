/*===========================================================================
  imageversion_hostdriver.c -- host-side driver for the image readers shared
  by ExCompat and ExVersion (modules/excompat/exc_imageversion.c), used by
  imageversion_hosttest.py.

  usage:
    imageversion_hostdriver image <pe-file>
        Map the file the way the Windows loader maps an image -- one buffer of
        SizeOfImage rounded up to whole pages (at least the header page), the
        headers at offset 0 and every section's raw data at its RVA -- then run
        ExcImageProductMajor on it through ExcReadMappedImage and print
        "product=<n>", "none" (no well-formed version resource) or "skip" (the
        file is not a PE image the loader could map).
    imageversion_hostdriver fixed <pe-file>
        The same mapping, then ExcImageFixedVersion: "file=<MS>.<LS>
        product=<MS>.<LS> flags=<flags>" (hex) or "none" / "skip".
    imageversion_hostdriver subsystem <pe-file>
        The same mapping, then ExcImageSubsystemVersion:
        "subsystem=<major>.<minor>" or "none" / "skip".
    imageversion_hostdriver exportname <pe-file>
        The same mapping, then ExcImageExportName with the 32 bytes ExVersion
        gives it: "name=<text>" or "none" / "skip".
    imageversion_hostdriver entry <text>
        Print "products=<p>[,<p>...]" for ExcEntryProducts(<text>), each
        product as ExcFormatProduct writes it ("14", "6.0.5824"), or
        "products=none" when the entry names none.
    imageversion_hostdriver product <text>
        Print "product=<p>" for ExcProductFromText(<text>), or "none" when
        the text is not exactly one product.
    imageversion_hostdriver admits <entry text> <productMS> <productLS>
        Print "yes" or "no": ExcProductListAdmits for the entry's products and
        an image whose dwProductVersionMS / dwProductVersionLS are the two
        hexadecimal numbers.
    imageversion_hostdriver version <text>
        Print "version=<major>.<minor>.<build>.<servicepack>" for
        ExcEntryVersion(<text>), or "none" when it refuses the text.
    imageversion_hostdriver companions <text> <capacity>
        Print "files=<file>[|<file>...]" for ExcEntryCompanion(<text>, 0, 1, ...)
        with room for <capacity> characters, or "none" when the entry names none.
    imageversion_hostdriver group <command line> <capacity>
        Print "group=<text>" for ExcServiceHostGroup(<command line>) with room for
        <capacity> characters, or "none".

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

#define EXPORT_NAME_CAPACITY  32u      /* what ExVersion gives ExcImageExportName */

/* Map the PE file at `path` as the Windows loader would; 1 when mapped, 0 when
   the file is not an image the loader could map, -1 on a host error. The
   caller frees *mapped. */
static int map_image(const char *path, unsigned char **mapped)
{
    FILE *in = fopen(path, "rb");
    long fileSize;
    unsigned char *file, *image;
    unsigned long peOffset, sizeOfImage, sizeOfHeaders, sectionTable, i;
    unsigned sectionCount, optionalSize;
    size_t imageSize;

    if (in == NULL) { perror(path); return -1; }
    fseek(in, 0, SEEK_END);
    fileSize = ftell(in);
    fseek(in, 0, SEEK_SET);
    file = (unsigned char *)malloc(fileSize > 0 ? (size_t)fileSize : 1);
    if (file == NULL) return -1;
    if (fileSize > 0 && fread(file, 1, (size_t)fileSize, in) != (size_t)fileSize) return -1;
    fclose(in);

    /* What the loader needs before it can map anything at all. */
    if (fileSize < 0x40 || load16(file) != 0x5A4D) { free(file); return 0; }
    peOffset = load32(file + 0x3C);
    if (peOffset > (unsigned long)fileSize || (unsigned long)fileSize - peOffset < 24 + 96) {
        free(file); return 0;
    }
    sectionCount  = load16(file + peOffset + 6);
    optionalSize  = load16(file + peOffset + 20);
    sizeOfImage   = load32(file + peOffset + 24 + 56);
    sizeOfHeaders = load32(file + peOffset + 24 + 60);
    if (sizeOfImage == 0 || sizeOfImage > MAX_IMAGE_BYTES) { free(file); return 0; }

    imageSize = ((size_t)sizeOfImage + PAGE_SIZE_BYTES - 1) & ~(size_t)(PAGE_SIZE_BYTES - 1);
    image = (unsigned char *)calloc(1, imageSize);           /* exact size: ASan guards it */
    if (image == NULL) return -1;

    place(image, imageSize, 0, file, (size_t)fileSize, 0, sizeOfHeaders);
    sectionTable = peOffset + 24 + optionalSize;
    for (i = 0; i < sectionCount && i < 96; i++) {
        unsigned long header = sectionTable + i * 40;
        if (header > (unsigned long)fileSize || (unsigned long)fileSize - header < 40) break;
        place(image, imageSize, load32(file + header + 12),                 /* VirtualAddress   */
              file, (size_t)fileSize, load32(file + header + 20),           /* PointerToRawData */
              load32(file + header + 16));                                  /* SizeOfRawData    */
    }
    free(file);
    *mapped = image;
    return 1;
}

static int command_image(const char *path)
{
    unsigned char *image = NULL;
    ULONG productMajor = 0;
    int mapped = map_image(path, &image);
    if (mapped < 0) return 2;
    if (mapped == 0) { puts("skip"); return 0; }
    if (ExcImageProductMajor(ExcReadMappedImage, NULL, image, &productMajor))
        printf("product=%lu\n", (unsigned long)productMajor);
    else
        puts("none");
    free(image);
    return 0;
}

static int command_fixed(const char *path)
{
    unsigned char *image = NULL;
    EXC_FIXED_VERSION fixed;
    int mapped = map_image(path, &image);
    if (mapped < 0) return 2;
    if (mapped == 0) { puts("skip"); return 0; }
    if (ExcImageFixedVersion(ExcReadMappedImage, NULL, image, &fixed))
        printf("file=%08lx.%08lx product=%08lx.%08lx flags=%lx\n",
               (unsigned long)fixed.fileVersionMS, (unsigned long)fixed.fileVersionLS,
               (unsigned long)fixed.productVersionMS, (unsigned long)fixed.productVersionLS,
               (unsigned long)fixed.fileFlags);
    else
        puts("none");
    free(image);
    return 0;
}

static int command_subsystem(const char *path)
{
    unsigned char *image = NULL;
    ULONG major = 0, minor = 0;
    int mapped = map_image(path, &image);
    if (mapped < 0) return 2;
    if (mapped == 0) { puts("skip"); return 0; }
    if (ExcImageSubsystemVersion(ExcReadMappedImage, NULL, image, &major, &minor))
        printf("subsystem=%lu.%lu\n", (unsigned long)major, (unsigned long)minor);
    else
        puts("none");
    free(image);
    return 0;
}

static int command_export_name(const char *path)
{
    unsigned char *image = NULL;
    char *name = (char *)malloc(EXPORT_NAME_CAPACITY);               /* exact size: ASan guards it */
    int mapped = map_image(path, &image);
    if (mapped < 0 || name == NULL) return 2;
    if (mapped == 0) { puts("skip"); free(name); return 0; }
    if (ExcImageExportName(ExcReadMappedImage, NULL, image, name, EXPORT_NAME_CAPACITY))
        printf("name=%s\n", name);
    else
        puts(name[0] == 0 ? "none" : "CRASH name left behind on failure");
    free(name);
    free(image);
    return 0;
}

static int command_entry(const char *text)
{
    size_t length = strlen(text), i;
    WCHAR *wide = (WCHAR *)malloc((length + 1) * sizeof(WCHAR));      /* exact size */
    if (wide == NULL) return 2;
    for (i = 0; i < length; i++) wide[i] = (WCHAR)(unsigned char)text[i];
    wide[length] = 0;
    {
        EXC_PRODUCT_LIST list;
        ULONG            k;
        ExcEntryProducts(wide, &list);
        printf("products=");
        if (list.count == 0) printf("none");
        for (k = 0; k < list.count; k++) {
            WCHAR text[EXC_PRODUCT_TEXT_CHARS + 1];
            ULONG length = ExcFormatProduct(&list.products[k], text), c;
            if (length > EXC_PRODUCT_TEXT_CHARS) { printf("CRASH product text too long"); break; }
            if (k) printf(",");
            for (c = 0; c < length; c++) putchar((int)text[c]);
        }
        printf("\n");
    }
    free(wide);
    return 0;
}

/* A NUL-terminated wide copy of an ASCII argument, allocated at its exact
   size (AddressSanitizer guards it); NULL when out of memory. */
static WCHAR *wide_copy(const char *text)
{
    size_t length = strlen(text), i;
    WCHAR *wide = (WCHAR *)malloc((length + 1) * sizeof(WCHAR));
    if (wide == NULL) return NULL;
    for (i = 0; i < length; i++) wide[i] = (WCHAR)(unsigned char)text[i];
    wide[length] = 0;
    return wide;
}

static int command_product(const char *text)
{
    WCHAR      *wide = wide_copy(text);
    EXC_PRODUCT product;
    if (wide == NULL) return 2;
    if (ExcProductFromText(wide, &product)) {
        WCHAR rendered[EXC_PRODUCT_TEXT_CHARS + 1];
        ULONG length = ExcFormatProduct(&product, rendered), c;
        printf("product=");
        for (c = 0; c < length; c++) putchar((int)rendered[c]);
        printf("\n");
    } else {
        puts("none");
    }
    free(wide);
    return 0;
}

static int command_admits(const char *text, const char *productMS, const char *productLS)
{
    WCHAR           *wide = wide_copy(text);
    EXC_PRODUCT_LIST list;
    if (wide == NULL) return 2;
    ExcEntryProducts(wide, &list);
    puts(ExcProductListAdmits(&list, (ULONG)strtoul(productMS, NULL, 16),
                              (ULONG)strtoul(productLS, NULL, 16)) ? "yes" : "no");
    free(wide);
    return 0;
}

static void print_wide(const WCHAR *text)
{
    while (*text) putchar((int)*text++);
}

static int command_companions(const char *text, const char *capacity_text)
{
    ULONG  capacity = (ULONG)strtoul(capacity_text, NULL, 10), index;
    WCHAR *wide = wide_copy(text);
    WCHAR *file = (WCHAR *)malloc((capacity ? capacity : 1) * sizeof(WCHAR));     /* exact size */
    if (wide == NULL || file == NULL) return 2;
    for (index = 0; ExcEntryCompanion(wide, index, file, capacity); index++) {
        printf(index ? "|" : "files=");
        print_wide(file);
    }
    puts(index ? "" : "none");
    free(file);
    free(wide);
    return 0;
}

static int command_group(const char *command_line, const char *capacity_text)
{
    ULONG  capacity = (ULONG)strtoul(capacity_text, NULL, 10);
    WCHAR *wide = wide_copy(command_line);
    WCHAR *group = (WCHAR *)malloc((capacity ? capacity : 1) * sizeof(WCHAR));    /* exact size */
    if (wide == NULL || group == NULL) return 2;
    if (ExcServiceHostGroup(wide, group, capacity)) {
        printf("group=");
        print_wide(group);
        puts("");
    } else {
        puts("none");
    }
    free(group);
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
    if (argc == 3 && strcmp(argv[1], "image") == 0)      return command_image(argv[2]);
    if (argc == 3 && strcmp(argv[1], "fixed") == 0)      return command_fixed(argv[2]);
    if (argc == 3 && strcmp(argv[1], "subsystem") == 0)  return command_subsystem(argv[2]);
    if (argc == 3 && strcmp(argv[1], "exportname") == 0) return command_export_name(argv[2]);
    if (argc == 3 && strcmp(argv[1], "entry") == 0)      return command_entry(argv[2]);
    if (argc == 3 && strcmp(argv[1], "version") == 0)    return command_version(argv[2]);
    if (argc == 3 && strcmp(argv[1], "product") == 0)    return command_product(argv[2]);
    if (argc == 5 && strcmp(argv[1], "admits") == 0)     return command_admits(argv[2], argv[3], argv[4]);
    if (argc == 4 && strcmp(argv[1], "companions") == 0) return command_companions(argv[2], argv[3]);
    if (argc == 4 && strcmp(argv[1], "group") == 0)      return command_group(argv[2], argv[3]);
    fprintf(stderr, "usage: %s image|fixed|subsystem|exportname <pe-file> | entry <text> | version <text> |"
                    " product <text> | admits <entry> <productMS> <productLS> |"
                    " companions <entry> <capacity> | group <command line> <capacity>\n", argv[0]);
    return 2;
}
