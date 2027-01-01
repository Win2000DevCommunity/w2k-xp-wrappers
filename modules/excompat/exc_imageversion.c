/*===========================================================================
  exc_imageversion.c -- the version resource and export name of a mapped PE
                        image, and the version and product qualifier of an
                        AppCompat entry (see exc_imageversion.h for what and
                        why). Pure
                        computation: no Win32 calls and no allocation, so the
                        same source builds into ExCompat.dll, ExVersion.dll and
                        the host unit test.
===========================================================================*/
#include "exc_imageversion.h"

#define EXC_RT_VERSION             16u         /* resource type of a VS_VERSIONINFO  */
#define EXC_RESOURCE_FIRST         0xFFFFFFFFu /* "the first entry, whatever its id" */
#define EXC_RESOURCE_SUBDIRECTORY  0x80000000u /* OffsetToData high bit: a subtree   */
#define EXC_RESOURCE_NAMED         0x80000000u /* Name high bit: a string, not an id */
#define EXC_MAX_RESOURCE_ENTRIES   512u        /* bound on one directory's entries   */
#define EXC_VS_FFI_SIGNATURE       0xFEEF04BDu /* VS_FIXEDFILEINFO.dwSignature       */

/* PE header layout (PE32): the NT header (signature + 20-byte file header)
   precedes the optional header; these are offsets within the optional header. */
#define EXC_PE_OPTIONAL_HEADER     24u
#define EXC_PE32_MAGIC             0x10Bu
#define EXC_OPT_SUBSYSTEM_VERSION  48u      /* MajorSubsystemVersion, MinorSubsystemVersion */
#define EXC_OPT_SIZE_OF_IMAGE      56u
#define EXC_OPT_DIRECTORY_COUNT    92u
#define EXC_OPT_DIRECTORIES        96u
#define EXC_DIRECTORY_EXPORT       0u
#define EXC_DIRECTORY_RESOURCE     2u
/* IMAGE_EXPORT_DIRECTORY: Characteristics, TimeDateStamp, MajorVersion and
   MinorVersion (two WORDs), then Name -- the RVA of the DLL's own name. */
#define EXC_EXPORT_DIRECTORY_BYTES 40u
#define EXC_EXPORT_NAME_RVA        12u
/* The NT header must lie in the image's first page, which every mapped image
   has: 248 bytes is the PE32 NT header with its 16 data directories. */
#define EXC_HEADER_PAGE            0x1000u
#define EXC_PE32_NT_HEADER_BYTES   248u

/* A VS_VERSIONINFO block starts with wLength, wValueLength, wType and the key
   L"VS_VERSION_INFO" (16 WCHARs with its NUL, ending at byte 38); the
   VS_FIXEDFILEINFO value follows at the next DWORD boundary, byte 40, and is 52
   bytes long, so the first 92 bytes of the block hold everything read here. */
#define EXC_VERSION_FIXED_OFFSET   40u
#define EXC_VERSION_FIXED_BYTES    52u
#define EXC_VERSION_HEAD_BYTES     (EXC_VERSION_FIXED_OFFSET + EXC_VERSION_FIXED_BYTES)
/* Within VS_FIXEDFILEINFO: dwSignature, dwStrucVersion, dwFileVersionMS,
   dwFileVersionLS, dwProductVersionMS, dwProductVersionLS, dwFileFlagsMask,
   dwFileFlags, ... -- each a DWORD, by index. */
#define EXC_FIXED_FILE_MS_INDEX    2u
#define EXC_FIXED_FILE_LS_INDEX    3u
#define EXC_FIXED_PRODUCT_MS_INDEX 4u
#define EXC_FIXED_PRODUCT_LS_INDEX 5u
#define EXC_FIXED_FLAGS_MASK_INDEX 6u
#define EXC_FIXED_FLAGS_INDEX      7u

BOOL ExcReadMappedImage(void *readerContext, const BYTE *address, void *buffer, ULONG size)
{
    BYTE *out = (BYTE *)buffer;
    ULONG i;
    (void)readerContext;
    for (i = 0; i < size; i++) out[i] = address[i];
    return TRUE;
}

/* Read `size` bytes at `rva` of the image, refusing anything outside SizeOfImage. */
static BOOL ExcReadImageRange(EXC_IMAGE_READER read, void *readerContext, const BYTE *imageBase,
                              ULONG sizeOfImage, ULONG rva, void *buffer, ULONG size)
{
    if (rva > sizeOfImage || size > sizeOfImage - rva) return FALSE;
    return read(readerContext, imageBase + rva, buffer, size);
}

/* Unaligned little-endian reads from a byte buffer (x86 is little-endian). */
static USHORT ExcLoadU16(const BYTE *p) { return (USHORT)(p[0] | (p[1] << 8)); }
static ULONG  ExcLoadU32(const BYTE *p)
{
    return (ULONG)p[0] | ((ULONG)p[1] << 8) | ((ULONG)p[2] << 16) | ((ULONG)p[3] << 24);
}

/* The resource tree as located in one image. */
typedef struct _EXC_RESOURCE_TREE {
    EXC_IMAGE_READER read;
    void            *readerContext;
    const BYTE      *imageBase;
    ULONG            sizeOfImage;
    ULONG            rva;         /* start of the resource data (the root directory) */
    ULONG            size;        /* its size, from the data directory               */
} EXC_RESOURCE_TREE;

/*
 * Find an entry of the resource directory at directoryOffset (relative to the
 * start of the resource data): the integer id wantedId, or, with
 * EXC_RESOURCE_FIRST, the first entry of any kind. Integer ids follow the named
 * entries, as the PE format orders them. Returns the entry's OffsetToData word.
 */
static BOOL ExcFindResourceEntry(const EXC_RESOURCE_TREE *tree, ULONG directoryOffset,
                                 ULONG wantedId, ULONG *offsetToData)
{
    BYTE  directory[16];          /* IMAGE_RESOURCE_DIRECTORY             */
    BYTE  entry[8];               /* IMAGE_RESOURCE_DIRECTORY_ENTRY       */
    ULONG namedCount, total, i;

    if (directoryOffset > tree->size || tree->size - directoryOffset < sizeof(directory)) return FALSE;
    if (!ExcReadImageRange(tree->read, tree->readerContext, tree->imageBase, tree->sizeOfImage,
                           tree->rva + directoryOffset, directory, sizeof(directory)))
        return FALSE;
    namedCount = ExcLoadU16(directory + 12);              /* NumberOfNamedEntries */
    total      = namedCount + ExcLoadU16(directory + 14); /* + NumberOfIdEntries  */
    if (total == 0 || total > EXC_MAX_RESOURCE_ENTRIES) return FALSE;
    if ((tree->size - directoryOffset - sizeof(directory)) / sizeof(entry) < total) return FALSE;

    for (i = 0; i < total; i++) {
        ULONG name, data;
        if (!ExcReadImageRange(tree->read, tree->readerContext, tree->imageBase, tree->sizeOfImage,
                               tree->rva + directoryOffset + sizeof(directory) + i * sizeof(entry),
                               entry, sizeof(entry)))
            return FALSE;
        name = ExcLoadU32(entry);
        data = ExcLoadU32(entry + 4);
        if (wantedId == EXC_RESOURCE_FIRST ||
            (i >= namedCount && (name & EXC_RESOURCE_NAMED) == 0 && name == wantedId)) {
            *offsetToData = data;
            return TRUE;
        }
    }
    return FALSE;
}

/* Descend one level: from the directory at directoryOffset to the subdirectory
   of its entry wantedId (or of its first entry). */
static BOOL ExcDescendResourceTree(const EXC_RESOURCE_TREE *tree, ULONG directoryOffset,
                                   ULONG wantedId, ULONG *subdirectoryOffset)
{
    ULONG next;
    if (!ExcFindResourceEntry(tree, directoryOffset, wantedId, &next) ||
        (next & EXC_RESOURCE_SUBDIRECTORY) == 0)
        return FALSE;
    *subdirectoryOffset = next & ~EXC_RESOURCE_SUBDIRECTORY;
    return TRUE;
}

/* The PE32 NT header of the image mapped at imageBase, and its SizeOfImage.
   The NT header is required to lie in the first page -- always mapped -- so it
   is read before SizeOfImage is known. */
static BOOL ExcReadNtHeader(EXC_IMAGE_READER read, void *readerContext, const BYTE *imageBase,
                            BYTE header[EXC_PE32_NT_HEADER_BYTES], ULONG *sizeOfImage)
{
    BYTE  dosField[4];
    ULONG peOffset;

    if (imageBase == NULL) return FALSE;
    /* DOS header: "MZ", then e_lfanew at 0x3C. */
    if (!read(readerContext, imageBase, dosField, 2) || ExcLoadU16(dosField) != 0x5A4D) return FALSE;
    if (!read(readerContext, imageBase + 0x3C, dosField, 4)) return FALSE;
    peOffset = ExcLoadU32(dosField);
    if (peOffset > EXC_HEADER_PAGE - EXC_PE32_NT_HEADER_BYTES) return FALSE;
    if (!read(readerContext, imageBase + peOffset, header, EXC_PE32_NT_HEADER_BYTES)) return FALSE;
    if (ExcLoadU32(header) != 0x00004550) return FALSE;                    /* "PE\0\0" */
    if (ExcLoadU16(header + EXC_PE_OPTIONAL_HEADER) != EXC_PE32_MAGIC) return FALSE;
    *sizeOfImage = ExcLoadU32(header + EXC_PE_OPTIONAL_HEADER + EXC_OPT_SIZE_OF_IMAGE);
    return TRUE;
}

/* Data directory `index` of a PE32 NT header: FALSE when the header has fewer
   directories, or the directory is empty or does not fit in the image. */
static BOOL ExcDataDirectory(const BYTE header[EXC_PE32_NT_HEADER_BYTES], ULONG sizeOfImage, ULONG index,
                             ULONG *rva, ULONG *size)
{
    const BYTE *optional = header + EXC_PE_OPTIONAL_HEADER;
    if (ExcLoadU32(optional + EXC_OPT_DIRECTORY_COUNT) <= index) return FALSE;
    *rva  = ExcLoadU32(optional + EXC_OPT_DIRECTORIES + index * 8);
    *size = ExcLoadU32(optional + EXC_OPT_DIRECTORIES + index * 8 + 4);
    return *rva != 0 && *rva <= sizeOfImage && *size <= sizeOfImage - *rva;
}

BOOL ExcImageFixedVersion(EXC_IMAGE_READER read, void *readerContext,
                          const BYTE *imageBase, EXC_FIXED_VERSION *fixed)
{
    BYTE  header[EXC_PE32_NT_HEADER_BYTES];
    BYTE  dataEntry[8];                       /* IMAGE_RESOURCE_DATA_ENTRY: RVA, Size */
    BYTE  versionHead[EXC_VERSION_HEAD_BYTES];
    const BYTE *fixedInfo;
    ULONG nameLevel, languageLevel, dataEntryOffset;
    EXC_RESOURCE_TREE tree;

    if (fixed == NULL) return FALSE;
    if (!ExcReadNtHeader(read, readerContext, imageBase, header, &tree.sizeOfImage)) return FALSE;
    if (!ExcDataDirectory(header, tree.sizeOfImage, EXC_DIRECTORY_RESOURCE, &tree.rva, &tree.size) ||
        tree.size < 16)
        return FALSE;
    tree.read          = read;
    tree.readerContext = readerContext;
    tree.imageBase     = imageBase;

    /* type RT_VERSION -> its first name -> that name's first language, whose
       entry is a data entry (not a further subdirectory) */
    if (!ExcDescendResourceTree(&tree, 0, EXC_RT_VERSION, &nameLevel)) return FALSE;
    if (!ExcDescendResourceTree(&tree, nameLevel, EXC_RESOURCE_FIRST, &languageLevel)) return FALSE;
    if (!ExcFindResourceEntry(&tree, languageLevel, EXC_RESOURCE_FIRST, &dataEntryOffset) ||
        (dataEntryOffset & EXC_RESOURCE_SUBDIRECTORY) != 0 ||
        dataEntryOffset > tree.size - sizeof(dataEntry))
        return FALSE;
    if (!ExcReadImageRange(read, readerContext, imageBase, tree.sizeOfImage,
                           tree.rva + dataEntryOffset, dataEntry, sizeof(dataEntry)))
        return FALSE;

    /* The VS_VERSIONINFO block itself (the data entry gives a plain RVA). */
    if (ExcLoadU32(dataEntry + 4) < EXC_VERSION_HEAD_BYTES ||
        !ExcReadImageRange(read, readerContext, imageBase, tree.sizeOfImage,
                           ExcLoadU32(dataEntry), versionHead, sizeof(versionHead)))
        return FALSE;
    if (ExcLoadU16(versionHead + 2) < EXC_VERSION_FIXED_BYTES) return FALSE;   /* wValueLength */
    fixedInfo = versionHead + EXC_VERSION_FIXED_OFFSET;
    if (ExcLoadU32(fixedInfo) != EXC_VS_FFI_SIGNATURE) return FALSE;

    fixed->fileVersionMS    = ExcLoadU32(fixedInfo + EXC_FIXED_FILE_MS_INDEX * 4);
    fixed->fileVersionLS    = ExcLoadU32(fixedInfo + EXC_FIXED_FILE_LS_INDEX * 4);
    fixed->productVersionMS = ExcLoadU32(fixedInfo + EXC_FIXED_PRODUCT_MS_INDEX * 4);
    fixed->productVersionLS = ExcLoadU32(fixedInfo + EXC_FIXED_PRODUCT_LS_INDEX * 4);
    fixed->fileFlags        = ExcLoadU32(fixedInfo + EXC_FIXED_FLAGS_INDEX * 4) &
                              ExcLoadU32(fixedInfo + EXC_FIXED_FLAGS_MASK_INDEX * 4);
    return TRUE;
}

BOOL ExcImageProductMajor(EXC_IMAGE_READER read, void *readerContext,
                          const BYTE *imageBase, ULONG *productMajor)
{
    EXC_FIXED_VERSION fixed;
    if (productMajor == NULL || !ExcImageFixedVersion(read, readerContext, imageBase, &fixed)) return FALSE;
    *productMajor = fixed.productVersionMS >> 16;
    return TRUE;
}

BOOL ExcImageSubsystemVersion(EXC_IMAGE_READER read, void *readerContext,
                              const BYTE *imageBase, ULONG *major, ULONG *minor)
{
    BYTE  header[EXC_PE32_NT_HEADER_BYTES];
    ULONG sizeOfImage;

    if (!ExcReadNtHeader(read, readerContext, imageBase, header, &sizeOfImage)) return FALSE;
    *major = ExcLoadU16(header + EXC_PE_OPTIONAL_HEADER + EXC_OPT_SUBSYSTEM_VERSION);
    *minor = ExcLoadU16(header + EXC_PE_OPTIONAL_HEADER + EXC_OPT_SUBSYSTEM_VERSION + 2);
    return TRUE;
}

BOOL ExcImageExportName(EXC_IMAGE_READER read, void *readerContext, const BYTE *imageBase,
                        char *name, ULONG capacity)
{
    BYTE  header[EXC_PE32_NT_HEADER_BYTES];
    BYTE  exportDirectory[EXC_EXPORT_DIRECTORY_BYTES];
    ULONG sizeOfImage, directoryRva, directorySize, nameRva, length;

    if (name == NULL || capacity == 0) return FALSE;
    name[0] = 0;
    if (!ExcReadNtHeader(read, readerContext, imageBase, header, &sizeOfImage)) return FALSE;
    if (!ExcDataDirectory(header, sizeOfImage, EXC_DIRECTORY_EXPORT, &directoryRva, &directorySize) ||
        directorySize < EXC_EXPORT_DIRECTORY_BYTES)
        return FALSE;
    if (!ExcReadImageRange(read, readerContext, imageBase, sizeOfImage, directoryRva,
                           exportDirectory, sizeof(exportDirectory)))
        return FALSE;
    nameRva = ExcLoadU32(exportDirectory + EXC_EXPORT_NAME_RVA);
    /* One character at a time: the name ends where the image may end. */
    for (length = 0; length < capacity; length++) {
        char character;
        if (!ExcReadImageRange(read, readerContext, imageBase, sizeOfImage, nameRva + length, &character, 1))
            break;                                  /* unreadable: no name */
        name[length] = character;
        if (character == 0) {
            if (length != 0) return TRUE;
            break;                                  /* an empty name */
        }
    }
    name[0] = 0;                                    /* none, or longer than the caller's room */
    return FALSE;
}

/* Parse an unsigned decimal number at *cursor, advancing it past the digits. */
static ULONG ExcParseUnsigned(const WCHAR **cursor)
{
    const WCHAR *text = *cursor;
    ULONG value = 0;
    while (*text >= '0' && *text <= '9') { value = value * 10 + (ULONG)(*text - '0'); text++; }
    *cursor = text;
    return value;
}

BOOL ExcEntryVersion(const WCHAR *entry, EXC_VERSION *version)
{
    const WCHAR *cursor = entry;

    if (entry == NULL || version == NULL) return FALSE;
    version->major = ExcParseUnsigned(&cursor);
    if (*cursor != '.') return FALSE;
    cursor++;
    version->minor       = ExcParseUnsigned(&cursor);
    version->build       = 0;
    version->servicePack = 0;
    if (*cursor == '.') { cursor++; version->build       = (USHORT)ExcParseUnsigned(&cursor); }
    if (*cursor == '.') { cursor++; version->servicePack = (USHORT)ExcParseUnsigned(&cursor); }
    return TRUE;
}

/* Where the value of an entry's token `key` ("product=", "with=") starts, or NULL
   when the entry has none. A token starts the entry or follows a separator
   (space, tab, comma, semicolon); the key is matched without regard to case. */
static const WCHAR *ExcEntryTokenValue(const WCHAR *entry, const char *key)
{
    ULONG i, j;

    for (i = 0; entry[i] != 0; i++) {
        if (i > 0 && entry[i - 1] != ' ' && entry[i - 1] != '\t' &&
            entry[i - 1] != ',' && entry[i - 1] != ';')
            continue;
        for (j = 0; key[j] != 0; j++) {
            WCHAR c = entry[i + j];
            if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + ('a' - 'A'));
            if (c != (WCHAR)key[j]) break;
        }
        if (key[j] == 0) return &entry[i + j];
    }
    return NULL;
}

/* The largest number of a version resource (a WORD), and the most digits
   read of one number: anything longer is above it. */
#define EXC_PRODUCT_NUMBER_MAX     0xFFFFu
#define EXC_PRODUCT_NUMBER_DIGITS  5u

/* Read one product at *cursor -- numbers separated by dots -- advancing the
   cursor past it. TRUE, with *product filled, when it names a product: one to
   EXC_PRODUCT_FIELDS_MAX numbers, none empty and none above 65535. The whole
   product is consumed either way, so the caller can go on to the next. */
static BOOL ExcParseProduct(const WCHAR **cursor, EXC_PRODUCT *product)
{
    const WCHAR *text = *cursor;
    ULONG fieldsSeen = 0;
    BOOL  valid = TRUE;

    product->fieldCount = 0;
    product->fields[0] = product->fields[1] = product->fields[2] = 0;
    for (;;) {
        ULONG value = 0, digits = 0;
        while (*text >= '0' && *text <= '9') {
            if (digits < EXC_PRODUCT_NUMBER_DIGITS) value = value * 10 + (ULONG)(*text - '0');
            text++;
            digits++;
        }
        if (digits == 0 || digits > EXC_PRODUCT_NUMBER_DIGITS || value > EXC_PRODUCT_NUMBER_MAX)
            valid = FALSE;                          /* an empty or too large number */
        if (fieldsSeen < EXC_PRODUCT_FIELDS_MAX) product->fields[fieldsSeen] = (USHORT)value;
        fieldsSeen++;
        if (*text != '.') break;
        text++;                                     /* another number of the same product */
    }
    *cursor = text;
    if (!valid || fieldsSeen > EXC_PRODUCT_FIELDS_MAX) return FALSE;
    product->fieldCount = (USHORT)fieldsSeen;
    return TRUE;
}

void ExcEntryProducts(const WCHAR *entry, EXC_PRODUCT_LIST *list)
{
    const WCHAR *cursor;

    list->count = 0;
    if (entry == NULL) return;
    cursor = ExcEntryTokenValue(entry, "product=");
    if (cursor == NULL) return;
    for (;;) {
        EXC_PRODUCT product;
        if (ExcParseProduct(&cursor, &product) && list->count < EXC_ENTRY_PRODUCTS_MAX)
            list->products[list->count++] = product;
        /* another product follows a comma */
        if (*cursor != ',' || cursor[1] < '0' || cursor[1] > '9') break;
        cursor++;
    }
}

BOOL ExcProductFromText(const WCHAR *text, EXC_PRODUCT *product)
{
    const WCHAR *cursor = text;

    if (text == NULL || product == NULL) return FALSE;
    return ExcParseProduct(&cursor, product) && *cursor == 0;
}

BOOL ExcProductsEqual(const EXC_PRODUCT *first, const EXC_PRODUCT *second)
{
    ULONG i;

    if (first->fieldCount != second->fieldCount) return FALSE;
    for (i = 0; i < first->fieldCount && i < EXC_PRODUCT_FIELDS_MAX; i++)
        if (first->fields[i] != second->fields[i]) return FALSE;
    return TRUE;
}

ULONG ExcFormatProduct(const EXC_PRODUCT *product, WCHAR text[EXC_PRODUCT_TEXT_CHARS + 1])
{
    ULONG length = 0, i;

    for (i = 0; i < product->fieldCount && i < EXC_PRODUCT_FIELDS_MAX; i++) {
        WCHAR reversed[EXC_PRODUCT_NUMBER_DIGITS];
        ULONG value = product->fields[i], digits = 0;
        if (i > 0) text[length++] = '.';
        do {
            reversed[digits++] = (WCHAR)('0' + value % 10);
            value /= 10;
        } while (value != 0);
        while (digits > 0) text[length++] = reversed[--digits];
    }
    text[length] = 0;
    return length;
}

BOOL ExcProductListAdmits(const EXC_PRODUCT_LIST *list, ULONG productVersionMS, ULONG productVersionLS)
{
    /* the image's major, minor and build, in the order a product names them */
    USHORT imageFields[EXC_PRODUCT_FIELDS_MAX];
    ULONG  i, k;

    if (list->count == 0) return TRUE;
    imageFields[0] = (USHORT)(productVersionMS >> 16);
    imageFields[1] = (USHORT)(productVersionMS & 0xFFFFu);
    imageFields[2] = (USHORT)(productVersionLS >> 16);
    for (i = 0; i < list->count && i < EXC_ENTRY_PRODUCTS_MAX; i++) {
        const EXC_PRODUCT *product = &list->products[i];
        if (product->fieldCount == 0) continue;     /* names nothing (never parsed so) */
        for (k = 0; k < product->fieldCount && k < EXC_PRODUCT_FIELDS_MAX; k++)
            if (product->fields[k] != imageFields[k]) break;
        if (k == product->fieldCount) return TRUE;  /* every number it gives is the image's */
    }
    return FALSE;
}

static BOOL ExcIsBlank(WCHAR character)
{
    return character == ' ' || character == '\t';
}

/* Copy the characters [first, end) into `text`, NUL-terminated. FALSE when there
   are none, or they need more than `capacity` characters with the NUL. */
static BOOL ExcCopyText(const WCHAR *first, const WCHAR *end, WCHAR *text, ULONG capacity)
{
    ULONG length = (ULONG)(end - first), i;

    if (length == 0 || length >= capacity) return FALSE;
    for (i = 0; i < length; i++) text[i] = first[i];
    text[length] = 0;
    return TRUE;
}

BOOL ExcEntryCompanion(const WCHAR *entry, ULONG index, WCHAR *file, ULONG capacity)
{
    const WCHAR *first, *end;

    if (entry == NULL) return FALSE;
    first = ExcEntryTokenValue(entry, "with=");
    while (first != NULL) {
        for (end = first; *end != 0 && *end != ',' && !ExcIsBlank(*end); end++) {}
        if (index == 0) return ExcCopyText(first, end, file, capacity);
        if (*end != ',') break;                         /* the last one */
        first = end + 1;
        index--;
    }
    return FALSE;
}

BOOL ExcServiceHostGroup(const WCHAR *commandLine, WCHAR *group, ULONG capacity)
{
    const WCHAR *cursor = commandLine, *first;
    BOOL         groupIsNext = FALSE;

    if (commandLine == NULL) return FALSE;
    while (*cursor != 0 && !ExcIsBlank(*cursor)) cursor++;          /* the program */
    for (;;) {
        while (ExcIsBlank(*cursor)) cursor++;
        if (*cursor == 0) return FALSE;
        if ((*cursor == '-' || *cursor == '/') && cursor[1] != 0) {
            /* an option: one letter, "k" among all others */
            if (cursor[1] == 'k' || cursor[1] == 'K') groupIsNext = TRUE;
            cursor += 2;
            continue;
        }
        if (*cursor == '"' && cursor[1] != 0) {
            first = ++cursor;
            while (*cursor != 0 && *cursor != '"') cursor++;
        } else {
            first = cursor;
            while (*cursor != 0 && !ExcIsBlank(*cursor)) cursor++;
        }
        if (groupIsNext) return ExcCopyText(first, cursor, group, capacity);
        if (*cursor != 0) cursor++;                                 /* a word nobody asked for */
    }
}
