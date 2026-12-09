/*===========================================================================
  exc_imageversion.c -- the product version of a mapped PE image, and the
                        version and product qualifier of an AppCompat entry
                        (see exc_imageversion.h for what and why). Pure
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
#define EXC_OPT_SIZE_OF_IMAGE      56u
#define EXC_OPT_DIRECTORY_COUNT    92u
#define EXC_OPT_DIRECTORIES        96u
#define EXC_DIRECTORY_RESOURCE     2u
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
   dwFileVersionLS, then dwProductVersionMS -- the fifth DWORD. */
#define EXC_FIXED_PRODUCT_MS_INDEX 4u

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

BOOL ExcImageProductMajor(EXC_IMAGE_READER read, void *readerContext,
                          const BYTE *imageBase, ULONG *productMajor)
{
    BYTE  header[EXC_PE32_NT_HEADER_BYTES];
    BYTE  dataEntry[8];                       /* IMAGE_RESOURCE_DATA_ENTRY: RVA, Size */
    BYTE  versionHead[EXC_VERSION_HEAD_BYTES];
    BYTE  dosField[4];
    ULONG peOffset, directoryCount, nameLevel, languageLevel, dataEntryOffset;
    const BYTE *optional;
    EXC_RESOURCE_TREE tree;

    if (imageBase == NULL || productMajor == NULL) return FALSE;

    /* DOS header: "MZ", then e_lfanew at 0x3C. The NT header is required to lie
       in the first page -- always mapped -- so it is read before SizeOfImage
       is known. */
    if (!read(readerContext, imageBase, dosField, 2) || ExcLoadU16(dosField) != 0x5A4D) return FALSE;
    if (!read(readerContext, imageBase + 0x3C, dosField, 4)) return FALSE;
    peOffset = ExcLoadU32(dosField);
    if (peOffset > EXC_HEADER_PAGE - EXC_PE32_NT_HEADER_BYTES) return FALSE;
    if (!read(readerContext, imageBase + peOffset, header, sizeof(header))) return FALSE;
    if (ExcLoadU32(header) != 0x00004550) return FALSE;                    /* "PE\0\0" */

    optional = header + EXC_PE_OPTIONAL_HEADER;
    if (ExcLoadU16(optional) != EXC_PE32_MAGIC) return FALSE;
    directoryCount = ExcLoadU32(optional + EXC_OPT_DIRECTORY_COUNT);
    if (directoryCount <= EXC_DIRECTORY_RESOURCE) return FALSE;

    tree.read          = read;
    tree.readerContext = readerContext;
    tree.imageBase     = imageBase;
    tree.sizeOfImage   = ExcLoadU32(optional + EXC_OPT_SIZE_OF_IMAGE);
    tree.rva           = ExcLoadU32(optional + EXC_OPT_DIRECTORIES + EXC_DIRECTORY_RESOURCE * 8);
    tree.size          = ExcLoadU32(optional + EXC_OPT_DIRECTORIES + EXC_DIRECTORY_RESOURCE * 8 + 4);
    if (tree.rva == 0 || tree.size < 16 || tree.rva > tree.sizeOfImage ||
        tree.size > tree.sizeOfImage - tree.rva)
        return FALSE;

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
    if (ExcLoadU32(versionHead + EXC_VERSION_FIXED_OFFSET) != EXC_VS_FFI_SIGNATURE) return FALSE;

    *productMajor = ExcLoadU32(versionHead + EXC_VERSION_FIXED_OFFSET +
                               EXC_FIXED_PRODUCT_MS_INDEX * 4) >> 16;
    return TRUE;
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

ULONG ExcEntryRequiredProduct(const WCHAR *entry)
{
    static const char kProductKey[] = "product=";
    ULONG i, j;

    if (entry == NULL) return EXC_PRODUCT_ANY;
    for (i = 0; entry[i] != 0; i++) {
        /* a token starts the string or follows a separator */
        if (i > 0 && entry[i - 1] != ' ' && entry[i - 1] != '\t' &&
            entry[i - 1] != ',' && entry[i - 1] != ';')
            continue;
        for (j = 0; kProductKey[j] != 0; j++) {
            WCHAR c = entry[i + j];
            if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + ('a' - 'A'));
            if (c != (WCHAR)kProductKey[j]) break;
        }
        if (kProductKey[j] == 0) {
            ULONG product = 0, digits = 0;
            const WCHAR *cursor = &entry[i + j];
            while (*cursor >= '0' && *cursor <= '9' && digits < 5) {     /* a WORD: <= 65535 */
                product = product * 10 + (ULONG)(*cursor - '0');
                cursor++;
                digits++;
            }
            return product;
        }
    }
    return EXC_PRODUCT_ANY;
}
