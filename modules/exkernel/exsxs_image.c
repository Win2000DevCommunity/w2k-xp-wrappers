/*===========================================================================
  exsxs_image.c -- read-only access to PE files for the Side-by-Side layer.

  The SxS layer needs two facts about an executable or DLL that is not (yet)
  loaded: the manifest it carries in its RT_MANIFEST resources (id 1 for an
  executable, id 2 for a DLL), and the names of the DLLs it imports statically
  (to follow the import graph the loader is about to resolve). Windows XP's
  loader reads these from the image it is mapping; ExWrapper reads them from
  the file *before* the Windows 2000 loader maps it.

  The file is mapped read-only as plain data -- never as an image section -- so
  reading it runs no code, takes no loader lock, raises no debugger load event
  and triggers no image-load notification; it is safe from inside any loader
  callback. Every RVA is translated through the section table and every read is
  checked against the mapped size, so a truncated or malformed file makes the
  reader report "nothing found" instead of faulting the host process.
===========================================================================*/
#include "exsxs_private.h"

__declspec(dllimport) HANDLE WINAPI CreateFileMappingW(HANDLE file, PVOID security, DWORD protect,
                                                       DWORD sizeHigh, DWORD sizeLow, LPCWSTR name);
__declspec(dllimport) PVOID  WINAPI MapViewOfFile(HANDLE mapping, DWORD access, DWORD offsetHigh,
                                                  DWORD offsetLow, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI UnmapViewOfFile(PVOID view);

#define EXSXS_PAGE_READONLY        0x02u
#define EXSXS_FILE_MAP_READ        0x04u
#define EXSXS_MAX_IMAGE_FILE_BYTES 0x10000000u     /* 256 MB: larger is not a sane DLL */

/* PE layout constants (winnt.h). */
#define EXSXS_PE32_MAGIC                0x10Bu
#define EXSXS_DIRECTORY_IMPORT          1u
#define EXSXS_DIRECTORY_RESOURCE        2u
#define EXSXS_RESOURCE_SUBDIRECTORY     0x80000000u
#define EXSXS_RT_MANIFEST_ID            24u

/* Little-endian reads from the mapped file (callers have bounds-checked). */
static ULONG  ExSxsRead32(const BYTE *at) { return (ULONG)at[0] | ((ULONG)at[1] << 8) | ((ULONG)at[2] << 16) | ((ULONG)at[3] << 24); }
static USHORT ExSxsRead16(const BYTE *at) { return (USHORT)(at[0] | (at[1] << 8)); }

void ExSxsCloseImageFile(EXSXS_IMAGE_FILE *image)
{
    if (image->view != NULL) UnmapViewOfFile((PVOID)image->view);
    if (image->mapping != NULL) CloseHandle(image->mapping);
    if (image->file != NULL && image->file != EXSXS_INVALID_HANDLE_VALUE) CloseHandle(image->file);
    image->view = NULL; image->mapping = NULL; image->file = NULL;
}

BOOL ExSxsOpenImageFile(const WCHAR *path, EXSXS_IMAGE_FILE *image)
{
    ULONG peOffset, optionalHeaderSize;
    image->file = NULL; image->mapping = NULL; image->view = NULL;
    image->size = 0; image->ntHeaders = NULL; image->sections = NULL;
    image->sectionCount = 0; image->optionalHeaderMagic = 0; image->optionalHeaderSize = 0;

    image->file = CreateFileW(path, EXSXS_GENERIC_READ, EXSXS_FILE_SHARE_READ_DELETE, NULL,
                              EXSXS_OPEN_EXISTING, 0, NULL);
    if (image->file == EXSXS_INVALID_HANDLE_VALUE) { image->file = NULL; return FALSE; }
    image->size = GetFileSize(image->file, NULL);
    if (image->size == 0xFFFFFFFFu || image->size < 0x40 || image->size > EXSXS_MAX_IMAGE_FILE_BYTES)
        goto fail;
    image->mapping = CreateFileMappingW(image->file, NULL, EXSXS_PAGE_READONLY, 0, 0, NULL);
    if (image->mapping == NULL) goto fail;
    image->view = (const BYTE *)MapViewOfFile(image->mapping, EXSXS_FILE_MAP_READ, 0, 0, 0);
    if (image->view == NULL) goto fail;

    /* DOS header -> NT headers ("PE\0\0", file header, optional header). The
       signature, the file header and the optional header up to its data
       directories (96 bytes) must all lie inside the file. */
    if (image->view[0] != 'M' || image->view[1] != 'Z') goto fail;
    peOffset = ExSxsRead32(image->view + 0x3C);
    if (peOffset < 0x40 || peOffset > image->size || image->size - peOffset < 24u + 96u) goto fail;
    image->ntHeaders = image->view + peOffset;
    if (image->ntHeaders[0] != 'P' || image->ntHeaders[1] != 'E' ||
        image->ntHeaders[2] != 0 || image->ntHeaders[3] != 0) goto fail;
    image->sectionCount = ExSxsRead16(image->ntHeaders + 4 + 2);
    optionalHeaderSize  = ExSxsRead16(image->ntHeaders + 4 + 16);
    image->optionalHeaderMagic = ExSxsRead16(image->ntHeaders + 24);
    if (image->optionalHeaderMagic != EXSXS_PE32_MAGIC) goto fail;  /* Windows 2000 x86: PE32 only */
    if (optionalHeaderSize < 96u) goto fail;                         /* no data directories at all */
    if (image->sectionCount == 0 || image->sectionCount > 96) goto fail;
    if ((ULONG)(peOffset + 24 + optionalHeaderSize) + image->sectionCount * 40u > image->size) goto fail;
    image->optionalHeaderSize = optionalHeaderSize;
    image->sections = image->ntHeaders + 24 + optionalHeaderSize;
    return TRUE;

fail:
    ExSxsCloseImageFile(image);
    return FALSE;
}

/* Translate [rva, rva+length) to a pointer into the mapped file, or NULL when
   any part of it lies outside the raw data the file actually contains. */
static const BYTE *ExSxsImageRvaToPointer(const EXSXS_IMAGE_FILE *image, ULONG rva, ULONG length)
{
    ULONG i;
    for (i = 0; i < image->sectionCount; i++) {
        const BYTE *section = image->sections + i * 40u;
        ULONG virtualSize    = ExSxsRead32(section + 8);
        ULONG virtualAddress = ExSxsRead32(section + 12);
        ULONG rawSize        = ExSxsRead32(section + 16);
        ULONG rawOffset      = ExSxsRead32(section + 20);
        ULONG span = virtualSize > rawSize ? virtualSize : rawSize;
        if (rva >= virtualAddress && rva - virtualAddress < span) {
            ULONG offsetInSection = rva - virtualAddress;
            if (offsetInSection > rawSize || length > rawSize - offsetInSection) return NULL;
            if (rawOffset > image->size || offsetInSection + length > image->size - rawOffset) return NULL;
            return image->view + rawOffset + offsetInSection;
        }
    }
    return NULL;
}

/* The optional header's data directory `index` (PE32 layout). The entry must lie
   inside the optional header the file declares (whose extent was checked
   against the file size when it was opened). */
static BOOL ExSxsImageDirectory(const EXSXS_IMAGE_FILE *image, ULONG index, ULONG *rva, ULONG *size)
{
    const BYTE *optionalHeader = image->ntHeaders + 24;
    ULONG directoryCount = ExSxsRead32(optionalHeader + 92);
    if (index >= directoryCount || index >= 16) return FALSE;
    if (96u + (index + 1u) * 8u > image->optionalHeaderSize) return FALSE;
    *rva  = ExSxsRead32(optionalHeader + 96 + index * 8);
    *size = ExSxsRead32(optionalHeader + 96 + index * 8 + 4);
    return *rva != 0 && *size != 0;
}

/* Find the entry with integer id `id` in the resource directory at
   `directoryOffset` (relative to the resource section start); returns its
   OffsetToData field, or 0 when absent. `anyId` takes the first id entry. */
static ULONG ExSxsResourceLookup(const BYTE *resourceBase, ULONG resourceSize, ULONG directoryOffset,
                                 ULONG id, BOOL anyId)
{
    ULONG namedCount, idCount, i;
    if (directoryOffset > resourceSize || resourceSize - directoryOffset < 16) return 0;
    namedCount = ExSxsRead16(resourceBase + directoryOffset + 12);
    idCount    = ExSxsRead16(resourceBase + directoryOffset + 14);
    if ((namedCount + idCount) * 8u > resourceSize - directoryOffset - 16) return 0;
    for (i = namedCount; i < namedCount + idCount; i++) {     /* id entries follow the named ones */
        const BYTE *entry = resourceBase + directoryOffset + 16 + i * 8u;
        if (anyId || ExSxsRead32(entry) == id) return ExSxsRead32(entry + 4);
    }
    if (anyId && namedCount != 0)                              /* only named entries exist */
        return ExSxsRead32(resourceBase + directoryOffset + 16 + 4);
    return 0;
}

BOOL ExSxsImageFindManifest(const EXSXS_IMAGE_FILE *image, ULONG resourceId,
                            const BYTE **bytes, ULONG *size)
{
    ULONG resourceRva, resourceSize, typeEntry, nameEntry, languageEntry, dataRva, dataSize;
    const BYTE *resourceBase, *dataEntry;

    if (!ExSxsImageDirectory(image, EXSXS_DIRECTORY_RESOURCE, &resourceRva, &resourceSize)) return FALSE;
    resourceBase = ExSxsImageRvaToPointer(image, resourceRva, resourceSize);
    if (resourceBase == NULL) return FALSE;

    /* type (RT_MANIFEST) -> name (the resource id) -> first language -> data */
    typeEntry = ExSxsResourceLookup(resourceBase, resourceSize, 0, EXSXS_RT_MANIFEST_ID, FALSE);
    if ((typeEntry & EXSXS_RESOURCE_SUBDIRECTORY) == 0) return FALSE;
    nameEntry = ExSxsResourceLookup(resourceBase, resourceSize,
                                    typeEntry & ~EXSXS_RESOURCE_SUBDIRECTORY, resourceId, FALSE);
    if ((nameEntry & EXSXS_RESOURCE_SUBDIRECTORY) == 0) return FALSE;
    languageEntry = ExSxsResourceLookup(resourceBase, resourceSize,
                                        nameEntry & ~EXSXS_RESOURCE_SUBDIRECTORY, 0, TRUE);
    if (languageEntry == 0 || (languageEntry & EXSXS_RESOURCE_SUBDIRECTORY) != 0) return FALSE;
    if (languageEntry > resourceSize || resourceSize - languageEntry < 16) return FALSE;
    dataEntry = resourceBase + languageEntry;                   /* IMAGE_RESOURCE_DATA_ENTRY */
    dataRva  = ExSxsRead32(dataEntry);                          /* an RVA, not a section offset */
    dataSize = ExSxsRead32(dataEntry + 4);
    if (dataSize == 0) return FALSE;
    *bytes = ExSxsImageRvaToPointer(image, dataRva, dataSize);
    *size  = dataSize;
    return *bytes != NULL;
}

void ExSxsImageEnumerateImports(const EXSXS_IMAGE_FILE *image, EXSXS_IMPORT_VISITOR visit,
                                void *visitorContext)
{
    ULONG importRva, importSize, descriptorIndex;
    if (!ExSxsImageDirectory(image, EXSXS_DIRECTORY_IMPORT, &importRva, &importSize)) return;
    for (descriptorIndex = 0; descriptorIndex < 4096; descriptorIndex++) {
        const BYTE *descriptor = ExSxsImageRvaToPointer(image, importRva + descriptorIndex * 20u, 20);
        const BYTE *name;
        ULONG nameRva, length;
        if (descriptor == NULL) return;
        nameRva = ExSxsRead32(descriptor + 12);
        if (nameRva == 0) return;                               /* the terminating descriptor */
        /* The name must be a NUL-terminated string inside the file. */
        name = ExSxsImageRvaToPointer(image, nameRva, 1);
        if (name == NULL) continue;
        for (length = 0; length < 260; length++) {
            /* each byte must map to the next byte of the same file range */
            if (ExSxsImageRvaToPointer(image, nameRva + length, 1) != name + length) { length = 260; break; }
            if (name[length] == 0) break;
        }
        if (length == 0 || length >= 260) continue;
        if (!visit(visitorContext, (const char *)name)) return;
    }
}
