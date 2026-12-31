/*============================================================================
 * exntos_exporttable.h -- the export table of a loaded kernel-mode module:
 *                         read, extended with new names and put in place
 *                         (exntos_exporttable.c; exntos_exports.c says which
 *                         names the kernel, the HAL and the driver libraries
 *                         get).
 *============================================================================*/
#ifndef EXNTOS_EXPORTTABLE_H
#define EXNTOS_EXPORTTABLE_H

#include "exntos.h"

/* winnt.h's structures, at their x86 offsets. */
typedef struct _IMAGE_DATA_DIRECTORY {
    ULONG VirtualAddress;
    ULONG Size;
} IMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_EXPORT_DIRECTORY {
    ULONG   Characteristics;
    ULONG   TimeDateStamp;
    USHORT  MajorVersion;
    USHORT  MinorVersion;
    ULONG   Name;                       /* RVA of the module's name               */
    ULONG   Base;                       /* the first ordinal                      */
    ULONG   NumberOfFunctions;
    ULONG   NumberOfNames;
    ULONG   AddressOfFunctions;         /* RVA of ULONG[NumberOfFunctions]        */
    ULONG   AddressOfNames;             /* RVA of ULONG[NumberOfNames], sorted    */
    ULONG   AddressOfNameOrdinals;      /* RVA of USHORT[NumberOfNames]           */
} IMAGE_EXPORT_DIRECTORY;

/* One module's export table as its header describes it now; every part was
   checked to lie inside the image. */
typedef struct _EXN_MODULE_EXPORTS {
    UCHAR                         *Base;
    ULONG                          ImageSize;       /* as the loaded-module list has it                 */
    ULONG                          NtHeaders;       /* offset of the NT headers                         */
    volatile IMAGE_DATA_DIRECTORY *DirectoryEntry;  /* DataDirectory[EXPORT] in the module's header     */
    ULONG                          DirectoryRva;    /* the export directory: its place ...              */
    ULONG                          DirectorySize;   /* ... and its extent                               */
    IMAGE_EXPORT_DIRECTORY        *Directory;
    ULONG                         *Functions;
    ULONG                         *Names;
    USHORT                        *NameOrdinals;
} EXN_MODULE_EXPORTS;

/* A name to add. */
typedef struct _EXN_NEW_EXPORT {
    const char *Name;
    ULONG       FunctionRva;            /* the routine, from the module's base, modulo 2^32       */
    ULONG       EntryIndex;             /* the caller's own mark                                  */
} EXN_NEW_EXPORT;

/* Where a module's extended table went. */
typedef struct _EXN_PUBLISHED_TABLE {
    volatile IMAGE_DATA_DIRECTORY *DirectoryEntry;  /* in the module's header; NULL: nothing published  */
    IMAGE_DATA_DIRECTORY           ModulesOwn;      /* what it said before                              */
    PVOID                          PoolBlock;       /* NULL: the table lies in the module's own image   */
} EXN_PUBLISHED_TABLE;

/* The loader's order of export names: byte by byte, unsigned. */
LONG    ExnCompareExportNames(const char *left, const char *right);

/* FALSE when the module has no export table, or one that is not whole. */
BOOLEAN ExnOpenModuleExports(UCHAR *base, ULONG imageSize, EXN_MODULE_EXPORTS *module);

/* The RVA the module's table has for `name`, or 0. */
ULONG   ExnFindModuleExport(const EXN_MODULE_EXPORTS *module, const char *name);

/* Whether the loader takes the entry `rva` for a forwarder, the text
   "MODULE.Name" of another module's routine. */
BOOLEAN ExnIsForwardedExport(const EXN_MODULE_EXPORTS *module, ULONG rva);

/* Extends the module's table with `additions` -- names it does not have, in
   the loader's order -- and has the module's header name the new table.
   `relocationsInMemory`: the module's relocation section is still what the
   loader read from the file (exntos_exporttable.c, WHERE). FALSE when the
   module keeps the table it has. PASSIVE_LEVEL. */
BOOLEAN ExnExtendModuleExports(const EXN_MODULE_EXPORTS *module, const EXN_NEW_EXPORT *additions, ULONG additionCount,
                               BOOLEAN relocationsInMemory, EXN_PUBLISHED_TABLE *published);

/* The module's own table in place again; no driver may be bound through the
   extended one any more. */
void    ExnWithdrawModuleExports(EXN_PUBLISHED_TABLE *published);

#endif /* EXNTOS_EXPORTTABLE_H */
