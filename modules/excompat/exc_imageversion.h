/*===========================================================================
  exc_imageversion.h -- the version resource and export name of a mapped PE
                        image, and the version and product qualifier of an
                        ExCompat AppCompat entry.

  An AppCompat entry (HKLM\SOFTWARE\ExWrapper\AppCompat, value = image base
  name) gives the Windows version an image should see, and may name, after the
  version, the product -- or the products -- it is meant for:
      WINWORD.EXE = "5.1.2600.3 product=14"
      *           = "5.1.2600.3 product=14,49,6.0.5824"
  It then applies only to an image whose version resource carries one of those
  product versions. A product is named by the leading numbers of its product
  version -- one, two or three of major, minor and build: "14" is every
  product version 14.x, "6.0.5824" only 6.0.5824.x. That is how ExWrapper
  pre-arms the programs of the Office 2010 family (product 14) -- whose shared
  library MSO.DLL refuses, in its DllMain, every Windows older than XP --
  without changing how a same-named program of another release sees Windows:
  Word 2003's WINWORD.EXE (product 11) runs natively on Windows 2000 and keeps
  seeing Windows 2000. The entry named "*" is the module policy ExVersion.dll
  applies (modules/exversion): the version every MODULE of the named products
  sees, in whichever program it is loaded -- Office 2010's modules (14),
  Google Chrome 49's (49), whose installer refuses anything older than
  Windows XP SP2, and the XPS Essentials Pack's (6.0.5824, the build the .NET
  Framework 3.0 installs), whose XPS Document Writer refuses to load below
  Windows XP SP2. The pack's modules are named by their build because the
  major number alone, 6, is also Internet Explorer 6's, whose modules must
  keep seeing Windows 2000.

  A program whose version says nothing about what it is for is told by the files
  it comes with, as Windows XP's application database tells programs (its
  matching files):
      update.exe  = "5.1.2600.3 with=..\wudfcustom.dll,..\winusb.sys"
  Microsoft's package installer is the same program in every update; the entry
  applies to the one whose package holds one of these files -- the User-Mode
  Driver Framework's, WinUSB's -- seen from the program's own folder.

  Windows' service host is one program for many services, so its entry is named by
  the group of services it was started for, too:
      svchost.exe -k WudfServiceGroup = "5.1.2600.3 product=5"

  The product version comes from the numeric VS_FIXEDFILEINFO block of the
  image's version resource, so the test is identical on every Windows 2000
  language. The image is examined where it is mapped -- ExCompat's own process
  image, a freshly created child's through ReadProcessMemory, or the module a
  version call comes from (ExVersion) -- by one parser that reads through a
  caller-supplied reader, so every case shares every bounds check.

  This unit is pure computation -- no Win32 calls, no allocation -- so the same
  source is built into ExCompat.dll, into ExVersion.dll and into the host unit
  test (test/host/imageversion_hosttest.py).
===========================================================================*/
#ifndef EXC_IMAGEVERSION_H
#define EXC_IMAGEVERSION_H

#include "excore.h"

/* A Windows version as an AppCompat entry gives it. */
typedef struct _EXC_VERSION {
    ULONG  major;
    ULONG  minor;
    USHORT build;
    USHORT servicePack;      /* the service pack's major number (0 = none) */
} EXC_VERSION;

/* Copies `size` bytes of the image being examined, starting at `address`, into
   `buffer`. Returns TRUE only when every byte was copied. */
typedef BOOL (*EXC_IMAGE_READER)(void *readerContext, const BYTE *address,
                                 void *buffer, ULONG size);

/* Reader for an image mapped in the calling process (readerContext unused).
   The parser bounds every read by the image's SizeOfImage, and the Windows
   loader maps an image as one view covering all of SizeOfImage with no holes,
   so the reads ExCompat makes of its own process image -- whose headers and
   resources the loader has just read itself -- cannot fault. (A reader for an
   arbitrary module must also refuse pages a section left unreadable; ExVersion
   supplies its own.) */
BOOL ExcReadMappedImage(void *readerContext, const BYTE *address, void *buffer, ULONG size);

/* The numbers of an image's VS_FIXEDFILEINFO. */
typedef struct _EXC_FIXED_VERSION {
    ULONG fileVersionMS;       /* major << 16 | minor                     */
    ULONG fileVersionLS;       /* build << 16 | revision                  */
    ULONG productVersionMS;
    ULONG productVersionLS;
    ULONG fileFlags;           /* dwFileFlags & dwFileFlagsMask (VS_FF_*) */
} EXC_FIXED_VERSION;

/* The VS_FIXEDFILEINFO numbers in the version resource of the PE image mapped
   at imageBase. FALSE when the image has no well-formed version resource. */
BOOL ExcImageFixedVersion(EXC_IMAGE_READER read, void *readerContext,
                          const BYTE *imageBase, EXC_FIXED_VERSION *fixed);

/* The major part of the product version (HIWORD of dwProductVersionMS) in the
   version resource of the PE image mapped at imageBase. FALSE when the image
   has no well-formed version resource. */
BOOL ExcImageProductMajor(EXC_IMAGE_READER read, void *readerContext,
                          const BYTE *imageBase, ULONG *productMajor);

/* The Windows version the PE image mapped at imageBase was made for
   (MajorSubsystemVersion, MinorSubsystemVersion of its header). FALSE when it
   has no well-formed header. */
BOOL ExcImageSubsystemVersion(EXC_IMAGE_READER read, void *readerContext,
                              const BYTE *imageBase, ULONG *major, ULONG *minor);

/* The name a DLL's export directory gives itself (IMAGE_EXPORT_DIRECTORY.Name,
   e.g. "d3d9.dll"), NUL-terminated in `name`. FALSE -- and an empty name --
   when the image has no export directory, or the name is empty, unreadable or
   needs more than `capacity` bytes with its NUL. The name is the image's own,
   whatever its file is called. */
BOOL ExcImageExportName(EXC_IMAGE_READER read, void *readerContext, const BYTE *imageBase,
                        char *name, ULONG capacity);

/* The version an AppCompat entry gives: "major.minor[.build[.servicepack]]"
   at the start of the entry (anything after it -- a product qualifier -- is
   not part of it). FALSE when the entry does not start with at least a major
   and a minor number. */
BOOL ExcEntryVersion(const WCHAR *entry, EXC_VERSION *version);

/* The most products one AppCompat entry can name: the module entry "*" holds
   the products of all of ExCompatCfg's presets, seven today. (A list of twelve
   is 100 bytes. The modules have no C runtime, and above 128 bytes the compiler
   copies a structure by calling memcpy.) */
#define EXC_ENTRY_PRODUCTS_MAX  12

/* The most numbers that name one product: major, minor and build. The
   revision -- the fourth number -- changes with every update of a product and
   never names one. */
#define EXC_PRODUCT_FIELDS_MAX  3

/* The longest product, as text: three five-digit numbers and two dots. */
#define EXC_PRODUCT_TEXT_CHARS  17

/* One product an AppCompat entry names: the leading numbers of a product
   version. { 1, { 14 } } is every image of product version 14.x.x.x;
   { 3, { 6, 0, 5824 } } only the images of product version 6.0.5824.x. */
typedef struct _EXC_PRODUCT {
    USHORT fieldCount;                          /* 1 .. EXC_PRODUCT_FIELDS_MAX */
    USHORT fields[EXC_PRODUCT_FIELDS_MAX];      /* major, minor, build; those past fieldCount are 0 */
} EXC_PRODUCT;

/* The products an AppCompat entry is restricted to. */
typedef struct _EXC_PRODUCT_LIST {
    ULONG       count;                          /* 0: it names none -- it applies to every image */
    EXC_PRODUCT products[EXC_ENTRY_PRODUCTS_MAX];
} EXC_PRODUCT_LIST;

/* The products an AppCompat entry is restricted to: the products of the
   "product=" token that follows the version -- one, or several separated by
   commas ("5.1.2600.3 product=14,49,6.0.5824"). Each product is one to three
   numbers separated by dots. A product with a number above 65535 (a version
   resource gives WORDs), with an empty number ("6..5824", "6.") or with more
   than three numbers can name no product and is left out; the products after
   it are still read. At most EXC_ENTRY_PRODUCTS_MAX are kept. An entry without
   the token names none. */
void ExcEntryProducts(const WCHAR *entry, EXC_PRODUCT_LIST *list);

/* The product a text gives when the whole text is one product ("14",
   "6.0.5824"), by the rules of ExcEntryProducts; FALSE for anything else. */
BOOL ExcProductFromText(const WCHAR *text, EXC_PRODUCT *product);

/* Whether two products are the same: the same numbers, as many of them. */
BOOL ExcProductsEqual(const EXC_PRODUCT *first, const EXC_PRODUCT *second);

/* Write a product as an entry gives it ("14", "6.0.5824") into text, which
   has room for EXC_PRODUCT_TEXT_CHARS characters and a NUL; returns the
   number of characters written (the NUL not counted). */
ULONG ExcFormatProduct(const EXC_PRODUCT *product, WCHAR text[EXC_PRODUCT_TEXT_CHARS + 1]);

/* Whether an image whose VS_FIXEDFILEINFO gives this product version
   (dwProductVersionMS, dwProductVersionLS) is one the list names: its leading
   numbers are those of one of the list's products. Always, for an entry that
   names none. */
BOOL ExcProductListAdmits(const EXC_PRODUCT_LIST *list, ULONG productVersionMS, ULONG productVersionLS);

/*
 * The files an AppCompat entry asks to lie with the program: the "with=" token
 * that follows the version, one file or several separated by commas, each a path
 * relative to the program's own folder ("..\wudfcustom.dll"). The entry applies
 * when one of them is there; the caller looks. Copies the file of this index
 * (from 0) into `file`, NUL-terminated; FALSE when the entry names no further one,
 * or it needs more than `capacity` characters. An entry without the token names
 * none.
 */
BOOL ExcEntryCompanion(const WCHAR *entry, ULONG index, WCHAR *file, ULONG capacity);

/*
 * The group of services a command line asks Windows' service host for:
 * "WudfServiceGroup" for "C:\WINNT\system32\svchost.exe -k WudfServiceGroup".
 * The command line is read as svchost.exe reads it, on Windows 2000 and Windows
 * XP alike: the program's name ends at the first blank; then words separated by
 * blanks; the word after "-k" or "/k" is the group, in quotation marks when it
 * holds a blank. FALSE when it asks for none, or the group needs more than
 * `capacity` characters with its NUL.
 */
BOOL ExcServiceHostGroup(const WCHAR *commandLine, WCHAR *group, ULONG capacity);

#endif /* EXC_IMAGEVERSION_H */
