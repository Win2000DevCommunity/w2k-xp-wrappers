/*===========================================================================
  exc_imageversion.h -- the product version of a mapped PE image, and the
                        product qualifier of an ExCompat AppCompat entry.

  An AppCompat entry (HKLM\SOFTWARE\ExWrapper\AppCompat, value = image base
  name) may name, after its version, the product it is meant for:
      WINWORD.EXE = "5.1.2600.3 product=14"
  It then applies only to an image whose version resource carries product
  version 14.x. That is how ExWrapper pre-arms the programs of the Office 2010
  family (product 14) -- whose shared library MSO.DLL refuses, in its DllMain,
  every Windows older than XP -- without changing how a same-named program of
  another release sees Windows: Word 2003's WINWORD.EXE (product 11) runs
  natively on Windows 2000 and keeps seeing Windows 2000.

  The product version comes from the numeric VS_FIXEDFILEINFO block of the
  image's version resource, so the test is identical on every Windows 2000
  language. The image is examined where it is mapped -- ExCompat's own process
  image, or a freshly created child's through ReadProcessMemory -- by one
  parser that reads through a caller-supplied reader, so both cases share every
  bounds check.

  This unit is pure computation -- no Win32 calls, no allocation -- so the same
  source is built into ExCompat.dll and into the host unit test
  (test/host/imageversion_hosttest.py).
===========================================================================*/
#ifndef EXC_IMAGEVERSION_H
#define EXC_IMAGEVERSION_H

#include "excore.h"

/* The product number of an entry that names no product (it applies to every
   image of its name). */
#define EXC_PRODUCT_ANY  0u

/* Copies `size` bytes of the image being examined, starting at `address`, into
   `buffer`. Returns TRUE only when every byte was copied. */
typedef BOOL (*EXC_IMAGE_READER)(void *readerContext, const BYTE *address,
                                 void *buffer, ULONG size);

/* Reader for an image mapped in the calling process (readerContext unused).
   The parser bounds every read by the image's SizeOfImage, and the Windows
   loader maps an image as one view covering all of SizeOfImage with no holes,
   so these reads cannot fault. */
BOOL ExcReadMappedImage(void *readerContext, const BYTE *address, void *buffer, ULONG size);

/* The major part of the product version (HIWORD of dwProductVersionMS) in the
   version resource of the PE image mapped at imageBase. FALSE when the image
   has no well-formed version resource. */
BOOL ExcImageProductMajor(EXC_IMAGE_READER read, void *readerContext,
                          const BYTE *imageBase, ULONG *productMajor);

/* The product an AppCompat entry is restricted to: the number after a
   "product=" token that follows the version, or EXC_PRODUCT_ANY. */
ULONG ExcEntryRequiredProduct(const WCHAR *entry);

#endif /* EXC_IMAGEVERSION_H */
