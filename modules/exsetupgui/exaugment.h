/*===========================================================================
  exaugment.h -- augment a Windows 2000 system DLL from a RECIPE of
                 export-table edits (ExWrapperSetup, install time).

  Every change ExWrapper makes to a system DLL (kernel32, user32, shell32, ...)
  is an edit of its export table: forwarders to the ExWrapper modules, a few
  existing exports redirected to them (each original kept at an ordinal-only
  alias), names Windows XP gave functions Windows 2000 exports by ordinal only
  or under another name ("synonym": Windows XP's setupapi exports Windows
  2000's StringTableInitialize, the same code, as pSetupStringTableInitialize)
  -- and, for the few functions an in-place interceptor patches (Chromium's
  sandbox: ntdll's NtOpenProcessTokenEx / NtOpenThreadTokenEx), ROUTINES:
  short machine code exported from the DLL itself, which calls only the DLL's
  own exports (tools/sysdll_routines.py has each one's listing and the reason).
  A routine can also take over an export the DLL already has ("reroute":
  ntdll's NtWaitForMultipleObjects, answering as Windows XP's kernel does);
  the export keeps its name and ordinal, and the routine reaches the service
  the export had -- by calling its code, or, for a service the thread may
  block in, by entering the kernel itself with the service number read from
  the machine's own stub (the stack below the caller then stays exactly as
  the stub leaves it).
  The code, data and resources of the DLL stay byte-for-byte its own. So the
  installer applies those edits to the DLL it finds ON THE MACHINE -- in the
  machine's language, at the machine's update level -- instead of shipping the
  build machine's copy. tools/sysdll_recipe.py writes the recipe (see its
  header for the format); this module applies it, exactly as
  tools/extend_pe_exports.py does at build time:

    * the export directory is rebuilt in one appended section (".exfwd"):
      the export address table (original entries, original forwarder strings
      copied along, the additions), the name table re-sorted (the loader
      binary-searches it), the parallel ordinal table, the new strings;
    * the routines follow the export data in that section, each at a 16-byte
      boundary and outside the range the [Export] directory declares (inside
      it an export reads as a forwarder); each call in a routine is resolved
      to the ORIGINAL code of the export it names in this very DLL, and each
      service number is the one that export's original system-service stub
      loads; the section is then marked executable. A routine is either
      led by the 16-byte entry header (a jmp to its body and INT3s) or an
      interface's exact bytes -- Windows XP's fast system call block, whose
      three exports (KiFastSystemCall, KiFastSystemCallRet at +4,
      KiIntSystemCall at +10h) enter it at their offsets ("entry ...
      ROUTINE+N");
    * the image's own sections are not touched;
    * a bound-import table in the header slack the new section header needs is
      dropped (it is an optimisation only; the loader then snaps normally);
    * the file header's time stamp is bumped, so programs bound to the
      original re-snap their imports by name and reach the forwarders;
    * the image checksum is recomputed.

  Applied to a DLL that is not the exact build the recipe was made from, an
  edit is checked first: a forwarder whose name the DLL already exports
  natively is left out (the native function wins); a forwarder whose recorded
  ordinal is taken goes to a free one, unless the ordinal itself matters
  ("pin", or an alias), which makes the whole DLL fail; the same holds for a
  routine's entry, and a routine calling a function the DLL does not export as
  code fails the DLL, as does a routine whose service export is not exactly a
  Windows 2000 system-service stub, and a reroute of a name the DLL does not
  export as its own code. A synonym whose name the DLL exports already is left
  out like a forwarder; one whose original export the DLL lacks (or exports as
  a forwarder) fails the DLL. A failed DLL is not augmented at all -- the
  machine keeps its own file.

  Portable C without a C runtime: no allocation (the working tables are static,
  sized below), no library calls, so the installer and the host test
  (test/host/exaugment_hosttest.py) build the same code.
===========================================================================*/
#ifndef EXAUGMENT_H
#define EXAUGMENT_H

typedef unsigned char  EXA_BYTE;
typedef unsigned short EXA_UINT16;
typedef unsigned int   EXA_UINT32;

/* Results of ExAugmentApply. */
typedef enum _EXA_STATUS {
    EXA_OK = 0,
    EXA_NOT_IN_RECIPE,        /* the recipe has no block for this DLL            */
    EXA_BAD_IMAGE,            /* not a PE32 image with an export directory      */
    EXA_BAD_RECIPE,           /* a line of the DLL's block cannot be parsed      */
    EXA_CONFLICT,             /* an edit does not fit this DLL (see the message) */
    EXA_TOO_LARGE,            /* exceeds the working tables (EXA_MAX_*)          */
    EXA_OUTPUT_TOO_SMALL,     /* *outputSize holds the size needed               */
    EXA_ALREADY_AUGMENTED     /* the image carries ExWrapper's export section    */
} EXA_STATUS;

/* What the edits did, for the installer's log. */
typedef struct _EXA_REPORT {
    EXA_UINT32 forwardersAdded;      /* new forwarder exports                    */
    EXA_UINT32 forwardersNative;     /* left out: the DLL exports the name itself */
    EXA_UINT32 forwardersMoved;      /* "any" forwarders placed at another ordinal */
    EXA_UINT32 redirects;            /* existing exports repointed               */
    EXA_UINT32 aliases;              /* originals kept at ordinal-only aliases    */
    EXA_UINT32 namesAdded;           /* names given to ordinal-only exports       */
    EXA_UINT32 namesNative;          /* left out: the name is exported already    */
    EXA_UINT32 entriesAdded;         /* new exports whose code is a routine       */
    EXA_UINT32 entriesNative;        /* left out: the DLL exports the name itself */
    EXA_UINT32 reroutes;             /* existing exports repointed at routines    */
    EXA_UINT32 routinesPlaced;       /* routines written into the new section     */
    EXA_UINT32 synonymsAdded;        /* second names for the DLL's own functions  */
    EXA_UINT32 synonymsNative;       /* left out: the name is exported already    */
    char       message[160];         /* the first problem, in plain ASCII         */
} EXA_REPORT;

/* Working limits (static tables): enough for every Windows 2000 system DLL
   (ntdll has about 1200 exports) with room for every addition. */
#define EXA_MAX_EXPORTS      8192u    /* export address table entries           */
#define EXA_MAX_STRING_BYTES 262144u  /* new forwarder strings and names        */
#define EXA_MAX_ROUTINES        16u   /* routines one DLL's block defines        */
#define EXA_MAX_ROUTINE_BYTES  256u   /* machine code of one routine             */
#define EXA_MAX_ROUTINE_CALLS    8u   /* calls of one routine to the DLL's code  */

/* Apply the recipe block for dllName (case-insensitive, e.g. "KERNEL32.DLL")
   to image[0..imageSize). On EXA_OK the augmented image is in
   output[0..*outputSize). recipe is the whole recipe text (not necessarily
   NUL-terminated). The output must not overlap the image. */
EXA_STATUS ExAugmentApply(const EXA_BYTE *image, EXA_UINT32 imageSize,
                          const char *recipe, EXA_UINT32 recipeSize,
                          const char *dllName,
                          EXA_BYTE *output, EXA_UINT32 outputCapacity,
                          EXA_UINT32 *outputSize, EXA_REPORT *report);

/* The recipe's block names, one call per index (0, 1, ...): copies the DLL
   name of block `index` into name[0..capacity) and returns 1, or returns 0
   past the last block. Lets the installer walk the DLLs the recipe covers. */
int ExAugmentRecipeDll(const char *recipe, EXA_UINT32 recipeSize, EXA_UINT32 index,
                       char *name, EXA_UINT32 capacity);

/* Whether image[0..imageSize) is already an ExWrapper augmentation (it has the
   ".exfwd" export section this module -- or the build's
   tools/extend_pe_exports.py -- appends): 1 if so, 0 for a PE32 image without
   it (a DLL as Windows installed it), -1 for anything that is not a PE32 image.
   The installer augments only the machine's own originals: when system32 holds
   an augmentation (an earlier ExWrapper), the original is its backup.
   ExAugmentApply refuses an augmented image with EXA_ALREADY_AUGMENTED. */
int ExAugmentIsAugmented(const EXA_BYTE *image, EXA_UINT32 imageSize);

/*---------------------------------------------------------------------------
  Where an augmented DLL sits in the address space.

  The new section makes a DLL longer. Windows 2000's system DLLs are linked
  for addresses packed close together, and a DLL whose image grew into the
  range another system DLL is linked for cannot be loaded at its own address
  wherever both are loaded: the loader relocates it, and every page it fixes
  up becomes a private copy in that process (on Windows 2000 SP4 + Rollup 1,
  gdi32's export section ends one page past ntdll's base, so gdi32 was
  relocated in every Windows program). The installer therefore checks each
  augmented DLL's range against the ranges of every DLL in the system
  directory, and moves one that collides to the nearest free place -- what
  Microsoft's own build does when it places its system DLLs (rebase):
  ExAugmentChooseBase finds the place, ExAugmentRebase moves the image there.
---------------------------------------------------------------------------*/

/* An address range [start, end). */
typedef struct _EXA_RANGE {
    EXA_UINT32 start;
    EXA_UINT32 end;
} EXA_RANGE;

/* The loader maps images at multiples of the allocation granularity. */
#define EXA_ALLOCATION_GRANULARITY 0x10000u

/* The image's preferred range: returns 1 with *base and *size (ImageBase and
   SizeOfImage), or 0 when image[0..imageSize) is not a PE32 image. */
int ExAugmentImageRange(const EXA_BYTE *image, EXA_UINT32 imageSize,
                        EXA_UINT32 *base, EXA_UINT32 *size);

/* Whether [start, start + size) overlaps any of occupied[0..count). */
int ExAugmentRangeTaken(const EXA_RANGE *occupied, EXA_UINT32 count,
                        EXA_UINT32 start, EXA_UINT32 size);

/* The base nearest `preferred` at which an image of `size` bytes overlaps none
   of occupied[0..count): on an allocation-granularity boundary, the whole
   image inside [lowest, highest). At the same distance a place below is
   chosen before one above. Returns 1 with *base, or 0 when there is none. */
int ExAugmentChooseBase(const EXA_RANGE *occupied, EXA_UINT32 count, EXA_UINT32 size,
                        EXA_UINT32 preferred, EXA_UINT32 lowest, EXA_UINT32 highest,
                        EXA_UINT32 *base);

/* Move image[0..imageSize) to newBase, in place, as the loader would relocate
   it when mapping it there: every base relocation applied (the types a 32-bit
   image carries -- HIGHLOW, and HIGH / LOW; ABSOLUTE entries are padding),
   ImageBase set to newBase, the checksum recomputed. The time stamp stays as
   ExAugmentApply left it -- one second past the original's, so no binding made
   against the original is trusted. Returns EXA_OK; EXA_BAD_IMAGE for an image
   that is not PE32 or a newBase off the allocation granularity; EXA_CONFLICT
   (see report->message) for an image without relocations, with a relocation
   block or entry this function does not apply (HIGHADJ, a type it does not
   know, a fix-up outside the file's data), in which case the image is left
   exactly as it was. */
EXA_STATUS ExAugmentRebase(EXA_BYTE *image, EXA_UINT32 imageSize, EXA_UINT32 newBase,
                           EXA_REPORT *report);

#endif /* EXAUGMENT_H */
