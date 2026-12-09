/*===========================================================================
  exversion_answer.c -- who is asking: how one version call is answered.

  Three answers are possible (EXV_ANSWER_KIND in exversion_private.h):

  1. The program was given another Windows version. ExCompat (for a program
     with an AppCompat entry of its own) and ExSpoof (for a program it
     launches) write that version into the program's PEB -- OSMajorVersion,
     OSMinorVersion, OSBuildNumber, OSCSDVersion and the service-pack text --
     which every version function reads. Such a program sees that version
     from every one of its modules; the answer uses Windows XP's rules on it.
     It is recognised by its PEB's major and minor version differing from the
     running system's, which the kernel keeps in the shared user data
     (KUSER_SHARED_DATA.NtMajorVersion / NtMinorVersion) for every process.

  2. The program sees Windows 2000, and the module the call comes from is
     one the module policy names (exversion_policy.c): the module sees the
     policy's version, with Windows XP's rules. The module is the image the
     call returns to; its product version is read from the version resource
     of that image as it is mapped (exc_imageversion.c), exactly as ExCompat
     reads a program's -- so the test is the same on every Windows 2000
     language and needs no file access.

  3. Anything else: Windows 2000's own function.

  Nothing is cached per module: a module can be unloaded and another loaded
  at its address, and the test -- one VirtualQuery and a walk of a few
  resource directory entries -- is cheap next to the version calls programs
  make (a handful, at start-up).
===========================================================================*/
#include "exversion_private.h"

__declspec(dllimport) SIZE_T WINAPI VirtualQuery(LPCVOID address, MEMORY_BASIC_INFORMATION *buffer, SIZE_T length);
__declspec(dllimport) BOOL   WINAPI IsBadReadPtr(const void *pointer, ULONG_PTR bytes);

#define EXV_MEM_IMAGE  0x01000000u          /* MEMORY_BASIC_INFORMATION.Type of a mapped image */

/* KUSER_SHARED_DATA, mapped read-only at the same address in every process:
   the version of the running system. */
#define EXV_SHARED_NT_MAJOR_VERSION  ((const volatile ULONG *)0x7FFE026Cu)
#define EXV_SHARED_NT_MINOR_VERSION  ((const volatile ULONG *)0x7FFE0270u)

/* The PEB's version fields (identical in Windows 2000 and Windows XP): the
   version this program sees. */
#define EXV_PEB_OS_MAJOR_VERSION   0x0A4      /* ULONG  */
#define EXV_PEB_OS_MINOR_VERSION   0x0A8      /* ULONG  */
#define EXV_PEB_OS_BUILD_NUMBER    0x0AC      /* USHORT */
#define EXV_PEB_OS_PLATFORM_ID     0x0B0      /* ULONG  */

/* This process's PEB: on x86 Windows the thread's TEB is at segment fs, and
   the PEB pointer sits at TEB+0x30. */
static const BYTE *ExvCurrentPeb(void)
{
    const BYTE *peb;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}

static ULONG ExvPebUlong(ULONG offset)
{
    return *(const volatile ULONG *)(ExvCurrentPeb() + offset);
}

DWORD ExvProgramPlatformId(void)
{
    return ExvPebUlong(EXV_PEB_OS_PLATFORM_ID);
}

DWORD ExvProgramPackedVersion(void)
{
    WORD build = *(const volatile USHORT *)(ExvCurrentPeb() + EXV_PEB_OS_BUILD_NUMBER);
    return ExvPackVersion(ExvPebUlong(EXV_PEB_OS_MAJOR_VERSION), ExvPebUlong(EXV_PEB_OS_MINOR_VERSION),
                          build, ExvPebUlong(EXV_PEB_OS_PLATFORM_ID));
}

/* TRUE when this program was given another Windows version than the one that
   runs it (answer 1 above). */
static BOOL ExvProgramSeesAnotherVersion(void)
{
    return ExvPebUlong(EXV_PEB_OS_MAJOR_VERSION) != *EXV_SHARED_NT_MAJOR_VERSION ||
           ExvPebUlong(EXV_PEB_OS_MINOR_VERSION) != *EXV_SHARED_NT_MINOR_VERSION;
}

/*
 * The image reader the product-version parser gets for a module loaded in
 * this process. The parser keeps every read inside the image's SizeOfImage,
 * but a module's pages are only as readable as its sections say -- a section
 * without the read attribute is mapped PAGE_NOACCESS -- so every range is
 * confirmed readable first: an odd module then gives "no product version",
 * never an exception inside a version call.
 */
static BOOL ExvReadLoadedModule(void *readerContext, const BYTE *address, void *buffer, ULONG size)
{
    BYTE *destination = (BYTE *)buffer;
    ULONG i;

    (void)readerContext;
    if (size != 0 && IsBadReadPtr(address, size)) return FALSE;
    for (i = 0; i < size; i++) destination[i] = address[i];
    return TRUE;
}

/* The major part of the product version of the module holding `address`;
   FALSE when the address is not in a mapped image or the image has no
   readable version resource. */
static BOOL ExvModuleProductMajor(const void *address, ULONG *productMajor)
{
    MEMORY_BASIC_INFORMATION region;

    if (address == NULL) return FALSE;
    if (VirtualQuery(address, &region, sizeof(region)) != sizeof(region)) return FALSE;
    if (region.Type != EXV_MEM_IMAGE || region.AllocationBase == NULL) return FALSE;
    return ExcImageProductMajor(ExvReadLoadedModule, NULL, (const BYTE *)region.AllocationBase, productMajor);
}

void ExvDecideAnswer(const void *callerAddress, EXV_ANSWER *answer)
{
    ULONG policyProduct, callerProduct;

    answer->kind = ExvAnswerWindows2000;
    if (ExvProgramSeesAnotherVersion()) {
        answer->kind = ExvAnswerProgramVersion;
        return;
    }
    if (!ExvModulePolicy(&policyProduct, &answer->policyVersion)) return;
    if (!ExvModuleProductMajor(callerAddress, &callerProduct) || callerProduct != policyProduct) return;
    answer->kind = ExvAnswerModulePolicy;
}
