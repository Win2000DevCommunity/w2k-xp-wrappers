/*===========================================================================
  exversion_answer.c -- who is asking: how one version call is answered.

  Four answers are possible (EXV_ANSWER_KIND in exversion_private.h):

  1. The program was given another Windows version. ExCompat (for a program
     with an AppCompat entry of its own) and ExSpoof (for a program it
     launches) write that version into the program's PEB -- OSMajorVersion,
     OSMinorVersion, OSBuildNumber, OSCSDVersion and the service-pack text --
     which every version function reads. Such a program sees that version
     from every one of its modules; the answer uses Windows XP's rules on it.
     It is recognised by its PEB's major and minor version differing from the
     running system's, which the kernel keeps in the shared user data
     (KUSER_SHARED_DATA.NtMajorVersion / NtMinorVersion) for every process.

  1a. In such a program, Windows' own modules -- those whose file lies in
     the system directory or in the side-by-side store (exversion_location.c)
     -- see the running system's own version instead (exversion_system.c),
     with Windows XP's rules, as Windows XP's compatibility layers leave them
     the Windows they run on: the version lie of a layer goes only to the
     program's own modules. The program's executable is always its own,
     wherever its file lies. A module of a product the module policy names
     is the exception: wherever its file lies (the XPS Document Writer's
     mxdwdrv.dll lies under system32\spool), it sees the policy's version, as
     it does in every other program.

  1b. In such a program, a module that drives the kernel by the version it
     is told -- the Direct3D runtime, below -- sees the running system's own
     version too, with Windows XP's rules: it must drive the kernel it runs
     on, not the one the program was told of. (Windows XP's d3d9.dll lies in
     the system directory, so 1a covers it already; it is recognised by its
     export name besides, wherever a program carries it.)

  1c. Windows Installer's engine, msi.dll, lies in the system directory, but
     it does not ask for itself: what it is told becomes the properties
     VersionNT, WindowsBuild and ServicePackLevel of the package it installs,
     and a package made for Windows XP refuses to be installed when they say
     Windows 2000 ("This setup is only supported on Windows XP and Windows
     Server 2003", error 1603). In a program that was given another version it
     sees that version, as the program does: whoever gives Windows XP to a
     setup program gives it to the packages. The service that does the
     installing is another program, which sees Windows 2000; there each package
     is told what the program sees that asked for it
     (modules/exmsi/exmsi_following.c). (On Windows XP the question does not
     arise: no package asks for less than Windows has.)

  2. The program sees Windows 2000, and the module the call comes from is
     one the module policy names (exversion_policy.c): the module sees the
     policy's version, with Windows XP's rules. The module is the image the
     call returns to; its product version is read from the version resource
     of that image as it is mapped (exc_imageversion.c), exactly as ExCompat
     reads a program's -- so the test is the same on every Windows 2000
     language and needs no file access.

  3. Anything else: Windows 2000's own function.

  Nothing is cached per module: a module can be unloaded and another loaded
  at its address, and the tests -- one VirtualQuery, in a program given
  another version one question to the memory manager for the module's file
  name, and a walk of a few resource directory entries -- are cheap next to
  the version calls programs make (a handful, at start-up).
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
#define EXV_PEB_IMAGE_BASE_ADDRESS 0x008      /* PVOID: the program's own executable image */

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

/* The program's own executable image: always the program's, wherever its
   file lies (a program in the system directory given another version by its
   own entry sees that version from its executable). */
static const BYTE *ExvProgramImage(void)
{
    return *(const BYTE *const volatile *)(ExvCurrentPeb() + EXV_PEB_IMAGE_BASE_ADDRESS);
}

/* TRUE when this program was given another Windows version than the one that
   runs it (answer 1 above). */
static BOOL ExvProgramSeesAnotherVersion(void)
{
    return ExvPebUlong(EXV_PEB_OS_MAJOR_VERSION) != *EXV_SHARED_NT_MAJOR_VERSION ||
           ExvPebUlong(EXV_PEB_OS_MINOR_VERSION) != *EXV_SHARED_NT_MINOR_VERSION;
}

/*
 * The image reader the image parsers get for a module loaded in this
 * process. The parsers keep every read inside the image's SizeOfImage, but a
 * module's pages are only as readable as its sections say -- a section
 * without the read attribute is mapped PAGE_NOACCESS -- so every range is
 * confirmed readable first: an odd module then gives "no product version" or
 * "no export name", never an exception inside a version call.
 */
BOOL ExvReadLoadedModule(void *readerContext, const BYTE *address, void *buffer, ULONG size)
{
    BYTE *destination = (BYTE *)buffer;
    ULONG i;

    (void)readerContext;
    if (size != 0 && IsBadReadPtr(address, size)) return FALSE;
    for (i = 0; i < size; i++) destination[i] = address[i];
    return TRUE;
}

/* The base of the image mapped where `address` lies; NULL when the address
   is not in a mapped image. */
static const BYTE *ExvImageHolding(const void *address)
{
    MEMORY_BASIC_INFORMATION region;

    if (address == NULL) return NULL;
    if (VirtualQuery(address, &region, sizeof(region)) != sizeof(region)) return NULL;
    if (region.Type != EXV_MEM_IMAGE) return NULL;
    return (const BYTE *)region.AllocationBase;
}

/*
 * The modules that drive the kernel by the Windows version they are told,
 * recognised by the name their export directory gives them (whatever their
 * file is called): Microsoft's Direct3D runtime. Windows XP's d3d9.dll and
 * d3d8.dll (5.3.2600.5512, which ExWrapper installs) carry the code for both
 * Windows 2000's kernel and Windows XP's, and choose by the version they are
 * told (reverse engineered with XP's own symbol file):
 *   * when they load, they ask GetVersionEx, and on NT 5.0 stop letting the
 *     display driver swap vertex buffers through the kernel's DrawPrimitives2
 *     (d3d9's SetVBSwapStatus: bVBSwapEnabled = 0 -- D3DHALDP2_SWAPVERTEXBUFFER
 *     cleared in CD3DDDIDX6::FlushStates -- and, with a service pack,
 *     bVBSwapWorkaround);
 *   * they ask VerifyVersionInfo whether they run on Windows XP ("Whistler",
 *     d3d9's IsWhistler) to choose how they query the DirectDraw object
 *     (D3D9QueryDirectDrawObject), initialise a device and fill its caps.
 * Told Windows XP's version on Windows 2000's kernel -- inside an Office
 * program, which ExCompat gives Windows XP SP3 -- they would drive Windows
 * 2000's win32k as Windows XP's.
 */
static const char *const kModulesDrivingTheKernelByVersion[] = { "d3d9.dll", "d3d8.dll" };

/* The one of Windows' own modules that asks for others (1c above): the
   version it is told is the one it tells the packages it installs. */
static const char *const kModulesAskingForPackages[] = { "msi.dll" };

#define EXV_COUNT_OF(list)        (sizeof(list) / sizeof((list)[0]))
#define EXV_EXPORT_NAME_CAPACITY  32u           /* longer names are in neither list */

/* ASCII comparison, letters in either case. */
static BOOL ExvSameNameIgnoringCase(const char *first, const char *second)
{
    for (;; first++, second++) {
        char a = *first, b = *second;
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

/* TRUE when the export directory of the image mapped at `image` gives it one
   of the `count` names. */
static BOOL ExvImageIsNamed(const BYTE *image, const char *const *names, ULONG count)
{
    char  exportName[EXV_EXPORT_NAME_CAPACITY];
    ULONG i;

    if (!ExcImageExportName(ExvReadLoadedModule, NULL, image, exportName, sizeof(exportName))) return FALSE;
    for (i = 0; i < count; i++)
        if (ExvSameNameIgnoringCase(exportName, names[i])) return TRUE;
    return FALSE;
}

static BOOL ExvImageDrivesKernelByVersion(const BYTE *image)
{
    return ExvImageIsNamed(image, kModulesDrivingTheKernelByVersion, EXV_COUNT_OF(kModulesDrivingTheKernelByVersion));
}

static BOOL ExvImageAsksForPackages(const BYTE *image)
{
    return ExvImageIsNamed(image, kModulesAskingForPackages, EXV_COUNT_OF(kModulesAskingForPackages));
}

/* TRUE, with the policy's version in `version`, when the module policy names
   the product of the image mapped at `image`. */
static BOOL ExvPolicyNamesImage(const BYTE *image, EXC_VERSION *version)
{
    EXC_PRODUCT_LIST  policyProducts;
    EXC_FIXED_VERSION imageVersion;

    return image != NULL && ExvModulePolicy(&policyProducts, version) &&
           ExcImageFixedVersion(ExvReadLoadedModule, NULL, image, &imageVersion) &&
           ExcProductListAdmits(&policyProducts, imageVersion.productVersionMS, imageVersion.productVersionLS);
}

void ExvDecideAnswer(const void *callerAddress, EXV_ANSWER *answer)
{
    EXC_PRODUCT_LIST policyProducts;
    const BYTE      *callerImage;

    answer->kind = ExvAnswerWindows2000;
    if (ExvProgramSeesAnotherVersion()) {
        callerImage = ExvImageHolding(callerAddress);
        /* The program's version for its own modules (answer 1) and for Windows
           Installer's engine (1c). Windows' other modules see the running
           system's (1a) -- unless the module policy names their product -- and
           so does the Direct3D runtime (1b). When the running system's version
           cannot be read now, this call gets the program's version. */
        if (callerImage != NULL && callerImage != ExvProgramImage() && ExvImageIsWindowsComponent(callerImage) &&
            !ExvImageAsksForPackages(callerImage)) {
            if (ExvPolicyNamesImage(callerImage, &answer->givenVersion)) {
                answer->kind = ExvAnswerModulePolicy;
                return;
            }
            if (ExvRunningSystemVersion(&answer->givenVersion)) {
                answer->kind = ExvAnswerRunningSystem;
                return;
            }
        }
        if (callerImage != NULL && ExvImageDrivesKernelByVersion(callerImage) &&
            ExvRunningSystemVersion(&answer->givenVersion)) {
            answer->kind = ExvAnswerRunningSystem;
            return;
        }
        answer->kind = ExvAnswerProgramVersion;
        return;
    }
    /* A program that sees Windows 2000: the policy's version for a module of
       a product it names (answer 2), Windows 2000's own function otherwise --
       without a policy, without even looking the module up. */
    if (!ExvModulePolicy(&policyProducts, &answer->givenVersion)) return;
    if (ExvPolicyNamesImage(ExvImageHolding(callerAddress), &answer->givenVersion))
        answer->kind = ExvAnswerModulePolicy;
}
