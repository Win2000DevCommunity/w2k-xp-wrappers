/*===========================================================================
  exmsi_private.h -- what the parts of ExMsi.dll share.

  ExMsi.dll has two jobs:
    * exmsi.c: functions of later Windows Installers that Windows 2000's
      msi.dll does not have (its exports);
    * the rest: a package is told the Windows version its program sees.

  THE SECOND JOB
    Somebody gives a setup program Windows XP (ExSpoofGui, or an entry of
    ExCompat's). The program sees Windows XP, and hands its packages to
    Windows Installer -- whose SERVICE installs them: a process of its own,
    msiexec.exe, started by the service controller, which works for every
    program and sees Windows 2000. The packages ask it which Windows it is
    (the properties VersionNT, WindowsBuild, ServicePackLevel) and refuse:
    "only supported on Windows XP", error 1603. Until 2026-12-31 the user had
    to give msiexec.exe Windows XP, too -- and with it every package of every
    other program.

    Now each installation is done for the Windows its program sees, and a
    package that nobody has chosen a Windows for gets one that it takes:
      exmsi_following.c      whom a thread of Windows Installer works for, and
                             which Windows that program sees; products that
                             were installed for another Windows are repaired
                             and removed for the same one
      exmsi_analysis.c       a package that refuses the Windows that runs, by
                             its launch conditions, and takes another one
      exmsi_condition.c      Windows Installer's language for conditions
      exmsi_compatibility.c  Windows Installer's own question to the database
                             of application compatibility, "is anything known
                             about this package?", answered with a transform
                             that sets the three properties -- the way Windows
                             XP mends a package
      exmsi_transform.c      that transform
      exmsi_process.c        the processes started for the installation get the
                             version as a compatibility layer
      exmsi_startup.c        puts all this into the programs msi.dll is in: the
                             service, and the ones that show a package's
                             dialogs (msiexec.exe, setup programs, Add/Remove
                             Programs)
    With "Run as newer NT" (ExSpoof /newer) a program gets the Windows it needs,
    and so does each package it brings: one that refuses what the program sees
    is told what it takes. Whether that was asked for is in the program's
    environment, the word NEWERNT in __COMPAT_LAYER (include/exlayers.h).

    Nothing is written to msi.dll's file; in a program's memory five of its
    imports lead here (ExCoreRedirectImport).
===========================================================================*/
#ifndef EXWRAPPER_EXMSI_PRIVATE_H
#define EXWRAPPER_EXMSI_PRIVATE_H

#include "excore.h"
#include "exverpresets.h"
#include "../excompat/exc_imageversion.h"   /* EXC_VERSION, and how an entry writes one */

/*
 * A Windows version in one DWORD, so that it fits a thread's local storage:
 * major (4 bits), minor (4 bits), build (16 bits), service pack (8 bits).
 * EXM_NO_VERSION: none in particular -- the Windows that runs.
 */
typedef DWORD EXM_VERSION;
#define EXM_NO_VERSION  0u

static __inline EXM_VERSION ExmPackVersion(ULONG major, ULONG minor, ULONG build, ULONG servicePack)
{
    return ((major & 0xFu) << 28) | ((minor & 0xFu) << 24) | ((build & 0xFFFFu) << 8) | (servicePack & 0xFFu);
}
static __inline ULONG ExmMajor(EXM_VERSION version)       { return version >> 28; }
static __inline ULONG ExmMinor(EXM_VERSION version)       { return (version >> 24) & 0xFu; }
static __inline ULONG ExmBuild(EXM_VERSION version)       { return (version >> 8) & 0xFFFFu; }
static __inline ULONG ExmServicePack(EXM_VERSION version) { return version & 0xFFu; }

/* A package's properties VersionNT and WindowsBuild on that Windows. */
static __inline ULONG ExmVersionNT(EXM_VERSION version)
{
    return ExVerInstallerVersionNT(ExmMajor(version), ExmMinor(version));
}
static __inline ULONG ExmWindowsBuild(EXM_VERSION version)
{
    return ExVerInstallerBuild(ExmMajor(version), ExmBuild(version));
}

/* The names of functions, compared as GetProcAddress does. */
static __inline BOOL ExmIsNamed(LPCSTR name, LPCSTR known)
{
    while (*name != 0 && *name == *known) { name++; known++; }
    return *name == *known;
}

/* A product code as text, "{8-4-4-4-12}", with its NUL. */
#define EXM_PRODUCT_CODE_CAPACITY  39

/*---------------------------------------------------------------------------
  exmsi_following.c
---------------------------------------------------------------------------*/

/* Set up before the first of the others, and again when a program has loaded
   msi.dll anew. FALSE: not possible here. */
BOOL ExmFollowingStart(HMODULE installerEngine, BOOL isService);

/* The version the calling thread works for: its installation's, or, in the
   service, what the program sees whose call it is answering. EXM_NO_VERSION:
   none but the running one. *takesNewer: each program and package of the work
   gets a newer one when it needs that ("Run as newer NT"). */
EXM_VERSION ExmVersionOfThisWork(BOOL *takesNewer);

/* Whether the calling thread is one of the service that answers a program's
   call -- and does not work on an installation itself. */
BOOL ExmIsAnsweringProgram(void);

/* The version a package has to be told, when that is another than msi.dll
   tells it by itself; else EXM_NO_VERSION. Asked by the engine's own thread,
   at the start of an installation. */
EXM_VERSION ExmVersionForPackage(const WCHAR *productCode);

/* Stands in for kernel32's CreateThread in msi.dll: the new thread works for
   whom the calling one works for. */
HANDLE WINAPI ExmCreateThread(void *attributes, SIZE_T stackSize, void *startRoutine, void *parameter,
                              DWORD creationFlags, DWORD *threadId);

/* The file the calling thread's engine has opened: its package, or a transform.
   Called for every compound file msi.dll opens. */
void ExmNoteOpenedFile(const WCHAR *path);

/*---------------------------------------------------------------------------
  exmsi_condition.c
---------------------------------------------------------------------------*/
typedef enum _EXM_TRUTH { ExmFalse, ExmTrue, ExmUnknown } EXM_TRUTH;

/* A property's value; an empty text when it is not set. FALSE: not known. */
typedef BOOL (*EXM_PROPERTY_LOOKUP)(void *context, const WCHAR *name, WCHAR *value, ULONG capacity);

/* What a condition of Windows Installer's says; ExmUnknown also for one that
   is not understood. Pure computation. */
EXM_TRUTH ExmEvaluateCondition(const WCHAR *condition, EXM_PROPERTY_LOOKUP lookUp, void *context);

/*---------------------------------------------------------------------------
  exmsi_analysis.c
---------------------------------------------------------------------------*/

/* The Windows to tell a package that would refuse the one it is going to be
   `told`; EXM_NO_VERSION when it does not refuse, or no other would do. `path`
   is taken only if it is the package with that product code. mayBeAnyWindows:
   also one that is told only when the user has asked for a newer one. */
EXM_VERSION ExmVersionPackageAsksFor(const WCHAR *path, const WCHAR *productCode, EXM_VERSION told, BOOL isInstalled,
                                     BOOL mayBeAnyWindows);

/*---------------------------------------------------------------------------
  exmsi_compatibility.c
---------------------------------------------------------------------------*/

/* What msi.dll gets for a function of SDBAPIU.DLL (`library`); NULL: the
   library's own. */
FARPROC ExmCompatibilityFunction(HMODULE library, LPCSTR name);

/*---------------------------------------------------------------------------
  exmsi_transform.c
---------------------------------------------------------------------------*/

/* The sequences a package's actions are run in, as far as a condition in them
   can ask for the Windows version. */
typedef enum _EXM_SEQUENCE {
    ExmSequenceExecute,                 /* InstallExecuteSequence: the installation      */
    ExmSequenceUserInterface,           /* InstallUISequence: its dialogs, in the client */
    ExmSequenceCount
} EXM_SEQUENCE;

/* The sequence's table, and an action every package has in it. */
const char *ExmSequenceTable(EXM_SEQUENCE sequence);
const char *ExmSequenceAction(EXM_SEQUENCE sequence);

/* The streams of a transform, in the order they are made. */
#define EXM_TRANSFORM_STREAMS        6u
#define EXM_STREAM_NAME_CAPACITY    32u      /* what a compound file's directory holds */
#define EXM_STREAM_BYTES           512u

typedef struct _EXM_TRANSFORM_STREAM {
    WCHAR Name[EXM_STREAM_NAME_CAPACITY];    /* as Windows Installer names a table's stream */
    ULONG Bytes;
    BYTE  Data[EXM_STREAM_BYTES];
} EXM_TRANSFORM_STREAM;

/* The transform that sets the three properties at the beginning of a sequence.
   Pure computation. FALSE when it does not fit (it always does). */
BOOL ExmBuildTransform(EXM_SEQUENCE sequence, EXM_VERSION version,
                       EXM_TRANSFORM_STREAM streams[EXM_TRANSFORM_STREAMS]);

/*---------------------------------------------------------------------------
  exmsi_process.c
---------------------------------------------------------------------------*/

/* Stand in for the two functions msi.dll starts processes with. */
BOOL WINAPI ExmCreateProcessAsUserW(HANDLE token, LPCWSTR applicationName, LPWSTR commandLine,
                                    void *processAttributes, void *threadAttributes, BOOL inheritHandles,
                                    DWORD creationFlags, void *environment, LPCWSTR currentDirectory,
                                    void *startupInfo, void *processInformation);
BOOL WINAPI ExmCreateProcessW(LPCWSTR applicationName, LPWSTR commandLine,
                              void *processAttributes, void *threadAttributes, BOOL inheritHandles,
                              DWORD creationFlags, void *environment, LPCWSTR currentDirectory,
                              void *startupInfo, void *processInformation);

/* Stand in for the two functions with which msi.dll takes a program's
   environment for the custom action servers that the service starts for it.
   What the first returns only the second can free. */
LPWSTR WINAPI ExmGetEnvironmentStringsW(void);
BOOL   WINAPI ExmFreeEnvironmentStringsW(LPWSTR block);

#endif /* EXWRAPPER_EXMSI_PRIVATE_H */
