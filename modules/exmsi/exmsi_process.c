/*===========================================================================
  exmsi_process.c -- the processes Windows Installer starts for an
                     installation see the Windows its program sees.

  An installation starts processes: the custom action servers
  ("msiexec.exe -Embedding ..."), in which the DLLs of a package run, and the
  programs a package runs itself (custom actions that are EXEs -- Adobe
  Creative Suite 4's whole second setup is one). They ask for the Windows
  version like the package. On Windows XP the database of application
  compatibility gives such a program its layers: the engine asks
  ApphelpFixMsiPackageExe for them and puts them into the program's environment
  (CustomExeThread) -- the variable __COMPAT_LAYER. Here the same variable, with
  the layer that presents the version (include/exlayers.h), goes into the
  environment of every process an installation with a version starts; ExCompat
  reads it in the new process, by Windows XP's rules. A program of Windows'
  own (regsvr32.exe, mofcomp.exe) goes on seeing Windows 2000; msiexec.exe
  hands the version to the custom actions in it.

  The custom actions of a package's dialogs run for the program that shows the
  dialogs, but the service starts their server, too: msi.dll sends it the
  program's environment (CreateAndRegisterInterface). There the variable is put
  into what is sent. A program's own environment is never changed: what
  Add/Remove Programs starts next has nothing to do with the last installation.
  The service adds what the program itself sees, except for one that was run as
  newer NT: that has asked its package already, and may have told it a newer
  Windows than it sees; so what it has sent stays.
===========================================================================*/
#include "exmsi_private.h"
#include "exlayers.h"

__declspec(dllimport) BOOL   WINAPI CreateProcessAsUserW(HANDLE token, LPCWSTR applicationName, LPWSTR commandLine,
                                                         void *processAttributes, void *threadAttributes,
                                                         BOOL inheritHandles, DWORD creationFlags, void *environment,
                                                         LPCWSTR currentDirectory, void *startupInfo,
                                                         void *processInformation);
__declspec(dllimport) BOOL   WINAPI CreateProcessW(LPCWSTR applicationName, LPWSTR commandLine,
                                                   void *processAttributes, void *threadAttributes,
                                                   BOOL inheritHandles, DWORD creationFlags, void *environment,
                                                   LPCWSTR currentDirectory, void *startupInfo,
                                                   void *processInformation);
__declspec(dllimport) LPWSTR WINAPI GetEnvironmentStringsW(void);
__declspec(dllimport) BOOL   WINAPI FreeEnvironmentStringsW(LPWSTR block);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) void   WINAPI SetLastError(DWORD error);

#define EXM_CREATE_UNICODE_ENVIRONMENT  0x00000400u
#define EXM_BLOCK_LIMIT                 0x00100000u    /* characters: far beyond any real block */

/* The variable's value for the calling thread's work; FALSE when that has no
   version, or no layer presents exactly the one it has. */
static BOOL ExmLayerValue(WCHAR value[EX_LAYER_STRING_CAPACITY])
{
    EX_LAYER_REQUEST flags = { 0, 0, 0, NULL };
    const EX_VERSION_LAYER *layer;
    BOOL        takesNewer;
    EXM_VERSION version = ExmVersionOfThisWork(&takesNewer);

    if (version == EXM_NO_VERSION) return FALSE;
    layer = ExLayerForVersion(ExmMajor(version), ExmMinor(version), ExmBuild(version), ExmServicePack(version));
    flags.newerNt = takesNewer;
    return layer != NULL && ExLayerBuildPropagatedValue(&flags, layer, value, EX_LAYER_STRING_CAPACITY) != 0;
}

/* Whether a program that was run as newer NT has sent this environment, for the
   custom actions of its package's dialogs, with the package's Windows in it. */
static BOOL ExmWasSentWithLayer(const WCHAR *environment)
{
    WCHAR value[EX_LAYER_STRING_CAPACITY];
    EX_LAYER_REQUEST sent;

    if (!ExmIsAnsweringProgram() ||
        !ExLayerFindInEnvironmentBlock(environment, TRUE, EXM_BLOCK_LIMIT, value, EX_LAYER_STRING_CAPACITY))
        return FALSE;
    ExLayerReadString(value, &sent);
    return sent.newerNt && sent.versionLayer != NULL;
}

/*
 * The environment for a process this thread's work starts: `environment` (or,
 * where the caller gives none, this process's own) with the layer in it, in
 * memory the caller frees with HeapFree. NULL: the process gets what the
 * caller gave -- it is right as it is, there is no version for this work, or no
 * memory.
 */
static WCHAR *ExmEnvironmentWithLayer(void *environment, DWORD creationFlags)
{
    WCHAR  value[EX_LAYER_STRING_CAPACITY];
    WCHAR *own = NULL, *copy = NULL;
    ULONG  capacity;

    if (environment != NULL && (creationFlags & EXM_CREATE_UNICODE_ENVIRONMENT) == 0) return NULL;
    if (environment != NULL && ExmWasSentWithLayer((const WCHAR *)environment)) return NULL;
    if (!ExmLayerValue(value)) return NULL;
    if (environment == NULL) environment = own = GetEnvironmentStringsW();
    capacity = ExLayerSetInUnicodeBlock((const WCHAR *)environment, EXM_BLOCK_LIMIT, value, NULL, 0);
    if (capacity != 0) copy = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, capacity * sizeof(WCHAR));
    if (copy != NULL) ExLayerSetInUnicodeBlock((const WCHAR *)environment, EXM_BLOCK_LIMIT, value, copy, capacity);
    if (own != NULL) FreeEnvironmentStringsW(own);
    return copy;
}

static void ExmFreeKeepingError(WCHAR *environment)
{
    DWORD error = GetLastError();
    if (environment != NULL) HeapFree(GetProcessHeap(), 0, environment);
    SetLastError(error);
}

BOOL WINAPI ExmCreateProcessAsUserW(HANDLE token, LPCWSTR applicationName, LPWSTR commandLine,
                                    void *processAttributes, void *threadAttributes, BOOL inheritHandles,
                                    DWORD creationFlags, void *environment, LPCWSTR currentDirectory,
                                    void *startupInfo, void *processInformation)
{
    WCHAR *withLayer = ExmEnvironmentWithLayer(environment, creationFlags);
    BOOL   created;

    if (withLayer != NULL) { environment = withLayer; creationFlags |= EXM_CREATE_UNICODE_ENVIRONMENT; }
    created = CreateProcessAsUserW(token, applicationName, commandLine, processAttributes, threadAttributes,
                                   inheritHandles, creationFlags, environment, currentDirectory, startupInfo,
                                   processInformation);
    ExmFreeKeepingError(withLayer);
    return created;
}

BOOL WINAPI ExmCreateProcessW(LPCWSTR applicationName, LPWSTR commandLine,
                              void *processAttributes, void *threadAttributes, BOOL inheritHandles,
                              DWORD creationFlags, void *environment, LPCWSTR currentDirectory,
                              void *startupInfo, void *processInformation)
{
    WCHAR *withLayer = ExmEnvironmentWithLayer(environment, creationFlags);
    BOOL   created;

    if (withLayer != NULL) { environment = withLayer; creationFlags |= EXM_CREATE_UNICODE_ENVIRONMENT; }
    created = CreateProcessW(applicationName, commandLine, processAttributes, threadAttributes, inheritHandles,
                             creationFlags, environment, currentDirectory, startupInfo, processInformation);
    ExmFreeKeepingError(withLayer);
    return created;
}

/* Characters of an environment block, its two closing NULs included. */
static ULONG ExmBlockCharacters(const WCHAR *block)
{
    ULONG characters = 0;
    while (block[characters] != 0) {
        while (block[characters] != 0) characters++;
        characters++;
    }
    return characters + (characters == 0 ? 2 : 1);         /* an empty block is two NULs, too */
}

/* A copy in every case, so that its counterpart knows what it frees. */
LPWSTR WINAPI ExmGetEnvironmentStringsW(void)
{
    WCHAR *own = GetEnvironmentStringsW(), *copy;
    ULONG  characters, i;

    if (own == NULL) return NULL;
    copy = ExmEnvironmentWithLayer(own, EXM_CREATE_UNICODE_ENVIRONMENT);
    if (copy == NULL) {
        characters = ExmBlockCharacters(own);
        copy = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, characters * sizeof(WCHAR));
        if (copy != NULL) for (i = 0; i < characters; i++) copy[i] = own[i];
    }
    FreeEnvironmentStringsW(own);
    return copy;
}

BOOL WINAPI ExmFreeEnvironmentStringsW(LPWSTR block)
{
    return block != NULL && HeapFree(GetProcessHeap(), 0, block);
}
