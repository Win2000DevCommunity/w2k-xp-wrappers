/*============================================================================
 * exkernel_loader.h -- ExKernel's layer at the kernel32 -> ntdll loader
 *                      boundary (internal to ExKernel).
 *
 * Windows XP builds several behaviours into kernel32's calls to the ntdll
 * loader that Windows 2000's loader lacks. ExKernel supplies them by
 * interposing on those calls in kernel32's import table, in memory (no file
 * changes), once per process, when the ExCompat resident starts the layer
 * through ExKernelSxsInitializeProcess. The pieces:
 *
 *   exsxs_loader.c       Side-by-Side: process creation
 *                        (ntdll!RtlCreateProcessParameters) and LoadLibrary
 *                        (ntdll!LdrLoadDll); the per-process start,
 *                        ExKernelSxsInitializeProcess, and the interposition
 *                        primitive below.
 *   exkernel_shutdown.c  process termination (ntdll!LdrShutdownProcess):
 *                        Windows XP's "DLL shutdown in progress" state, and the
 *                        corrections to Windows 2000 system DLLs whose
 *                        DLL_PROCESS_DETACH would break XP programs (applied to
 *                        each such DLL as it loads).
 *   exkernel_moduleparts.c  the parts of ExWrapper that belong to a Windows DLL
 *                        (Windows Installer's engine), started in the programs
 *                        that load it.
 *==========================================================================*/
#ifndef EXKERNEL_LOADER_H
#define EXKERNEL_LOADER_H

#include "excore.h"

/* Interpose on one kernel32 -> ntdll call: `kernel32`'s import of
   ntdll.dll!`routineName` is pointed at `hook`, after the genuine target has
   been stored in *genuine (so a call racing the installation never finds the
   hook without its target). FALSE when kernel32 has no such import or the slot
   already holds `hook` (*genuine is then left as it was). (exsxs_loader.c) */
BOOL ExKernelInterposeLoaderCall(HMODULE kernel32, const char *routineName, PVOID hook, PVOID *genuine);

/* Start Windows XP's process-shutdown semantics in the calling process:
   interpose on kernel32's call to ntdll!LdrShutdownProcess and correct the
   Windows 2000 system DLLs already loaded. Called once, by
   ExKernelSxsInitializeProcess. (exkernel_shutdown.c) */
void ExKernelInitializeShutdownSemantics(HMODULE kernel32);

/* Correct the Windows 2000 system DLLs loaded since the last call (see
   exkernel_shutdown.c for the list). Called after every successful
   LoadLibrary; cheap when there is nothing to do, idempotent, and it leaves
   the caller's last-error value unchanged. (exkernel_shutdown.c) */
void ExKernelApplyModuleFixups(void);

/* Start ExWrapper's part of the Windows DLLs that are in the process now (see
   exkernel_moduleparts.c for the list). Called when the process starts and
   after every successful LoadLibrary, with the same properties as
   ExKernelApplyModuleFixups. (exkernel_moduleparts.c) */
void ExKernelStartModuleParts(void);

#endif /* EXKERNEL_LOADER_H */
