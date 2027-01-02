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

/* Start Windows XP's process-shutdown semantics in the calling process:
   interpose on kernel32's call to ntdll!LdrShutdownProcess. Called once, by
   ExKernelSxsInitializeProcess. (exkernel_shutdown.c) */
void ExKernelInitializeShutdownSemantics(HMODULE kernel32);

/* What is done to DLLs of Windows 2000's that the program has: when it starts,
   and after every successful LoadLibrary. Both are called with the loader lock
   held, are cheap when there is nothing to do, and may change the last error
   (exsxs_loader.c, ExSxsServeLoadedModules).

   ExKernelApplyModuleFixups corrects those that do not end as Windows XP's do
   (exkernel_shutdown.c has the list); ExKernelStartModuleParts starts ExWrapper's
   part of those that have one (exkernel_moduleparts.c has the list). */
void ExKernelApplyModuleFixups(void);
void ExKernelStartModuleParts(void);

#endif /* EXKERNEL_LOADER_H */
