/*============================================================================
 * exkernel_appcompatcache.h -- the cache of the programs that need no
 *                              compatibility layer, for the rest of ExKernel
 *                              (exkernel_appcompatcache.c).
 *============================================================================*/
#ifndef EXKERNEL_APPCOMPATCACHE_H
#define EXKERNEL_APPCOMPATCACHE_H

#include "excore.h"

/* Why BaseCheckAppcompatCache does not know a program (Windows XP's bits). */
#define APPCOMPAT_CACHE_NOT_FOUND           0x01u
#define APPCOMPAT_CACHE_PASSED_BY           0x02u       /* not asked at all, because of:         */
#define APPCOMPAT_CACHE_LAYER_WANTED        0x04u       /*   __COMPAT_LAYER in the environment   */
#define APPCOMPAT_CACHE_REMOVABLE_MEDIUM    0x08u       /*   a CD, a removable disk              */
#define APPCOMPAT_CACHE_TEMPORARY_FOLDER    0x10u       /*   a folder for temporary files        */
#define APPCOMPAT_CACHE_NOT_THERE           0x20u       /* nobody has made the cache             */

/* A program is being started with this environment (NULL: the caller's own). */
void ExKernelNoteStartedProgram(LPCWSTR programPath, PVOID environment);

#endif /* EXKERNEL_APPCOMPATCACHE_H */
