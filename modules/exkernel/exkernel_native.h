/*============================================================================
 * exkernel_native.h -- the genuine Windows 2000 kernel32 routines behind the
 *                      kernel32 exports the augmented kernel32 forwards to
 *                      ExKernel.
 *
 * tools/augment_sysrepl_office.py (KERNEL32_REDIRECTS) turns some of
 * kernel32's own exports into forwarders to an ExWrapper module and keeps
 * each original reachable at an ORDINAL-ONLY alias: the original of
 * KERNEL32_REDIRECTS entry N is kernel32 ordinal
 * EX_NATIVE_KERNEL32_FIRST_ALIAS_ORDINAL + N. The entries 0..1 and 37..40
 * are ExKernel's (the others belong to ExNls and ExVersion, which resolve
 * their own). Entry 40, DeleteFiber, has no row here: ExKernel's DeleteFiber
 * is Windows XP's code whole and never calls the Windows 2000 original. exkernel_native.c finds the originals; the redirected entry
 * points call them through ExKernelNativeKernel32Routine.
 *
 * The list in that tool is the contract: never reorder it, append only, and
 * give every new ExKernel entry its position there as KERNEL32_REDIRECTS
 * index below.
 *============================================================================*/
#ifndef EXKERNEL_NATIVE_H
#define EXKERNEL_NATIVE_H

#define EX_NATIVE_KERNEL32_FIRST_ALIAS_ORDINAL 1100

/* ExKernel's redirected kernel32 routines (an index into exkernel_native.c's
   table, which records each one's KERNEL32_REDIRECTS position). */
typedef enum _EX_NATIVE_KERNEL32_ROUTINE {
    ExNativeCopyFileExW = 0,               /* KERNEL32_REDIRECTS index 0  */
    ExNativeCopyFileExA,                   /* KERNEL32_REDIRECTS index 1  */
    ExNativeSetInformationJobObject,       /* KERNEL32_REDIRECTS index 37 */
    ExNativeQueryInformationJobObject,     /* KERNEL32_REDIRECTS index 38 */
    ExNativeConvertThreadToFiber,          /* KERNEL32_REDIRECTS index 39 */
    ExNativeKernel32RoutineCount
} EX_NATIVE_KERNEL32_ROUTINE;

/* The genuine Windows 2000 routine, or NULL when it cannot be reached safely
   (a kernel32 that forwards the name here but lacks the alias: calling the
   name would come straight back). Thread-safe; looked up once. */
void *ExKernelNativeKernel32Routine(EX_NATIVE_KERNEL32_ROUTINE routine);

#endif /* EXKERNEL_NATIVE_H */
