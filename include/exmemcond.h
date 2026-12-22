/*============================================================================
 * exmemcond.h -- the memory-resource condition events of Windows XP.
 *
 * Windows XP's memory manager keeps two notification events and keeps them
 * current as memory is used and freed:
 *     \KernelObjects\LowMemoryCondition   signalled while the available
 *                                         physical memory is at or below the
 *                                         low threshold;
 *     \KernelObjects\HighMemoryCondition  signalled while it is at or above
 *                                         the high threshold.
 * kernel32!CreateMemoryResourceNotification opens one of them (SYNCHRONIZE |
 * EVENT_QUERY_STATE) and QueryMemoryResourceNotification reads its state; a
 * program waits on the handle to learn when memory runs low (Office 2010 does,
 * through MSO.DLL and FrontPage's FPSRVUTL.DLL), and drivers open them too
 * (Windows XP's http.sys will not load without LowMemoryCondition).
 *
 * On Windows 2000 they are ExWrapper's kernel driver's, ExNtos.sys, which
 * creates the directory and the events at start-up exactly as Windows XP's
 * kernel does -- names, attributes, security, Windows XP SP3's thresholds and
 * the LowMemoryThreshold / HighMemoryThreshold overrides -- and keeps them
 * current (modules/exntos/exntos_memevents.c); ExKernel's
 * CreateMemoryResourceNotification opens them by these names, as Windows
 * XP's kernel32 does.
 *============================================================================*/
#ifndef EXMEMCOND_H
#define EXMEMCOND_H

/* Absolute NT names, the same in every session (Windows XP kernel32's). */
#define EXMEMCOND_LOW_EVENT_PATH   L"\\KernelObjects\\LowMemoryCondition"
#define EXMEMCOND_HIGH_EVENT_PATH  L"\\KernelObjects\\HighMemoryCondition"

#endif /* EXMEMCOND_H */
