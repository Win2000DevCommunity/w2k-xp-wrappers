/*============================================================================
 * exmemcond.h -- the memory-resource condition events of Windows XP, as
 *                ExWrapper provides them on Windows 2000.
 *
 * Windows XP's memory manager keeps two notification events and keeps them
 * current as memory is used and freed:
 *     \KernelObjects\LowMemoryCondition   signalled while the available
 *                                         physical memory is below the low
 *                                         threshold;
 *     \KernelObjects\HighMemoryCondition  signalled while it is above the high
 *                                         threshold.
 * kernel32!CreateMemoryResourceNotification opens one of them (SYNCHRONIZE |
 * EVENT_QUERY_STATE) and QueryMemoryResourceNotification reads its state; a
 * program waits on the handle to learn when memory runs low (Office 2010 does,
 * through MSO.DLL and FrontPage's FPSRVUTL.DLL).
 *
 * The Windows 2000 kernel has neither event. ExWrapper keeps the same two
 * events, with the same meaning and thresholds, in the system-wide object
 * namespace: the ExSvcHost service (a LocalSystem service that runs for the
 * life of the system) creates them and updates them every second from the
 * available physical memory; ExKernel's CreateMemoryResourceNotification opens
 * them by these names. Both modules include this header, so the names exist
 * once.
 *
 * Thresholds, as Windows XP SP3's MiInitializeMemoryEvents computes them (in
 * 4 KB pages; the base is the memory manager's 400-page minimum, doubled on any
 * machine with 63 MB or more):
 *     up to 128 MB of RAM   low = 800 pages (3.1 MB)
 *     128 MB .. 1 GB        low = 800 + (pages - 32768) / 32
 *     above 1 GB            low = 8192 + (pages - 262144) / 128
 *     never above 16384 pages (64 MB); high = 3 x low.
 * HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management
 * values LowMemoryThreshold / HighMemoryThreshold (REG_DWORD, megabytes)
 * override them, as on XP.
 *============================================================================*/
#ifndef EXMEMCOND_H
#define EXMEMCOND_H

/* Names in the global object namespace (absolute NT paths, so every session
   reaches the same two events). */
#define EXMEMCOND_LOW_EVENT_PATH   L"\\BaseNamedObjects\\ExWrapperLowMemoryCondition"
#define EXMEMCOND_HIGH_EVENT_PATH  L"\\BaseNamedObjects\\ExWrapperHighMemoryCondition"

/* The same events as a Win32 name, as the service (in session 0) creates them. */
#define EXMEMCOND_LOW_EVENT_NAME   L"ExWrapperLowMemoryCondition"
#define EXMEMCOND_HIGH_EVENT_NAME  L"ExWrapperHighMemoryCondition"

#endif /* EXMEMCOND_H */
