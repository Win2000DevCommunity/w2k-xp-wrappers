/*============================================================================
 * exntos.h -- the kernel-mode types and kernel exports ExNtos.sys uses.
 *
 * ExWrapper builds without the Driver Development Kit: this header declares
 * exactly what the driver needs, with the layouts of Windows 2000's (and
 * Windows XP's) x86 kernel. Nothing here is user-mode code: excore.h is not
 * included.
 *============================================================================*/
#ifndef EXNTOS_H
#define EXNTOS_H

typedef unsigned char   UCHAR;
typedef unsigned char   BOOLEAN;
typedef unsigned long   ULONG;
typedef long            NTSTATUS;
typedef void           *PVOID;
typedef ULONG           KAFFINITY;

#define TRUE                1
#define FALSE               0
#define STATUS_SUCCESS      ((NTSTATUS)0x00000000L)

/* ntoskrnl.exe exports (build/ntoskrnl.def). All are available at
   PASSIVE_LEVEL, where DriverEntry and the unload routine run. */
__declspec(dllimport) KAFFINITY __stdcall KeQueryActiveProcessors(void);
__declspec(dllimport) void      __stdcall KeSetSystemAffinityThread(KAFFINITY affinity);
__declspec(dllimport) void      __stdcall KeRevertToUserAffinityThread(void);

#endif /* EXNTOS_H */
