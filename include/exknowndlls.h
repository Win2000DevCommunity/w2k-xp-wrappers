/*============================================================================
 * exknowndlls.h -- Windows XP's rule that a process's activation context
 *                  comes before the Known DLLs: the request a creating
 *                  process (ExKernel, modules/exkernel/exsxs_loader.c) sends
 *                  to \Device\ExNtos (modules/exntos/exntos_knowndlls.c) for
 *                  the process it is creating.
 *
 * Windows XP's loader maps a Known DLL from its section in \KnownDlls only
 * when no activation context of the process redirects its name; Windows
 * 2000's loader always maps it from there. The creator names the DLLs the new
 * process's contexts redirect -- base names such as "comctl32.dll" that are
 * Known DLLs on the machine and that a context sends to a file outside the
 * system directory -- and ExNtos.sys makes \KnownDlls answer "no such
 * section" for exactly those names to exactly that process, so its loader
 * finds them through the DLL search path ExKernel composed from the same
 * contexts. See exntos_knowndlls.c for the whole design.
 *
 * THE REQUEST
 * -----------
 * IOCTL_EXNTOS_SET_KNOWN_DLL_REDIRECTIONS (METHOD_BUFFERED), input only:
 * EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST. The handle must grant
 * PROCESS_VM_WRITE (a creator holds every right to its new process). The
 * names replace any the process had; NameCount 0 removes them. Each name is
 * a base name (no '\\' or '/'), NUL-terminated within its slot. Answers:
 * STATUS_SUCCESS; the handle's own error (STATUS_ACCESS_DENIED, ...);
 * STATUS_INVALID_PARAMETER for more than EXNTOS_REDIRECTED_KNOWN_DLLS_MAX
 * names or a request of another size; STATUS_INVALID_DEVICE_STATE when the
 * rule is not in service on this kernel; STATUS_INSUFFICIENT_RESOURCES when
 * the names cannot be kept -- the process then keeps Windows 2000's order.
 *============================================================================*/
#ifndef EXKNOWNDLLS_H
#define EXKNOWNDLLS_H

/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS). */
#define IOCTL_EXNTOS_SET_KNOWN_DLL_REDIRECTIONS 0x00222010UL

/* How many names one process can have, and the characters of one name with
   its terminating NUL (\KnownDlls names are short base names: "comctl32.dll"). */
#define EXNTOS_REDIRECTED_KNOWN_DLLS_MAX        8
#define EXNTOS_KNOWN_DLL_NAME_CHARS             64

typedef struct _EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST {
    HANDLE          ProcessHandle;          /* the new process, as its creator holds it            */
    unsigned long   NameCount;              /* 0 .. EXNTOS_REDIRECTED_KNOWN_DLLS_MAX                */
    unsigned short  Names[EXNTOS_REDIRECTED_KNOWN_DLLS_MAX][EXNTOS_KNOWN_DLL_NAME_CHARS];  /* UTF-16 */
} EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST;

#endif /* EXKNOWNDLLS_H */
