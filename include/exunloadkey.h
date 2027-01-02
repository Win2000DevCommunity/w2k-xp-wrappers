/*============================================================================
 * exunloadkey.h -- ntdll's NtUnloadKeyEx and the kernel's part of it: the
 *                  request ExNtdll (modules/exntdll/exntdll_unloadkey.c) makes
 *                  to ExNtos.sys (modules/exntos/exntos_unloadkey.c).
 *
 * IOCTL_EXNTOS_UNLOAD_KEY (METHOD_BUFFERED)
 *   in:  EXNTOS_UNLOAD_KEY_REQUEST -- NtUnloadKeyEx's two arguments as the
 *        caller gave them. The driver reads the caller's memory itself.
 *   out: the service's status (LONG). It is not the request's own status,
 *        because STATUS_PENDING is one of its answers and would mean to the
 *        I/O manager that the request goes on.
 *============================================================================*/
#ifndef EXUNLOADKEY_H
#define EXUNLOADKEY_H

/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_ANY_ACCESS) */
#define IOCTL_EXNTOS_UNLOAD_KEY     0x00222100UL

typedef struct _EXNTOS_UNLOAD_KEY_REQUEST {
    const void *TargetKey;              /* OBJECT_ATTRIBUTES of the hive's root key        */
    void       *Event;                  /* set when the hive is gone; NULL: nobody waits    */
} EXNTOS_UNLOAD_KEY_REQUEST;

#endif /* EXUNLOADKEY_H */
