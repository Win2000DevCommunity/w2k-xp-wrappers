/*============================================================================
 * exntos_brightness.h -- the brightness of a notebook's panel
 *                        (exntos_brightness.c), as the rest of ExNtos.sys
 *                        uses it. Included after exntos.h.
 *============================================================================*/
#ifndef EXNTOS_BRIGHTNESS_H
#define EXNTOS_BRIGHTNESS_H

/* \\.\LCD: made and taken away with this driver, and its requests, which come
   to the driver object's dispatch routines (exntos_procinfo.c). */
void     ExnStartPanelDevice(PVOID driverObject);
void     ExnStopPanelDevice(void);
BOOLEAN  ExnIsPanelDevice(PVOID deviceObject);
NTSTATUS ExnPanelDeviceRequest(PVOID irp);

/* The display miniports. The address of VideoPortInitialize, when videoprt.sys
   has been loaded (NULL: its layout is not known); a miniport's import of it,
   when that has been loaded; the miniport's driver object, right after the
   call. */
void     ExnLearnDisplayMiniports(PVOID videoPortInitialize);
ULONG    ExnBindDisplayMiniport(PVOID imageBase, ULONG imageSize);
void     ExnWatchDisplayMiniport(PVOID driverObject);

#endif /* EXNTOS_BRIGHTNESS_H */
