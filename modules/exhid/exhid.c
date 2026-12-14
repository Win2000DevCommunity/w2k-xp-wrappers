/*===========================================================================
  exhid.c -- ExHid.dll, the hid.dll extension module of ExWrapper: Windows
  XP's HidD_GetInputReport, HidD_SetOutputReport and
  HidD_GetMsGenreDescriptor.

  Windows XP added three functions to hid.dll that Windows 2000's lacks. SDL2
  (in the last Windows XP Steam client: SDL2.dll, steamclient.dll,
  streaming_client.exe) looks up all the HidD_ functions its HID support uses
  when it starts that support -- HidD_SetOutputReport among them -- and gives
  the support up, unloading hid.dll, when one is missing; on Windows 2000 it
  tried again every few seconds. The augmented system hid.dll forwards the
  three names here.

  Windows XP's functions (hid.dll 5.1.2600.5512, reverse engineered) are
  each one request to the HID class driver on the caller's device handle,
  like the report functions Windows 2000 has (HidD_GetFeature,
  HidD_SetFeature):
    HidD_GetInputReport        IOCTL_HID_GET_INPUT_REPORT       (0x000B01A2), output buffer
    HidD_SetOutputReport       IOCTL_HID_SET_OUTPUT_REPORT      (0x000B0195), input buffer
    HidD_GetMsGenreDescriptor  IOCTL_HID_GET_MS_GENRE_DESCRIPTOR(0x000B01E6), output buffer
  synchronous (no OVERLAPPED), the byte count discarded; the result is a
  BOOLEAN in the headers, and Windows XP returns it in the whole of EAX, 1
  when the request succeeds and 0 when it fails (the thread's last error then
  DeviceIoControl's) -- so here as a BOOL of 0 or 1.
  The same requests are sent here, so the device's driver answers them.
  Windows 2000's HID class driver does not know these three requests (its
  dispatch has no case for them): there the answer is ERROR_INVALID_FUNCTION,
  which is also what Windows XP answers for a device without such reports --
  a program sees the device refuse the report, not a missing function.

  The functions keep no state, so the entry point has nothing to set up.
===========================================================================*/
#include "excore.h"

#define IOCTL_HID_GET_INPUT_REPORT_         0x000B01A2u
#define IOCTL_HID_SET_OUTPUT_REPORT_        0x000B0195u
#define IOCTL_HID_GET_MS_GENRE_DESCRIPTOR_  0x000B01E6u

__declspec(dllimport) BOOL WINAPI DeviceIoControl(HANDLE device, DWORD code, PVOID input, DWORD inputBytes,
                                                  PVOID output, DWORD outputBytes, PDWORD returnedBytes,
                                                  PVOID overlapped);

BOOL WINAPI ExHidGetInputReport(HANDLE HidDeviceObject, PVOID ReportBuffer, ULONG ReportBufferLength)
{
    DWORD returnedBytes;
    return DeviceIoControl(HidDeviceObject, IOCTL_HID_GET_INPUT_REPORT_, NULL, 0, ReportBuffer,
                           ReportBufferLength, &returnedBytes, NULL) != FALSE;
}

BOOL WINAPI ExHidSetOutputReport(HANDLE HidDeviceObject, PVOID ReportBuffer, ULONG ReportBufferLength)
{
    DWORD returnedBytes;
    return DeviceIoControl(HidDeviceObject, IOCTL_HID_SET_OUTPUT_REPORT_, ReportBuffer, ReportBufferLength,
                           NULL, 0, &returnedBytes, NULL) != FALSE;
}

BOOL WINAPI ExHidGetMsGenreDescriptor(HANDLE HidDeviceObject, PVOID ReportBuffer, ULONG ReportBufferLength)
{
    DWORD returnedBytes;
    return DeviceIoControl(HidDeviceObject, IOCTL_HID_GET_MS_GENRE_DESCRIPTOR_, NULL, 0, ReportBuffer,
                           ReportBufferLength, &returnedBytes, NULL) != FALSE;
}

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
