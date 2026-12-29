/*============================================================================
 * exadvapi_tracefiles.c -- the header of one of a trace session's several files
 *                          (EVENT_TRACE_FILE_MODE_NEWFILE), when the file is
 *                          finished. In ExAdvapi for the last file, in ExWrapper's
 *                          service for the others (include/extracefiles.h).
 *
 * A trace file begins with an event that describes it: when it was written to the
 * end, how many buffers are in it, how large it may become, what is missing. Without
 * the first a program takes the file for one that is still written. Windows 2000
 * writes that at the end of a session, into the file the session writes then, and for
 * one it has been given by UpdateTrace it does not know the size and counts a buffer
 * too few: the first one, with this header.
 *============================================================================*/
#include "extracefiles.h"
#include "exadvapi_tracereader.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD sharing, PVOID security, DWORD how, DWORD flags, HANDLE model);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, PVOID data, DWORD bytes, DWORD *read, PVOID overlapped);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE file, const void *data, DWORD bytes, DWORD *written, PVOID overlapped);
__declspec(dllimport) DWORD   WINAPI SetFilePointer(HANDLE file, LONG distance, LONG *distanceHigh, DWORD from);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE file, DWORD *sizeHigh);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) VOID    WINAPI GetSystemTimeAsFileTime(FILETIME *now);

#define GENERIC_READ_WRITE_             0xC0000000UL
#define FILE_SHARE_READ_WRITE_          0x00000003UL
#define OPEN_EXISTING_                  3UL
#define FILE_BEGIN_                     0UL
#define INVALID_FILE_                   ((HANDLE)(LONG_PTR)-1)

/* The first buffer's header, the header of the event in it and the event. */
#define FILE_HEADER_OFFSET              0x68u
#define FILE_BEGINNING_BYTES            (FILE_HEADER_OFFSET + sizeof(EXTR_LOGFILE_HEADER))

void ExTraceCompleteHeader(LPCWSTR file, const EXTR_SESSION_PROPERTIES *session)
{
    ULONGLONG beginning[FILE_BEGINNING_BYTES / sizeof(ULONGLONG) + 1];
    EXTR_LOGFILE_HEADER *header = (EXTR_LOGFILE_HEADER *)((BYTE *)beginning + FILE_HEADER_OFFSET);
    HANDLE handle = CreateFileW(file, GENERIC_READ_WRITE_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    DWORD sizeHigh = 0, sizeLow, bytes;
    FILETIME now;
    if (handle == INVALID_FILE_) return;
    sizeLow = GetFileSize(handle, &sizeHigh);
    if (ReadFile(handle, beginning, sizeof(beginning), &bytes, NULL) && bytes == sizeof(beginning) &&
        header->BufferSize != 0 && header->BufferSize == session->BufferSizeInKilobytes << 10) {
        GetSystemTimeAsFileTime(&now);
        if (header->EndTime == 0) header->EndTime = (ULONGLONG)now.dwHighDateTime << 32 | now.dwLowDateTime;
        /* in kilobytes, of which a buffer has a whole number: 32 bits are enough for four terabytes */
        header->BuffersWritten = (ULONG)(((ULONGLONG)sizeHigh << 32 | sizeLow) >> 10) / session->BufferSizeInKilobytes;
        header->MaximumFileSize = session->MaximumFileSize;
        header->Instance.Counts.EventsLost = session->EventsLost;
        header->BuffersLost = session->LogBuffersLost;
        if (SetFilePointer(handle, 0, NULL, FILE_BEGIN_) == 0) WriteFile(handle, beginning, sizeof(beginning), &bytes, NULL);
    }
    CloseHandle(handle);
}
