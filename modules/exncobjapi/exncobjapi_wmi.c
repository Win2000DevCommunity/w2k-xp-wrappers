/*===========================================================================
  exncobjapi_wmi.c -- whether the WMI service runs, and since when.

  WHY
  ---
  A program may send events before WMI has started: services do when Windows starts.
  Somebody who always listens (a "permanent subscription") is to get them. WMI starts
  the providers such a one needs right after its own start; when none has come by then,
  nobody listens, and the events need not be kept.

  WHAT WINDOWS XP DOES
  --------------------
  Its event system sets an event of its own when it is ready, WBEM_ESS_OPEN_FOR_BUSINESS,
  and the library waits for that. (A program that connects later than that never
  leaves the state "not yet ready", a slip in CConnection::StartWaitWMIInitThread.)

  HOW IT IS DONE HERE
  -------------------
  Windows 2000's service has nothing of the kind for its event system, but one for
  itself, made when its start is done and gone when it ends, for every process to see
  (include/exwmiruns.h). Since when it runs its process tells.
===========================================================================*/
#include "excore.h"
#include "exncobjapi.h"
#include "exwmiruns.h"

__declspec(dllimport) void    WINAPI GetSystemTimeAsFileTime(LONGLONG *time);
__declspec(dllimport) INT     WINAPI CompareStringW(DWORD locale, DWORD flags, LPCWSTR first, INT firstLength, LPCWSTR second, INT secondLength);
__declspec(dllimport) LONG    WINAPI NtQuerySystemInformation(DWORD informationClass, PVOID information, DWORD bytes, DWORD *needed);

#define SYSTEM_PROCESS_INFORMATION_     5u              /* the information's class */
#define STATUS_INFO_LENGTH_MISMATCH_    ((LONG)0xC0000004L)
#define LOCALE_SYSTEM_DEFAULT_          0x0800u
#define NORM_IGNORECASE_                1u
#define CSTR_EQUAL_                     2
#define FIRST_LIST_BYTES                0x10000u
#define LONGEST_LIST_BYTES              0x400000u
#define FILE_TIMES_IN_MILLISECOND       10000
#define LONGEST_AGE_MS                  600000u         /* more than anybody asks for */

BOOL IsWmiLoaded(void) { return ExIsWmiRunning(); }

typedef struct {                                        /* SYSTEM_PROCESS_INFORMATION, its beginning */
    DWORD    NextPlace;                                 /* from this one's; 0: the last */
    DWORD    ThreadCount;
    LONGLONG Reserved[3];
    LONGLONG Created, UserTime, KernelTime;
    USHORT   NameBytes, NameRoom;
    LPCWSTR  Name;                                      /* no NUL behind it; NULL: the idle process */
} RUNNING_PROCESS;

static LONGLONG BirthOfWmi(const BYTE *list)
{
    static const WCHAR program[] = L"winmgmt.exe";
    for (;;) {
        const RUNNING_PROCESS *process = (const RUNNING_PROCESS *)list;
        if (process->Name != NULL && CompareStringW(LOCALE_SYSTEM_DEFAULT_, NORM_IGNORECASE_, process->Name, process->NameBytes / sizeof(WCHAR),
                                                    program, sizeof(program) / sizeof(program[0]) - 1) == CSTR_EQUAL_) return process->Created;
        if (process->NextPlace == 0) return 0;
        list += process->NextPlace;
    }
}

DWORD AgeOfWmi(void)
{
    LONGLONG now, born = 0;
    DWORD bytes;
    for (bytes = FIRST_LIST_BYTES; bytes <= LONGEST_LIST_BYTES; bytes *= 2) {
        BYTE *list = (BYTE *)Take(bytes);
        LONG status = list != NULL ? NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION_, list, bytes, NULL) : -1;
        if (status >= 0) born = BirthOfWmi(list);
        Give(list);
        if (status != STATUS_INFO_LENGTH_MISMATCH_) break;
    }
    GetSystemTimeAsFileTime(&now);
    if (born == 0 || now < born) return 0;                      /* the clock may have been set back */
    if (now - born >= (LONGLONG)LONGEST_AGE_MS * FILE_TIMES_IN_MILLISECOND) return LONGEST_AGE_MS;
    return (DWORD)((now - born) >> 3) / (FILE_TIMES_IN_MILLISECOND >> 3);       /* in 32 bits, now that it fits */
}
