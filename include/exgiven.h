/*===========================================================================
  exgiven.h -- how ExCompat learns that ExSpoof has given a program its
               Windows version for this very run.

  ExSpoof writes the version into the program's process before the program
  runs. A moment later ExCompat, which is in every program, looks what is known
  about it: an entry for the program's name (HKLM\SOFTWARE\ExWrapper\AppCompat),
  a layer saved for its path. Those are for whoever starts the program just so;
  running it with ExSpoof is a choice for this run, and has the last word. It
  matters most for names that many programs have: an entry for one setup.exe is
  not about the next one.

  So ExSpoof leaves a sign that ExCompat finds: an event with the process's
  number in its name, which exists as long as ExSpoof waits for the program. (A
  word in the program's environment would do as well, but the programs it starts
  would inherit it.)

  Freestanding, shared by modules/exspoof and modules/excompat.
===========================================================================*/
#ifndef EXWRAPPER_EXGIVEN_H
#define EXWRAPPER_EXGIVEN_H

#include "excore.h"

#define EX_GIVEN_EVENT_NAME_CAPACITY  40

/* The event's name for a process. */
static __inline void ExGivenEventName(DWORD processId, WCHAR name[EX_GIVEN_EVENT_NAME_CAPACITY])
{
    static const char kBeginning[] = "ExWrapper.VersionGivenTo.";
    WCHAR digits[10];
    ULONG length = 0, count = 0;

    for (; kBeginning[length] != 0; length++) name[length] = (WCHAR)(BYTE)kBeginning[length];
    do { digits[count++] = (WCHAR)('0' + processId % 10); processId /= 10; } while (processId != 0);
    while (count != 0) name[length++] = digits[--count];
    name[length] = 0;
}

#endif /* EXWRAPPER_EXGIVEN_H */
