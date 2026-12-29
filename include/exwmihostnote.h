/*===========================================================================
  exwmihostnote.h -- the note a WMI provider host (ExWmiPrv.exe, modules/exwmiprv)
                     leaves in the registry as long as it runs.

  The host makes the key when it begins and deletes it when it ends in good order: nobody
  needs it any more, or the WMI service has ended. A key that outlives its host says that
  the host was ended, by an error of a provider or by somebody, and that the WMI service
  may have queries for events which nobody serves now: it tells each only once.
  A host that finds such a key makes it its own and says in it that it may not know all
  queries. The key does not outlive the system's run (REG_OPTION_VOLATILE).
      exwmiprv.c             the host itself
      exsvchost_wmihost.c    ExWrapper's service has the WMI service tell all queries anew
                             in both cases
===========================================================================*/
#ifndef EXWMIHOSTNOTE_H
#define EXWMIHOSTNOTE_H

#include "excore.h"

#define EXWMI_HOST_NOTE_KEY             L"SOFTWARE\\ExWrapper\\WmiProviderHostRuns"
#define EXWMI_HOST_NOTE_VALUE           L"Process"

/* The value, REG_BINARY. A number of a process is used again, but not with the same time of
   birth (GetProcessTimes). */
typedef struct {
    DWORD ProcessId, StartedLow, StartedHigh;
    DWORD MissesQueries;        /* not 0: there may be queries it has not been told of. ExWrapper's
                                   service puts 0 here when they have been told anew. */
} EXWMI_HOST_NOTE;

static __inline BOOL ExIsSameWmiHost(const EXWMI_HOST_NOTE *one, const EXWMI_HOST_NOTE *other)
{
    return one->ProcessId == other->ProcessId && one->StartedLow == other->StartedLow && one->StartedHigh == other->StartedHigh;
}

#endif /* EXWMIHOSTNOTE_H */
