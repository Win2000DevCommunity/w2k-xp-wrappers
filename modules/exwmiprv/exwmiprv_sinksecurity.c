/*===========================================================================
  exwmiprv_sinksecurity.c -- who may get the events of a provider's sink
                             (Windows XP's IWbemEventSink::SetSinkSecurity).

  WHAT WINDOWS XP DOES (esscli.dll and wbemess.dll 5.1.2600.5512, read with their
  symbols: CFilterProxy::SetSinkSecurity, CProviderSinkServer::DeliverOneEvent)
  ----------------------------------------------------------------------------
  A provider can say of a sink who may get what it gives to it, by a security
  descriptor with an owner and a group. It goes to WMI's service with every event of
  that sink, and there an event is for those only whom the descriptor grants
  WBEM_RIGHT_SUBSCRIBE. An event with a SECURITY_DESCRIPTOR of its own has that
  only when its sink has none. A part of a sink (GetRestrictedSink) has its own or
  none, not that of the whole.

  HOW IT IS DONE HERE
  -------------------
  Windows 2000's way to the service has no room for a descriptor beside an event, but
  the event can have it: as its SECURITY_DESCRIPTOR, a property such an event is given
  here (modules/exwbem/exwbem_eventclasses.c). ExWbem.dll looks at it in the service
  (exwbem_eventaccess.c). So whoever gets the event also sees the descriptor; on
  Windows XP only one that the event itself has had.
  An event that cannot be given it goes to nobody.
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiclient.h"
#include "../exwbem/exwbem_wider.h"

__declspec(dllimport) BOOL  WINAPI IsValidSecurityDescriptor(const void *descriptor);
__declspec(dllimport) DWORD WINAPI GetSecurityDescriptorLength(const void *descriptor);

#define SE_SELF_RELATIVE_               0x8000u

/* What a descriptor in one piece begins with (SECURITY_DESCRIPTOR_RELATIVE). */
typedef struct { BYTE Revision, Alignment; WORD Control; DWORD OwnerAt, GroupAt, SystemListAt, ListAt; } DESCRIPTOR_HEAD;

/* One that a provider has set. It is never changed, only replaced: a thread that sends
   events with it keeps it as long as it needs it. */
struct _SINK_DESCRIPTOR {
    LONG volatile References;
    DWORD         Bytes;                        /* they follow */
};

static void ReleaseDescriptor(SINK_DESCRIPTOR *descriptor)
{
    if (descriptor != NULL && InterlockedDecrement(&descriptor->References) == 0) HeapFree(GetProcessHeap(), 0, descriptor);
}

void BeginSinkSecurity(SINK_SECURITY *security)
{
    InitializeCriticalSection(security->Lock);
    security->Descriptor = NULL;
}

void EndSinkSecurity(SINK_SECURITY *security)
{
    ReleaseDescriptor(security->Descriptor);
    DeleteCriticalSection(security->Lock);
}

/* No bytes: everybody may have the events, or whom each event names itself. */
static BOOL IsDescriptor(LONG bytes, const BYTE *descriptor)
{
    const DESCRIPTOR_HEAD *head = (const DESCRIPTOR_HEAD *)descriptor;
    if (bytes <= 0) return bytes == 0 && descriptor == NULL;
    return IsValidSecurityDescriptor(descriptor) && (head->Control & SE_SELF_RELATIVE_) != 0 && head->OwnerAt != 0 && head->GroupAt != 0 &&
           GetSecurityDescriptorLength(descriptor) == (DWORD)bytes;
}

HRESULT SetSinkDescriptor(SINK_SECURITY *security, LONG bytes, const BYTE *descriptor)
{
    SINK_DESCRIPTOR *given = NULL, *former;
    if (!IsDescriptor(bytes, descriptor)) return WBEM_E_INVALID_PARAMETER_;
    if (bytes != 0) {
        given = (SINK_DESCRIPTOR *)HeapAlloc(GetProcessHeap(), 0, sizeof(*given) + (DWORD)bytes);
        if (given == NULL) return WBEM_E_OUT_OF_MEMORY_;
        given->References = 1;
        given->Bytes = (DWORD)bytes;
        ExWmiCopyBytes(given + 1, descriptor, given->Bytes);
    }
    EnterCriticalSection(security->Lock);
    former = security->Descriptor;
    security->Descriptor = given;
    LeaveCriticalSection(security->Lock);
    ReleaseDescriptor(former);
    return S_OK_;
}

/* New events like these, with the descriptor. */
static HRESULT MakeProtected(LONG count, WBEM_OBJECT **events, const SINK_DESCRIPTOR *descriptor, WBEM_OBJECT **made)
{
    HRESULT result = S_OK_;
    LONG index;
    for (index = 0; index < count && EXWMI_SUCCEEDED(result); index++) {
        if (events[index] == NULL) return WBEM_E_INVALID_PARAMETER_;
        made[index] = ExwbemWiderEvent(events[index]);
        if (made[index] == NULL) return WBEM_E_OUT_OF_MEMORY_;
        result = ExWmiPutBytes(made[index], L"SECURITY_DESCRIPTOR", (const BYTE *)(descriptor + 1), descriptor->Bytes);
    }
    return result;
}

HRESULT IndicateSecurely(SINK_SECURITY *security, WBEM_OBJECT_SINK *sink, LONG count, WBEM_OBJECT **events)
{
    SINK_DESCRIPTOR *descriptor;
    WBEM_OBJECT **made;
    LONG index;
    HRESULT result;
    EnterCriticalSection(security->Lock);
    descriptor = security->Descriptor;
    if (descriptor != NULL) InterlockedIncrement(&descriptor->References);
    LeaveCriticalSection(security->Lock);
    if (descriptor == NULL) return sink->Methods->Indicate(sink, count, events);
    if (count < 1 || events == NULL) {
        ReleaseDescriptor(descriptor);
        return WBEM_E_INVALID_PARAMETER_;
    }
    made = (WBEM_OBJECT **)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, (SIZE_T)count * sizeof(*made));
    result = made != NULL ? MakeProtected(count, events, descriptor, made) : WBEM_E_OUT_OF_MEMORY_;
    if (EXWMI_SUCCEEDED(result)) result = sink->Methods->Indicate(sink, count, made);
    for (index = 0; made != NULL && index < count; index++) if (made[index] != NULL) made[index]->Methods->Release(made[index]);
    if (made != NULL) HeapFree(GetProcessHeap(), 0, made);
    ReleaseDescriptor(descriptor);
    return result;
}
