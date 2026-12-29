/*===========================================================================
  exwmiclient.h -- WMI in a few calls, for the modules that ask it themselves
                   (core/exwmiclient.c): ExWmiPrv.exe and ExWbem.dll.
===========================================================================*/
#ifndef EXWMICLIENT_H
#define EXWMICLIENT_H

#include "exwmi.h"

/* The modules have no run-time library. */
static __inline void ExWmiCopyBytes(PVOID target, const void *source, DWORD count)
{
    BYTE *to = (BYTE *)target;
    const BYTE *from = (const BYTE *)source;
    while (count-- != 0) *to++ = *from++;
}

/* A namespace, with the identity of the thread. */
HRESULT ExWmiConnect(LPCWSTR namespacePath, WBEM_SERVICES **services);
/* The same for a module that runs in the WMI service itself, past COM: what is asked is
   asked in the service's own name, whoever the thread works for. */
HRESULT ExWmiConnectInside(LPCWSTR namespacePath, WBEM_SERVICES **services);
/* A WQL query, and what it finds one by one: the caller's to release; NULL at the
   end or when the service gives no answer. */
HRESULT ExWmiQuery(WBEM_SERVICES *services, LPCWSTR text, WBEM_ENUMERATOR **found);
WBEM_OBJECT *ExWmiNextFound(WBEM_ENUMERATOR *found);
/* The registration of a provider in a namespace, the instance of __Win32Provider or
   of a class derived from it with this name; NULL when there is none. */
WBEM_OBJECT *ExWmiFindProvider(WBEM_SERVICES *services, LPCWSTR providerName);

/* Properties. A text is the caller's to free, NULL when the object has none; a
   number is `whenMissing` then. */
BSTR    ExWmiText(WBEM_OBJECT *object, LPCWSTR property);
DWORD   ExWmiNumber(WBEM_OBJECT *object, LPCWSTR property, DWORD whenMissing);
HRESULT ExWmiPutText(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR text);
HRESULT ExWmiPutNumber(WBEM_OBJECT *object, LPCWSTR property, DWORD number);
/* A list of bytes, the caller's to free (HeapFree); NULL when the object has none. */
BYTE   *ExWmiBytes(WBEM_OBJECT *object, LPCWSTR property, DWORD *count);
HRESULT ExWmiPutBytes(WBEM_OBJECT *object, LPCWSTR property, const BYTE *bytes, DWORD count);

/* A method of a class: its input to be filled in, and the call, whose output is the
   caller's to release (NULL when it has none; `output` NULL: it is not wanted). */
HRESULT ExWmiMethodInput(WBEM_SERVICES *services, LPCWSTR className, LPCWSTR method, WBEM_OBJECT **input);
HRESULT ExWmiCall(WBEM_SERVICES *services, LPCWSTR className, LPCWSTR method, WBEM_OBJECT *input, WBEM_OBJECT **output);

/* "\\server\root\cimv2", "//./root/cimv2" or "root\cimv2": what is behind the server,
   the caller's to free. Two of them are the same namespace when ExWmiSameName says so. */
BSTR    ExWmiNamespaceOf(LPCWSTR path);

/* Whether a call has come back with this because the other process has ended, or has taken
   the object back. */
BOOL    ExWmiIsProcessGone(HRESULT result);

#endif /* EXWMICLIENT_H */
