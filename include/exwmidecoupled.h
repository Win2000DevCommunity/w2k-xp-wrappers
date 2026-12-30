/*===========================================================================
  exwmidecoupled.h -- how a program that has a WMI provider of its own
                      (ExWbem.dll, modules/exwbem/exwbem_registrar.c) and the
                      provider host (ExWmiPrv.exe, modules/exwmiprv/
                      exwmiprv_clients.c) come together.

  The program cannot find the host by itself: COM would start another one for its
  own user. The WMI service can, and it knows who asks. So the host has a class with
  two methods (modules/exwmiprv/xpdecoupled.mof):

      Register     Scope       the provider's namespace
                   Provider    the name of its registration there
                   ProcessId   the program
                   User, Locale   what the provider gets at its start
                   Reference   a reference to the provider's object, as
                               CoMarshalInterface writes it: IID_IUnknown,
                               MSHCTX_LOCAL, MSHLFLAGS_TABLESTRONG
                   Id          the answer: the registration's number
      Unregister   Id

  An error is the call's result.

  With every request the host tells the provider who asks: a named value in the
  request's context is the handle, in the program's process, to a copy of the token of
  the one who does (exwmiprv_requester.c, modules/exwbem/exwbem_requester.c).
  Whether somebody may listen to its events (IWbemEventProviderSecurity) the provider is
  asked without a context: there the handle stands in the place of a SID.
===========================================================================*/
#ifndef EXWMIDECOUPLED_H
#define EXWMIDECOUPLED_H

#include "exwmi.h"

#define DECOUPLED_NAMESPACE             L"root\\cimv2"
#define DECOUPLED_CLASS                 L"ExWrapper_DecoupledProviders"
#define DECOUPLED_REGISTER              L"Register"
#define DECOUPLED_UNREGISTER            L"Unregister"
#define DECOUPLED_REQUESTER             L"__ExWrapper_Requester"        /* in a request's context */

/* IWbemEventProviderSecurity::AccessCheck names the maker of a permanent subscription by his
   SID, and everybody else is the client of the call. The call to a program is the host's. So
   these bytes stand in the place of the SID: with them the object in front of the provider
   makes the right one the client. No SID begins with them. */
typedef struct {
    DWORD Signature;
    DWORD Token;                                                        /* the client's: the handle in the program's process; 0: none */
    BYTE  Sid[SID_BYTES_AT_MOST];                                       /* the maker's, as long as there are bytes; or not there */
} DECOUPLED_LISTENER;
#define DECOUPLED_LISTENER_SIGNATURE    0x4C575845u                     /* "EXWL"; the first byte of a SID is 1 */
#define DECOUPLED_LISTENER_BYTES(sidBytes) ((LONG)(2 * sizeof(DWORD)) + (sidBytes))

/* The class Windows XP's service serves such a provider with, which the registrations
   of the .NET Framework name; those written for Windows XP leave it out. */
#define EXWMI_CLSID_DECOUPLED_PROVIDER  { 0x54D8502C, 0x527D, 0x43F7, { 0xA5, 0x06, 0xA9, 0xDA, 0x07, 0x5E, 0x22, 0x9C } }
#define DECOUPLED_PROVIDER_CLASS_TEXT   L"{54D8502C-527D-43F7-A506-A9DA075E229C}"

/* What a program registers its provider with: IWbemDecoupledBasicEventProvider, for one that
   gives events and has no object of its own for them. IWbemDecoupledRegistrar is the first two
   methods of it. */
typedef struct _DECOUPLED_EVENTS DECOUPLED_EVENTS;
typedef struct {
    EXWMI_UNKNOWN_METHODS(DECOUPLED_EVENTS);
    HRESULT (WINAPI *Register)(DECOUPLED_EVENTS *self, LONG flags, PVOID context, LPCWSTR user, LPCWSTR locale, LPCWSTR scope,
                               LPCWSTR registration, COM_UNKNOWN *provider);
    HRESULT (WINAPI *UnRegister)(DECOUPLED_EVENTS *self);
    HRESULT (WINAPI *GetSink)(DECOUPLED_EVENTS *self, LONG flags, PVOID context, WBEM_OBJECT_SINK **sink);
    HRESULT (WINAPI *GetService)(DECOUPLED_EVENTS *self, LONG flags, PVOID context, WBEM_SERVICES **services);
} DECOUPLED_EVENTS_METHODS;
struct _DECOUPLED_EVENTS { const DECOUPLED_EVENTS_METHODS *Methods; };
#define EXWMI_IID_DECOUPLED_REGISTRAR   { 0x1005CBCF, 0xE64F, 0x4646, { 0xBC, 0xD3, 0x3A, 0x08, 0x9D, 0x8A, 0x84, 0xB4 } }
#define EXWMI_IID_DECOUPLED_EVENTS      { 0x86336D20, 0xCA11, 0x4786, { 0x9E, 0xF1, 0xBC, 0x8A, 0x94, 0x6B, 0x42, 0xFC } }
#define EXWMI_CLSID_DECOUPLED_REGISTRAR { 0x4CFC7932, 0x0F9D, 0x4BEF, { 0x9C, 0x32, 0x8E, 0xA2, 0xA6, 0xB5, 0x6F, 0xCB } }
#define EXWMI_CLSID_DECOUPLED_EVENTS    { 0xF5F75737, 0x2843, 0x4F22, { 0x93, 0x3D, 0xC7, 0x6A, 0x97, 0xCD, 0xA6, 0x2F } }

/* Windows XP's results. */
#define WBEM_E_FAILED_                  ((HRESULT)0x80041001L)
#define WBEM_E_ACCESS_DENIED_           ((HRESULT)0x80041003L)
#define WBEM_E_PROVIDER_FAILURE_        ((HRESULT)0x80041004L)
#define WBEM_E_INVALID_CLASS_           ((HRESULT)0x80041010L)
#define WBEM_E_PROVIDER_NOT_FOUND_      ((HRESULT)0x80041011L)
#define WBEM_E_ALREADY_REGISTERED_      ((HRESULT)0x80041084L)          /* WBEM_E_PROVIDER_ALREADY_REGISTERED */
#define WBEM_E_NOT_REGISTERED_          ((HRESULT)0x80041085L)          /* WBEM_E_PROVIDER_NOT_REGISTERED     */
#define WBEM_S_SOURCE_NOT_AVAILABLE_    ((HRESULT)0x00040017L)          /* no program has the provider now    */

#endif /* EXWMIDECOUPLED_H */
