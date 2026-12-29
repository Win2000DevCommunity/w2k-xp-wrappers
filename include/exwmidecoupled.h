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
===========================================================================*/
#ifndef EXWMIDECOUPLED_H
#define EXWMIDECOUPLED_H

#include "exwmi.h"

#define DECOUPLED_NAMESPACE             L"root\\cimv2"
#define DECOUPLED_CLASS                 L"ExWrapper_DecoupledProviders"
#define DECOUPLED_REGISTER              L"Register"
#define DECOUPLED_UNREGISTER            L"Unregister"
#define DECOUPLED_REQUESTER             L"__ExWrapper_Requester"        /* in a request's context */

/* The class Windows XP's service serves such a provider with, which the registrations
   of the .NET Framework name; those written for Windows XP leave it out. */
#define EXWMI_CLSID_DECOUPLED_PROVIDER  { 0x54D8502C, 0x527D, 0x43F7, { 0xA5, 0x06, 0xA9, 0xDA, 0x07, 0x5E, 0x22, 0x9C } }
#define DECOUPLED_PROVIDER_CLASS_TEXT   L"{54D8502C-527D-43F7-A506-A9DA075E229C}"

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
