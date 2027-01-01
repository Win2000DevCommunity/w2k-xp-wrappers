/*===========================================================================
  exwbem_namespace.c -- Windows XP's proxy of a WMI namespace (IWbemServices):
                        a program may pass its methods ordinary strings.

  WHY
  ---
  The methods of IWbemServices take BSTRs, strings whose length stands in the
  four bytes before them (SysAllocString). Very many programs, and Windows XP's
  own WMI providers, pass ordinary strings: GetObject(L"Win32_Process", ...),
  ExecQuery(L"WQL", L"SELECT ...", ...). On Windows XP that works. On Windows
  2000 the call that carries the string to the WMI service takes the four bytes
  before it, whatever they are, for its length: the call fails with
  E_OUTOFMEMORY or reads beyond the end of the program's memory. (Windows XP's
  provider of Win32_LocalTime asks for the class __InstanceModificationEvent
  like that; in front of the string in its file stands the address of a
  function, which makes a length of 1.5 GB.)

  WHAT WINDOWS XP DOES (fastprox.dll 5.1.2600.5512, read with its symbols, and
  followed live in a provider with gdb)
  ----------------------------------------------------------------------------
  COM reaches an object in another process through a proxy that the interface's
  proxy class makes. Windows 2000 registers for IWbemServices the class MIDL
  generated (wbemsvc.dll, {7C857801-7381-11CF-884D-00AA004B2E24}). Windows XP
  registers a class of fastprox.dll, {D68AF00A-29CB-43FA-8504-CE99A996D9EA}, that
  makes the same proxy and puts an object of its own (CWbemSvcWrapper) in front,
  which the program gets: each method
      * answers RPC_E_DISCONNECTED once COM has disconnected the proxy;
      * makes a true BSTR of every string (WrapBSTR; NULL stays NULL, no memory
        is WBEM_E_OUT_OF_MEMORY), calls the generated proxy and frees them;
      * for the four methods that return an enumerator, answers
        RPC_X_NULL_REF_POINTER when there is no place for it.
  On the side of the service the class hands COM the generated stub. (With the
  asynchronous methods Windows XP also tells a sink of its own unsecured kind
  which account the service runs under; Windows 2000 has no such sinks.)

  HOW IT IS DONE HERE
  -------------------
  The same class, under Windows XP's identifier, in ExWbem.dll. What every proxy of
  that kind has in common is in exwbem_proxy.c; here are the methods.

  A PROVIDER'S PROCESS THAT HAS ENDED
  -----------------------------------
  Windows 2000's WMI service calls the providers of Windows XP through this proxy,
  too: they are in a process of their own (exwmiprv.c). The sinks it gives them go
  through exwbem_sinks.c, which sees to it that a request ends with the process.

  QUERIES WITH LIKE
  -----------------
  The service has none; the four methods with a query go through exwbem_query.c and
  exwbem_answers.c.

  FILTERS OF PERMANENT SUBSCRIPTIONS
  ----------------------------------
  They have two properties more for a program of Windows XP's time than for the service:
  whatever may bring filters or their class goes through exwbem_filterobjects.c, and so
  does an instance on its way to the service. (One exception: an object that has been asked
  for with a call result, IWbemCallResult, comes as the service has it.)

  CLASSES OF EVENTS
  -----------------
  A program with a provider of its own can write into its events who may get them, when their
  class has the property for it: the one it asks for has (exwbem_eventclasses.c). A class the
  program makes from it goes to the service without (exwbem_writtenclass.c).

  THE PERFORMANCE CLASSES
  -----------------------
  A class or an instance that has been written, and a class that has been deleted,
  is told to exwbem_performance.c, which waits for those of one program.
===========================================================================*/
#include "exwbem.h"

__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);

#define RPC_X_NULL_REF_POINTER_       ((HRESULT)0x800706F4L)

/* The generated proxy's IWbemServices behind ours; NULL once COM has disconnected it. */
static WBEM_SERVICES *GeneratedOf(WBEM_SERVICES *self)
{
    return (WBEM_SERVICES *)ExwbemProxyOf(self)->Generated;
}

/* A string of the program's as a true BSTR. */
static HRESULT CopyText(BSTR text, BSTR *copy)
{
    *copy = NULL;
    if (text == NULL) return S_OK_;
    *copy = SysAllocString(text);
    return *copy != NULL ? S_OK_ : WBEM_E_OUT_OF_MEMORY_;
}

/* Both strings of a call; what was copied is freed when the other cannot be. */
static HRESULT CopyTexts(BSTR first, BSTR second, BSTR *firstCopy, BSTR *secondCopy)
{
    HRESULT result = CopyText(first, firstCopy);
    *secondCopy = NULL;
    if (EXWMI_FAILED(result)) return result;
    result = CopyText(second, secondCopy);
    if (EXWMI_FAILED(result)) SysFreeString(*firstCopy);
    return result;
}

static HRESULT WINAPI ServicesOpenNamespace(WBEM_SERVICES *self, BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened,
                                            PVOID *callResult)
{
    WBEM_SERVICES *generated = GeneratedOf(self);
    HRESULT result;
    BSTR copy;
    if (generated == NULL) return RPC_E_DISCONNECTED_;
    result = CopyText(name, &copy);
    if (EXWMI_FAILED(result)) return result;
    result = generated->Methods->OpenNamespace(generated, copy, flags, context, opened, callResult);
    SysFreeString(copy);
    return result;
}

static HRESULT WINAPI ServicesCancelAsyncCall(WBEM_SERVICES *self, PVOID sink)
{
    WBEM_SERVICES *generated = GeneratedOf(self);
    COM_UNKNOWN *handedOut;
    HRESULT result;
    if (generated == NULL) return RPC_E_DISCONNECTED_;
    handedOut = (COM_UNKNOWN *)ExwbemFindHandedOut(ExwbemProxyOf(self), sink);
    result = generated->Methods->CancelAsyncCall(generated, handedOut != NULL ? handedOut : sink);
    if (handedOut != NULL) handedOut->Methods->Release(handedOut);
    result = ExwbemCancelLikeQueries(generated, sink, result);
    return result == WBEM_E_NOT_FOUND_ ? S_OK_ : result;        /* what has ended already: Windows XP's service does not mind */
}

static HRESULT WINAPI ServicesQueryObjectSink(WBEM_SERVICES *self, LONG flags, PVOID *sink)
{
    WBEM_SERVICES *generated = GeneratedOf(self);
    return generated != NULL ? generated->Methods->QueryObjectSink(generated, flags, sink) : RPC_E_DISCONNECTED_;
}

static HRESULT WINAPI ServicesGetObject(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult)
{
    WBEM_SERVICES *generated = GeneratedOf(self);
    HRESULT result;
    BSTR copy;
    if (generated == NULL) return RPC_E_DISCONNECTED_;
    if (object != NULL) *object = NULL;
    result = CopyText(path, &copy);
    if (EXWMI_FAILED(result)) return result;
    result = generated->Methods->GetObject(generated, copy, flags, context, object, callResult);
    if (EXWMI_SUCCEEDED(result) && object != NULL && *object != NULL && g_hasOwnProvider) ExwbemCompleteEventClass((WBEM_OBJECT *)*object);
    if (EXWMI_SUCCEEDED(result) && object != NULL && *object != NULL && ExwbemNamesFilters(copy)) {
        WBEM_OBJECT *services = (WBEM_OBJECT *)*object, *filter = ExwbemShowFilter(services);
        if (filter != NULL) {
            services->Methods->Release(services);
            *object = filter;
        }
    }
    SysFreeString(copy);
    return result;
}

/* What a method has at its end: a sink, a place for the call's result, which may
   be missing, or a place for an enumerator, which may not. */
#define IS_SINK                       0
#define MAY_BE_NULL                   1
#define MUST_BE_THERE                 2
/* ... before and after the call: a sink goes through exwbem_sinks.c. */
#define TO_PASS(lastRule, last)       (lastRule == IS_SINK ? ExwbemHandOutSink(ExwbemProxyOf(self), last) : (PVOID)(last))
#define PASSED(lastRule, passed, last, result) do { if (lastRule == IS_SINK) ExwbemSinkIsOut(passed, last, result); } while (0)

/* PutClass, PutInstance and their asynchronous forms have no string. `forService`: what is
   written instead of the program's object. */
#define NOBODY(what)                          ((void)0)
#define METHOD_WITHOUT_A_STRING(method, lastType, lastRule, forService, tell) \
static HRESULT WINAPI Services##method(WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, lastType last) \
{ \
    WBEM_SERVICES *generated = GeneratedOf(self); \
    WBEM_OBJECT *stored = NULL; \
    HRESULT result; \
    PVOID passed; \
    if (generated == NULL) return RPC_E_DISCONNECTED_; \
    result = forService(generated, (WBEM_OBJECT *)object, &stored); \
    if (EXWMI_FAILED(result)) return result; \
    passed = TO_PASS(lastRule, last); \
    result = generated->Methods->method(generated, stored != NULL ? stored : object, flags, context, (lastType)passed); \
    PASSED(lastRule, passed, last, result); \
    if (stored != NULL) stored->Methods->Release(stored); \
    if (EXWMI_SUCCEEDED(result)) tell(object); \
    return result; \
}
METHOD_WITHOUT_A_STRING(PutClass,               PVOID *, MAY_BE_NULL, ExwbemStoredClass,  ExwbemClassIsWritten)
METHOD_WITHOUT_A_STRING(PutClassAsync,          PVOID,   IS_SINK,     ExwbemStoredClass,  NOBODY)
METHOD_WITHOUT_A_STRING(PutInstance,            PVOID *, MAY_BE_NULL, ExwbemStoredFilter, ExwbemInstanceIsWritten)
METHOD_WITHOUT_A_STRING(PutInstanceAsync,       PVOID,   IS_SINK,     ExwbemStoredFilter, NOBODY)

/* The methods with one string: a class or an object. */
#define METHOD_WITH_ONE_STRING(method, lastType, lastRule, tell) \
static HRESULT WINAPI Services##method(WBEM_SERVICES *self, BSTR text, LONG flags, PVOID context, lastType last) \
{ \
    WBEM_SERVICES *generated = GeneratedOf(self); \
    HRESULT result; \
    PVOID passed; \
    BSTR copy; \
    if (generated == NULL) return RPC_E_DISCONNECTED_; \
    if (lastRule == MUST_BE_THERE && last == NULL) return RPC_X_NULL_REF_POINTER_; \
    result = CopyText(text, &copy); \
    if (EXWMI_FAILED(result)) return result; \
    passed = TO_PASS(lastRule, last); \
    result = generated->Methods->method(generated, copy, flags, context, (lastType)passed); \
    PASSED(lastRule, passed, last, result); \
    if (EXWMI_SUCCEEDED(result)) tell(copy); \
    SysFreeString(copy); \
    return result; \
}
METHOD_WITH_ONE_STRING(DeleteClass,             PVOID *, MAY_BE_NULL,   ExwbemClassIsDeleted)
METHOD_WITH_ONE_STRING(DeleteClassAsync,        PVOID,   IS_SINK,       NOBODY)
METHOD_WITH_ONE_STRING(DeleteInstance,          PVOID *, MAY_BE_NULL,   NOBODY)
METHOD_WITH_ONE_STRING(DeleteInstanceAsync,     PVOID,   IS_SINK,       NOBODY)

/* ... and those whose answers go through exwbem_answers.c on their way to the program. */
#define METHOD_WITH_ANSWERS(method, lastType, lastRule) \
static HRESULT WINAPI Services##method(WBEM_SERVICES *self, BSTR text, LONG flags, PVOID context, lastType last) \
{ \
    WBEM_SERVICES *generated = GeneratedOf(self); \
    QUERY_CALL call; \
    HRESULT result; \
    PVOID passed; \
    BSTR copy; \
    if (generated == NULL) return RPC_E_DISCONNECTED_; \
    if (lastRule == MUST_BE_THERE && last == NULL) return RPC_X_NULL_REF_POINTER_; \
    result = CopyText(text, &copy); \
    if (EXWMI_FAILED(result)) return result; \
    result = ExwbemBeforeRequest(&call, copy, lastRule == IS_SINK ? (PVOID)last : NULL); \
    if (EXWMI_SUCCEEDED(result)) { \
        passed = lastRule == IS_SINK ? TO_PASS(IS_SINK, call.Passed) : (PVOID)last; \
        result = generated->Methods->method(generated, copy, flags, context, (lastType)passed); \
        PASSED(lastRule, passed, call.Passed, result); \
        result = ExwbemAfterQuery(&call, result, lastRule == IS_SINK ? NULL : (PVOID *)last); \
    } \
    SysFreeString(copy); \
    return result; \
}
METHOD_WITH_ANSWERS(GetObjectAsync,             PVOID,   IS_SINK)
METHOD_WITH_ANSWERS(CreateClassEnum,            PVOID *, MUST_BE_THERE)
METHOD_WITH_ANSWERS(CreateClassEnumAsync,       PVOID,   IS_SINK)
METHOD_WITH_ANSWERS(CreateInstanceEnum,         PVOID *, MUST_BE_THERE)
METHOD_WITH_ANSWERS(CreateInstanceEnumAsync,    PVOID,   IS_SINK)

/* The four queries: a language and a query. */
#define METHOD_WITH_A_QUERY(method, lastType, lastRule) \
static HRESULT WINAPI Services##method(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, lastType last) \
{ \
    WBEM_SERVICES *generated = GeneratedOf(self); \
    BSTR languageCopy, queryCopy; \
    QUERY_CALL call; \
    HRESULT result; \
    PVOID passed; \
    if (generated == NULL) return RPC_E_DISCONNECTED_; \
    if (lastRule == MUST_BE_THERE && last == NULL) return RPC_X_NULL_REF_POINTER_; \
    result = CopyTexts(language, query, &languageCopy, &queryCopy); \
    if (EXWMI_FAILED(result)) return result; \
    result = ExwbemBeforeQuery(&call, languageCopy, &queryCopy, flags, lastRule == IS_SINK ? (PVOID)last : NULL); \
    if (EXWMI_SUCCEEDED(result)) { \
        passed = lastRule == IS_SINK ? TO_PASS(IS_SINK, call.Passed) : (PVOID)last; \
        result = generated->Methods->method(generated, languageCopy, queryCopy, flags, context, (lastType)passed); \
        PASSED(lastRule, passed, call.Passed, result); \
        result = ExwbemAfterQuery(&call, result, lastRule == IS_SINK ? NULL : (PVOID *)last); \
    } \
    SysFreeString(queryCopy); \
    SysFreeString(languageCopy); \
    return result; \
}
METHOD_WITH_A_QUERY(ExecQuery,                  PVOID *, MUST_BE_THERE)
METHOD_WITH_A_QUERY(ExecQueryAsync,             PVOID,   IS_SINK)
METHOD_WITH_A_QUERY(ExecNotificationQuery,      PVOID *, MUST_BE_THERE)
METHOD_WITH_A_QUERY(ExecNotificationQueryAsync, PVOID,   IS_SINK)

static HRESULT WINAPI ServicesExecMethod(WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input,
                                         PVOID *output, PVOID *callResult)
{
    WBEM_SERVICES *generated = GeneratedOf(self);
    BSTR pathCopy, methodCopy;
    HRESULT result;
    if (generated == NULL) return RPC_E_DISCONNECTED_;
    result = CopyTexts(path, method, &pathCopy, &methodCopy);
    if (EXWMI_FAILED(result)) return result;
    result = generated->Methods->ExecMethod(generated, pathCopy, methodCopy, flags, context, input, output, callResult);
    SysFreeString(methodCopy);
    SysFreeString(pathCopy);
    return result;
}

static HRESULT WINAPI ServicesExecMethodAsync(WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input,
                                              PVOID sink)
{
    WBEM_SERVICES *generated = GeneratedOf(self);
    BSTR pathCopy, methodCopy;
    HRESULT result;
    PVOID passed;
    if (generated == NULL) return RPC_E_DISCONNECTED_;
    result = CopyTexts(path, method, &pathCopy, &methodCopy);
    if (EXWMI_FAILED(result)) return result;
    passed = TO_PASS(IS_SINK, sink);
    result = generated->Methods->ExecMethodAsync(generated, pathCopy, methodCopy, flags, context, input, passed);
    PASSED(IS_SINK, passed, sink, result);
    SysFreeString(methodCopy);
    SysFreeString(pathCopy);
    return result;
}

static const WBEM_SERVICES_METHODS kServicesMethods = {
    (HRESULT (WINAPI *)(WBEM_SERVICES *, const EXWMI_GUID *, PVOID *))ExwbemProxyQueryInterface,
    (ULONG (WINAPI *)(WBEM_SERVICES *))ExwbemProxyAddRef, (ULONG (WINAPI *)(WBEM_SERVICES *))ExwbemProxyRelease,
    ServicesOpenNamespace, ServicesCancelAsyncCall, ServicesQueryObjectSink,
    ServicesGetObject, ServicesGetObjectAsync,
    ServicesPutClass, ServicesPutClassAsync, ServicesDeleteClass, ServicesDeleteClassAsync,
    ServicesCreateClassEnum, ServicesCreateClassEnumAsync,
    ServicesPutInstance, ServicesPutInstanceAsync, ServicesDeleteInstance, ServicesDeleteInstanceAsync,
    ServicesCreateInstanceEnum, ServicesCreateInstanceEnumAsync,
    ServicesExecQuery, ServicesExecQueryAsync, ServicesExecNotificationQuery, ServicesExecNotificationQueryAsync,
    ServicesExecMethod, ServicesExecMethodAsync
};

/* The class, under Windows XP's identifier. */
const FRONTED_INTERFACE g_frontedNamespace = {
    EXWMI_IID_WBEM_SERVICES,
    { 0xD68AF00A, 0x29CB, 0x43FA, { 0x85, 0x04, 0xCE, 0x99, 0xA9, 0x96, 0xD9, 0xEA } },
    &kServicesMethods,
    L"{9556DC99-828C-11CF-A37E-00AA003240C7}", L"{D68AF00A-29CB-43FA-8504-CE99A996D9EA}",
    L"Windows XP's proxy of a WMI namespace (ExWrapper)"
};
