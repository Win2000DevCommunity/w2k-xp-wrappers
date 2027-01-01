/*===========================================================================
  exwmi.h -- WMI's COM interfaces, as ExWrapper's own modules use them:
             ExWbem.dll (the locator and the proxy of a namespace),
             ExWmiPrv.exe (the host of Windows XP's providers) and the tests.

  Each interface is a structure whose first field points to its table of
  methods, in the order the interface declares them (wbemcli.idl, wbemprov.idl,
  objidl.idl). Where a module only hands a pointer on, its type is PVOID.
===========================================================================*/
#ifndef EXWMI_H
#define EXWMI_H

#include "excore.h"
#include "exwminame.h"

typedef LONG   HRESULT;
typedef WCHAR *BSTR;                            /* a string with its length in the four bytes before it */
typedef struct _EXWMI_GUID { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } EXWMI_GUID;

#define EXWMI_FAILED(result)            ((HRESULT)(result) < 0)
#define EXWMI_SUCCEEDED(result)         ((HRESULT)(result) >= 0)
#define S_OK_                           ((HRESULT)0x00000000L)
#define S_FALSE_                        ((HRESULT)0x00000001L)
#define E_NOINTERFACE_                  ((HRESULT)0x80004002L)
#define E_POINTER_                      ((HRESULT)0x80004003L)
#define E_UNEXPECTED_                   ((HRESULT)0x8000FFFFL)
#define E_ACCESSDENIED_                 ((HRESULT)0x80070005L)
#define E_OUTOFMEMORY_                  ((HRESULT)0x8007000EL)
#define CLASS_E_NOAGGREGATION_          ((HRESULT)0x80040110L)
#define CLASS_E_CLASSNOTAVAILABLE_      ((HRESULT)0x80040111L)
#define RPC_E_DISCONNECTED_             ((HRESULT)0x80010108L)
#define WBEM_E_NOT_FOUND_               ((HRESULT)0x80041002L)
#define WBEM_E_OUT_OF_MEMORY_           ((HRESULT)0x80041006L)
#define WBEM_E_INVALID_PARAMETER_       ((HRESULT)0x80041008L)
#define WBEM_E_NOT_SUPPORTED_           ((HRESULT)0x8004100CL)
#define WBEM_E_INVALID_NAMESPACE_       ((HRESULT)0x8004100EL)
#define WBEM_E_INVALID_OBJECT_          ((HRESULT)0x8004100FL)
#define WBEM_E_INVALID_QUERY_           ((HRESULT)0x80041017L)
#define WBEM_S_FALSE_                   ((HRESULT)0x00000001L)
#define WBEM_S_SUBJECT_TO_SDS_          ((HRESULT)0x00043003L)  /* EVENT_SECURITY: each event says who may get it */
#define HRESULT_OF_ERROR(error)         ((HRESULT)((error) == 0 ? 0x80004005UL : 0x80070000UL | ((error) & 0xFFFFUL)))
#define SID_BYTES_AT_MOST               68u             /* SECURITY_MAX_SID_SIZE: who somebody is, for EVENT_SECURITY and others */

static __inline BOOL ExWmiSameGuid(const EXWMI_GUID *left, const EXWMI_GUID *right)
{
    const DWORD *a = (const DWORD *)left, *b = (const DWORD *)right;
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

/* IUnknown's three methods, with which every table begins. */
#define EXWMI_UNKNOWN_METHODS(type) \
    HRESULT (WINAPI *QueryInterface)(type *self, const EXWMI_GUID *interfaceId, PVOID *object); \
    ULONG   (WINAPI *AddRef)(type *self); \
    ULONG   (WINAPI *Release)(type *self)

typedef struct _COM_UNKNOWN COM_UNKNOWN;                                /* IUnknown */
typedef struct { EXWMI_UNKNOWN_METHODS(COM_UNKNOWN); } COM_UNKNOWN_METHODS;
struct _COM_UNKNOWN { const COM_UNKNOWN_METHODS *Methods; };

typedef struct _COM_CLASS_FACTORY COM_CLASS_FACTORY;                    /* IClassFactory */
typedef struct {
    EXWMI_UNKNOWN_METHODS(COM_CLASS_FACTORY);
    HRESULT (WINAPI *CreateInstance)(COM_CLASS_FACTORY *self, COM_UNKNOWN *outer, const EXWMI_GUID *interfaceId, PVOID *object);
    HRESULT (WINAPI *LockServer)(COM_CLASS_FACTORY *self, BOOL lock);
} COM_CLASS_FACTORY_METHODS;
struct _COM_CLASS_FACTORY { const COM_CLASS_FACTORY_METHODS *Methods; };

typedef struct _COM_STREAM COM_STREAM;                                  /* IStream, as far as it is needed */
typedef struct {
    EXWMI_UNKNOWN_METHODS(COM_STREAM);
    HRESULT (WINAPI *Read)(COM_STREAM *self, PVOID buffer, ULONG bytes, ULONG *read);
    HRESULT (WINAPI *Write)(COM_STREAM *self, const void *buffer, ULONG bytes, ULONG *written);
    HRESULT (WINAPI *Seek)(COM_STREAM *self, ULONGLONG distance, DWORD from, ULONGLONG *place);
} COM_STREAM_METHODS;
struct _COM_STREAM { const COM_STREAM_METHODS *Methods; };

typedef struct _COM_MARSHAL COM_MARSHAL;                                /* IMarshal: an object that goes by messages of its own */
typedef struct {
    EXWMI_UNKNOWN_METHODS(COM_MARSHAL);
    HRESULT (WINAPI *GetUnmarshalClass)(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved,
                                        DWORD flags, EXWMI_GUID *classId);
    HRESULT (WINAPI *GetMarshalSizeMax)(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved,
                                        DWORD flags, DWORD *bytes);
    HRESULT (WINAPI *MarshalInterface)(COM_MARSHAL *self, COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD context,
                                       PVOID reserved, DWORD flags);
    HRESULT (WINAPI *UnmarshalInterface)(COM_MARSHAL *self, COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID *object);
    HRESULT (WINAPI *ReleaseMarshalData)(COM_MARSHAL *self, COM_STREAM *stream);
    HRESULT (WINAPI *DisconnectObject)(COM_MARSHAL *self, DWORD reserved);
} COM_MARSHAL_METHODS;
struct _COM_MARSHAL { const COM_MARSHAL_METHODS *Methods; };

typedef struct _WBEM_SERVICES WBEM_SERVICES;                            /* IWbemServices: a namespace */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_SERVICES);
    HRESULT (WINAPI *OpenNamespace)(WBEM_SERVICES *self, BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened, PVOID *callResult);
    HRESULT (WINAPI *CancelAsyncCall)(WBEM_SERVICES *self, PVOID sink);
    HRESULT (WINAPI *QueryObjectSink)(WBEM_SERVICES *self, LONG flags, PVOID *sink);
    HRESULT (WINAPI *GetObject)(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult);
    HRESULT (WINAPI *GetObjectAsync)(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *PutClass)(WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID *callResult);
    HRESULT (WINAPI *PutClassAsync)(WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *DeleteClass)(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *callResult);
    HRESULT (WINAPI *DeleteClassAsync)(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *CreateClassEnum)(WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID *enumerator);
    HRESULT (WINAPI *CreateClassEnumAsync)(WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *PutInstance)(WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID *callResult);
    HRESULT (WINAPI *PutInstanceAsync)(WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *DeleteInstance)(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *callResult);
    HRESULT (WINAPI *DeleteInstanceAsync)(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *CreateInstanceEnum)(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *enumerator);
    HRESULT (WINAPI *CreateInstanceEnumAsync)(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *ExecQuery)(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator);
    HRESULT (WINAPI *ExecQueryAsync)(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *ExecNotificationQuery)(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator);
    HRESULT (WINAPI *ExecNotificationQueryAsync)(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *ExecMethod)(WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID *output, PVOID *callResult);
    HRESULT (WINAPI *ExecMethodAsync)(WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID sink);
} WBEM_SERVICES_METHODS;
struct _WBEM_SERVICES { const WBEM_SERVICES_METHODS *Methods; };

/* The value of a property (VARIANT, 16 bytes) and its kinds used here. */
typedef struct _WMI_VALUE {
    WORD Kind, Reserved[3];
    union { LONG Number; BSTR Text; SHORT Truth; PVOID Object; struct _WMI_ARRAY *Array; double Real; float Single; BYTE Bytes[8]; };
} WMI_VALUE;
#define VT_EMPTY_                       0u
#define VT_NULL_                        1u
#define VT_I2_                          2u
#define VT_I4_                          3u
#define VT_R4_                          4u
#define VT_R8_                          5u
#define VT_BSTR_                        8u
#define VT_BOOL_                        11u
#define VT_UNKNOWN_                     13u
#define VT_UI1_                         17u
#define VT_ARRAY_                       0x2000u
typedef struct _WMI_ARRAY {                                             /* SAFEARRAY of one dimension */
    WORD Dimensions, Features; DWORD ElementBytes, Locks; PVOID Data; DWORD Count; LONG LowestIndex;
} WMI_ARRAY;

typedef struct _WBEM_OBJECT WBEM_OBJECT;                                /* IWbemClassObject: a class or an instance */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_OBJECT);
    HRESULT (WINAPI *GetQualifierSet)(WBEM_OBJECT *self, PVOID *qualifiers);
    HRESULT (WINAPI *Get)(WBEM_OBJECT *self, LPCWSTR name, LONG flags, WMI_VALUE *value, LONG *type, LONG *flavor);
    HRESULT (WINAPI *Put)(WBEM_OBJECT *self, LPCWSTR name, LONG flags, WMI_VALUE *value, LONG type);
    HRESULT (WINAPI *Delete)(WBEM_OBJECT *self, LPCWSTR name);
    HRESULT (WINAPI *GetNames)(WBEM_OBJECT *self, LPCWSTR qualifier, LONG flags, WMI_VALUE *value, WMI_ARRAY **names);
    HRESULT (WINAPI *BeginEnumeration)(WBEM_OBJECT *self, LONG flags);
    HRESULT (WINAPI *Next)(WBEM_OBJECT *self, LONG flags, BSTR *name, WMI_VALUE *value, LONG *type, LONG *flavor);
    HRESULT (WINAPI *EndEnumeration)(WBEM_OBJECT *self);
    HRESULT (WINAPI *GetPropertyQualifierSet)(WBEM_OBJECT *self, LPCWSTR property, PVOID *qualifiers);
    HRESULT (WINAPI *Clone)(WBEM_OBJECT *self, WBEM_OBJECT **copy);
    HRESULT (WINAPI *GetObjectText)(WBEM_OBJECT *self, LONG flags, BSTR *text);
    HRESULT (WINAPI *SpawnDerivedClass)(WBEM_OBJECT *self, LONG flags, WBEM_OBJECT **derived);
    HRESULT (WINAPI *SpawnInstance)(WBEM_OBJECT *self, LONG flags, WBEM_OBJECT **instance);
    HRESULT (WINAPI *CompareTo)(WBEM_OBJECT *self, LONG flags, WBEM_OBJECT *other);
    HRESULT (WINAPI *GetPropertyOrigin)(WBEM_OBJECT *self, LPCWSTR name, BSTR *className);
    HRESULT (WINAPI *InheritsFrom)(WBEM_OBJECT *self, LPCWSTR ancestor);
    HRESULT (WINAPI *GetMethod)(WBEM_OBJECT *self, LPCWSTR name, LONG flags, WBEM_OBJECT **input, WBEM_OBJECT **output);
    HRESULT (WINAPI *PutMethod)(WBEM_OBJECT *self, LPCWSTR name, LONG flags, WBEM_OBJECT *input, WBEM_OBJECT *output);
    HRESULT (WINAPI *DeleteMethod)(WBEM_OBJECT *self, LPCWSTR name);
    HRESULT (WINAPI *BeginMethodEnumeration)(WBEM_OBJECT *self, LONG flags);
    HRESULT (WINAPI *NextMethod)(WBEM_OBJECT *self, LONG flags, BSTR *name, WBEM_OBJECT **input, WBEM_OBJECT **output);
    HRESULT (WINAPI *EndMethodEnumeration)(WBEM_OBJECT *self);
    HRESULT (WINAPI *GetMethodQualifierSet)(WBEM_OBJECT *self, LPCWSTR method, PVOID *qualifiers);
    HRESULT (WINAPI *GetMethodOrigin)(WBEM_OBJECT *self, LPCWSTR name, BSTR *className);
} WBEM_OBJECT_METHODS;
struct _WBEM_OBJECT { const WBEM_OBJECT_METHODS *Methods; };

/* The qualifiers of a class, of a property or of a method. */
typedef struct _QUALIFIER_SET QUALIFIER_SET;                            /* IWbemQualifierSet */
typedef struct {
    EXWMI_UNKNOWN_METHODS(QUALIFIER_SET);
    HRESULT (WINAPI *Get)(QUALIFIER_SET *self, LPCWSTR name, LONG flags, WMI_VALUE *value, LONG *flavor);
    HRESULT (WINAPI *Put)(QUALIFIER_SET *self, LPCWSTR name, WMI_VALUE *value, LONG flavor);
    HRESULT (WINAPI *Delete)(QUALIFIER_SET *self, LPCWSTR name);
    HRESULT (WINAPI *GetNames)(QUALIFIER_SET *self, LONG flags, WMI_ARRAY **names);
    HRESULT (WINAPI *BeginEnumeration)(QUALIFIER_SET *self, LONG flags);
    HRESULT (WINAPI *Next)(QUALIFIER_SET *self, LONG flags, BSTR *name, WMI_VALUE *value, LONG *flavor);
    HRESULT (WINAPI *EndEnumeration)(QUALIFIER_SET *self);
} QUALIFIER_SET_METHODS;
struct _QUALIFIER_SET { const QUALIFIER_SET_METHODS *Methods; };

typedef struct _WBEM_ENUMERATOR WBEM_ENUMERATOR;                        /* IEnumWbemClassObject */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_ENUMERATOR);
    HRESULT (WINAPI *Reset)(WBEM_ENUMERATOR *self);
    HRESULT (WINAPI *Next)(WBEM_ENUMERATOR *self, LONG milliseconds, ULONG count, WBEM_OBJECT **objects, ULONG *returned);
    HRESULT (WINAPI *NextAsync)(WBEM_ENUMERATOR *self, ULONG count, PVOID sink);
    HRESULT (WINAPI *Clone)(WBEM_ENUMERATOR *self, WBEM_ENUMERATOR **copy);
    HRESULT (WINAPI *Skip)(WBEM_ENUMERATOR *self, LONG milliseconds, ULONG count);
} WBEM_ENUMERATOR_METHODS;
struct _WBEM_ENUMERATOR { const WBEM_ENUMERATOR_METHODS *Methods; };

/* What an object is handed to: a query's answer, a provider's event. */
typedef struct _WBEM_OBJECT_SINK WBEM_OBJECT_SINK;                      /* IWbemObjectSink */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_OBJECT_SINK);
    HRESULT (WINAPI *Indicate)(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **objects);
    HRESULT (WINAPI *SetStatus)(WBEM_OBJECT_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object);
} WBEM_OBJECT_SINK_METHODS;
struct _WBEM_OBJECT_SINK { const WBEM_OBJECT_SINK_METHODS *Methods; };

typedef struct _WBEM_EVENT_SINK WBEM_EVENT_SINK;                        /* IWbemEventSink: Windows XP's, for events */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_EVENT_SINK);
    HRESULT (WINAPI *Indicate)(WBEM_EVENT_SINK *self, LONG count, WBEM_OBJECT **events);
    HRESULT (WINAPI *SetStatus)(WBEM_EVENT_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object);
    HRESULT (WINAPI *SetSinkSecurity)(WBEM_EVENT_SINK *self, LONG bytes, BYTE *descriptor);
    HRESULT (WINAPI *IsActive)(WBEM_EVENT_SINK *self);
    HRESULT (WINAPI *GetRestrictedSink)(WBEM_EVENT_SINK *self, LONG count, const LPCWSTR *queries, COM_UNKNOWN *callback,
                                        WBEM_EVENT_SINK **sink);
    HRESULT (WINAPI *SetBatchingParameters)(WBEM_EVENT_SINK *self, LONG flags, DWORD maximumBytes, DWORD maximumMilliseconds);
} WBEM_EVENT_SINK_METHODS;
struct _WBEM_EVENT_SINK { const WBEM_EVENT_SINK_METHODS *Methods; };

typedef struct _WBEM_EVENT_PROVIDER WBEM_EVENT_PROVIDER;                /* IWbemEventProvider */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_EVENT_PROVIDER);
    HRESULT (WINAPI *ProvideEvents)(WBEM_EVENT_PROVIDER *self, WBEM_OBJECT_SINK *sink, LONG flags);
} WBEM_EVENT_PROVIDER_METHODS;
struct _WBEM_EVENT_PROVIDER { const WBEM_EVENT_PROVIDER_METHODS *Methods; };

typedef struct _WBEM_QUERY_SINK WBEM_QUERY_SINK;                        /* IWbemEventProviderQuerySink */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_QUERY_SINK);
    HRESULT (WINAPI *NewQuery)(WBEM_QUERY_SINK *self, DWORD id, LPWSTR language, LPWSTR query);
    HRESULT (WINAPI *CancelQuery)(WBEM_QUERY_SINK *self, DWORD id);
} WBEM_QUERY_SINK_METHODS;
struct _WBEM_QUERY_SINK { const WBEM_QUERY_SINK_METHODS *Methods; };

/* Asked before each query: may this one listen? He is the user with the SID (who has made a
   permanent subscription), or, without one, the client of the call. */
typedef struct _EVENT_SECURITY EVENT_SECURITY;                          /* IWbemEventProviderSecurity */
typedef struct {
    EXWMI_UNKNOWN_METHODS(EVENT_SECURITY);
    HRESULT (WINAPI *AccessCheck)(EVENT_SECURITY *self, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid);
} EVENT_SECURITY_METHODS;
struct _EVENT_SECURITY { const EVENT_SECURITY_METHODS *Methods; };

typedef struct _INIT_SINK INIT_SINK;                                    /* IWbemProviderInitSink */
typedef struct {
    EXWMI_UNKNOWN_METHODS(INIT_SINK);
    HRESULT (WINAPI *SetStatus)(INIT_SINK *self, LONG status, LONG flags);
} INIT_SINK_METHODS;
struct _INIT_SINK { const INIT_SINK_METHODS *Methods; };

typedef struct _PROVIDER_INIT PROVIDER_INIT;                            /* IWbemProviderInit: a provider's start */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PROVIDER_INIT);
    HRESULT (WINAPI *Initialize)(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                 WBEM_SERVICES *services, PVOID context, INIT_SINK *initSink);
} PROVIDER_INIT_METHODS;
struct _PROVIDER_INIT { const PROVIDER_INIT_METHODS *Methods; };

typedef struct _PROVIDER_IDENTITY PROVIDER_IDENTITY;                    /* IWbemProviderIdentity */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PROVIDER_IDENTITY);
    HRESULT (WINAPI *SetRegistrationObject)(PROVIDER_IDENTITY *self, LONG flags, WBEM_OBJECT *registration);
} PROVIDER_IDENTITY_METHODS;
struct _PROVIDER_IDENTITY { const PROVIDER_IDENTITY_METHODS *Methods; };

typedef struct _WBEM_CONTEXT WBEM_CONTEXT;                              /* IWbemContext: what goes with a request */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_CONTEXT);
    HRESULT (WINAPI *Clone)(WBEM_CONTEXT *self, WBEM_CONTEXT **copy);
    HRESULT (WINAPI *GetNames)(WBEM_CONTEXT *self, LONG flags, PVOID *names);
    HRESULT (WINAPI *BeginEnumeration)(WBEM_CONTEXT *self, LONG flags);
    HRESULT (WINAPI *Next)(WBEM_CONTEXT *self, LONG flags, BSTR *name, WMI_VALUE *value);
    HRESULT (WINAPI *EndEnumeration)(WBEM_CONTEXT *self);
    HRESULT (WINAPI *SetValue)(WBEM_CONTEXT *self, LPCWSTR name, LONG flags, WMI_VALUE *value);
    HRESULT (WINAPI *GetValue)(WBEM_CONTEXT *self, LPCWSTR name, LONG flags, WMI_VALUE *value);
    HRESULT (WINAPI *DeleteValue)(WBEM_CONTEXT *self, LPCWSTR name, LONG flags);
    HRESULT (WINAPI *DeleteAll)(WBEM_CONTEXT *self);
} WBEM_CONTEXT_METHODS;
struct _WBEM_CONTEXT { const WBEM_CONTEXT_METHODS *Methods; };

typedef struct _WBEM_LOCATOR WBEM_LOCATOR;                              /* IWbemLocator */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_LOCATOR);
    HRESULT (WINAPI *ConnectServer)(WBEM_LOCATOR *self, BSTR path, BSTR user, BSTR password, BSTR locale, LONG flags, BSTR authority,
                                    PVOID context, WBEM_SERVICES **services);
} WBEM_LOCATOR_METHODS;
struct _WBEM_LOCATOR { const WBEM_LOCATOR_METHODS *Methods; };

/* The compiler of class files (mofd.dll) and what it says about a file. */
typedef struct _MOF_COMPILER MOF_COMPILER;                              /* IMofCompiler */
typedef struct { LONG PhaseError; HRESULT Result; LONG ObjectNumber, FirstLine, LastLine; DWORD Flags; } MOF_COMPILER_STATUS;
typedef struct {
    EXWMI_UNKNOWN_METHODS(MOF_COMPILER);
    HRESULT (WINAPI *CompileFile)(MOF_COMPILER *self, LPWSTR fileName, LPWSTR namespacePath, LPWSTR user, LPWSTR authority,
                                  LPWSTR password, LONG options, LONG classFlags, LONG instanceFlags, MOF_COMPILER_STATUS *status);
    HRESULT (WINAPI *CompileBuffer)(MOF_COMPILER *self, LONG bytes, BYTE *buffer, LPWSTR namespacePath, LPWSTR user,
                                    LPWSTR authority, LPWSTR password, LONG options, LONG classFlags, LONG instanceFlags,
                                    MOF_COMPILER_STATUS *status);
} MOF_COMPILER_METHODS;                         /* CreateBMOF follows, not used */
struct _MOF_COMPILER { const MOF_COMPILER_METHODS *Methods; };

#define EXWMI_CLSID_WBEM_LOCATOR    { 0x4590F811, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } }
/* CLSID_WbemAdministrativeLocator: wbemcore.dll's, for what runs inside the WMI service */
#define EXWMI_CLSID_ADMINISTRATIVE_LOCATOR { 0xCB8555CC, 0x9128, 0x11D1, { 0xAD, 0x9B, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } }
#define EXWMI_CLSID_WBEM_CONTEXT    { 0x674B6698, 0xEE92, 0x11D0, { 0xAD, 0x71, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } }
#define EXWMI_IID_WBEM_CONTEXT      { 0x44ACA674, 0xE8FC, 0x11D0, { 0xA0, 0x7C, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }
#define EXWMI_IID_WBEM_LOCATOR      { 0xDC12A687, 0x737F, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } }
#define EXWMI_CLSID_MOF_COMPILER    { 0x6DAF9757, 0x2E37, 0x11D2, { 0xAE, 0xC9, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }
#define EXWMI_IID_MOF_COMPILER      { 0x6DAF974E, 0x2E37, 0x11D2, { 0xAE, 0xC9, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }
#define EXWMI_IID_UNKNOWN           { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }
#define EXWMI_IID_CLASS_FACTORY     { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }
#define EXWMI_IID_MARSHAL           { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }
#define EXWMI_IID_WBEM_SERVICES     { 0x9556DC99, 0x828C, 0x11CF, { 0xA3, 0x7E, 0x00, 0xAA, 0x00, 0x32, 0x40, 0xC7 } }
#define EXWMI_IID_WBEM_CLASS_OBJECT { 0xDC12A681, 0x737F, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } }
#define EXWMI_IID_WBEM_ENUMERATOR   { 0x027947E1, 0xD731, 0x11CE, { 0xA3, 0x57, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } }
#define EXWMI_IID_WBEM_OBJECT_SINK  { 0x7C857801, 0x7381, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } }
#define EXWMI_IID_WBEM_EVENT_SINK   { 0x3AE0080A, 0x7E3A, 0x4366, { 0xBF, 0x89, 0x0F, 0xEE, 0xDC, 0x93, 0x16, 0x59 } }
#define EXWMI_IID_PROVIDER_INIT     { 0x1BE41572, 0x91DD, 0x11D1, { 0xAE, 0xB2, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }
#define EXWMI_IID_PROVIDER_INIT_SINK { 0x1BE41571, 0x91DD, 0x11D1, { 0xAE, 0xB2, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }
#define EXWMI_IID_PROVIDER_IDENTITY { 0x631F7D97, 0xD993, 0x11D2, { 0xB3, 0x39, 0x00, 0x10, 0x5A, 0x1F, 0x4A, 0xAF } }
#define EXWMI_IID_EVENT_PROVIDER    { 0xE245105B, 0xB06E, 0x11D0, { 0xAD, 0x61, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } }
#define EXWMI_IID_EVENT_SECURITY    { 0x631F7D96, 0xD993, 0x11D2, { 0xB3, 0x39, 0x00, 0x10, 0x5A, 0x1F, 0x4A, 0xAF } }
#define EXWMI_IID_EVENT_QUERY_SINK  { 0x580ACAF8, 0xFA1C, 0x11D0, { 0xAD, 0x72, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } }

#endif /* EXWMI_H */
