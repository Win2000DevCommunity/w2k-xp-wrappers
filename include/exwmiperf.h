/*===========================================================================
  exwmiperf.h -- the COM interfaces with which WMI's performance data goes from a
                 provider to a program, as their tables of methods are laid out
                 (wbemprov.h, wbemcli.h).
===========================================================================*/
#ifndef EXWMIPERF_H
#define EXWMIPERF_H

#include "exwmi.h"

/* The types of a number's property (CIMTYPE). */
#define CIM_SINT32_                     3
#define CIM_STRING_                     8
#define CIM_UINT32_                     19
#define CIM_SINT64_                     20
#define CIM_UINT64_                     21

/* The qualifiers of a class or of a property. */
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

/* An object whose properties are read and written by numbers that stand for them. */
typedef struct _OBJECT_ACCESS OBJECT_ACCESS;                            /* IWbemObjectAccess */
typedef struct {
    WBEM_OBJECT_METHODS OfTheObject;                                    /* its first parameter is the same object */
    PVOID NotUsedHere[7];                                               /* PutMethod ... GetMethodOrigin */
    HRESULT (WINAPI *GetPropertyHandle)(OBJECT_ACCESS *self, LPCWSTR name, LONG *type, LONG *handle);
    HRESULT (WINAPI *WritePropertyValue)(OBJECT_ACCESS *self, LONG handle, LONG bytes, const BYTE *value);
    HRESULT (WINAPI *ReadPropertyValue)(OBJECT_ACCESS *self, LONG handle, LONG room, LONG *bytes, BYTE *value);
    HRESULT (WINAPI *ReadDWORD)(OBJECT_ACCESS *self, LONG handle, DWORD *value);
    HRESULT (WINAPI *WriteDWORD)(OBJECT_ACCESS *self, LONG handle, DWORD value);
    HRESULT (WINAPI *ReadQWORD)(OBJECT_ACCESS *self, LONG handle, ULONGLONG *value);
    HRESULT (WINAPI *WriteQWORD)(OBJECT_ACCESS *self, LONG handle, ULONGLONG value);
    HRESULT (WINAPI *GetPropertyInfoByHandle)(OBJECT_ACCESS *self, LONG handle, BSTR *name, LONG *type);
    HRESULT (WINAPI *Lock)(OBJECT_ACCESS *self, LONG flags);
    HRESULT (WINAPI *Unlock)(OBJECT_ACCESS *self, LONG flags);
} OBJECT_ACCESS_METHODS;
struct _OBJECT_ACCESS { const OBJECT_ACCESS_METHODS *Methods; };

/* Brings what was put into a refresher up to date. */
typedef struct _REFRESHER REFRESHER;                                    /* IWbemRefresher */
typedef struct {
    EXWMI_UNKNOWN_METHODS(REFRESHER);
    HRESULT (WINAPI *Refresh)(REFRESHER *self, LONG flags);
} REFRESHER_METHODS;
struct _REFRESHER { const REFRESHER_METHODS *Methods; };

/* All instances of a class in a refresher: the provider puts them in. */
typedef struct _REFRESHED_SET REFRESHED_SET;                            /* IWbemHiPerfEnum */
typedef struct {
    EXWMI_UNKNOWN_METHODS(REFRESHED_SET);
    HRESULT (WINAPI *AddObjects)(REFRESHED_SET *self, LONG flags, ULONG count, LONG *ids, OBJECT_ACCESS **objects);
    HRESULT (WINAPI *RemoveObjects)(REFRESHED_SET *self, LONG flags, ULONG count, LONG *ids);
    HRESULT (WINAPI *GetObjects)(REFRESHED_SET *self, LONG flags, ULONG count, OBJECT_ACCESS **objects, ULONG *returned);
    HRESULT (WINAPI *RemoveAll)(REFRESHED_SET *self, LONG flags);
} REFRESHED_SET_METHODS;
struct _REFRESHED_SET { const REFRESHED_SET_METHODS *Methods; };

/* What a program puts into a refresher. */
typedef struct _REFRESHER_CONFIGURATION REFRESHER_CONFIGURATION;        /* IWbemConfigureRefresher */
typedef struct {
    EXWMI_UNKNOWN_METHODS(REFRESHER_CONFIGURATION);
    HRESULT (WINAPI *AddObjectByPath)(REFRESHER_CONFIGURATION *self, WBEM_SERVICES *services, LPCWSTR path, LONG flags, PVOID context,
                                      WBEM_OBJECT **object, LONG *id);
    HRESULT (WINAPI *AddObjectByTemplate)(REFRESHER_CONFIGURATION *self, WBEM_SERVICES *services, WBEM_OBJECT *object, LONG flags,
                                          PVOID context, WBEM_OBJECT **refreshed, LONG *id);
    HRESULT (WINAPI *AddRefresher)(REFRESHER_CONFIGURATION *self, REFRESHER *refresher, LONG flags, LONG *id);
    HRESULT (WINAPI *Remove)(REFRESHER_CONFIGURATION *self, LONG id, LONG flags);
    HRESULT (WINAPI *AddEnum)(REFRESHER_CONFIGURATION *self, WBEM_SERVICES *services, LPCWSTR className, LONG flags, PVOID context,
                              REFRESHED_SET **set, LONG *id);
} REFRESHER_CONFIGURATION_METHODS;
struct _REFRESHER_CONFIGURATION { const REFRESHER_CONFIGURATION_METHODS *Methods; };

/* A provider that works in the program's own process. */
typedef struct _PERFORMANCE_PROVIDER PERFORMANCE_PROVIDER;              /* IWbemHiPerfProvider */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PERFORMANCE_PROVIDER);
    HRESULT (WINAPI *QueryInstances)(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, LPWSTR className, LONG flags, PVOID context,
                                     WBEM_OBJECT_SINK *sink);
    HRESULT (WINAPI *CreateRefresher)(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, LONG flags, REFRESHER **refresher);
    HRESULT (WINAPI *CreateRefreshableObject)(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, OBJECT_ACCESS *object,
                                              REFRESHER *refresher, LONG flags, PVOID context, OBJECT_ACCESS **refreshed, LONG *id);
    HRESULT (WINAPI *StopRefreshing)(PERFORMANCE_PROVIDER *self, REFRESHER *refresher, LONG id, LONG flags);
    HRESULT (WINAPI *CreateRefreshableEnum)(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, LPCWSTR className, REFRESHER *refresher,
                                            LONG flags, PVOID context, REFRESHED_SET *set, LONG *id);
    HRESULT (WINAPI *GetObjects)(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, LONG count, OBJECT_ACCESS **objects, LONG flags,
                                 PVOID context);
} PERFORMANCE_PROVIDER_METHODS;
struct _PERFORMANCE_PROVIDER { const PERFORMANCE_PROVIDER_METHODS *Methods; };

#define EXWMI_CLSID_WBEM_REFRESHER         { 0xC71566F2, 0x561E, 0x11D1, { 0xAD, 0x87, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } }
#define EXWMI_IID_OBJECT_ACCESS            { 0x49353C9A, 0x516B, 0x11D1, { 0xAE, 0xA6, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }
#define EXWMI_IID_REFRESHER                { 0x49353C99, 0x516B, 0x11D1, { 0xAE, 0xA6, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }
#define EXWMI_IID_REFRESHER_CONFIGURATION  { 0x49353C92, 0x516B, 0x11D1, { 0xAE, 0xA6, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }
#define EXWMI_IID_PERFORMANCE_PROVIDER     { 0x49353C93, 0x516B, 0x11D1, { 0xAE, 0xA6, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }
#define EXWMI_IID_PROVIDER_INIT            { 0x1BE41572, 0x91DD, 0x11D1, { 0xAE, 0xB2, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } }

/* Where wmicookr.dll and ExWbem.dll note that formatted classes are to be made. */
#define EXWMI_PERFORMANCE_CLASSES_KEY      L"SOFTWARE\\ExWrapper\\PerformanceClasses"
#define EXWMI_PERFORMANCE_CLASSES_DUE      L"AreDue"

/* Windows XP's cooker of performance data (wmicookr.dll). */
#define EXWMI_CLSID_PERFORMANCE_COOKER     { 0xB0A2AB46, 0xF612, 0x4469, { 0xBE, 0xC4, 0x7A, 0xB0, 0x38, 0xBC, 0x47, 0x6C } }

#endif /* EXWMIPERF_H */
