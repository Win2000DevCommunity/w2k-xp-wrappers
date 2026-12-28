/*===========================================================================
  exwbem.h -- what the source files of ExWbem.dll share:
                exwbem.c              WMI's locator, the module, its registration
                exwbem_namespace.c    Windows XP's proxy of a WMI namespace
                exwbem_performance.c  when the formatted performance classes are made
                exwbem_text.c         Windows XP's WMI objects as text
===========================================================================*/
#ifndef EXWBEM_H
#define EXWBEM_H

#include "exwmi.h"

typedef HANDLE HKEY;

#define SELFREG_E_CLASS_              ((HRESULT)0x80040201L)

#define HKEY_LOCAL_MACHINE_           ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_              0x0001u
#define KEY_SET_VALUE_                0x0002u
#define KEY_CREATE_SUB_KEY_           0x0004u
#define REG_OPTION_NON_VOLATILE_      0u
#define REG_SZ_                       1u
#define REG_EXPAND_SZ_                2u

__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *result);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className, DWORD options,
                                                     DWORD access, PVOID security, HKEY *result, PDWORD disposition);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR valueName, PDWORD reserved, PDWORD type,
                                                      BYTE *data, PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR valueName, DWORD reserved, DWORD type,
                                                    const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY key, LPCWSTR valueName);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HKEY key, LPCWSTR subKey);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

/* exwbem.c */
extern HMODULE         g_module;
extern LONG volatile   g_liveObjects;           /* what DllCanUnloadNow looks at */
extern const EXWMI_GUID kIidUnknown;
BOOL ExwbemWriteString(HKEY key, LPCWSTR valueName, LPCWSTR text);
BOOL ExwbemWriteStringIn(LPCWSTR keyName, LPCWSTR valueName, LPCWSTR text);     /* the key is made when it is missing */
/* A string value into `text` (MAX_PATH + 1 characters), a REG_EXPAND_SZ expanded;
   FALSE when it is missing, empty, of another type or too long. */
BOOL ExwbemReadString(HKEY key, LPCWSTR valueName, LPWSTR text);

static __inline PVOID ExwbemAllocate(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), 0, bytes); }
static __inline VOID  ExwbemFree(PVOID memory)     { HeapFree(GetProcessHeap(), 0, memory); }

/* exwbem_namespace.c */
extern const EXWMI_GUID kClsidNamespaceProxy;
HRESULT ExwbemGetNamespaceProxyFactory(const EXWMI_GUID *interfaceId, PVOID *object);
BOOL    ExwbemRegisterNamespaceProxy(LPCWSTR modulePath);
BOOL    ExwbemUnregisterNamespaceProxy(void);

/* exwbem_text.c */
extern const EXWMI_GUID kClsidObjectText, kClsidObjectFactory;
HRESULT ExwbemMakeObjectText(const EXWMI_GUID *interfaceId, PVOID *object);
HRESULT ExwbemMakeObjectFactory(const EXWMI_GUID *interfaceId, PVOID *object);
BOOL    ExwbemRegisterObjectText(LPCWSTR modulePath);
void    ExwbemUnregisterObjectText(void);

/* exwbem_performance.c: what the proxy tells it, each after a call that has
   succeeded. They do nothing but in the program that writes the performance
   classes. */
void ExwbemClassIsWritten(PVOID classObject);
void ExwbemClassIsDeleted(LPCWSTR className);
void ExwbemInstanceIsWritten(PVOID instance);

#endif /* EXWBEM_H */
