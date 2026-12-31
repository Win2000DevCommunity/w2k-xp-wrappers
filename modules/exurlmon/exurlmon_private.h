/*===========================================================================
  exurlmon_private.h -- declarations shared by the source files of
  ExUrlmon.dll, the urlmon.dll extension module of ExWrapper.

  Windows XP Service Pack 2 brought Internet Explorer 6 SP2, whose urlmon.dll
  added Internet Explorer's feature control, which Windows 2000 never
  received -- not with its own Internet Explorer 5.01, and not with Internet
  Explorer 6 SP1, the last one released for it. Office 2010 imports it by
  name:

      CoInternetSetFeatureEnabled  Outlook's Social Connector (SOCIALCONNECTOR.DLL,
                                   a static import: without it the add-in does
                                   not load at all) and InfoPath (delay-loaded)
      CoInternetIsFeatureZoneElevationEnabled
                                   the .NET Framework 3.0's Windows Presentation
                                   Foundation, before a page in the browser follows
                                   a link to another one

  ExUrlmon implements the family CoInternetSetFeatureEnabled belongs to the
  way Windows XP SP3's urlmon.dll (6.0.2900.5512, reverse engineered) has it;
  the augmented system urlmon.dll forwards the names to it:

      exurlmon_feature.c   CoInternetSetFeatureEnabled, CoInternetIsFeatureEnabled,
                           CoInternetIsFeatureEnabledForUrl,
                           CoInternetIsFeatureZoneElevationEnabled,
                           CoInternetFeatureSettingsChanged
      exurlmon_zonequestion.c
                           the question to the user that belongs to
                           CoInternetIsFeatureZoneElevationEnabled
      exurlmon.c           the module entry point, and the genuine urlmon.dll
                           routine ExUrlmon builds on

  (InfoPath's other XP import from urlmon.dll, CreateURLMonikerEx, needs
  nothing from ExWrapper: Internet Explorer 6 SP1 -- which ExWrapper's setup
  requires -- has it, the same function as XP SP3's.)

  Not a public header: the DLL's API is its exports (exurlmon.def).
===========================================================================*/
#ifndef EXURLMON_PRIVATE_H
#define EXURLMON_PRIVATE_H

#include "excore.h"

/*---------------------------------------------------------------------------
  COM basics (the subset ExUrlmon uses).
---------------------------------------------------------------------------*/
typedef LONG   HRESULT;
typedef HANDLE HWND;

#define EXU_S_OK            ((HRESULT)0x00000000L)
#define EXU_S_FALSE         ((HRESULT)0x00000001L)
#define EXU_E_FAIL          ((HRESULT)0x80004005L)
#define EXU_SUCCEEDED(hr)   ((HRESULT)(hr) >= 0)
#define EXU_FAILED(hr)      ((HRESULT)(hr) < 0)

typedef struct _EXU_GUID {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
} EXU_GUID;
typedef const EXU_GUID *EXU_REFGUID;

/* IInternetSecurityMgrSite (urlmon.h): where a security manager may show something. */
typedef struct _EXU_SECURITY_SITE EXU_SECURITY_SITE;
typedef struct _EXU_SECURITY_SITE_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXU_SECURITY_SITE *self, EXU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(EXU_SECURITY_SITE *self);
    ULONG   (WINAPI *Release)(EXU_SECURITY_SITE *self);
    HRESULT (WINAPI *GetWindow)(EXU_SECURITY_SITE *self, HWND *window);
    HRESULT (WINAPI *EnableModeless)(EXU_SECURITY_SITE *self, BOOL enable);
} EXU_SECURITY_SITE_VTBL;
struct _EXU_SECURITY_SITE { const EXU_SECURITY_SITE_VTBL *lpVtbl; };

/* IInternetSecurityManager (urlmon.h): ProcessUrlAction is the eighth slot. */
typedef struct _EXU_SECURITY_MANAGER EXU_SECURITY_MANAGER;
typedef struct _EXU_SECURITY_MANAGER_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXU_SECURITY_MANAGER *self, EXU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(EXU_SECURITY_MANAGER *self);
    ULONG   (WINAPI *Release)(EXU_SECURITY_MANAGER *self);
    void    *SetSecuritySite;
    HRESULT (WINAPI *GetSecuritySite)(EXU_SECURITY_MANAGER *self, EXU_SECURITY_SITE **site);
    void    *MapUrlToZone, *GetSecurityId;
    HRESULT (WINAPI *ProcessUrlAction)(EXU_SECURITY_MANAGER *self, const WCHAR *url, DWORD action,
                                       BYTE *policy, DWORD policySize, BYTE *context,
                                       DWORD contextSize, DWORD flags, DWORD reserved);
} EXU_SECURITY_MANAGER_VTBL;
struct _EXU_SECURITY_MANAGER { const EXU_SECURITY_MANAGER_VTBL *lpVtbl; };

/*---------------------------------------------------------------------------
  The genuine urlmon.dll routine ExUrlmon builds on (exurlmon.c). urlmon.dll
  is necessarily loaded whenever one of ExUrlmon's functions runs -- they are
  reached through urlmon's own forwarders -- so it is resolved by name from
  it, never imported (an import would make the two DLLs depend on each other).
  NULL only when urlmon.dll lacks the routine, which no Windows 2000 urlmon
  does.
---------------------------------------------------------------------------*/
typedef HRESULT (WINAPI *EXU_PFN_CoInternetCreateSecurityManager)(void *serviceProvider,
                                                                  EXU_SECURITY_MANAGER **manager,
                                                                  DWORD reserved);

EXU_PFN_CoInternetCreateSecurityManager ExUrlmonGenuineCoInternetCreateSecurityManager(void);

/*---------------------------------------------------------------------------
  Feature control's per-process state (exurlmon_feature.c), set up and torn
  down by the module entry point.
---------------------------------------------------------------------------*/
BOOL ExUrlmonFeatureProcessAttach(void);
void ExUrlmonFeatureThreadAttach(void);
void ExUrlmonFeatureProcessDetach(void);

/*---------------------------------------------------------------------------
  Asks the user whether the page `fromUrl` may open `toUrl`, from a zone with
  fewer restrictions (exurlmon_zonequestion.c). TRUE: yes.
---------------------------------------------------------------------------*/
BOOL ExUrlmonUserAllowsElevation(HWND owner, const WCHAR *fromUrl, const WCHAR *toUrl);

/*---------------------------------------------------------------------------
  Windows 2000 functions used by more than one source file.
---------------------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, const char *name);

#endif /* EXURLMON_PRIVATE_H */
