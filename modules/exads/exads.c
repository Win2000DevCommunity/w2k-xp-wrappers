/*===========================================================================
  exads.c -- ExAds.dll, the activeds.dll extension module of ExWrapper:
  the module entry point, the COM IDs, and the two exports.

  What ExAds provides, and why, is described in exads_private.h: Windows
  XP's BinarySDToSecurityDescriptor (#29) and SecurityDescriptorToBinarySD
  (#30), which Windows 2000's activeds.dll does not have. The augmented
  system activeds.dll forwards both -- by name and at XP's ordinals, since
  Office 2010's InfoPath imports #30 by ordinal -- to the exports here.

  XP's exports (activeds 5.1.2600.5512, 0x77CC5020 and 0x77CC5064) build a
  CCredentials object from userName / password / flags and pass it on with
  fNTDS = TRUE; on that path the credentials are never read. ExAds takes
  the same parameters and, as XP, leaves them unused.

  The conversions keep no state between calls; the only process-wide data
  are the built-in group names exads_trustee.c loads once.
===========================================================================*/
#include "exads_private.h"

/*---------------------------------------------------------------------------
  The class and interface IDs (iads.h, oaidl.h, and XP's private one).
---------------------------------------------------------------------------*/
const EXA_GUID ExaIidIUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const EXA_GUID ExaIidIDispatch =
    { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const EXA_GUID ExaIidIEnumVariant =
    { 0x00020404, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const EXA_GUID ExaIidSecurityDescriptor =
    { 0xB8C787CA, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaIidAccessControlList =
    { 0xB7EE91CC, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaIidAccessControlEntry =
    { 0xB4F3A14C, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaIidAcePrivate =
    { 0xFD145DF2, 0xFD96, 0x4135, { 0x9B, 0x22, 0x68, 0xFF, 0x0F, 0x6B, 0xF5, 0xBB } };
const EXA_GUID ExaClsidSecurityDescriptor =
    { 0xB958F73C, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaClsidAccessControlList =
    { 0xB85EA052, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaClsidAccessControlEntry =
    { 0xB75AC000, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };

/*---------------------------------------------------------------------------
  BinarySDToSecurityDescriptor (activeds #29) -- a binary security
  descriptor as a new IADsSecurityDescriptor in *result (VT_DISPATCH).
  serverName: where the SIDs are named (NULL: the machine's domain, then
  this machine).
---------------------------------------------------------------------------*/
HRESULT WINAPI ExAdsBinarySDToSecurityDescriptor(void *securityDescriptor, EXA_VARIANT *result,
                                                 LPCWSTR serverName, LPCWSTR userName,
                                                 LPCWSTR password, DWORD flags)
{
    (void)userName;                 /* XP's credentials: unused on this path */
    (void)password;
    (void)flags;
    return ExaBinaryToSecurityDescriptor(serverName, securityDescriptor, result);
}

/*---------------------------------------------------------------------------
  SecurityDescriptorToBinarySD (activeds #30) -- an IADsSecurityDescriptor
  (a VT_DISPATCH VARIANT, passed by value) as a self-relative security
  descriptor from AllocADsMem (free it with FreeADsMem), its length in
  *binaryLength. Anything but a non-NULL VT_DISPATCH is E_FAIL, as on XP.
---------------------------------------------------------------------------*/
HRESULT WINAPI ExAdsSecurityDescriptorToBinarySD(EXA_VARIANT securityDescriptor, void **binary,
                                                 DWORD *binaryLength, LPCWSTR serverName,
                                                 LPCWSTR userName, LPCWSTR password, DWORD flags)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NULL;
    HRESULT status = EXA_E_FAIL;

    (void)userName;                 /* XP's credentials: unused on this path */
    (void)password;
    (void)flags;
    if (securityDescriptor.vt == EXA_VT_DISPATCH && securityDescriptor.value.dispatch != NULL) {
        EXA_DISPATCH *dispatch = securityDescriptor.value.dispatch;
        status = dispatch->lpVtbl->QueryInterface(dispatch, &ExaIidSecurityDescriptor,
                                                  (void **)&descriptor);
        if (status >= 0)
            status = ExaSecurityDescriptorToBinary(serverName, descriptor, binary, binaryLength);
    }
    if (descriptor != NULL)
        descriptor->lpVtbl->Release(descriptor);
    return status;
}

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
