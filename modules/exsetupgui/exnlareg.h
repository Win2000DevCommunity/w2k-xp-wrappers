/*===========================================================================
  exnlareg.h -- the registrations Windows XP's Network Location Awareness
                (NLA) needs on a machine (ExWrapperSetup, install and
                uninstall time).

  Windows XP lists its NLA name space provider in the Winsock name space
  catalog:
      "Network Location Awareness (NLA) Namespace", %SystemRoot%\System32\
      mswsock.dll, name space NS_NLA (15), provider
      {6642243A-3BA8-4AA6-BAA5-2E0BD71FDD83}, version 0
  ExWrapper registers the same entry for ExWsock.dll -- ExWsock's NSPStartup
  is the provider on Windows 2000 (modules/exwsock/exwsock_nla.c) -- through
  ws2_32's own WSCInstallNameSpace, and removes it with WSCUnInstallNameSpace;
  every program's ws2_32 reads the catalog (include/exnla.h has the rest).

  NLA's all-users friendly names live under HKLM\SOFTWARE\Microsoft\
  Windows NT\CurrentVersion\Network\Location Awareness, which Windows XP's
  NLA service creates and watches; Windows 2000 has no such key. The install
  creates it -- so that the uninstall knows it is ExWrapper's to remove --
  before the service (ExSvcHost) would.
===========================================================================*/
#ifndef EXNLAREG_H
#define EXNLAREG_H

/* Characters of a catalog entry's library path ExNlaFindNameSpace returns. */
#define EXNLAREG_PATH_CAPACITY  260u

/* TRUE when the catalog has a name space provider with Windows XP's NLA
   provider identifier, whoever registered it; its library path (as the
   catalog holds it, unexpanded) goes to `libraryPath`. */
BOOL ExNlaFindNameSpace(WCHAR *libraryPath, unsigned int capacity);

/* TRUE when a catalog library path names ExWrapper's provider (ExWsock.dll). */
BOOL ExNlaIsExWrapperProvider(const WCHAR *libraryPath);

/* Register Windows XP's NLA entry for ExWsock.dll (WSCInstallNameSpace).
   TRUE on success. */
BOOL ExNlaInstallNameSpace(void);

/* Remove the entry (WSCUnInstallNameSpace). TRUE on success. */
BOOL ExNlaUninstallNameSpace(void);

/* The all-users friendly-names key: TRUE when it exists; create it (TRUE when
   this call created it); remove it with its values. */
BOOL ExNlaFriendlyNamesKeyExists(void);
BOOL ExNlaCreateFriendlyNamesKey(void);
BOOL ExNlaRemoveFriendlyNamesKey(void);

/* The current user's friendly-names key, which the provider creates at the
   user's first NLA lookup: removed when it holds no name. */
void ExNlaRemoveEmptyUserFriendlyNamesKey(void);

#endif /* EXNLAREG_H */
