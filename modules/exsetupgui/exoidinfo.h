/*===========================================================================
  exoidinfo.h -- the entries Windows XP SP3's crypt32 has in its algorithm
                 table and Windows 2000's lacks: the SHA-2 hashes and RSA
                 signatures (which every web certificate is signed with
                 today) and the X.500 SERIALNUMBER attribute (ExWrapperSetup,
                 install and uninstall time).

  crypt32 finds an algorithm or attribute by OID, name or ALG_ID with
  CryptFindOIDInfo -- in the table compiled into the DLL and in the entries
  registered on the machine with CryptRegisterOIDInfo (under
  HKLM\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\
  CryptDllFindOIDInfo\<OID>!<group>), which every process reads the first
  time it looks an OID up. Windows 2000's crypt32 verifies a signature
  exactly as Windows XP SP3's does -- the hash ALG_ID, the public key
  algorithm and the provider type all come from the signature algorithm's
  entry -- so registering XP SP3's own entries (the same names, ALG_IDs and
  ExtraInfo, compared table against table) is all crypt32 needs: its own code
  then verifies SHA-2 signatures through the PROV_RSA_AES provider ExAdvapi
  adds, in every program, its chain engine included. See exoidinfo.c.
===========================================================================*/
#ifndef EXOIDINFO_H
#define EXOIDINFO_H

/* How many entries Windows XP SP3 has that Windows 2000 lacks. */
#define EXOID_ENTRY_COUNT          10u

/* The longest "<OID>!<group>" key name of those entries, with its NUL. */
#define EXOID_KEY_NAME_CAPACITY    32u

/* The name crypt32 files entry `index` under: "<OID>!<group id>", e.g.
   "1.2.840.113549.1.1.11!4" (sha256RSA). FALSE for an index out of range. */
BOOL ExOidEntryKeyName(unsigned int index, WCHAR *keyName, unsigned int capacity);

/* The entry's name as crypt32 reports it ("sha256RSA"), plain ASCII, for
   the setup log; NULL for an index out of range. */
const char *ExOidEntryDisplayName(unsigned int index);

/* TRUE when the machine has a registration under the entry's key, whoever
   made it. */
BOOL ExOidEntryIsRegistered(unsigned int index);

/* TRUE when the registration under the entry's key is exactly what
   ExOidEntryRegister writes (Windows XP SP3's entry). */
BOOL ExOidEntryIsXps(unsigned int index);

/* Register Windows XP SP3's entry through crypt32's CryptRegisterOIDInfo
   (replacing what is under its key). TRUE on success. */
BOOL ExOidEntryRegister(unsigned int index);

/* Remove the registration under the entry's key through crypt32's
   CryptUnregisterOIDInfo. TRUE on success (or when there was none). */
BOOL ExOidEntryUnregister(unsigned int index);

#endif /* EXOIDINFO_H */
