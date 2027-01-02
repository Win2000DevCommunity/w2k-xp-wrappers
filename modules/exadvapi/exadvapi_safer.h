/*===========================================================================
  exadvapi_safer.h -- ExAdvapi: Windows XP's software restriction policies
                      ("Safer"), what its parts share.

      exadvapi_safer.c          the level objects behind a program's handles
      exadvapi_saferpolicy.c    the administrator's rules in the registry
      exadvapi_saferidentify.c  which rule is for a file: SaferIdentifyLevel
      exadvapi_saferevent.c     SaferRecordEventLogEntry, and the policy's log file
      exadvapi_safertoken.c     the token a level gives
===========================================================================*/
#ifndef EXADVAPI_SAFER_H
#define EXADVAPI_SAFER_H

#include "excore.h"

/* winsafer.h */
#define SAFER_SCOPEID_MACHINE           1u
#define SAFER_SCOPEID_USER              2u

#define SAFER_LEVELID_DISALLOWED        0x00000u
#define SAFER_LEVELID_UNTRUSTED         0x01000u
#define SAFER_LEVELID_CONSTRAINED       0x10000u
#define SAFER_LEVELID_NORMALUSER        0x20000u
#define SAFER_LEVELID_FULLYTRUSTED      0x40000u

#define SAFER_MAX_HASH_SIZE             64
#define SAFER_MAX_DESCRIPTION_SIZE      256

/* What a level was found by (SAFER_IDENTIFICATION_TYPES). */
#define SAFER_BY_DEFAULT                0u
#define SAFER_BY_PATH                   1u
#define SAFER_BY_HASH                   2u
#define SAFER_BY_ZONE                   3u
#define SAFER_BY_CERTIFICATE            4u

typedef struct _SAFER_GUID { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } SAFER_GUID;

/* A level as somebody has found it, or as a program has asked for it. */
typedef struct _SAFER_VERDICT {
    DWORD      Scope;
    DWORD      Level;
    DWORD      FoundBy;
    SAFER_GUID Rule;                    /* zero in a level a program has asked for                  */
    DWORD      RuleFlags;               /* the rule's SaferFlags                                    */
    DWORD      ExtendedError;           /* what the check of the file's signature said              */
} SAFER_VERDICT;

/* The rules that are none of the registry's: the default level's, and that for publishers. */
extern const SAFER_GUID kSaferDefaultRule, kSaferPublisherRule;

BOOL ExSaferIsSameRule(const SAFER_GUID *first, const SAFER_GUID *second);

/* ---- exadvapi_safer.c ---------------------------------------------------- */

/* A handle for the program. Otherwise an NTSTATUS. */
NTSTATUS ExSaferOpenLevel(const SAFER_VERDICT *verdict, HANDLE *levelHandle);

/* FALSE for a handle that is none. */
BOOL ExSaferReadLevel(HANDLE levelHandle, SAFER_VERDICT *verdict);

/* One of the five levels there are. */
BOOL ExSaferIsLevel(DWORD level);

/* ---- exadvapi_saferpolicy.c ---------------------------------------------- */

typedef struct _SAFER_RULE {
    struct _SAFER_RULE *Next;
    SAFER_GUID          Identifier;
    DWORD               Type;           /* SAFER_BY_PATH, _HASH, _ZONE                              */
    DWORD               Scope;
    DWORD               Level;
    DWORD               Flags;
    LPWSTR              Pattern;        /* SAFER_BY_PATH: as it is in the registry, LocalAlloc'ed    */
    BOOL                IsPatternToBeExpanded;
    BYTE                Hash[SAFER_MAX_HASH_SIZE];      /* SAFER_BY_HASH                            */
    DWORD               HashBytes;
    DWORD               HashAlgorithm;  /* ALG_ID                                                   */
    ULONGLONG           ImageBytes;     /* the size of the file                                     */
    DWORD               Zone;           /* SAFER_BY_ZONE: a URLZONE                                 */
} SAFER_RULE;

typedef struct _SAFER_POLICY {
    SAFER_RULE *Rules;                  /* in the order of their identifiers                        */
    DWORD       DefaultLevel;
    DWORD       DefaultScope;
} SAFER_POLICY;

NTSTATUS ExSaferReadPolicy(SAFER_POLICY *policy);
void     ExSaferReleasePolicy(SAFER_POLICY *policy);

/* The policy says that it is not for administrators. */
BOOL     ExSaferAreAdministratorsExempt(void);

/* The file the administrator wants every identification to be written into; FALSE: none. */
BOOL     ExSaferLogFileName(LPWSTR name, DWORD characters);

/* What a rule's key says to people. Each text is SAFER_MAX_DESCRIPTION_SIZE characters, and empty
   when there is none. */
void     ExSaferReadRuleTexts(const SAFER_RULE *rule, LPWSTR description, LPWSTR friendlyName, FILETIME *lastModified);

/* ---- exadvapi_saferevent.c ------------------------------------------------ */

/* A line in the policy's log file, when it has one. */
void     ExSaferLogVerdict(const SAFER_VERDICT *verdict, LPCWSTR imagePath);

#endif /* EXADVAPI_SAFER_H */
