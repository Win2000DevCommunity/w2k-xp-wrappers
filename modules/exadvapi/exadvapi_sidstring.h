/*============================================================================
 * exadvapi_sidstring.h -- the users and groups of a security descriptor's text
 * (exadvapi_sidstring.c), for the conversions of whole descriptors
 * (exadvapi_sddl.c).
 *
 * The Security Descriptor Definition Language names a user or group by its SID
 * in numbers ("S-1-5-32-544") or by two letters from a fixed table ("BA"). The
 * table is Windows XP's: 38 entries, four of them -- LS and NS, the accounts
 * Local Service and Network Service, RD and NO -- unknown to Windows 2000.
 *============================================================================*/
#ifndef EXADVAPI_SIDSTRING_H
#define EXADVAPI_SIDSTRING_H

#include "excore.h"

typedef PVOID PSID;

#define EXS_SID_ALIAS_COUNT     38u     /* the entries of the table                   */
#define EXS_ALIAS_LETTERS       2       /* the letters of each                        */
/* An entry's SID: at most a domain SID (S-1-5-21-a-b-c, four sub-authorities)
   plus the relative ID -- XP's entries hold 32 bytes. */
#define EXS_ALIAS_SID_BYTES     32

/* The table's SIDs as one conversion sees them. */
typedef struct _EXS_ALIAS_SIDS {
    BOOL domainsLearned;                /* LSA was asked for this machine's domains   */
    BOOL forestRootSought;              /* and the directory for the forest's root    */
    BOOL known[EXS_SID_ALIAS_COUNT];    /* a group of a domain has a SID only with one */
    BYTE sids[EXS_SID_ALIAS_COUNT][EXS_ALIAS_SID_BYTES];
} EXS_ALIAS_SIDS;

/* Begin a conversion: the entries that are the same on every machine are known. */
void  ExsBeginAliasUse(EXS_ALIAS_SIDS *aliases);

/* The SID `text` starts with, in letters or in numbers (Windows XP's
   LocalGetSidForString): a copy from LocalAlloc in *sid, and in *end where the
   text goes on after it. Returns a Win32 error; *sid is NULL then. */
DWORD ExsSidFromText(EXS_ALIAS_SIDS *aliases, LPCWSTR text, PSID *sid, LPCWSTR *end);

/* The two letters of a SID (Windows XP's LookupSidInTable); FALSE when the table
   has none for it. */
BOOL  ExsLettersOfSid(EXS_ALIAS_SIDS *aliases, PSID sid, WCHAR letters[EXS_ALIAS_LETTERS + 1]);

#endif /* EXADVAPI_SIDSTRING_H */
