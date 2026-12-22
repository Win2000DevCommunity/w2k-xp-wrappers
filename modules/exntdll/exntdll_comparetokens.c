/*===========================================================================
  exntdll_comparetokens.c -- Windows XP's NtCompareTokens (and its Zw name)
                             on Windows 2000.

  WHAT WINDOWS XP DOES (ntoskrnl.exe 5.1.2600.5512, reverse engineered with
  its symbols). NtCompareTokens(FirstTokenHandle, SecondTokenHandle, Equal) is
  a system service:
    * from user mode, Equal (a BOOLEAN) is probed for writing first: an
      address the caller may not write ends the call with the exception's
      status (STATUS_ACCESS_VIOLATION);
    * two equal handle VALUES are equal tokens -- TRUE and STATUS_SUCCESS at
      once, before either handle is looked at;
    * both handles are referenced with TOKEN_QUERY (the first, then the
      second): the first failure -- STATUS_INVALID_HANDLE,
      STATUS_OBJECT_TYPE_MISMATCH, STATUS_ACCESS_DENIED -- is the answer, and
      Equal is still written (FALSE);
    * the two tokens are equal when, all four holding:
        - their users are the same SID, with the same SE_GROUP_ENABLED and
          SE_GROUP_USE_FOR_DENY_ONLY attributes;
        - both are restricted (SeTokenIsRestricted: a token with restricting
          SIDs) or neither is, and when both are, their restricting SIDs are
          the same SIDs with the same two attributes
          (SepCompareSidAndAttributeArrays);
        - their groups (the user excluded) are the same SIDs with the same two
          attributes (SepCompareSidAndAttributeArrays);
        - their privileges are the same LUIDs with the same
          SE_PRIVILEGE_ENABLED attribute
          (SepComparePrivilegeAndAttributeArrays).
      The two arrays of each comparison must have the same number of entries;
      entries are compared in order first, and from the first difference on,
      every remaining entry of each array must be found among the remaining
      entries of the other (the order does not matter, a different entry
      does);
    * the comparison is made with both tokens' locks held, Equal written
      under a second try block (a fault there is ignored), and the status
      returned.
  Windows XP's Software Restriction Policy code calls it: advapi32's
  SaferComputeTokenFromLevel with SAFER_TOKEN_NULL_IF_EQUAL returns no token
  when the token it computed equals the one it started from.

  WHAT WINDOWS 2000 HAS: no such service, and its ntdll no such name.

  WHAT EXWRAPPER DOES. The augmented ntdll forwards both names here, where
  Windows XP's rules are applied to what Windows 2000's NtQueryInformationToken
  reports of each token -- TokenUser, TokenGroups, TokenRestrictedSids and
  TokenPrivileges, all of which need TOKEN_QUERY, the access Windows XP's
  service references the tokens with, and which give the arrays in the order
  the kernel keeps them. A token with restricting SIDs is a restricted token,
  as SeTokenIsRestricted tells (Windows 2000's and XP's kernels mark a token
  restricted exactly when its filter gave it restricting SIDs). The handles
  are queried in Windows XP's order -- the first token's user, then the
  second's -- so an invalid handle answers with the status Windows XP gives.

  WHERE IT DIFFERS FROM WINDOWS XP: the two tokens are read one query at a
  time, not under their locks, so a token changed (AdjustTokenPrivileges,
  AdjustTokenGroups) while the call runs can be compared half before and half
  after the change; Windows XP compares one consistent state of each.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID block);

typedef NTSTATUS (WINAPI *PFN_NtQueryInformationToken)(HANDLE token, ULONG informationClass, PVOID information,
                                                       ULONG length, PULONG returnLength);
typedef BOOLEAN  (WINAPI *PFN_RtlEqualSid)(PVOID firstSid, PVOID secondSid);

#define STATUS_SUCCESS_              ((NTSTATUS)0x00000000)
#define STATUS_BUFFER_TOO_SMALL_     ((NTSTATUS)0xC0000023)
#define STATUS_NO_MEMORY_            ((NTSTATUS)0xC0000017)
#define STATUS_PROCEDURE_NOT_FOUND_  ((NTSTATUS)0xC000007A)
#define NT_SUCCESS_(status)          ((NTSTATUS)(status) >= 0)

/* TOKEN_INFORMATION_CLASS values (the fixed Win32 enumeration). */
#define TOKEN_USER_CLASS             1
#define TOKEN_GROUPS_CLASS           2
#define TOKEN_PRIVILEGES_CLASS       3
#define TOKEN_RESTRICTED_SIDS_CLASS  11

/* The attributes each comparison looks at, as Windows XP's kernel masks them. */
#define GROUP_COMPARED_ATTRIBUTES    0x00000014u   /* SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY */
#define PRIVILEGE_COMPARED_ATTRIBUTE 0x00000002u   /* SE_PRIVILEGE_ENABLED */

/* The first query's buffer; a larger one is taken when the token needs it. */
#define TOKEN_QUERY_FIRST_SIZE       0x200u

typedef struct _EXNT_SID_AND_ATTRIBUTES {
    PVOID Sid;
    ULONG Attributes;
} EXNT_SID_AND_ATTRIBUTES;

typedef struct _EXNT_TOKEN_GROUPS {          /* TOKEN_GROUPS (and TokenRestrictedSids) */
    ULONG                   GroupCount;
    EXNT_SID_AND_ATTRIBUTES Groups[1];
} EXNT_TOKEN_GROUPS;

typedef struct _EXNT_LUID_AND_ATTRIBUTES {
    ULONG LowPart;
    LONG  HighPart;
    ULONG Attributes;
} EXNT_LUID_AND_ATTRIBUTES;

typedef struct _EXNT_TOKEN_PRIVILEGES {
    ULONG                    PrivilegeCount;
    EXNT_LUID_AND_ATTRIBUTES Privileges[1];
} EXNT_TOKEN_PRIVILEGES;

/* What one token gives the comparison. */
typedef struct _EXNT_TOKEN_SNAPSHOT {
    EXNT_SID_AND_ATTRIBUTES *user;          /* TOKEN_USER: one SID_AND_ATTRIBUTES */
    EXNT_TOKEN_GROUPS       *groups;
    EXNT_TOKEN_GROUPS       *restrictedSids;
    EXNT_TOKEN_PRIVILEGES   *privileges;
} EXNT_TOKEN_SNAPSHOT;

/*---------------------------------------------------------------------------
  One class of a token, in a buffer of the process heap the caller frees.
---------------------------------------------------------------------------*/
static NTSTATUS ExntQueryToken(PFN_NtQueryInformationToken queryToken, HANDLE token, ULONG informationClass,
                               PVOID *information)
{
    ULONG    size = TOKEN_QUERY_FIRST_SIZE, needed = 0;
    NTSTATUS status;
    PVOID    buffer;

    *information = NULL;
    for (;;) {
        buffer = HeapAlloc(GetProcessHeap(), 0, size);
        if (buffer == NULL) return STATUS_NO_MEMORY_;
        status = queryToken(token, informationClass, buffer, size, &needed);
        if (NT_SUCCESS_(status)) {
            *information = buffer;
            return status;
        }
        HeapFree(GetProcessHeap(), 0, buffer);
        if (status != STATUS_BUFFER_TOO_SMALL_ || needed <= size) return status;
        size = needed;                      /* the token grew between the two queries: again */
    }
}

static void ExntFreeSnapshot(EXNT_TOKEN_SNAPSHOT *snapshot)
{
    if (snapshot->user != NULL)           HeapFree(GetProcessHeap(), 0, snapshot->user);
    if (snapshot->groups != NULL)         HeapFree(GetProcessHeap(), 0, snapshot->groups);
    if (snapshot->restrictedSids != NULL) HeapFree(GetProcessHeap(), 0, snapshot->restrictedSids);
    if (snapshot->privileges != NULL)     HeapFree(GetProcessHeap(), 0, snapshot->privileges);
}

/*---------------------------------------------------------------------------
  SepCompareSidAndAttributeArrays: the same number of entries; in order up to
  the first difference, and from there each remaining entry of each array
  found among the remaining entries of the other -- the same SID with the same
  enabled / deny-only attributes.
---------------------------------------------------------------------------*/
static BOOLEAN ExntSidEntriesMatch(PFN_RtlEqualSid equalSid, const EXNT_SID_AND_ATTRIBUTES *first,
                                   const EXNT_SID_AND_ATTRIBUTES *second)
{
    return equalSid(first->Sid, second->Sid) &&
           ((first->Attributes ^ second->Attributes) & GROUP_COMPARED_ATTRIBUTES) == 0;
}

/* Whether every entry of `searched` from `from` on has a match among the
   entries of `pool` from `from` on. */
static BOOLEAN ExntSidEntriesContained(PFN_RtlEqualSid equalSid, const EXNT_SID_AND_ATTRIBUTES *searched,
                                       const EXNT_SID_AND_ATTRIBUTES *pool, ULONG count, ULONG from)
{
    ULONG i, j;

    for (i = from; i < count; i++) {
        for (j = from; j < count; j++)
            if (ExntSidEntriesMatch(equalSid, &searched[i], &pool[j])) break;
        if (j == count) return FALSE;
    }
    return TRUE;
}

static BOOLEAN ExntCompareSidArrays(PFN_RtlEqualSid equalSid, const EXNT_SID_AND_ATTRIBUTES *first,
                                    ULONG firstCount, const EXNT_SID_AND_ATTRIBUTES *second, ULONG secondCount)
{
    ULONG same = 0;

    if (firstCount != secondCount) return FALSE;
    while (same < firstCount && ExntSidEntriesMatch(equalSid, &first[same], &second[same])) same++;
    if (same == firstCount) return TRUE;
    return ExntSidEntriesContained(equalSid, first, second, firstCount, same) &&
           ExntSidEntriesContained(equalSid, second, first, firstCount, same);
}

/*---------------------------------------------------------------------------
  SepComparePrivilegeAndAttributeArrays: the same rule over LUIDs and the
  enabled attribute.
---------------------------------------------------------------------------*/
static BOOLEAN ExntPrivilegeEntriesMatch(const EXNT_LUID_AND_ATTRIBUTES *first,
                                         const EXNT_LUID_AND_ATTRIBUTES *second)
{
    return first->LowPart == second->LowPart && first->HighPart == second->HighPart &&
           ((first->Attributes ^ second->Attributes) & PRIVILEGE_COMPARED_ATTRIBUTE) == 0;
}

static BOOLEAN ExntPrivilegeEntriesContained(const EXNT_LUID_AND_ATTRIBUTES *searched,
                                             const EXNT_LUID_AND_ATTRIBUTES *pool, ULONG count, ULONG from)
{
    ULONG i, j;

    for (i = from; i < count; i++) {
        for (j = from; j < count; j++)
            if (ExntPrivilegeEntriesMatch(&searched[i], &pool[j])) break;
        if (j == count) return FALSE;
    }
    return TRUE;
}

static BOOLEAN ExntComparePrivilegeArrays(const EXNT_LUID_AND_ATTRIBUTES *first, ULONG firstCount,
                                          const EXNT_LUID_AND_ATTRIBUTES *second, ULONG secondCount)
{
    ULONG same = 0;

    if (firstCount != secondCount) return FALSE;
    while (same < firstCount && ExntPrivilegeEntriesMatch(&first[same], &second[same])) same++;
    if (same == firstCount) return TRUE;
    return ExntPrivilegeEntriesContained(first, second, firstCount, same) &&
           ExntPrivilegeEntriesContained(second, first, firstCount, same);
}

/*---------------------------------------------------------------------------
  The write of Equal, guarded as Windows XP's probe and final store are: the
  probe reads and writes the byte back (a fault there is the call's status),
  the final store ignores a fault.
---------------------------------------------------------------------------*/
typedef struct _EXNT_BOOLEAN_STORE {
    volatile BOOLEAN *target;
    BOOLEAN           value;
    BOOLEAN           probeOnly;
} EXNT_BOOLEAN_STORE;

static void __cdecl ExntStoreBoolean(void *argument)
{
    EXNT_BOOLEAN_STORE *store = (EXNT_BOOLEAN_STORE *)argument;
    if (store->probeOnly) *store->target = *store->target;      /* ProbeForWriteBoolean */
    else                  *store->target = store->value;
}

NTSTATUS WINAPI ExNtdllNtCompareTokens(HANDLE firstTokenHandle, HANDLE secondTokenHandle, BOOLEAN *equal)
{
    static PFN_NtQueryInformationToken queryToken;
    static PFN_RtlEqualSid             equalSid;
    EXNT_TOKEN_SNAPSHOT first = { NULL, NULL, NULL, NULL }, second = { NULL, NULL, NULL, NULL };
    EXNT_BOOLEAN_STORE  store;
    BOOLEAN             tokensEqual = FALSE;
    NTSTATUS            status;
    ULONG               fault;

    /* ProbeForWriteBoolean(Equal) */
    store.target = equal;
    store.value = FALSE;
    store.probeOnly = TRUE;
    fault = ExCoreGuardedCall(ExntStoreBoolean, &store);
    if (fault != 0) return (NTSTATUS)fault;

    if (firstTokenHandle == secondTokenHandle) {
        tokensEqual = TRUE;                 /* the same handle: equal, nothing referenced */
        status = STATUS_SUCCESS_;
        goto store_result;
    }

    if (queryToken == NULL) queryToken = (PFN_NtQueryInformationToken)ExCoreGetNtRoutine("NtQueryInformationToken");
    if (equalSid == NULL)   equalSid = (PFN_RtlEqualSid)ExCoreGetNtRoutine("RtlEqualSid");
    if (queryToken == NULL || equalSid == NULL) {
        status = STATUS_PROCEDURE_NOT_FOUND_;
        goto store_result;
    }

    /* Both handles, in Windows XP's order: the first token, then the second. */
    status = ExntQueryToken(queryToken, firstTokenHandle, TOKEN_USER_CLASS, (PVOID *)&first.user);
    if (!NT_SUCCESS_(status)) goto done;
    status = ExntQueryToken(queryToken, secondTokenHandle, TOKEN_USER_CLASS, (PVOID *)&second.user);
    if (!NT_SUCCESS_(status)) goto done;

    /* The users, and their enabled / deny-only attributes. */
    if (!ExntSidEntriesMatch(equalSid, first.user, second.user)) goto done;

    /* Restricted both, or neither -- and then the same restricting SIDs. */
    status = ExntQueryToken(queryToken, firstTokenHandle, TOKEN_RESTRICTED_SIDS_CLASS, (PVOID *)&first.restrictedSids);
    if (!NT_SUCCESS_(status)) goto done;
    status = ExntQueryToken(queryToken, secondTokenHandle, TOKEN_RESTRICTED_SIDS_CLASS, (PVOID *)&second.restrictedSids);
    if (!NT_SUCCESS_(status)) goto done;
    if ((first.restrictedSids->GroupCount != 0) != (second.restrictedSids->GroupCount != 0)) goto done;
    if (first.restrictedSids->GroupCount != 0 &&
        !ExntCompareSidArrays(equalSid, first.restrictedSids->Groups, first.restrictedSids->GroupCount,
                              second.restrictedSids->Groups, second.restrictedSids->GroupCount))
        goto done;

    /* The groups (the user is not among them). */
    status = ExntQueryToken(queryToken, firstTokenHandle, TOKEN_GROUPS_CLASS, (PVOID *)&first.groups);
    if (!NT_SUCCESS_(status)) goto done;
    status = ExntQueryToken(queryToken, secondTokenHandle, TOKEN_GROUPS_CLASS, (PVOID *)&second.groups);
    if (!NT_SUCCESS_(status)) goto done;
    if (!ExntCompareSidArrays(equalSid, first.groups->Groups, first.groups->GroupCount,
                              second.groups->Groups, second.groups->GroupCount))
        goto done;

    /* The privileges. */
    status = ExntQueryToken(queryToken, firstTokenHandle, TOKEN_PRIVILEGES_CLASS, (PVOID *)&first.privileges);
    if (!NT_SUCCESS_(status)) goto done;
    status = ExntQueryToken(queryToken, secondTokenHandle, TOKEN_PRIVILEGES_CLASS, (PVOID *)&second.privileges);
    if (!NT_SUCCESS_(status)) goto done;
    tokensEqual = ExntComparePrivilegeArrays(first.privileges->Privileges, first.privileges->PrivilegeCount,
                                             second.privileges->Privileges, second.privileges->PrivilegeCount);

done:
    ExntFreeSnapshot(&first);
    ExntFreeSnapshot(&second);
store_result:
    store.value = tokensEqual;
    store.probeOnly = FALSE;
    (void)ExCoreGuardedCall(ExntStoreBoolean, &store);     /* a fault here is ignored, as in Windows XP */
    return status;
}
