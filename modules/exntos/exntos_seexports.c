/*============================================================================
 * exntos_seexports.c -- Windows XP's SeExports: the kernel's table of
 *                       well-known SIDs and privileges, with the accounts Local
 *                       Service and Network Service.
 *
 * WHAT IT IS
 * ----------
 * The kernel exports the variable SeExports, a pointer to a table of the
 * privileges' LUIDs and the well-known SIDs (SE_EXPORTS, ntifs.h). Drivers
 * build their security descriptors from it. Windows XP's table is Windows
 * 2000's with five members more at its end:
 *     +0x128  SeLocalServiceSid          S-1-5-19
 *     +0x12C  SeNetworkServiceSid        S-1-5-20
 *     +0x130  SeManageVolumePrivilege    28
 *     +0x138  SeImpersonatePrivilege     29
 *     +0x140  SeCreateGlobalPrivilege    30
 * (ntoskrnl 5.1.2600.5512 fills the table at 0x5B85D8 in SepVariable-
 * Initialization, 0x5E0799.) Windows 2000's ends at 0x128; what follows there in
 * the kernel's data is another variable. A driver built for Windows XP that
 * reads SeLocalServiceSid took that variable for a SID: Microsoft's User-Mode
 * Driver Framework lets its driver hosts -- Local Service -- at its devices with
 * a descriptor made of this member.
 *
 * WHAT IS DONE
 * ------------
 * The kernel's table is copied into a longer one with Windows XP's members, and
 * the kernel's variable leads there from then on, for every driver: a driver
 * built for Windows 2000 finds its members where they always were. The kernel
 * itself does not read the table through the variable; it has the SIDs in
 * variables of their own. The copy is made from nonpaged pool and stays for the
 * life of the system, as a driver may keep the pointer.
 *
 * The two SIDs are constants of Windows, the same on every machine and in every
 * language. Windows 2000 SP4's kernel knows the last two privileges; the one for
 * maintaining volumes is Windows XP's, and nobody holds it on Windows 2000,
 * which is what a check for it then finds.
 *============================================================================*/
#include "exntos.h"

#define SE_EXPORTS_POOL_TAG             0x65537845UL    /* "ExSe" (shown reversed in pool dumps) */
#define WINDOWS_2000_SE_EXPORTS_BYTES   0x128

/* A SID with one sub-authority (S-1-5-x). */
typedef struct _SINGLE_SID {
    UCHAR Revision;
    UCHAR SubAuthorityCount;
    UCHAR IdentifierAuthority[6];
    ULONG SubAuthority;
} SINGLE_SID;
#define NT_AUTHORITY_VALUE              5
#define LOCAL_SERVICE_RELATIVE_ID       19
#define NETWORK_SERVICE_RELATIVE_ID     20

typedef struct _PRIVILEGE_LUID {
    ULONG LowPart;
    LONG  HighPart;
} PRIVILEGE_LUID;
#define MANAGE_VOLUME_PRIVILEGE_VALUE   28
#define IMPERSONATE_PRIVILEGE_VALUE     29
#define CREATE_GLOBAL_PRIVILEGE_VALUE   30

/* SE_EXPORTS as Windows XP has it, and the two SIDs its new members point to. */
typedef struct _XP_SE_EXPORTS {
    UCHAR          Windows2000Members[WINDOWS_2000_SE_EXPORTS_BYTES];
    SINGLE_SID    *SeLocalServiceSid;
    SINGLE_SID    *SeNetworkServiceSid;
    PRIVILEGE_LUID SeManageVolumePrivilege;
    PRIVILEGE_LUID SeImpersonatePrivilege;
    PRIVILEGE_LUID SeCreateGlobalPrivilege;
    /* not part of the table */
    SINGLE_SID     LocalService;
    SINGLE_SID     NetworkService;
} XP_SE_EXPORTS;

/* The kernel's variable. */
__declspec(dllimport) PVOID volatile SeExports;

static void MakeAccountSid(SINGLE_SID *sid, ULONG relativeId)
{
    ULONG index;
    sid->Revision = 1;
    sid->SubAuthorityCount = 1;
    for (index = 0; index < sizeof(sid->IdentifierAuthority); index++) sid->IdentifierAuthority[index] = 0;
    sid->IdentifierAuthority[sizeof(sid->IdentifierAuthority) - 1] = NT_AUTHORITY_VALUE;
    sid->SubAuthority = relativeId;
}

static void MakePrivilege(PRIVILEGE_LUID *privilege, ULONG value)
{
    privilege->LowPart  = value;
    privilege->HighPart = 0;
}

void ExnExtendSeExports(void)
{
    const UCHAR   *windowsTable = (const UCHAR *)SeExports;
    XP_SE_EXPORTS *table;
    ULONG          index;

    if (windowsTable == NULL) return;                   /* cannot be: the kernel sets it before any driver runs */
    table = (XP_SE_EXPORTS *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*table), SE_EXPORTS_POOL_TAG);
    if (table == NULL) return;
    for (index = 0; index < sizeof(table->Windows2000Members); index++) table->Windows2000Members[index] = windowsTable[index];
    MakeAccountSid(&table->LocalService, LOCAL_SERVICE_RELATIVE_ID);
    MakeAccountSid(&table->NetworkService, NETWORK_SERVICE_RELATIVE_ID);
    table->SeLocalServiceSid   = &table->LocalService;
    table->SeNetworkServiceSid = &table->NetworkService;
    MakePrivilege(&table->SeManageVolumePrivilege, MANAGE_VOLUME_PRIVILEGE_VALUE);
    MakePrivilege(&table->SeImpersonatePrivilege, IMPERSONATE_PRIVILEGE_VALUE);
    MakePrivilege(&table->SeCreateGlobalPrivilege, CREATE_GLOBAL_PRIVILEGE_VALUE);
    InterlockedExchange((volatile LONG *)&SeExports, (LONG)(ULONG_PTR)table);
}
