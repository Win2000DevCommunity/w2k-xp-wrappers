/*============================================================================
 * exntdll_statuserror.c -- Windows XP's RtlNtStatusToDosErrorNoTeb: the
 *                          Windows error of a native status, without a trace
 *                          in the thread's environment block.
 *
 * WHAT WINDOWS XP DOES (ntdll 5.1.2600.5512, read with its symbols)
 * ----------------------------------------------------------------
 * RtlNtStatusToDosError stores the status in the thread's environment block
 * (LastStatusValue, what RtlGetLastNtStatus reads) and calls
 * RtlNtStatusToDosErrorNoTeb, which has the table and touches nothing of the
 * thread: kernel32, basesrv and sxs use it where the block cannot be relied
 * on, or where the last status must stay.
 *
 * ON WINDOWS 2000
 * ---------------
 * One routine, RtlNtStatusToDosError, does both. It is asked here, and the
 * thread's last status is put back. Its table knows 116 statuses less than
 * Windows XP's: it answers ERROR_MR_MID_NOT_FOUND for them. They are below --
 * the whole difference of the two tables, found by asking both routines for
 * every status in Windows XP's table; for all others the two agree.
 *============================================================================*/
#include "excore.h"

#define ERROR_MR_MID_NOT_FOUND_     317u
#define TEB_LAST_STATUS_VALUE       0xBF4

/* Statuses one after the other whose errors go up with them ("step" 1) or are all the same (0). */
typedef struct STATUS_RUN {
    ULONG  firstStatus;
    ULONG  firstError;
    USHORT count;
    USHORT step;
} STATUS_RUN;

static const STATUS_RUN kNewerStatuses[] = {
    { 0x40000370,       8364,  1, 1 },      /* STATUS_DS_SHUTTING_DOWN                              */
    { 0x80000027,       4340,  1, 1 },      /* STATUS_CLEANER_CARTRIDGE_INSTALLED                   */
    { 0x80090317,       1931,  1, 1 },      /* SEC_E_CONTEXT_EXPIRED                                */
    { 0x80090347,       1368,  1, 1 },      /* SEC_E_MULTIPLE_ACCOUNTS                              */
    { 0x80092010,       1397,  1, 1 },      /* CRYPT_E_REVOKED                                      */
    { 0x80092012,       1397,  2, 0 },      /* CRYPT_E_NO_REVOCATION_CHECK, _REVOCATION_OFFLINE     */
    { 0x80096004,       1397,  1, 1 },      /* TRUST_E_CERT_SIGNATURE                               */
    { 0x80130001,       5061,  5, 1 },      /* STATUS_CLUSTER_NODE_ALREADY_UP ... _ALREADY_MEMBER   */
    { 0xC00000FC,       1056,  1, 1 },      /* STATUS_REDIRECTOR_STARTED                            */
    { 0xC0000229,         87,  1, 1 },      /* STATUS_FAIL_CHECK                                    */
    { 0xC000026A,       7054,  1, 1 },      /* STATUS_LICENSE_VIOLATION                             */
    { 0xC00002C9,       1261,  1, 1 },      /* STATUS_REG_NAT_CONSUMPTION                           */
    { 0xC00002E9,       1399,  1, 1 },      /* STATUS_CURRENT_DOMAIN_NOT_ALLOWED                    */
    { 0xC00002EA,         82,  1, 1 },      /* STATUS_CANNOT_MAKE                                   */
    { 0xC00002EC,       8561,  2, 1 },      /* STATUS_DS_INIT_FAILURE_CONSOLE, _SAM_INIT_...        */
    { 0xC00002EE, 0x80090333,  2, 1 },      /* STATUS_UNFINISHED_CONTEXT_DELETED, _NO_TGT_REPLY     */
    { 0xC00002F0,          2,  1, 1 },      /* STATUS_OBJECTID_NOT_FOUND                            */
    { 0xC00002F1, 0x80090335, 10, 1 },      /* STATUS_NO_IP_ADDRESSES ... _SMARTCARD_LOGON_REQUIRED */
    { 0xC00002FB, 0x80090340,  3, 1 },      /* STATUS_KDC_INVALID_REQUEST ... _UNKNOWN_ETYPE        */
    { 0xC0000301,       4207,  1, 1 },      /* STATUS_WMI_GUID_DISCONNECTED                         */
    { 0xC0000302,       4212,  1, 1 },      /* STATUS_WMI_ALREADY_DISABLED                          */
    { 0xC0000303,       4206,  1, 1 },      /* STATUS_WMI_ALREADY_ENABLED                           */
    { 0xC0000304,        302,  1, 1 },      /* STATUS_MFT_TOO_FRAGMENTED                            */
    { 0xC0000305, 0x80030305,  7, 1 },      /* STATUS_COPY_PROTECTION_FAILURE, STATUS_CSS_...       */
    { 0xC0000320,       1263,  2, 1 },      /* STATUS_PKINIT_FAILURE, _SMARTCARD_SUBSYSTEM_FAILURE  */
    { 0xC0000322, 0x80090348,  1, 1 },      /* STATUS_NO_KERB_KEY                                   */
    { 0xC0000350,       1256,  1, 1 },      /* STATUS_HOST_DOWN                                     */
    { 0xC0000351, 0x80090343,  1, 1 },      /* STATUS_UNSUPPORTED_PREAUTH                           */
    { 0xC0000352,       6013,  1, 1 },      /* STATUS_EFS_ALG_BLOB_TOO_BIG                          */
    { 0xC0000356, 0xC0090001,  1, 1 },      /* STATUS_AUDITING_DISABLED                             */
    { 0xC0000357,       8572,  1, 1 },      /* STATUS_PRENT4_MACHINE_ACCOUNT                        */
    { 0xC0000358,       8578,  1, 1 },      /* STATUS_DS_AG_CANT_HAVE_UNIVERSAL_MEMBER              */
    { 0xC0000359,        193,  2, 0 },      /* STATUS_INVALID_IMAGE_WIN_32, _WIN_64                 */
    { 0xC000035B, 0x80090346,  1, 1 },      /* STATUS_BAD_BINDINGS                                  */
    { 0xC000035C,       1394,  1, 1 },      /* STATUS_NETWORK_SESSION_EXPIRED                       */
    { 0xC0000361,       1260,  4, 0 },      /* STATUS_ACCESS_DISABLED_BY_POLICY_DEFAULT ... _OTHER  */
    { 0xC000036B,       1275,  2, 0 },      /* STATUS_DRIVER_BLOCKED_CRITICAL, _DRIVER_BLOCKED      */
    { 0xC000036F,       1276,  1, 1 },      /* STATUS_INVALID_IMPORT_OF_NON_DLL                     */
    { 0xC0000380, 0x8010006B,  2, 1 },      /* STATUS_SMARTCARD_WRONG_PIN, _CARD_BLOCKED            */
    { 0xC0000382, 0x8010006F,  1, 1 },      /* STATUS_SMARTCARD_CARD_NOT_AUTHENTICATED              */
    { 0xC0000383, 0x8010000C,  1, 1 },      /* STATUS_SMARTCARD_NO_CARD                             */
    { 0xC0000384, 0x8009000D,  1, 1 },      /* STATUS_SMARTCARD_NO_KEY_CONTAINER                    */
    { 0xC0000385, 0x8010002C,  1, 1 },      /* STATUS_SMARTCARD_NO_CERTIFICATE                      */
    { 0xC0000386, 0x80090016,  1, 1 },      /* STATUS_SMARTCARD_NO_KEYSET                           */
    { 0xC0000387, 0x8010002F,  1, 1 },      /* STATUS_SMARTCARD_IO_ERROR                            */
    { 0xC0000388,       1265,  6, 1 },      /* STATUS_DOWNGRADE_DETECTED ... _SMARTCARD_CERT_EXPIRED */
    { 0xC00A0035,       7058,  1, 1 },      /* STATUS_CTX_SHADOW_ENDED_BY_MODE_CHANGE               */
    { 0xC00A0036,       7057,  1, 1 },      /* STATUS_CTX_SHADOW_NOT_RUNNING                        */
    { 0xC0130001,       5039, 16, 1 },      /* STATUS_CLUSTER_INVALID_NODE ... _INVALID_NETWORK     */
    { 0xC0130012,       5056,  1, 1 },      /* STATUS_CLUSTER_NODE_UP                               */
    { 0xC0130013,       5070,  1, 1 },      /* STATUS_CLUSTER_NODE_PAUSED                           */
    { 0xC0130014,       5058,  3, 1 },      /* STATUS_CLUSTER_NODE_NOT_PAUSED ... _NOT_INTERNAL     */
    { 0xC0150001,      14000,  8, 1 },      /* STATUS_SXS_SECTION_NOT_FOUND ... _KEY_NOT_FOUND      */
    { 0xC015000A,      14009,  2, 1 },      /* STATUS_SXS_WRONG_SECTION_TYPE, _THREAD_QUERIES_...   */
    { 0xC015000E,      14011,  1, 1 },      /* STATUS_SXS_PROCESS_DEFAULT_ALREADY_SET               */
};
#define NEWER_STATUS_RUNS   (sizeof(kNewerStatuses) / sizeof(kNewerStatuses[0]))

/* A status handed on by a driver or through a security package has its "customer" bits:
   0xDnnnnnnn is 0xCnnnnnnn. */
#define PASSED_ON_MASK              0xF0000000u
#define PASSED_ON_ERROR             0xD0000000u
#define PASSED_ON_BITS              0xCFFFFFFFu

typedef ULONG (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS status);

/* The thread's last native status, in its environment block. */
static ULONG *LastStatusValue(void)
{
    BYTE *environmentBlock;
    __asm__ volatile ("movl %%fs:0x18, %0" : "=r"(environmentBlock));
    return (ULONG *)(environmentBlock + TEB_LAST_STATUS_VALUE);
}

/* The error of a status only Windows XP's table has; FALSE for any other. */
static BOOL ErrorOfNewerStatus(ULONG status, ULONG *error)
{
    ULONG index;
    if ((status & PASSED_ON_MASK) == PASSED_ON_ERROR) status &= PASSED_ON_BITS;
    for (index = 0; index < NEWER_STATUS_RUNS; index++) {
        ULONG distance = status - kNewerStatuses[index].firstStatus;
        if (distance < kNewerStatuses[index].count) {
            *error = kNewerStatuses[index].firstError + distance * kNewerStatuses[index].step;
            return TRUE;
        }
    }
    return FALSE;
}

ULONG WINAPI ExNtdllRtlNtStatusToDosErrorNoTeb(NTSTATUS status)
{
    PFN_RtlNtStatusToDosError statusToError =
        (PFN_RtlNtStatusToDosError)ExCoreGetNtRoutine("RtlNtStatusToDosError");
    ULONG *lastStatus = LastStatusValue();
    ULONG keptStatus = *lastStatus;
    ULONG error;

    if (ErrorOfNewerStatus((ULONG)status, &error)) return error;
    if (statusToError == NULL) return ERROR_MR_MID_NOT_FOUND_;
    error = statusToError(status);
    *lastStatus = keptStatus;
    return error;
}
