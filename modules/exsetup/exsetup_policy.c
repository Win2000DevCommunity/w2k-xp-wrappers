/*===========================================================================
  exsetup_policy.c -- pSetupGetRealSystemTime: Windows XP's driver-signing
                      policy channel (setupapi 5.1.2600.5512, 779890B1).

  Despite its name, Windows XP's pSetupGetRealSystemTime is how setupapi
  reports, and lets an installer change, the machine's code-signing policy
  -- what to do with an unsigned driver ("Driver Signing") or another unsigned
  system file ("Non-Driver Signing"): 0 ignore, 1 warn, 2 block. The policy
  travels inside an ordinary SYSTEMTIME so that it is not a plain registry
  value a program could flip unnoticed:

    query  the caller's wDayOfWeek bit 2 picks the policy (set: driver
           signing, clear: non-driver signing); the function returns the
           current system time with the policy hidden in wMilliseconds --
           wMilliseconds = (((policy | 4) << 2 | (ms & 0xFFF0)) ^ 8) - 2,
           which callers undo as ((wMilliseconds + 2) >> 2 ^ ~1) & 3;
    set    a caller that knows the machine's seed (HKLM\SYSTEM\WPA\PnP,
           "seed", which Windows XP's setup writes) puts its low word in
           wMinute and its high word in wYear; wDayOfWeek bit 2 picks the
           policy as above and wMilliseconds bits 10-11 carry the new value.
           The policy is written and the plain system time returned.

  With PSPGF_NO_VERIFY_INF the answer is the defaults, driver signing warn
  and non-driver signing ignore, without reading anything.

  Windows XP keeps both policies as REG_BINARY bytes in
  HKLM\Software\Microsoft\{Driver Signing,Non-Driver Signing}\Policy -- the
  very values Windows 2000 keeps them in -- and on Windows XP alone guards
  them with an MD5 hash of the two bytes and the seed (HKLM\...\Setup,
  "PrivateHash"): a value whose hash does not match is put back to the
  default and the hash rewritten. Windows 2000 has no such guard: its own
  System Properties dialog (sysdm.cpl, Driver Signing) writes the Policy
  value directly, and its setupapi reads it directly
  (GetCurrentDriverSigningPolicy, 77883222). Checking Windows XP's hash on
  Windows 2000 would put back every choice made in Windows 2000's own dialog.
  So ExSetup reports the machine policy exactly as Windows 2000's setupapi
  reads it -- the policy the system enforces -- and writes a requested one
  where Windows 2000's dialog and setupapi keep it, and keeps no hash.

  Windows 2000's setup writes no seed. Without one, a request to set cannot
  be told from a query whose SYSTEMTIME was left uninitialized (callers fill
  only wDayOfWeek), so set requests are then not taken -- as on Windows XP
  Embedded (PSPGF_MINIMAL_EMBEDDED), where the seed is not read and nothing
  is written. (The seed for Windows 2000 is DEFERRED_LOWLEVEL.md, OPEN.)

  Every key and value name is the system's own (language-independent).
===========================================================================*/
#include "exsetup_private.h"

/* The two policies: Windows XP's first pass numbers them 0 (driver signing)
   and 1 (non-driver signing); the answer word holds driver signing in byte 1
   and non-driver signing in byte 0. */
#define POLICY_DRIVER_SIGNING       0u
#define POLICY_NON_DRIVER_SIGNING   1u
#define POLICY_REQUEST_QUERY        2u          /* no set request: report      */

#define POLICY_IGNORE               0u
#define POLICY_WARN                 1u
#define POLICY_BLOCK                2u

/* The answer with PSPGF_NO_VERIFY_INF: driver signing warn, non-driver ignore. */
#define POLICY_DEFAULT_ANSWER       ((POLICY_WARN << 8) | POLICY_IGNORE)

/* SYSTEMTIME fields of the channel. */
#define POLICY_SELECT_DRIVER_BIT    0x0004u     /* wDayOfWeek: driver signing  */
#define POLICY_VALUE_SHIFT          10          /* wMilliseconds bits 10-11    */
#define POLICY_VALUE_MASK           0x0003u

static const WCHAR kDriverSigningKey[]    = L"Software\\Microsoft\\Driver Signing";
static const WCHAR kNonDriverSigningKey[] = L"Software\\Microsoft\\Non-Driver Signing";
static const WCHAR kPolicyValue[]         = L"Policy";
static const WCHAR kSeedKey[]             = L"System\\WPA\\PnP";
static const WCHAR kSeedValue[]           = L"seed";

static PCWSTR PolicyKey(DWORD policy)
{
    return policy == POLICY_DRIVER_SIGNING ? kDriverSigningKey : kNonDriverSigningKey;
}

/*
 * The seed set requests are keyed with: HKLM\System\WPA\PnP "seed", a
 * REG_DWORD; 0 when absent, malformed, or on an embedded system (Windows XP's
 * GetSeed, 77928073).
 */
static DWORD ReadPolicySeed(DWORD globalFlags)
{
    EXS_HKEY key;
    DWORD type = 0, seed = 0, size = sizeof(seed);
    if (globalFlags & PSPGF_MINIMAL_EMBEDDED) return 0;
    if (RegOpenKeyExW(EXS_HKEY_LOCAL_MACHINE, kSeedKey, 0, EXS_KEY_READ, &key) != 0) return 0;
    if (RegQueryValueExW(key, kSeedValue, NULL, &type, (BYTE *)&seed, &size) != 0 ||
        type != EXS_REG_DWORD || size != sizeof(seed))
        seed = 0;
    RegCloseKey(key);
    return seed;
}

/*
 * The machine policy as Windows 2000's setupapi reads it (the machine half of
 * GetCurrentDriverSigningPolicy): the first byte of a REG_BINARY Policy, or a
 * REG_DWORD Policy's value; anything else, a value other than ignore / warn /
 * block, or no value at all, is "ignore".
 */
static DWORD ReadMachinePolicy(DWORD policy)
{
    EXS_HKEY key;
    DWORD type = 0, value = 0, size = sizeof(value);
    if (RegOpenKeyExW(EXS_HKEY_LOCAL_MACHINE, PolicyKey(policy), 0, EXS_KEY_READ, &key) != 0)
        return POLICY_IGNORE;
    if (RegQueryValueExW(key, kPolicyValue, NULL, &type, (BYTE *)&value, &size) != 0) {
        value = POLICY_IGNORE;
    } else if (type == EXS_REG_BINARY && size >= 1) {
        value &= 0xFF;                                    /* the first byte */
    } else if (!(type == EXS_REG_DWORD && size == sizeof(value))) {
        value = POLICY_IGNORE;
    }
    RegCloseKey(key);
    return value <= POLICY_BLOCK ? value : POLICY_IGNORE;
}

/*
 * Write a requested machine policy as a REG_BINARY byte -- how Windows XP's
 * channel writes it and how Windows 2000's own Driver Signing dialog keeps
 * it. The key must exist (Windows XP opens it; it does not create it).
 */
static void WriteMachinePolicy(DWORD policy, BYTE value)
{
    EXS_HKEY key;
    if (RegOpenKeyExW(EXS_HKEY_LOCAL_MACHINE, PolicyKey(policy), 0, EXS_KEY_READ_WRITE, &key) != 0) return;
    RegSetValueExW(key, kPolicyValue, 0, EXS_REG_BINARY, &value, 1);
    RegCloseKey(key);
}

VOID WINAPI ExSetuppSetupGetRealSystemTime(SYSTEMTIME *systemTime)
{
    DWORD globalFlags = pSetupGetGlobalFlags();
    DWORD request = POLICY_REQUEST_QUERY;
    DWORD requestedValue = 0;
    DWORD answerWord;
    DWORD policy;
    BYTE answeredPolicy;

    if (globalFlags & PSPGF_NO_VERIFY_INF) {
        answerWord = POLICY_DEFAULT_ANSWER;
    } else {
        DWORD seed = ReadPolicySeed(globalFlags);
        if (seed != 0 && systemTime->wMinute == (WORD)(seed & 0xFFFF) &&
            systemTime->wYear == (WORD)(seed >> 16)) {
            request = (systemTime->wDayOfWeek & POLICY_SELECT_DRIVER_BIT) ? POLICY_DRIVER_SIGNING
                                                                           : POLICY_NON_DRIVER_SIGNING;
            requestedValue = (systemTime->wMilliseconds >> POLICY_VALUE_SHIFT) & POLICY_VALUE_MASK;
        }
        /* Driver signing into byte 1, non-driver signing into byte 0; the
           requested policy takes its new value. */
        answerWord = 0;
        for (policy = POLICY_DRIVER_SIGNING; policy <= POLICY_NON_DRIVER_SIGNING; policy++) {
            answerWord <<= 8;
            answerWord |= (policy == request) ? requestedValue : ReadMachinePolicy(policy);
        }
        if (request != POLICY_REQUEST_QUERY && !(globalFlags & PSPGF_MINIMAL_EMBEDDED))
            WriteMachinePolicy(request, (BYTE)requestedValue);
    }

    /* Which policy the caller asked about is read before the time overwrites
       the structure. */
    answeredPolicy = (systemTime->wDayOfWeek & POLICY_SELECT_DRIVER_BIT) ? (BYTE)(answerWord >> 8)
                                                                          : (BYTE)answerWord;
    GetSystemTime(systemTime);
    if (request == POLICY_REQUEST_QUERY) {
        DWORD encoded = ((DWORD)(BYTE)(answeredPolicy | 4) << 2) | ((DWORD)systemTime->wMilliseconds & 0xFFF0u);
        systemTime->wMilliseconds = (WORD)((encoded ^ 8u) - 2u);
    }
}
