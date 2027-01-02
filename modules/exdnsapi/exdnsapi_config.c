/*===========================================================================
  exdnsapi_config.c -- DnsQueryConfigDword and DnsSetConfigDword: the numbers of
                       the DNS client's configuration, for the machine or for
                       one network adapter.

  WHO CALLS THEM
  --------------
  Windows XP's WMI provider of the network adapters (cimwin32.dll): whether an
  adapter's addresses are registered in DNS, and under which names
  (Win32_NetworkAdapterConfiguration's FullDNSRegistrationEnabled,
  DomainDNSRegistrationEnabled, SetDynamicDNSRegistration). It imports both
  statically.

  WHAT WINDOWS XP DOES (dnsapi.dll 5.1.2600.5512, read with its symbols)
  --------------------------------------------------------------------
  A configuration identifier stands for a registry value; whether it can be asked
  for one adapter is part of the table (GetConfigToRegistryMapping). The value
  is read
      * for an adapter from its key under Tcpip\Parameters\Interfaces;
      * for the machine from the policies, else from the DNS client's own key
        (DnsCache\Parameters), else from Tcpip\Parameters -- where the table
        allows each;
      * when it is not there, from the older name the property had in Windows
        2000, whose meaning is the opposite one in some cases
        ("RegistrationEnabled" was "DisableDynamicUpdate");
      * when that is not there either, from the table's default.
  A number that cannot be found out is 0; the function has no way to say more.
  Setting a value writes it into the adapter's key or Tcpip\Parameters and tells
  the DNS client service to read its configuration again.

  THE DIFFERENCE ON WINDOWS 2000
  ------------------------------
  Its DNS client knows the older names only, and its TCP/IP properties write
  those. So a property that has an older name is written under that one, with its
  older meaning; under the new name it would do nothing, and would hide what the
  user sets later. Reading is Windows XP's code: the new name first (a program or
  a policy made for Windows XP may have written it), then the older one.
===========================================================================*/
#include "exdnsapi_private.h"

typedef HANDLE HKEY;
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className, DWORD options,
                                                     DWORD access, PVOID security, HKEY *opened, PDWORD disposition);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data, PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) void    WINAPI SetLastError(DWORD error);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_                0x00000001UL
#define KEY_WRITE_                      0x00020006UL
#define REG_DWORD_                      4u
#define ERROR_FILE_NOT_FOUND_           2
#define ERROR_INVALID_PARAMETER_        87
#define ERROR_BADKEY_                   1010        /* what Windows XP answers for a value of another type */

#define TCPIP_KEY       L"System\\CurrentControlSet\\Services\\Tcpip\\Parameters"
#define INTERFACES_KEY  L"System\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\"
#define DNS_CACHE_KEY   L"System\\CurrentControlSet\\Services\\DnsCache\\Parameters"
#define DNS_POLICY_KEY  L"Software\\Policies\\Microsoft\\Windows NT\\DnsClient"

/*---------------------------------------------------------------------------
  The tables (RegPropertyTable, BackpatArray and ConfigMappingArray of Windows
  XP's dnsapi.dll, as far as an identifier leads to them).
---------------------------------------------------------------------------*/
/* The older form of a property, in Windows 2000. */
typedef struct { LPCWSTR Name; BOOL IsTheOpposite; } OLDER_FORM;

typedef struct {
    DWORD      ConfigId;                    /* DNS_CONFIG_TYPE                                */
    BOOL       MayBeOfAdapter, MustBeOfAdapter;
    LPCWSTR    Name;                        /* the registry value                             */
    DWORD      Default;
    BOOL       InPolicies, InDnsCacheKey, InTcpipKey;
    OLDER_FORM Older;                       /* Name NULL: there is none                       */
} DNS_PROPERTY;

static const DNS_PROPERTY g_properties[] = {
    /* The names of the machine and its adapters, the servers, the search list:
       texts. As numbers Windows XP finds nothing under them and gives 0. */
    { 0,       FALSE, FALSE, L"PrimaryDomainName",          0, TRUE,  FALSE, FALSE, { NULL, FALSE } },
    { 1,       FALSE, FALSE, L"PrimaryDomainName",          0, TRUE,  FALSE, FALSE, { NULL, FALSE } },
    { 2,       FALSE, FALSE, L"PrimaryDomainName",          0, TRUE,  FALSE, FALSE, { NULL, FALSE } },
    { 3,       TRUE,  TRUE,  L"AdapterDomainName",          0, TRUE,  FALSE, FALSE, { NULL, FALSE } },
    { 4,       TRUE,  TRUE,  L"AdapterDomainName",          0, TRUE,  FALSE, FALSE, { NULL, FALSE } },
    { 5,       TRUE,  TRUE,  L"AdapterDomainName",          0, TRUE,  FALSE, FALSE, { NULL, FALSE } },
    { 6,       TRUE,  FALSE, L"NameServer",                 0, FALSE, FALSE, FALSE, { NULL, FALSE } },
    { 7,       FALSE, FALSE, L"SearchList",                 0, TRUE,  FALSE, TRUE,  { NULL, FALSE } },
    { 8,       FALSE, FALSE, L"Hostname",                   0, FALSE, FALSE, TRUE,  { NULL, FALSE } },
    { 12,      FALSE, FALSE, L"Hostname",                   0, FALSE, FALSE, TRUE,  { NULL, FALSE } },
    { 13,      FALSE, FALSE, L"Hostname",                   0, FALSE, FALSE, TRUE,  { NULL, FALSE } },
    { 14,      FALSE, FALSE, L"Hostname",                   0, FALSE, FALSE, TRUE,  { NULL, FALSE } },
    /* DnsConfigPrimaryHostNameRegistrationEnabled, _AdapterHostNameRegistrationEnabled, _AddressRegistrationMaxCount */
    { 9,       TRUE,  FALSE, L"RegisterPrimaryName",        1, TRUE,  TRUE,  FALSE, { NULL, FALSE } },
    { 10,      TRUE,  FALSE, L"RegisterAdapterName",        1, TRUE,  TRUE,  FALSE, { L"EnableAdapterDomainNameRegistration", FALSE } },
    { 11,      TRUE,  FALSE, L"RegistrationMaxAddressCount", 1, TRUE, TRUE,  FALSE, { L"MaxNumberOfAddressesToRegister", FALSE } },
    /* DnsConfigRegistrationEnabled, DnsConfigWaitForNameErrorOnAll */
    { 0x10010, TRUE,  FALSE, L"RegistrationEnabled",        1, TRUE,  TRUE,  FALSE, { L"DisableDynamicUpdate", TRUE } },
    { 0x10011, FALSE, FALSE, L"WaitForNameErrorOnAll",      1, TRUE,  TRUE,  FALSE, { NULL, FALSE } },
};
#define PROPERTY_COUNT                  (sizeof(g_properties) / sizeof(g_properties[0]))

/* The property an identifier stands for, or NULL with the last error set when
   there is none, or none for an adapter, or only one for an adapter. */
static const DNS_PROPERTY *FindProperty(DWORD configId, LPCWSTR adapter)
{
    DWORD index;
    for (index = 0; index < PROPERTY_COUNT; index++) {
        const DNS_PROPERTY *property = &g_properties[index];
        if (property->ConfigId != configId) continue;
        if (adapter == NULL ? property->MustBeOfAdapter : !property->MayBeOfAdapter) break;
        return property;
    }
    SetLastError(ERROR_INVALID_PARAMETER_);
    return NULL;
}

/* The key of an adapter's settings, or of the machine's (adapter NULL). */
#define KEY_NAME_CHARACTERS             260
static LONG OpenSettings(LPCWSTR adapter, BOOL toWrite, HKEY *key)
{
    WCHAR name[KEY_NAME_CHARACTERS];
    LPCWSTR prefix = adapter != NULL ? INTERFACES_KEY : TCPIP_KEY;
    DWORD length = 0;
    while (*prefix != 0) name[length++] = *prefix++;
    while (adapter != NULL && *adapter != 0 && length < KEY_NAME_CHARACTERS - 1) name[length++] = *adapter++;
    name[length] = 0;
    return toWrite ? RegCreateKeyExW(HKEY_LOCAL_MACHINE_, name, 0, NULL, 0, KEY_WRITE_, NULL, key, NULL)
                   : RegOpenKeyExW(HKEY_LOCAL_MACHINE_, name, 0, KEY_QUERY_VALUE_, key);
}

static LONG ReadNumberIn(HKEY key, LPCWSTR name, DWORD *number)
{
    DWORD type = 0, bytes = sizeof(DWORD), read = 0;
    LONG error = RegQueryValueExW(key, name, NULL, &type, (BYTE *)&read, &bytes);
    if (error == 0 && (type != REG_DWORD_ || bytes != sizeof(DWORD))) error = ERROR_BADKEY_;
    if (error == 0) *number = read;
    return error;
}

static LONG ReadNumberUnder(LPCWSTR keyName, LPCWSTR name, DWORD *number)
{
    HKEY key;
    LONG error = RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, KEY_QUERY_VALUE_, &key);
    if (error != 0) return error;
    error = ReadNumberIn(key, name, number);
    RegCloseKey(key);
    return error;
}

/* A value under its present name: of the adapter, or of the machine wherever
   the property may stand. */
static LONG ReadPresentForm(const DNS_PROPERTY *property, LPCWSTR adapter, DWORD *number)
{
    if (adapter != NULL) {
        HKEY key;
        LONG error = OpenSettings(adapter, FALSE, &key);
        if (error != 0) return error;
        error = ReadNumberIn(key, property->Name, number);
        RegCloseKey(key);
        return error;
    }
    if (property->InPolicies && ReadNumberUnder(DNS_POLICY_KEY, property->Name, number) == 0) return 0;
    if (property->InDnsCacheKey && ReadNumberUnder(DNS_CACHE_KEY, property->Name, number) == 0) return 0;
    if (property->InTcpipKey && ReadNumberUnder(TCPIP_KEY, property->Name, number) == 0) return 0;
    return ERROR_FILE_NOT_FOUND_;
}

/* The older names all stand in the settings of TCP/IP. */
static LONG ReadOlderForm(const DNS_PROPERTY *property, LPCWSTR adapter, DWORD *number)
{
    HKEY key;
    LONG error;
    if (property->Older.Name == NULL) return ERROR_FILE_NOT_FOUND_;
    error = OpenSettings(adapter, FALSE, &key);
    if (error != 0) return error;
    error = ReadNumberIn(key, property->Older.Name, number);
    RegCloseKey(key);
    if (error == 0 && property->Older.IsTheOpposite) *number = *number == 0;
    return error;
}

LONG ExDnsReadNumber(DWORD configId, LPCWSTR adapter, DWORD *number)
{
    const DNS_PROPERTY *property = FindProperty(configId, adapter);
    LONG error;
    *number = 0;
    if (property == NULL) return ERROR_INVALID_PARAMETER_;
    error = ReadPresentForm(property, adapter, number);
    if (error == 0 || ReadOlderForm(property, adapter, number) == 0) return 0;
    *number = property->Default;
    return error;
}

DWORD WINAPI ExDnsQueryConfigDword(DWORD configId, LPCWSTR adapter)
{
    DWORD number;
    ExDnsReadNumber(configId, adapter, &number);
    return number;
}

/* Tells the DNS client service that its configuration has changed, through
   Windows 2000's own function. (dnsapi.dll is loaded: this was called by its
   name.) */
static void TellDnsClient(void)
{
    typedef void (WINAPI *DNS_NOTIFY_RESOLVER)(DWORD flag, PVOID reserved);
    HMODULE dnsapi = GetModuleHandleW(L"dnsapi.dll");
    DNS_NOTIFY_RESOLVER notifyResolver = dnsapi != NULL ? (DNS_NOTIFY_RESOLVER)GetProcAddress(dnsapi, "DnsNotifyResolver") : NULL;
    if (notifyResolver != NULL) notifyResolver(0, NULL);
}

LONG WINAPI ExDnsSetConfigDword(DWORD configId, LPCWSTR adapter, DWORD number)
{
    const DNS_PROPERTY *property = FindProperty(configId, adapter);
    HKEY key;
    LONG error;
    if (property == NULL) return ERROR_INVALID_PARAMETER_;
    error = OpenSettings(adapter, TRUE, &key);
    if (error != 0) return error;
    if (property->Older.Name != NULL) {
        DWORD older = property->Older.IsTheOpposite ? number == 0 : number;
        error = RegSetValueExW(key, property->Older.Name, 0, REG_DWORD_, (const BYTE *)&older, sizeof(older));
    } else {
        error = RegSetValueExW(key, property->Name, 0, REG_DWORD_, (const BYTE *)&number, sizeof(number));
    }
    RegCloseKey(key);
    if (error == 0) TellDnsClient();
    return error;
}
