/*===========================================================================
  sppdigitalpid.c -- on-target probe of the product ID Office 2010 shows in
  File > Help ("Product ID: xxxxx-xxx-xxxxxxx-xxxxx").

  MSO.DLL (14.0.4760, FUN_3908ce7a) builds that string from the Office
  Software Protection Platform, not from the registry:
    1. SLOpen                                   -> the SPP context;
    2. SLGetSLIDList(h, SL_ID_PRODUCT_SKU, &sku, SL_ID_PKEY, &n, &pkeyIds)
                                                -> the product key installed
                                                   for the edition's SKU;
    3. SLGetPKeyInformation(h, &pkeyIds[0], L"DigitalPID2", &type, &size,
                            &data)              -> the product ID, a string
                                                   (type SL_DATA_SZ);
    4. SLGetPolicyInformation(h, L"office-MPC", ...) -> the first five digits
                                                   (a DWORD, "%05u").
  On Windows 2000 the field stays empty: this probe makes each call the way
  MSO.DLL does and reports every HRESULT, type, size and string, so the step
  that fails is named. It also asks the product key for the other values its
  information holds (DigitalPID, PartialProductKey, ProductSkuId, Channel).

  The SKU defaults to Office Professional Plus 2010 KMS client
  (6f327760-8c5c-417c-9b61-836a98287e0c, what OSPP.VBS /dstatus names);
  a GUID on the command line replaces it. The SPP client DLL is found from
  the running system: <CommonProgramFiles>\Microsoft Shared\
  OfficeSoftwareProtectionPlatform\OSPPC.DLL.

  Results go to the console and COM1 as "SPPPID:" lines. Exit code 0 when
  the product ID was obtained, else the number of the step that failed.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetEnvironmentVariableW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

#define GENERIC_WRITE        0x40000000UL
#define OPEN_EXISTING        3UL
#define SL_ID_PRODUCT_SKU    1
#define SL_ID_PKEY           4
#define SL_DATA_SZ           1
#define SL_DATA_DWORD        4

typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } SLID;
typedef LONG (WINAPI *PFN_SLOpen)(PVOID *context);
typedef LONG (WINAPI *PFN_SLClose)(PVOID context);
typedef LONG (WINAPI *PFN_SLGetSLIDList)(PVOID context, int queryType, const SLID *queryId, int returnType,
                                         UINT *count, SLID **ids);
typedef LONG (WINAPI *PFN_SLGetPKeyInformation)(PVOID context, const SLID *pkeyId, LPCWSTR valueName,
                                                int *type, UINT *size, BYTE **value);
typedef LONG (WINAPI *PFN_SLGetPolicyInformation)(PVOID context, LPCWSTR valueName, int *type, UINT *size,
                                                  BYTE **value);

/*---------------------------------------------------------------------------
  Output: console + COM1, one line at a time (port opened per line).
---------------------------------------------------------------------------*/
static char  g_line[400];
static DWORD g_lineLength;

static void Flush(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    DWORD written;
    int attempt;
    HANDLE port = INVALID_HANDLE_VALUE;
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_line, g_lineLength, &written, NULL);
        CloseHandle(port);
    }
    g_lineLength = 0;
}

static void Text(const char *text)
{
    while (*text && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void Hex(DWORD value)
{
    static const char digits[] = "0123456789abcdef";
    int shift;
    Text("0x");
    for (shift = 28; shift >= 0; shift -= 4) {
        char one[2] = { digits[(value >> shift) & 0xF], 0 };
        Text(one);
    }
}

static void Decimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value);
    Text(text + position);
}

static void WideText(const WCHAR *text, DWORD maximum)
{
    DWORD i;
    for (i = 0; i < maximum && text[i]; i++) {
        char one[2] = { (char)((text[i] >= 32 && text[i] < 127) ? text[i] : '?'), 0 };
        Text(one);
    }
}

static void Guid(const SLID *id)
{
    static const char digits[] = "0123456789abcdef";
    const BYTE *tail = id->Data4;
    DWORD parts[3] = { id->Data1, id->Data2, id->Data3 };
    int widths[3] = { 8, 4, 4 }, part, i;
    for (part = 0; part < 3; part++) {
        for (i = widths[part] - 1; i >= 0; i--) {
            char one[2] = { digits[(parts[part] >> (4 * i)) & 0xF], 0 };
            Text(one);
        }
        Text("-");
    }
    for (i = 0; i < 8; i++) {
        char pair[3] = { digits[tail[i] >> 4], digits[tail[i] & 0xF], 0 };
        Text(pair);
        if (i == 1) Text("-");
    }
}

static void EndLine(void)
{
    Text("\r\n");
    Flush();
}

/*---------------------------------------------------------------------------
  Parse a GUID "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (case-insensitive).
---------------------------------------------------------------------------*/
static int HexDigit(WCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static BOOL ParseGuid(const WCHAR *text, SLID *id)
{
    BYTE bytes[16];
    int count = 0, nibble, high = -1;
    for (; *text && count < 16; text++) {
        if (*text == '-' || *text == '{' || *text == '}') continue;
        nibble = HexDigit(*text);
        if (nibble < 0) return FALSE;
        if (high < 0) { high = nibble; continue; }
        bytes[count++] = (BYTE)(high << 4 | nibble);
        high = -1;
    }
    if (count != 16) return FALSE;
    id->Data1 = (DWORD)bytes[0] << 24 | (DWORD)bytes[1] << 16 | (DWORD)bytes[2] << 8 | bytes[3];
    id->Data2 = (WORD)(bytes[4] << 8 | bytes[5]);
    id->Data3 = (WORD)(bytes[6] << 8 | bytes[7]);
    for (count = 0; count < 8; count++) id->Data4[count] = bytes[8 + count];
    return TRUE;
}

/* The last whitespace-separated word of the command line, or NULL. */
static const WCHAR *LastArgument(void)
{
    const WCHAR *line = GetCommandLineW(), *word = NULL;
    BOOL quoted = FALSE, inWord = FALSE;
    int index = 0;
    for (; *line; line++) {
        if (*line == '"') quoted = !quoted;
        if ((*line == ' ' || *line == '\t') && !quoted) { inWord = FALSE; continue; }
        if (!inWord) { inWord = TRUE; index++; word = line; }
    }
    return index >= 2 ? word : NULL;
}

/* One SLGetPKeyInformation value, reported. Returns the HRESULT. */
static LONG ReportPKeyValue(PFN_SLGetPKeyInformation getInformation, PVOID context, const SLID *pkeyId,
                            const WCHAR *valueName, const char *label)
{
    int type = -1;
    UINT size = 0;
    BYTE *value = NULL;
    LONG result = getInformation(context, pkeyId, valueName, &type, &size, &value);
    Text("SPPPID: SLGetPKeyInformation("); Text(label); Text(") hr="); Hex((DWORD)result);
    Text(" type="); Decimal((DWORD)type); Text(" size="); Decimal(size);
    if (result >= 0 && value != NULL) {
        Text(" value=");
        if (type == SL_DATA_SZ) WideText((const WCHAR *)value, size / sizeof(WCHAR));
        else if (type == SL_DATA_DWORD && size >= 4) Hex(*(DWORD *)value);
        else Text("(binary)");
    }
    EndLine();
    if (value) LocalFree(value);
    return result;
}

int main(void)
{
    static const WCHAR commonFilesVariable[] = { 'C','o','m','m','o','n','P','r','o','g','r','a','m',
                                                 'F','i','l','e','s', 0 };
    static const WCHAR clientTail[] = { '\\','M','i','c','r','o','s','o','f','t',' ','S','h','a','r','e','d',
        '\\','O','f','f','i','c','e','S','o','f','t','w','a','r','e','P','r','o','t','e','c','t','i','o','n',
        'P','l','a','t','f','o','r','m','\\','O','S','P','P','C','.','D','L','L', 0 };
    static const WCHAR defaultSku[] = { '6','f','3','2','7','7','6','0','-','8','c','5','c','-','4','1','7',
        'c','-','9','b','6','1','-','8','3','6','a','9','8','2','8','7','e','0','c', 0 };
    static const WCHAR digitalPid2[] = { 'D','i','g','i','t','a','l','P','I','D','2', 0 };
    static const WCHAR digitalPid[] = { 'D','i','g','i','t','a','l','P','I','D', 0 };
    static const WCHAR partialKey[] = { 'P','a','r','t','i','a','l','P','r','o','d','u','c','t','K','e','y', 0 };
    static const WCHAR skuValue[] = { 'P','r','o','d','u','c','t','S','k','u','I','d', 0 };
    static const WCHAR channel[] = { 'C','h','a','n','n','e','l', 0 };
    static const WCHAR officeMpc[] = { 'o','f','f','i','c','e','-','M','P','C', 0 };
    WCHAR clientPath[MAX_PATH + 80];
    const WCHAR *argument = LastArgument();
    DWORD length, i;
    HMODULE client;
    PFN_SLOpen open; PFN_SLClose close; PFN_SLGetSLIDList getList;
    PFN_SLGetPKeyInformation getInformation; PFN_SLGetPolicyInformation getPolicy;
    PVOID context = NULL;
    SLID sku, *pkeyIds = NULL;
    UINT pkeyCount = 0;
    LONG result;
    int failedStep = 0;

    Text("SPPPID: START"); EndLine();
    if (!ParseGuid(argument ? argument : defaultSku, &sku)) ParseGuid(defaultSku, &sku);
    length = GetEnvironmentVariableW(commonFilesVariable, clientPath, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) { Text("SPPPID: no CommonProgramFiles"); EndLine(); return 1; }
    for (i = 0; clientTail[i]; i++) clientPath[length + i] = clientTail[i];
    clientPath[length + i] = 0;
    client = LoadLibraryW(clientPath);
    Text("SPPPID: OSPPC.DLL "); Text(client ? "loaded" : "NOT loaded"); EndLine();
    if (!client) return 1;
    open = (PFN_SLOpen)GetProcAddress(client, "SLOpen");
    close = (PFN_SLClose)GetProcAddress(client, "SLClose");
    getList = (PFN_SLGetSLIDList)GetProcAddress(client, "SLGetSLIDList");
    getInformation = (PFN_SLGetPKeyInformation)GetProcAddress(client, "SLGetPKeyInformation");
    getPolicy = (PFN_SLGetPolicyInformation)GetProcAddress(client, "SLGetPolicyInformation");
    if (!open || !close || !getList || !getInformation || !getPolicy) {
        Text("SPPPID: an SL export is missing"); EndLine(); return 1;
    }

    result = open(&context);
    Text("SPPPID: SLOpen hr="); Hex((DWORD)result); EndLine();
    if (result < 0) return 1;

    result = getList(context, SL_ID_PRODUCT_SKU, &sku, SL_ID_PKEY, &pkeyCount, &pkeyIds);
    Text("SPPPID: SLGetSLIDList(sku "); Guid(&sku); Text(" -> pkeys) hr="); Hex((DWORD)result);
    Text(" count="); Decimal(pkeyCount);
    for (i = 0; result >= 0 && pkeyIds && i < pkeyCount; i++) { Text(" "); Guid(&pkeyIds[i]); }
    EndLine();
    if (result < 0 || pkeyCount == 0 || pkeyIds == NULL) {
        failedStep = 2;
    } else {
        if (ReportPKeyValue(getInformation, context, &pkeyIds[0], digitalPid2, "DigitalPID2") < 0) failedStep = 3;
        ReportPKeyValue(getInformation, context, &pkeyIds[0], digitalPid, "DigitalPID");
        ReportPKeyValue(getInformation, context, &pkeyIds[0], partialKey, "PartialProductKey");
        ReportPKeyValue(getInformation, context, &pkeyIds[0], skuValue, "ProductSkuId");
        ReportPKeyValue(getInformation, context, &pkeyIds[0], channel, "Channel");
    }
    {
        int type = -1;
        UINT size = 0;
        BYTE *value = NULL;
        result = getPolicy(context, officeMpc, &type, &size, &value);
        Text("SPPPID: SLGetPolicyInformation(office-MPC) hr="); Hex((DWORD)result);
        Text(" type="); Decimal((DWORD)type); Text(" size="); Decimal(size);
        if (result >= 0 && value && type == SL_DATA_DWORD && size >= 4) { Text(" value="); Decimal(*(DWORD *)value); }
        EndLine();
        if (value) LocalFree(value);
        if (result < 0 && result != (LONG)0xC004F012 && failedStep == 0) failedStep = 4;
    }
    if (pkeyIds) LocalFree(pkeyIds);
    close(context);
    Text("SPPPID: RESULT failed-step="); Decimal((DWORD)failedStep); EndLine();
    return failedStep;
}

void __stdcall start(void) { ExitProcess((UINT)main()); }
