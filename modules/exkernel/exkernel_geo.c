/*============================================================================
 * exkernel_geo.c -- GetGeoInfoW for Windows 2000
 *
 * Windows XP added GetGeoInfo/GetGeoInfoW (exported from kernel32) to translate a
 * geographical-location id (GEOID -- the value GetUserGeoID returns, stored under
 * HKCU\Control Panel\International\Geo\Nation) into pieces of information about
 * that nation: its ISO 3166-1 two- and three-letter codes, its numeric UN code,
 * and so on. Windows 2000 has GetUserGeoID's registry value but no GetGeoInfo to
 * interpret it.
 *
 * This implements the GEOID -> nation mapping for the data a program actually
 * reads off a GEOID: the nation id itself (GEO_NATION), the ISO two-letter and
 * three-letter country codes (GEO_ISO2 / GEO_ISO3) and the UN M.49 numeric code
 * (GEO_ISO_UN_NUMBER). These values are universal -- the same on every localized
 * Windows -- so the table below is language-independent static reference data,
 * not a locale-specific string, which keeps the result identical on every
 * Windows 2000 edition.
 *
 * The table covers the nations a desktop user is realistically configured as;
 * each row is {GEOID, "ISO2", "ISO3", UN-number}. A GEOID not in the table, or a
 * GeoType whose data Windows 2000 cannot supply (the localized friendly/official
 * names and the latitude/longitude strings), is reported with the documented
 * failure rather than a fabricated value -- the same ERROR_INVALID_PARAMETER /
 * ERROR_INSUFFICIENT_BUFFER a caller would see from the real API for an
 * unsupported request. Callers (Mypal's region detection among them) fall back
 * to a default locale when a lookup fails, so an honest miss is safe. The table
 * is a plain data array and is trivially extended with more rows.
 *============================================================================*/
#include "excore.h"

#define ERROR_INVALID_PARAMETER_   87
#define ERROR_INSUFFICIENT_BUFFER_ 122

__declspec(dllimport) VOID WINAPI SetLastError(DWORD dwErrCode);

/* GEOTYPE values GetGeoInfo understands (wingdi/winnls). Only the ones whose data
 * is universal (not a localized string) are serviceable on Windows 2000. */
#define GEO_NATION          0x0001
#define GEO_LATITUDE        0x0002   /* localized decimal string -- not supplied   */
#define GEO_LONGITUDE       0x0003   /* localized decimal string -- not supplied   */
#define GEO_ISO2            0x0004
#define GEO_ISO3            0x0005
#define GEO_RFC1766         0x0006   /* locale-name form -- not supplied here       */
#define GEO_LCID            0x0007   /* not stored per-nation here -- not supplied   */
#define GEO_FRIENDLYNAME    0x0008   /* localized -- not supplied                    */
#define GEO_OFFICIALNAME    0x0009   /* localized -- not supplied                    */
#define GEO_ISO_UN_NUMBER   0x000A

typedef struct _EXC_GEO_ENTRY {
    INT         geoId;
    const char *iso2;      /* ISO 3166-1 alpha-2 (ASCII, universal) */
    const char *iso3;      /* ISO 3166-1 alpha-3 (ASCII, universal) */
    INT         unNumber;  /* UN M.49 numeric country code          */
} EXC_GEO_ENTRY;

/* Microsoft GEONATIONID -> ISO 3166-1 codes. Universal, language-neutral data.
 * Ordered roughly by prevalence; lookup is a linear scan (the table is short and
 * this is called rarely, at locale/region detection time). */
static const EXC_GEO_ENTRY kGeoTable[] = {
    {  2, "AG", "ATG",  28}, {  3, "AF", "AFG",   4}, {  4, "DZ", "DZA",  12},
    {  5, "AZ", "AZE",  31}, {  6, "AL", "ALB",   8}, {  7, "AM", "ARM",  51},
    {  8, "AD", "AND",  20}, {  9, "AO", "AGO",  24}, { 10, "AS", "ASM",  16},
    { 11, "AR", "ARG",  32}, { 12, "AU", "AUS",  36}, { 14, "AT", "AUT",  40},
    { 17, "BH", "BHR",  48}, { 18, "BB", "BRB",  52}, { 19, "BW", "BWA",  72},
    { 20, "BM", "BMU",  60}, { 21, "BE", "BEL",  56}, { 22, "BS", "BHS",  44},
    { 23, "BD", "BGD",  50}, { 25, "BA", "BIH",  70}, { 26, "BO", "BOL",  68},
    { 27, "MM", "MMR", 104}, { 28, "BJ", "BEN", 204}, { 29, "BY", "BLR", 112},
    { 30, "SB", "SLB",  90}, { 32, "BR", "BRA",  76}, { 34, "BT", "BTN",  64},
    { 35, "BG", "BGR", 100}, { 37, "BN", "BRN",  96}, { 38, "BI", "BDI", 108},
    { 39, "CA", "CAN", 124}, { 40, "KH", "KHM", 116}, { 41, "TD", "TCD", 148},
    { 42, "LK", "LKA", 144}, { 43, "CG", "COG", 178}, { 44, "CD", "COD", 180},
    { 45, "CN", "CHN", 156}, { 46, "CL", "CHL", 152}, { 49, "CM", "CMR", 120},
    { 50, "KM", "COM", 174}, { 51, "CO", "COL", 170}, { 54, "CR", "CRI", 188},
    { 55, "CF", "CAF", 140}, { 56, "CU", "CUB", 192}, { 57, "CV", "CPV", 132},
    { 59, "CY", "CYP", 196}, { 61, "DK", "DNK", 208}, { 62, "DJ", "DJI", 262},
    { 63, "DM", "DMA", 212}, { 65, "DO", "DOM", 214}, { 66, "EC", "ECU", 218},
    { 67, "EG", "EGY", 818}, { 68, "IE", "IRL", 372}, { 69, "GQ", "GNQ", 226},
    { 70, "EE", "EST", 233}, { 71, "ER", "ERI", 232}, { 72, "SV", "SLV", 222},
    { 73, "ET", "ETH", 231}, { 75, "CZ", "CZE", 203}, { 77, "FI", "FIN", 246},
    { 78, "FJ", "FJI", 242}, { 80, "FM", "FSM", 583}, { 81, "FO", "FRO", 234},
    { 84, "FR", "FRA", 250}, { 86, "GM", "GMB", 270}, { 87, "GA", "GAB", 266},
    { 88, "GE", "GEO", 268}, { 89, "GH", "GHA", 288}, { 90, "GI", "GIB", 292},
    { 91, "GD", "GRD", 308}, { 93, "GL", "GRL", 304}, { 94, "DE", "DEU", 276},
    { 98, "GR", "GRC", 300}, { 99, "GT", "GTM", 320}, {100, "GN", "GIN", 324},
    {101, "GY", "GUY", 328}, {103, "HT", "HTI", 332}, {104, "HK", "HKG", 344},
    {106, "HN", "HND", 340}, {108, "HR", "HRV", 191}, {109, "HU", "HUN", 348},
    {110, "IS", "ISL", 352}, {111, "ID", "IDN", 360}, {113, "IN", "IND", 356},
    {114, "IO", "IOT",  86}, {116, "IR", "IRN", 364}, {117, "IL", "ISR", 376},
    {118, "IT", "ITA", 380}, {119, "CI", "CIV", 384}, {121, "IQ", "IRQ", 368},
    {122, "JP", "JPN", 392}, {124, "JM", "JAM", 388}, {125, "SJ", "SJM", 744},
    {126, "JO", "JOR", 400}, {127, "KE", "KEN", 404}, {129, "KG", "KGZ", 417},
    {130, "KP", "PRK", 408}, {131, "KI", "KIR", 296}, {133, "KR", "KOR", 410},
    {134, "KW", "KWT", 414}, {135, "KZ", "KAZ", 398}, {136, "LA", "LAO", 418},
    {137, "LB", "LBN", 422}, {138, "LV", "LVA", 428}, {139, "LT", "LTU", 440},
    {140, "LR", "LBR", 430}, {141, "SK", "SVK", 703}, {142, "LI", "LIE", 438},
    {143, "LS", "LSO", 426}, {145, "LU", "LUX", 442}, {146, "LY", "LBY", 434},
    {147, "MG", "MDG", 450}, {148, "MO", "MAC", 446}, {149, "MD", "MDA", 498},
    {151, "MN", "MNG", 496}, {152, "MW", "MWI", 454}, {153, "ML", "MLI", 466},
    {154, "MC", "MCO", 492}, {155, "MA", "MAR", 504}, {156, "MU", "MUS", 480},
    {157, "MR", "MRT", 478}, {158, "MT", "MLT", 470}, {159, "OM", "OMN", 512},
    {160, "MV", "MDV", 462}, {161, "MX", "MEX", 484}, {162, "MY", "MYS", 458},
    {163, "MZ", "MOZ", 508}, {166, "NE", "NER", 562}, {167, "VU", "VUT", 548},
    {168, "NG", "NGA", 566}, {169, "NL", "NLD", 528}, {170, "NO", "NOR", 578},
    {171, "NP", "NPL", 524}, {174, "NR", "NRU", 520}, {175, "SR", "SUR", 740},
    {176, "NI", "NIC", 558}, {177, "NZ", "NZL", 554}, {178, "PS", "PSE", 275},
    {179, "PY", "PRY", 600}, {180, "PE", "PER", 604}, {181, "PK", "PAK", 586},
    {183, "PL", "POL", 616}, {184, "PA", "PAN", 591}, {185, "PT", "PRT", 620},
    {186, "PG", "PNG", 598}, {187, "PW", "PLW", 585}, {190, "GW", "GNB", 624},
    {191, "QA", "QAT", 634}, {192, "RE", "REU", 638}, {193, "MH", "MHL", 584},
    {194, "RO", "ROU", 642}, {195, "PH", "PHL", 608}, {203, "RU", "RUS", 643},
    {204, "RW", "RWA", 646}, {205, "SA", "SAU", 682}, {207, "PM", "SPM", 666},
    {208, "KN", "KNA", 659}, {209, "SC", "SYC", 690}, {210, "ZA", "ZAF", 710},
    {211, "SN", "SEN", 686}, {212, "SI", "SVN", 705}, {213, "SL", "SLE", 694},
    {214, "SM", "SMR", 674}, {215, "SG", "SGP", 702}, {216, "SO", "SOM", 706},
    {217, "ES", "ESP", 724}, {218, "LC", "LCA", 662}, {219, "SD", "SDN", 729},
    {220, "SE", "SWE", 752}, {221, "SY", "SYR", 760}, {222, "CH", "CHE", 756},
    {223, "AE", "ARE", 784}, {224, "TT", "TTO", 780}, {225, "TH", "THA", 764},
    {227, "TJ", "TJK", 762}, {228, "TO", "TON", 776}, {231, "TG", "TGO", 768},
    {232, "ST", "STP", 678}, {233, "TN", "TUN", 788}, {234, "TR", "TUR", 792},
    {235, "TV", "TUV", 798}, {236, "TW", "TWN", 158}, {237, "TM", "TKM", 795},
    {238, "TZ", "TZA", 834}, {239, "UG", "UGA", 800}, {240, "UA", "UKR", 804},
    {241, "GB", "GBR", 826}, {242, "GB", "GBR", 826}, {244, "US", "USA", 840},
    {245, "BF", "BFA", 854}, {246, "UY", "URY", 858}, {247, "UZ", "UZB", 860},
    {248, "VC", "VCT", 670}, {249, "VE", "VEN", 862}, {251, "VN", "VNM", 704},
    {252, "VI", "VIR", 850}, {253, "VA", "VAT", 336}, {254, "NA", "NAM", 516},
    {257, "WS", "WSM", 882}, {258, "SZ", "SWZ", 748}, {259, "YE", "YEM", 887},
    {260, "ZM", "ZMB", 894}, {261, "ZW", "ZWE", 716},
};
#define EXC_GEO_COUNT (sizeof(kGeoTable) / sizeof(kGeoTable[0]))

/* Copy an ASCII string into a wide buffer, returning the number of WCHARs the
 * full value needs (including the terminating NUL) -- the count GetGeoInfo
 * returns. When cchData is 0 the needed size is returned and nothing is written
 * (the documented "ask for the required length" behaviour). */
static INT ExGeoEmitAscii(const char *s, LPWSTR out, INT cchData)
{
    INT need = 0;
    while (s[need] != 0) need++;
    need += 1;                                /* terminating NUL */
    if (cchData == 0) return need;            /* size query */
    if (cchData < need) {                     /* caller's buffer too small */
        SetLastError(ERROR_INSUFFICIENT_BUFFER_);
        return 0;
    }
    { INT i; for (i = 0; s[i] != 0; i++) out[i] = (WCHAR)(unsigned char)s[i]; out[i] = 0; }
    return need;
}

/* Emit a signed decimal number into a wide buffer with the same size contract. */
static INT ExGeoEmitInt(INT value, LPWSTR out, INT cchData)
{
    char tmp[16]; int n = 0; INT v = value; BOOL neg = (v < 0);
    if (neg) v = -v;
    if (v == 0) tmp[n++] = '0';
    while (v != 0) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    if (neg) tmp[n++] = '-';
    { char rev[16]; int i; for (i = 0; i < n; i++) rev[i] = tmp[n - 1 - i]; rev[n] = 0;
      return ExGeoEmitAscii(rev, out, cchData); }
}

static const EXC_GEO_ENTRY *ExGeoFind(INT geoId)
{
    ULONG i;
    for (i = 0; i < EXC_GEO_COUNT; i++)
        if (kGeoTable[i].geoId == geoId) return &kGeoTable[i];
    return NULL;
}

/*
 * GetGeoInfoW(Location, GeoType, lpGeoData, cchData, LangId)
 *   Location : a GEOID (as from GetUserGeoID).
 *   GeoType  : which piece of information to return.
 *   lpGeoData/cchData : output wide buffer and its size in WCHARs (0 = size query).
 *   LangId   : requested language for localized strings; this build supplies only
 *              language-neutral data, so LangId is accepted and ignored.
 * Returns the number of WCHARs written (or needed, for a size query), or 0 on
 * failure with the last error set -- exactly the real API's contract.
 */
INT WINAPI ExKernelGetGeoInfoW(INT Location, DWORD GeoType, LPWSTR lpGeoData,
                               INT cchData, SHORT LangId)
{
    const EXC_GEO_ENTRY *e;
    (void)LangId;

    if (cchData < 0 || (cchData > 0 && lpGeoData == NULL)) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    e = ExGeoFind(Location);
    if (e == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);   /* unknown GEOID -> as native does */
        return 0;
    }
    switch (GeoType) {
    case GEO_NATION:        return ExGeoEmitInt(e->geoId, lpGeoData, cchData);
    case GEO_ISO2:          return ExGeoEmitAscii(e->iso2, lpGeoData, cchData);
    case GEO_ISO3:          return ExGeoEmitAscii(e->iso3, lpGeoData, cchData);
    case GEO_ISO_UN_NUMBER: return ExGeoEmitInt(e->unNumber, lpGeoData, cchData);
    default:
        /* Latitude/longitude and the localized friendly/official names are not
         * supplied on this build; report the native "unsupported" failure rather
         * than inventing a value, so callers take their documented fallback. */
        SetLastError(ERROR_INVALID_PARAMETER_);
        return 0;
    }
}

/*
 * GetGeoInfoA(Location, GeoType, lpGeoData, cchData, LangId)
 *
 * Windows XP SP3's own (kernel32 5.1.2600.5512, GetGeoInfoA at 0x7c876862):
 * GetGeoInfoW into an 80-character buffer on the stack, then the answer --
 * terminator included -- through WideCharToMultiByte with the ANSI code page
 * (CP_ACP) into the caller's buffer, whose size in bytes is cchData (0: the
 * size needed). A NULL buffer with a non-zero size is ERROR_INVALID_PARAMETER;
 * a value longer than 80 characters fails in GetGeoInfoW
 * (ERROR_INSUFFICIENT_BUFFER), as on XP. ICU's icuuc.dll (Steam, Chromium
 * Embedded) imports it to read the user's region code (GEO_ISO2).
 */
__declspec(dllimport) INT WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide, INT wideCount,
                                                     LPSTR narrow, INT narrowCount, LPCSTR defaultChar,
                                                     PBOOL usedDefaultChar);

#define GEO_INFO_A_WIDE_CHARS   0x50
#define CP_ACP_                 0

INT WINAPI ExKernelGetGeoInfoA(INT Location, DWORD GeoType, LPSTR lpGeoData, INT cchData, SHORT LangId)
{
    WCHAR wide[GEO_INFO_A_WIDE_CHARS + 2];
    INT count, i;
    for (i = 0; i < GEO_INFO_A_WIDE_CHARS + 2; i++) wide[i] = 0;
    if (lpGeoData == NULL && cchData > 0) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    count = ExKernelGetGeoInfoW(Location, GeoType, wide, GEO_INFO_A_WIDE_CHARS, LangId);
    if (count == 0) return 0;
    return WideCharToMultiByte(CP_ACP_, 0, wide, count, lpGeoData, cchData, NULL, NULL);
}
