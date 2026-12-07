/*============================================================================
 * excompatcfg.c -- ExCompatCfg.exe: administer ExCompat's per-application
 *                  OS-version compatibility entries in the registry.
 *
 * ExCompat.dll (the resident) reads two things at process start: a per-image
 * version saved under HKLM\SOFTWARE\ExWrapper\AppCompat, and the registration
 * that loads the resident at all (the AppInit_DLLs value). ExCompatCfg is the
 * tool an administrator uses to manage both, in the spirit of fcwin2k's "save
 * compatibility for this application" -- but revertible to a clean default and
 * never touching the system-wide version.
 *
 * COMMANDS
 *   ExCompatCfg /status
 *       Show whether the resident is registered and list every saved entry.
 *
 *   ExCompatCfg /set <image.exe> [version]
 *       Save a per-application compatibility. <image.exe> is the program's file
 *       name (e.g. setup.exe, EXCEL.EXE). [version] is either a friendly name
 *       (xp, xpsp3, xpsp2, xpsp1, xprtm, 2003, vista, 2000) or an explicit
 *       "major.minor.build.servicepack" (e.g. 5.1.2600.3). Defaults to xpsp3.
 *
 *   ExCompatCfg /del <image.exe>
 *       Remove one saved entry.
 *
 *   ExCompatCfg /clear
 *       Remove every saved entry (the per-application store becomes empty).
 *
 *   ExCompatCfg /enable
 *       Register ExCompat.dll in AppInit_DLLs so saved entries are honoured.
 *
 *   ExCompatCfg /disable
 *       Unregister ExCompat.dll from AppInit_DLLs (back to the default).
 *
 *   ExCompatCfg /baseline
 *       Establish a clean default: unregister the resident AND clear every
 *       saved entry. Run this before an install to start from a known state.
 *
 * A typical Office install sequence:
 *     ExCompatCfg /baseline
 *     ExCompatCfg /set setup.exe   xpsp3
 *     ExCompatCfg /set setupe.exe  xpsp3
 *     ExCompatCfg /set msiexec.exe xpsp3
 *     ExCompatCfg /set ose.exe     xpsp3
 *     ExCompatCfg /enable
 *     ... run setup from the hard disk ...
 *     ExCompatCfg /disable            (return to the default)
 *     ExCompatCfg /set EXCEL.EXE xpsp3 ; ExCompatCfg /enable   (keep, per app,
 *                                         for an installed app that version-
 *                                         checks its own files at runtime)
 *
 * The tool links only kernel32 (console/args) and advapi32 (registry); it runs
 * as the administrator who drives the install.
 *============================================================================*/
#include "excore.h"
#include "exverpresets.h"   /* the shared friendly-name -> version-number table */

/*---------------------------------------------------------------------------
  kernel32 + advapi32 primitives.
---------------------------------------------------------------------------*/
__declspec(dllimport) LPWSTR WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD which);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, void *ov);
__declspec(dllimport) HANDLE WINAPI CreateFileA(const char *name, DWORD access, DWORD share, void *sa,
                                                DWORD creation, DWORD flags, HANDLE templ);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT code);

__declspec(dllimport) LONG WINAPI RegOpenKeyExW(HANDLE hKey, LPCWSTR sub, DWORD opt, DWORD sam, HANDLE *out);
__declspec(dllimport) LONG WINAPI RegCreateKeyExW(HANDLE hKey, LPCWSTR sub, DWORD res, LPWSTR cls, DWORD opt,
                                                  DWORD sam, void *sa, HANDLE *out, DWORD *disp);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HANDLE hKey, LPCWSTR name, DWORD *res, DWORD *type,
                                                   BYTE *data, DWORD *cb);
__declspec(dllimport) LONG WINAPI RegSetValueExW(HANDLE hKey, LPCWSTR name, DWORD res, DWORD type,
                                                 const BYTE *data, DWORD cb);
__declspec(dllimport) LONG WINAPI RegDeleteValueW(HANDLE hKey, LPCWSTR name);
__declspec(dllimport) LONG WINAPI RegEnumValueW(HANDLE hKey, DWORD index, LPWSTR name, DWORD *cchName,
                                                DWORD *res, DWORD *type, BYTE *data, DWORD *cb);
__declspec(dllimport) LONG WINAPI RegCloseKey(HANDLE hKey);

#define HKEY_LOCAL_MACHINE   ((HANDLE)(ULONG_PTR)0x80000002u)
#define KEY_READ_WRITE       0x0002001Fu
#define REG_SZ_TYPE          1u
#define REG_OPTION_NONE      0u
#define STD_OUTPUT_HANDLE    ((DWORD)-11)
#define GENERIC_WRITE_       0x40000000u
#define FILE_SHARE_READ_     0x00000001u
#define CREATE_ALWAYS_       2u

/* The registered resident DLL name and the registry locations involved. */
static const WCHAR kResidentDll[]  = { 'E','x','C','o','m','p','a','t','.','d','l','l', 0 };
static const WCHAR kAppCompatKey[] =
    { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r',
      '\\','A','p','p','C','o','m','p','a','t', 0 };
static const WCHAR kLoaderRelaxKey[] =
    { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r',
      '\\','L','o','a','d','e','r','R','e','l','a','x', 0 };
static const WCHAR kWindowsKey[] =
    { 'S','O','F','T','W','A','R','E','\\','M','i','c','r','o','s','o','f','t','\\',
      'W','i','n','d','o','w','s',' ','N','T','\\','C','u','r','r','e','n','t',
      'V','e','r','s','i','o','n','\\','W','i','n','d','o','w','s', 0 };
static const WCHAR kAppInitValue[] =
    { 'A','p','p','I','n','i','t','_','D','L','L','s', 0 };

/*===========================================================================
  Diagnostics: write to stdout and to C:\EXCOMPAT.LOG so output survives a
  batch whose console has closed.
===========================================================================*/
static HANDLE g_log = NULL;

static ULONG AsciiLen(const char *s) { ULONG n = 0; while (s[n]) n++; return n; }

static void PrintA(const char *s)
{
    DWORD len = AsciiLen(s), written = 0;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out != NULL && out != INVALID_HANDLE_VALUE) WriteFile(out, s, len, &written, NULL);
    if (g_log != NULL && g_log != INVALID_HANDLE_VALUE) WriteFile(g_log, s, len, &written, NULL);
}

/* Print a wide string as ASCII (our data is ASCII: file names, version text). */
static void PrintW(const WCHAR *s)
{
    char  line[300];
    ULONG i = 0;
    while (s[i] != 0 && i < sizeof(line) - 1) { line[i] = (char)(s[i] & 0x7F); i++; }
    line[i] = 0;
    PrintA(line);
}

static void PrintU(ULONG v)
{
    char d[12]; int i = (int)sizeof(d);
    d[--i] = 0;
    do { d[--i] = (char)('0' + (v % 10)); v /= 10; } while (v != 0);
    PrintA(&d[i]);
}

/*===========================================================================
  Tiny wide-string helpers (no CRT).
===========================================================================*/
static ULONG WLen(const WCHAR *s) { ULONG n = 0; while (s[n]) n++; return n; }

static void WCopy(WCHAR *dst, const WCHAR *src)
{
    ULONG i = 0;
    while (src[i]) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}

/* Case-insensitive equality of two wide strings (ASCII-aware). */
static BOOL WEqualI(const WCHAR *a, const WCHAR *b)
{
    ULONG i = 0;
    for (;;) {
        WCHAR ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (WCHAR)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (WCHAR)(cb + 32);
        if (ca != cb) return FALSE;
        if (ca == 0) return TRUE;
        i++;
    }
}

/* Case-insensitive equality of a wide string against an ASCII literal. */
static BOOL WEqualAsciiI(const WCHAR *a, const char *b)
{
    ULONG i = 0;
    for (;;) {
        WCHAR ca = a[i];
        char  cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (WCHAR)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != (WCHAR)(unsigned char)cb) return FALSE;
        if (ca == 0) return TRUE;
        i++;
    }
}

/*===========================================================================
  Command line split into whitespace-delimited wide tokens (argv[0] skipped).
===========================================================================*/
#define MAX_TOKENS 8
static WCHAR  g_cmdbuf[1024];
static WCHAR *g_tok[MAX_TOKENS];
static int    g_ntok = 0;

static void TokenizeCommandLine(void)
{
    const WCHAR *src = GetCommandLineW();
    ULONG i = 0;
    BOOL  inQuote = FALSE, inTok = FALSE, firstDone = FALSE;

    /* Private writable copy we can NUL-terminate tokens within. */
    while (src[i] != 0 && i < sizeof(g_cmdbuf) / sizeof(WCHAR) - 1) { g_cmdbuf[i] = src[i]; i++; }
    g_cmdbuf[i] = 0;

    for (i = 0; g_cmdbuf[i] != 0; i++) {
        WCHAR c = g_cmdbuf[i];
        if (c == '"') { inQuote = !inQuote; g_cmdbuf[i] = 0; continue; }
        if (!inQuote && (c == ' ' || c == '\t')) {
            g_cmdbuf[i] = 0;
            if (inTok && !firstDone) firstDone = TRUE;   /* argv[0] consumed    */
            inTok = FALSE;
            continue;
        }
        if (!inTok) {
            inTok = TRUE;
            if (firstDone && g_ntok < MAX_TOKENS) g_tok[g_ntok++] = &g_cmdbuf[i];
        }
    }
}

/*===========================================================================
  Registry helpers.
===========================================================================*/

/* Open (creating if needed) HKLM\<sub> for read/write. Returns a key or NULL. */
static HANDLE OpenHklm(const WCHAR *sub, BOOL create)
{
    HANDLE key = NULL;
    LONG   rc;
    if (create)
        rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, REG_OPTION_NONE,
                             KEY_READ_WRITE, NULL, &key, NULL);
    else
        rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ_WRITE, &key);
    return (rc == 0) ? key : NULL;
}

/* Read a REG_SZ value into out (outChars wide chars). Returns TRUE on success. */
static BOOL ReadSz(HANDLE key, const WCHAR *name, WCHAR *out, DWORD outChars)
{
    DWORD type = 0, cb = outChars * sizeof(WCHAR);
    LONG  rc = RegQueryValueExW(key, name, NULL, &type, (BYTE *)out, &cb);
    if (rc != 0 || (type != REG_SZ_TYPE)) return FALSE;
    out[(cb / sizeof(WCHAR)) < outChars ? (cb / sizeof(WCHAR)) : outChars - 1] = 0;
    return TRUE;
}

/* Write a REG_SZ value. Returns TRUE on success. */
static BOOL WriteSz(HANDLE key, const WCHAR *name, const WCHAR *value)
{
    DWORD cb = (WLen(value) + 1) * sizeof(WCHAR);
    return RegSetValueExW(key, name, 0, REG_SZ_TYPE, (const BYTE *)value, cb) == 0;
}

/*===========================================================================
  Version argument -> stored "major.minor.build.servicepack" string.
===========================================================================*/

/* TRUE if s is made only of digits and dots (an explicit numeric version). */
static BOOL LooksNumeric(const WCHAR *s)
{
    ULONG i;
    if (s[0] == 0) return FALSE;
    for (i = 0; s[i] != 0; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || s[i] == '.')) return FALSE;
    return TRUE;
}

/* Equality of two NUL-terminated ASCII strings. */
static BOOL AsciiEqual(const char *a, const char *b)
{
    ULONG i = 0;
    while (a[i] != 0 && a[i] == b[i]) i++;
    return a[i] == b[i];
}

/* Append the decimal form of v to dst starting at *pos, advancing *pos. */
static void WAppendUInt(WCHAR *dst, ULONG *pos, unsigned v)
{
    char tmp[12];
    int  n = 0;
    do { tmp[n++] = (char)('0' + (v % 10)); v /= 10; } while (v != 0);
    while (n > 0) dst[(*pos)++] = (WCHAR)tmp[--n];
}

/* Write "major.minor.build.servicepack" for a preset into stored (wide). */
static void FormatPresetVersion(const EX_VER_PRESET *p, WCHAR *stored)
{
    ULONG pos = 0;
    WAppendUInt(stored, &pos, p->major);       stored[pos++] = '.';
    WAppendUInt(stored, &pos, p->minor);       stored[pos++] = '.';
    WAppendUInt(stored, &pos, p->build);       stored[pos++] = '.';
    WAppendUInt(stored, &pos, p->servicePack);
    stored[pos] = 0;
}

/*
 * Resolve the version argument into the stored "major.minor.build.servicepack"
 * form. Accepts an explicit numeric version (passed through verbatim), one of
 * the canonical preset tokens from exverpresets.h, or a friendly alias of one;
 * defaults to the recommended preset (Windows XP SP3) when arg is NULL. Returns
 * FALSE for an unrecognised friendly name. The version NUMBERS live only in the
 * shared preset table, so this and the GUI can never disagree.
 */
static BOOL ResolveVersion(const WCHAR *arg, WCHAR *stored, DWORD storedChars)
{
    const char *token;
    int i;

    /* Known friendly names/aliases are matched FIRST, so a bare token that also
       looks numeric ("2003", "2000") resolves to its version rather than being
       mistaken for an explicit version number. A genuine explicit version always
       contains dots (e.g. 5.1.2600.3) and so is never a preset token. */
    if (arg == NULL)
        token = kExVerPresets[EX_VER_PRESET_DEFAULT].token;
    else if (WEqualAsciiI(arg, "xp")    || WEqualAsciiI(arg, "xpsp3") ||
             WEqualAsciiI(arg, "winxpsp3"))                       token = "xpsp3";
    else if (WEqualAsciiI(arg, "xpsp2") || WEqualAsciiI(arg, "winxpsp2")) token = "xpsp2";
    else if (WEqualAsciiI(arg, "xpsp1") || WEqualAsciiI(arg, "winxpsp1")) token = "xpsp1";
    else if (WEqualAsciiI(arg, "xprtm") || WEqualAsciiI(arg, "winxp"))    token = "xprtm";
    else if (WEqualAsciiI(arg, "2003")  || WEqualAsciiI(arg, "srv2003"))  token = "2003";
    else if (WEqualAsciiI(arg, "vista"))                                  token = "vista";
    else if (WEqualAsciiI(arg, "2000")  || WEqualAsciiI(arg, "win2000"))  token = "2000";
    else if (LooksNumeric(arg)) {                /* an explicit dotted version  */
        if (WLen(arg) < storedChars) { WCopy(stored, arg); return TRUE; }
        return FALSE;                            /* numeric version too long   */
    }
    else return FALSE;

    /* Resolve the token to concrete numbers via the shared table. storedChars
       is always ample for a version string (< 16 chars), but keep the guard. */
    if (storedChars < 16) return FALSE;
    for (i = 0; i < EX_VER_PRESET_COUNT; i++) {
        if (AsciiEqual(token, kExVerPresets[i].token)) {
            FormatPresetVersion(&kExVerPresets[i], stored);
            return TRUE;
        }
    }
    return FALSE;
}

/*===========================================================================
  AppInit_DLLs registration (enable / disable the resident).
===========================================================================*/

/* TRUE when the AppInit_DLLs list already names ExCompat.dll. The list is a
   set of file names separated by spaces or commas; we compare each element. */
static BOOL AppInitHasResident(const WCHAR *list)
{
    WCHAR token[260];
    ULONG i = 0, t = 0;
    for (;;) {
        WCHAR c = list[i];
        if (c == ' ' || c == ',' || c == '\t' || c == 0) {
            if (t > 0) { token[t] = 0; if (WEqualI(token, kResidentDll)) return TRUE; t = 0; }
            if (c == 0) break;
        } else if (t < 259) {
            token[t++] = c;
        }
        i++;
    }
    return FALSE;
}

/* Rebuild the AppInit_DLLs list with ExCompat.dll removed, into out. */
static void AppInitRemoveResident(const WCHAR *list, WCHAR *out)
{
    WCHAR token[260];
    ULONG i = 0, t = 0, o = 0;
    for (;;) {
        WCHAR c = list[i];
        if (c == ' ' || c == ',' || c == '\t' || c == 0) {
            if (t > 0) {
                token[t] = 0;
                if (!WEqualI(token, kResidentDll)) {
                    ULONG k;
                    if (o > 0) out[o++] = ' ';
                    for (k = 0; k < t; k++) out[o++] = token[k];
                }
                t = 0;
            }
            if (c == 0) break;
        } else if (t < 259) {
            token[t++] = c;
        }
        i++;
    }
    out[o] = 0;
}

static int CmdEnable(void)
{
    HANDLE key = OpenHklm(kWindowsKey, TRUE);
    WCHAR  cur[1024], neu[1100];
    if (key == NULL) { PrintA("ExCompatCfg: cannot open the Windows key.\r\n"); return 1; }
    if (!ReadSz(key, kAppInitValue, cur, 1024)) cur[0] = 0;

    if (AppInitHasResident(cur)) {
        PrintA("ExCompatCfg: resident already registered (AppInit_DLLs).\r\n");
        RegCloseKey(key);
        return 0;
    }
    if (cur[0] == 0) { WCopy(neu, kResidentDll); }
    else { WCopy(neu, cur); { ULONG n = WLen(neu); neu[n] = ' '; WCopy(&neu[n + 1], kResidentDll); } }

    if (WriteSz(key, kAppInitValue, neu)) PrintA("ExCompatCfg: resident registered (ExCompat.dll).\r\n");
    else                                  PrintA("ExCompatCfg: FAILED to write AppInit_DLLs.\r\n");
    RegCloseKey(key);
    return 0;
}

static int CmdDisable(void)
{
    HANDLE key = OpenHklm(kWindowsKey, FALSE);
    WCHAR  cur[1024], neu[1024];
    if (key == NULL) { PrintA("ExCompatCfg: AppInit_DLLs not present; nothing to do.\r\n"); return 0; }
    if (!ReadSz(key, kAppInitValue, cur, 1024)) cur[0] = 0;

    AppInitRemoveResident(cur, neu);
    if (WriteSz(key, kAppInitValue, neu)) PrintA("ExCompatCfg: resident unregistered (default restored).\r\n");
    else                                  PrintA("ExCompatCfg: FAILED to update AppInit_DLLs.\r\n");
    RegCloseKey(key);
    return 0;
}

/*===========================================================================
  Per-application entries (set / del / clear / status).
===========================================================================*/
static int CmdSet(const WCHAR *image, const WCHAR *verArg)
{
    HANDLE key;
    WCHAR  stored[64];
    if (image == NULL || image[0] == 0) { PrintA("ExCompatCfg: /set needs an image name.\r\n"); return 1; }
    if (!ResolveVersion(verArg, stored, 64)) { PrintA("ExCompatCfg: unrecognised version.\r\n"); return 1; }

    key = OpenHklm(kAppCompatKey, TRUE);
    if (key == NULL) { PrintA("ExCompatCfg: cannot open the AppCompat key.\r\n"); return 1; }
    if (WriteSz(key, image, stored)) {
        PrintA("ExCompatCfg: saved "); PrintW(image); PrintA(" = "); PrintW(stored); PrintA("\r\n");
    } else {
        PrintA("ExCompatCfg: FAILED to save the entry.\r\n");
    }
    RegCloseKey(key);
    return 0;
}

static int CmdDel(const WCHAR *image)
{
    HANDLE key;
    if (image == NULL || image[0] == 0) { PrintA("ExCompatCfg: /del needs an image name.\r\n"); return 1; }
    key = OpenHklm(kAppCompatKey, FALSE);
    if (key == NULL) { PrintA("ExCompatCfg: no saved entries.\r\n"); return 0; }
    if (RegDeleteValueW(key, image) == 0) { PrintA("ExCompatCfg: removed "); PrintW(image); PrintA("\r\n"); }
    else                                  { PrintA("ExCompatCfg: no such entry.\r\n"); }
    RegCloseKey(key);
    return 0;
}

/* Delete every value in an ExWrapper subkey and return how many were removed.
   RegEnumValueW shifts indices as values are deleted, so we repeatedly read-and-
   delete index 0. */
static ULONG ClearValuesIn(const WCHAR *subKey)
{
    HANDLE key = OpenHklm(subKey, FALSE);
    ULONG  removed = 0;
    if (key == NULL) return 0;
    for (;;) {
        WCHAR name[260];
        DWORD cch = 260;
        LONG  rc = RegEnumValueW(key, 0, name, &cch, NULL, NULL, NULL, NULL);
        if (rc != 0) break;
        if (RegDeleteValueW(key, name) != 0) break;
        removed++;
    }
    RegCloseKey(key);
    return removed;
}

static int CmdClear(void)
{
    ULONG removed = ClearValuesIn(kAppCompatKey);
    PrintA("ExCompatCfg: cleared "); PrintU(removed); PrintA(" saved entr"); PrintA(removed == 1 ? "y.\r\n" : "ies.\r\n");
    return 0;
}

/*===========================================================================
  Loader-relax list: images permitted to LAUNCH an XP-era (subsystem > 5.0)
  child without being version spoofed themselves -- e.g. the cmd.exe that runs
  the install batch and starts setup.exe. ExCompat relaxes kernel32's subsystem-
  version gate, in that process's memory only, for each listed image.
===========================================================================*/
static int CmdRelax(const WCHAR *image)
{
    static const WCHAR kFlag[] = { '1', 0 };
    HANDLE key;
    if (image == NULL || image[0] == 0) { PrintA("ExCompatCfg: /relax needs an image name.\r\n"); return 1; }
    key = OpenHklm(kLoaderRelaxKey, TRUE);
    if (key == NULL) { PrintA("ExCompatCfg: cannot open the LoaderRelax key.\r\n"); return 1; }
    if (WriteSz(key, image, kFlag)) { PrintA("ExCompatCfg: loader-relax enabled for "); PrintW(image); PrintA("\r\n"); }
    else                            { PrintA("ExCompatCfg: FAILED to write the LoaderRelax entry.\r\n"); }
    RegCloseKey(key);
    return 0;
}

static int CmdUnrelax(const WCHAR *image)
{
    HANDLE key;
    if (image == NULL || image[0] == 0) { PrintA("ExCompatCfg: /unrelax needs an image name.\r\n"); return 1; }
    key = OpenHklm(kLoaderRelaxKey, FALSE);
    if (key == NULL) { PrintA("ExCompatCfg: no loader-relax entries.\r\n"); return 0; }
    if (RegDeleteValueW(key, image) == 0) { PrintA("ExCompatCfg: loader-relax removed for "); PrintW(image); PrintA("\r\n"); }
    else                                  { PrintA("ExCompatCfg: no such loader-relax entry.\r\n"); }
    RegCloseKey(key);
    return 0;
}

static int CmdStatus(void)
{
    HANDLE key;
    WCHAR  cur[1024];
    ULONG  index = 0;

    /* Resident registration. */
    key = OpenHklm(kWindowsKey, FALSE);
    if (key != NULL && ReadSz(key, kAppInitValue, cur, 1024) && AppInitHasResident(cur))
        PrintA("Resident : REGISTERED (AppInit_DLLs)\r\n");
    else
        PrintA("Resident : not registered (default)\r\n");
    if (key != NULL) RegCloseKey(key);

    /* Saved entries. */
    PrintA("Saved application compatibilities:\r\n");
    key = OpenHklm(kAppCompatKey, FALSE);
    if (key == NULL) { PrintA("  (none)\r\n"); return 0; }
    for (;;) {
        WCHAR name[260], data[64];
        DWORD cchName = 260, type = 0, cbData = sizeof(data);
        LONG  rc = RegEnumValueW(key, index, name, &cchName, NULL, &type, (BYTE *)data, &cbData);
        if (rc != 0) break;
        data[(cbData / sizeof(WCHAR)) < 64 ? (cbData / sizeof(WCHAR)) : 63] = 0;
        PrintA("  "); PrintW(name); PrintA("  ->  "); PrintW(data); PrintA("\r\n");
        index++;
    }
    if (index == 0) PrintA("  (none)\r\n");
    RegCloseKey(key);

    /* Loader-relax list. */
    PrintA("Loader-relax (may launch XP-era children):\r\n");
    key = OpenHklm(kLoaderRelaxKey, FALSE);
    index = 0;
    if (key != NULL) {
        for (;;) {
            WCHAR name[260];
            DWORD cchName = 260;
            LONG  rc = RegEnumValueW(key, index, name, &cchName, NULL, NULL, NULL, NULL);
            if (rc != 0) break;
            PrintA("  "); PrintW(name); PrintA("\r\n");
            index++;
        }
        RegCloseKey(key);
    }
    if (index == 0) PrintA("  (none)\r\n");
    return 0;
}

static int CmdBaseline(void)
{
    ULONG relaxCleared;
    PrintA("ExCompatCfg: establishing clean default (unregister + clear)...\r\n");
    CmdDisable();
    CmdClear();
    relaxCleared = ClearValuesIn(kLoaderRelaxKey);
    PrintA("ExCompatCfg: cleared "); PrintU(relaxCleared);
    PrintA(" loader-relax entr"); PrintA(relaxCleared == 1 ? "y.\r\n" : "ies.\r\n");
    PrintA("ExCompatCfg: baseline established.\r\n");
    return 0;
}

static void Usage(void)
{
    PrintA("ExCompatCfg -- per-application OS-version compatibility\r\n"
           "  /status                   show registration + saved entries\r\n"
           "  /set <image.exe> [ver]    save compat (ver: xpsp3|xpsp2|.. or 5.1.2600.3)\r\n"
           "  /del <image.exe>          remove one saved entry\r\n"
           "  /clear                    remove all saved entries\r\n"
           "  /relax <image.exe>        allow it to launch XP-era (subsystem>5.0) children\r\n"
           "  /unrelax <image.exe>      remove one loader-relax entry\r\n"
           "  /enable                   register the resident (AppInit_DLLs)\r\n"
           "  /disable                  unregister the resident\r\n"
           "  /baseline                 clean default: disable + clear (+ loader-relax)\r\n");
}

/*===========================================================================
  Entry point.
===========================================================================*/
void start(void)
{
    const WCHAR *cmd;
    int rc = 0;

    g_log = CreateFileA("C:\\EXCOMPAT.LOG", GENERIC_WRITE_, FILE_SHARE_READ_, NULL, CREATE_ALWAYS_, 0, NULL);

    TokenizeCommandLine();
    if (g_ntok == 0) { Usage(); ExitProcess(0); }

    cmd = g_tok[0];
    if      (WEqualAsciiI(cmd, "/status")  || WEqualAsciiI(cmd, "status"))   rc = CmdStatus();
    else if (WEqualAsciiI(cmd, "/enable")  || WEqualAsciiI(cmd, "enable"))   rc = CmdEnable();
    else if (WEqualAsciiI(cmd, "/disable") || WEqualAsciiI(cmd, "disable"))  rc = CmdDisable();
    else if (WEqualAsciiI(cmd, "/clear")   || WEqualAsciiI(cmd, "clear"))    rc = CmdClear();
    else if (WEqualAsciiI(cmd, "/baseline")|| WEqualAsciiI(cmd, "baseline")) rc = CmdBaseline();
    else if (WEqualAsciiI(cmd, "/set")     || WEqualAsciiI(cmd, "set"))
        rc = CmdSet(g_ntok > 1 ? g_tok[1] : NULL, g_ntok > 2 ? g_tok[2] : NULL);
    else if (WEqualAsciiI(cmd, "/del")     || WEqualAsciiI(cmd, "del"))
        rc = CmdDel(g_ntok > 1 ? g_tok[1] : NULL);
    else if (WEqualAsciiI(cmd, "/relax")   || WEqualAsciiI(cmd, "relax"))
        rc = CmdRelax(g_ntok > 1 ? g_tok[1] : NULL);
    else if (WEqualAsciiI(cmd, "/unrelax") || WEqualAsciiI(cmd, "unrelax"))
        rc = CmdUnrelax(g_ntok > 1 ? g_tok[1] : NULL);
    else { Usage(); rc = 1; }

    ExitProcess((UINT)rc);
}
