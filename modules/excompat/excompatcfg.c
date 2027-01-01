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
 * The same store holds the MODULE entry "*", which ExVersion.dll reads (the
 * augmented kernel32 forwards its version functions there): the version every
 * module of one product sees, in whichever program loads it -- e.g.
 * "* = 5.1.2600.3 product=14": every Office 2010 module sees Windows XP SP3,
 * also in Explorer and in a program sending mail through Simple MAPI. It must
 * name its product (ExCompatCfg refuses "*" without /product, and ExVersion
 * ignores such an entry): without one it would change every module of every
 * program.
 *
 * COMMANDS
 *   ExCompatCfg /status
 *       Show whether the resident is registered and list every saved entry.
 *
 *   ExCompatCfg /set <image.exe> [version] [/product P]
 *       Save a per-application compatibility. <image.exe> is the program's file
 *       name (e.g. setup.exe, EXCEL.EXE). [version] is either a friendly name
 *       (xp, xpsp3, xpsp2, xpsp1, xprtm, 2003, vista, win7, win8, win81, win10,
 *       2000 -- the presets of include/exverpresets.h) or an explicit
 *       "major.minor.build.servicepack" (e.g. 5.1.2600.3). Defaults to xpsp3.
 *       /product P restricts the entry to an image whose version resource
 *       gives that product version (stored as "<version> product=P"), so a
 *       same-named program of another product release is left alone. P is
 *       the product version's leading numbers: N (every N.x, e.g. 14) or
 *       N.minor[.build] (e.g. 6.0.5824: only 6.0.5824.x).
 *
 *   ExCompatCfg /set * <version> /product P
 *       Save the module entry: every module whose version resource gives
 *       product version P sees <version>, in every program.
 *
 *   ExCompatCfg /preset office2010
 *       Save, in one step, an XP SP3 entry restricted to product 14 for every
 *       program of the Office 2010 family that loads the suite's MSO.DLL --
 *       which refuses, in its DllMain, any Windows older than XP -- and add
 *       product 14 to the module entry "*", for Office's modules in programs
 *       that are not Office. A name that already has an entry keeps it (an
 *       administrator's choice is never overwritten).
 *
 *   ExCompatCfg /preset chrome49
 *       Add product 49 -- Google Chrome 49, the last Chrome for Windows XP --
 *       to the module entry "*": Chrome's modules (its installer's setup.exe,
 *       chrome.exe, chrome.dll, ...) see Windows XP SP3 in every program, so
 *       the installer, which refuses anything older than Windows XP SP2,
 *       installs, and the browser takes Windows XP's paths throughout.
 *
 *   ExCompatCfg /preset xpsep
 *       Add product 6.0.5824 -- the XPS Essentials Pack that the .NET
 *       Framework 3.0 installs: the XPS Document Writer, its print processor
 *       and services -- to the module entry "*": the pack's modules see
 *       Windows XP SP3 in every program, so the XPS Document Writer's driver,
 *       which refuses to load below Windows XP SP2, loads in the spooler and
 *       in every program that prints to it.
 *
 *   ExCompatCfg /preset adobecs4
 *       Save an XP SP3 entry for every Adobe Creative Suite 4 program built on
 *       Adobe's OWL user interface library -- Photoshop CS4, Bridge CS4,
 *       Extension Manager CS4, the ExtendScript Toolkit, Illustrator,
 *       InDesign, Flash, Dreamweaver and Fireworks CS4, Adobe Drive CS4 --
 *       whose AdobeOwl.dll refuses any Windows older than XP. Each entry is
 *       restricted to the program's own CS4 product version (Photoshop.exe
 *       product 11, Bridge.exe product 3, ...). No module entry.
 *
 *   ExCompatCfg /preset umdf
 *       Microsoft's User-Mode Driver Framework for Windows XP, and WinUSB: the
 *       products of Microsoft's driver kits -- 6.1.7600, 6.0.6001, 6.0.6000 --
 *       in the module entry "*" (the co-installers a driver brings refuse
 *       anything older than Windows XP SP2, in whichever program installs the
 *       driver), an XP SP3 entry for the framework's driver host WUDFHost.exe
 *       and for the service host of its service alone ("svchost.exe -k
 *       WudfServiceGroup"), and one for update.exe, Microsoft's package
 *       installer, only in a package that holds the framework or WinUSB.
 *
 *   ExCompatCfg /preset wmp10
 *       Windows Media Player 10 for Windows XP: its product, 10.0.0, in the
 *       module entry "*". The player's library wmp.dll draws without colours and
 *       without transparency on a Windows older than XP.
 *
 *   The module entry is shared: each preset adds its products to the entry's
 *   list ("5.1.2600.3 product=14,49,6.0.5824") and keeps the products already
 *   there; a module entry giving another version is the administrator's own
 *   and is left alone.
 *
 *   ExCompatCfg /unpreset office2010 | chrome49 | xpsep | adobecs4 | umdf | wmp10
 *       Remove the preset's entries -- only those still holding exactly the
 *       value the preset writes -- and take its products out of the module
 *       entry (which goes when no product is left).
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
 * A typical Office install sequence (Windows Installer needs no entry: it tells
 * each package the Windows its program sees, modules/exmsi):
 *     ExCompatCfg /baseline
 *     ExCompatCfg /set setup.exe   xpsp3
 *     ExCompatCfg /set setupe.exe  xpsp3
 *     ExCompatCfg /set ose.exe     xpsp3
 *     ExCompatCfg /enable
 *     ... run setup from the hard disk ...
 *     ExCompatCfg /disable            (return to the default)
 *     ExCompatCfg /preset office2010 ; ExCompatCfg /enable   (keep: the
 *                                         installed Office 2010 programs load
 *                                         MSO.DLL, which checks the version
 *                                         at run time; ExWrapperSetup applies
 *                                         this preset itself)
 *
 * The tool links only kernel32 (console/args) and advapi32 (registry); it runs
 * as the administrator who drives the install.
 *============================================================================*/
#include "excore.h"
#include "exverpresets.h"   /* the shared friendly-name -> version-number table */
#include "exc_imageversion.h"   /* the entries' version and product list (shared with ExCompat) */

/*---------------------------------------------------------------------------
  kernel32 + advapi32 primitives.
---------------------------------------------------------------------------*/
__declspec(dllimport) LPWSTR WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD which);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, void *ov);
__declspec(dllimport) HANDLE WINAPI CreateFileA(const char *name, DWORD access, DWORD share, void *sa,
                                                DWORD creation, DWORD flags, HANDLE templ);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT code);
__declspec(dllimport) UINT   WINAPI GetWindowsDirectoryA(char *buffer, UINT size);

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
  Diagnostics: write to stdout and to EXCOMPAT.LOG at the root of the Windows
  drive (taken from GetWindowsDirectory at run time -- never a fixed "C:"), so
  output survives a batch whose console has closed.
===========================================================================*/
static HANDLE g_log = NULL;

static ULONG AsciiLen(const char *s) { ULONG n = 0; while (s[n]) n++; return n; }

/* Create <windows drive>:\EXCOMPAT.LOG (e.g. D:\EXCOMPAT.LOG when Windows is
   installed on D:). Returns NULL when the Windows folder cannot be determined. */
static HANDLE OpenDiagnosticLog(void)
{
    static const char kLogName[] = "\\EXCOMPAT.LOG";
    char  path[MAX_PATH];
    UINT  length = GetWindowsDirectoryA(path, MAX_PATH);
    ULONG i;
    /* the Windows folder is "<drive>:\<folder>": keep "<drive>:" */
    if (length < 2 || length >= MAX_PATH || path[1] != ':') return NULL;
    for (i = 0; kLogName[i] != 0; i++) path[2 + i] = kLogName[i];
    path[2 + i] = 0;
    return CreateFileA(path, GENERIC_WRITE_, FILE_SHARE_READ_, NULL, CREATE_ALWAYS_, 0, NULL);
}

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
    /* What people call the presets besides their own names. */
    static const struct { const char *alias, *token; } kAliases[] = {
        { "xp", "xpsp3" },        { "winxpsp3", "xpsp3" }, { "winxpsp2", "xpsp2" }, { "winxpsp1", "xpsp1" },
        { "winxp", "xprtm" },     { "srv2003", "2003" },   { "win2003", "2003" },   { "winvista", "vista" },
        { "7", "win7" },          { "8", "win8" },         { "8.1", "win81" },      { "win8.1", "win81" },
        { "10", "win10" },        { "win2000", "2000" }
    };
    int preset = EX_VER_PRESET_DEFAULT, i;

    /* Friendly names are matched FIRST, so a bare token that also looks numeric
       ("2003", "2000") resolves to its version rather than being mistaken for an
       explicit version number (which has at least the numbers of a version with
       its dots, 5.1.2600.3). */
    if (arg != NULL) {
        for (preset = 0; preset < EX_VER_PRESET_COUNT; preset++)
            if (WEqualAsciiI(arg, kExVerPresets[preset].token)) break;
        for (i = 0; preset == EX_VER_PRESET_COUNT && i < (int)(sizeof(kAliases) / sizeof(kAliases[0])); i++) {
            if (!WEqualAsciiI(arg, kAliases[i].alias)) continue;
            for (preset = 0; preset < EX_VER_PRESET_COUNT; preset++)
                if (AsciiEqual(kAliases[i].token, kExVerPresets[preset].token)) break;
        }
    }
    if (preset < EX_VER_PRESET_COUNT) {
        /* storedChars is always ample for a version string (15 characters at
           most), but keep the guard. */
        if (storedChars < 16) return FALSE;
        FormatPresetVersion(&kExVerPresets[preset], stored);
        return TRUE;
    }
    if (!LooksNumeric(arg) || WLen(arg) >= storedChars) return FALSE;
    WCopy(stored, arg);                          /* an explicit dotted version */
    return TRUE;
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
/* Append a text to a stored one; FALSE, and nothing changed, when it does not fit. */
static BOOL AppendText(WCHAR *stored, DWORD storedChars, const char *text)
{
    ULONG pos = WLen(stored), i;

    if (pos + AsciiLen(text) + 1 > storedChars) return FALSE;
    for (i = 0; text[i] != 0; i++) stored[pos++] = (WCHAR)(BYTE)text[i];
    stored[pos] = 0;
    return TRUE;
}

/* Append " product=P[,P...]" -- the qualifier ExCompat honours
   (exc_imageversion.c) -- to a stored version string. productArg holds one
   product -- "14" or "6.0.5824" -- or several separated by commas, each with a
   major number that is not 0. Returns FALSE when it does not. */
static BOOL AppendProductQualifier(WCHAR *stored, DWORD storedChars, const WCHAR *productArg)
{
    WCHAR       productText[EXC_PRODUCT_TEXT_CHARS + 1];
    EXC_PRODUCT product;
    ULONG       pos, length, i;

    if (!AppendText(stored, storedChars, " product=")) return FALSE;
    for (;;) {
        for (length = 0; productArg[length] != 0 && productArg[length] != ','; length++) {
            if (length >= EXC_PRODUCT_TEXT_CHARS) return FALSE;
            productText[length] = productArg[length];
        }
        productText[length] = 0;
        if (!ExcProductFromText(productText, &product) || product.fields[0] == 0) return FALSE;
        pos = WLen(stored);
        if (pos + length + 2 > storedChars) return FALSE;       /* a comma, or the end */
        for (i = 0; i < length; i++) stored[pos++] = productText[i];
        if (productArg[length] == 0) break;
        stored[pos++] = ',';
        stored[pos] = 0;
        productArg += length + 1;
    }
    stored[pos] = 0;
    return TRUE;
}

/* The name of the module entry ExVersion.dll reads: "*" (no file can be named
   so, so it never matches a program's own entry). */
static const WCHAR kModuleEntryName[] = { '*', 0 };

static BOOL IsModuleEntryName(const WCHAR *name)
{
    return WEqualI(name, kModuleEntryName);
}

static int CmdSet(const WCHAR *image, const WCHAR *verArg, const WCHAR *productArg)
{
    HANDLE key;
    WCHAR  stored[64];
    if (image == NULL || image[0] == 0) { PrintA("ExCompatCfg: /set needs an image name.\r\n"); return 1; }
    if (IsModuleEntryName(image) && productArg == NULL) {
        /* without a product the entry would change every module of every program */
        PrintA("ExCompatCfg: the module entry * needs /product P (the product its modules belong to).\r\n");
        return 1;
    }
    if (!ResolveVersion(verArg, stored, 64)) { PrintA("ExCompatCfg: unrecognised version.\r\n"); return 1; }
    if (productArg != NULL && !AppendProductQualifier(stored, 64, productArg)) {
        PrintA("ExCompatCfg: /product needs a product version's leading numbers: N or N.minor[.build],\r\n"
               "             each from 0 to 65535, N not 0 (e.g. 14, 6.0.5824).\r\n");
        return 1;
    }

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

/*===========================================================================
  Presets: every program of a product family that needs a saved compatibility
  to run on Windows 2000 at all, written in one step.

  office2010 -- the Office 2010 family (product version 14). Its shared library
  MSO.DLL checks the Windows version in its DllMain, while it is being loaded:
  the attach path calls GetVersionExW and fails unless the platform is NT and
  (major << 16) + minor is at least 0x50001 -- Windows XP (MSO.DLL 14.0.4734,
  the routine that registers its event-trace provider). On Windows 2000 the
  load therefore fails, and every Office 2010 application stops at once with
  "The operating system is not presently configured to run this application"
  (or, where MSO.DLL is delay-loaded, the delay-load exception 0xC06D007E).
  The programs below are every Office 2010 executable that loads MSO.DLL --
  directly, through its import tables, or by name at run time -- plus Office's
  setup controller and Source Engine, which the Add/Remove Programs "Change"
  and repair paths run. Each entry is restricted to product 14, so a
  same-named program of another release (Word 2003's WINWORD.EXE runs natively
  on Windows 2000) keeps seeing Windows 2000.

  The preset also saves the module entry "*" for product 14 (ExVersion.dll):
  Office's modules are loaded by programs that are not Office too -- Explorer
  loads SharePoint Workspace's GROOVEEX.DLL, which refuses anything older than
  Windows XP SP3 in its DllMain, and every program that sends mail through
  Simple MAPI loads Outlook's OLMAPI32.DLL and with it MSO.DLL -- and there
  only those modules see Windows XP SP3, while the program and its other
  modules keep seeing Windows 2000.
===========================================================================*/

/* One program a preset saves an entry for: its file name, and the product
   version its entry is restricted to -- NULL for the preset's own product
   (one product for a whole family, as Office 2010's 14), or the program's own
   where a suite's programs have each their own (Creative Suite 4's) --, or,
   for a program whose version does not tell it, the files it is told by. */
typedef struct _EXCC_PRESET_PROGRAM {
    const char *name;
    const char *product;
    const char *companions;     /* NULL: none; else "file[,file...]", seen from the program's folder */
} EXCC_PRESET_PROGRAM;

static const EXCC_PRESET_PROGRAM kOffice2010Programs[] = {
    /* the applications (Visio, Project and SharePoint Designer 2010 are the
       same MSO.DLL family) */
    { "WINWORD.EXE" }, { "EXCEL.EXE" }, { "POWERPNT.EXE" }, { "OUTLOOK.EXE" }, { "MSACCESS.EXE" },
    { "MSPUB.EXE" }, { "ONENOTE.EXE" }, { "INFOPATH.EXE" }, { "GROOVE.EXE" }, { "OIS.EXE" },
    { "VISIO.EXE" }, { "WINPROJ.EXE" }, { "SPDESIGN.EXE" },
    /* their companions and tools */
    { "BCSSYNC.EXE" }, { "CLVIEW.EXE" }, { "CNFNOT32.EXE" }, { "DW20.EXE" }, { "DWTRIG20.EXE" },
    { "GRAPH.EXE" }, { "GROOVEMN.EXE" }, { "IECONTENTSERVICE.EXE" }, { "MSOHTMED.EXE" },
    { "MSOSYNC.EXE" }, { "MSOUC.EXE" }, { "MSQRY32.EXE" }, { "MSTORDB.EXE" }, { "MSTORE.EXE" },
    { "NAMECONTROLSERVER.EXE" }, { "ONENOTEM.EXE" }, { "SCANPST.EXE" }, { "SELFCERT.EXE" },
    { "SETLANG.EXE" }, { "VPREVIEW.EXE" }, { "XL12CNV.EXE" },
    /* maintenance: the setup controller and the Office Source Engine */
    { "SETUP.EXE" }, { "OSE.EXE" },
};

/*---------------------------------------------------------------------------
  chrome49 -- Google Chrome 49 (product version 49), the last Chrome for
  Windows XP. Its installer (setup.exe, InstallUtil::IsOSSupported) refuses
  anything older than Windows XP SP2 and exits with OS_NOT_SUPPORTED; the
  browser itself decides by base::win::GetVersion() everywhere it treats
  Windows XP specially (its sandbox among them). Chrome's version checks run
  in its own modules -- setup.exe, chrome.exe, chrome.dll, chrome_child.dll,
  chrome_elf.dll, all of product 49 -- so the module entry alone gives them
  Windows XP SP3, in whichever process they run, while the system DLLs in the
  same processes keep seeing Windows 2000. No per-program entry is needed.
---------------------------------------------------------------------------*/

/*---------------------------------------------------------------------------
  xpsep -- the XPS Essentials Pack (product version 6.0.5824, the build of
  Windows Vista's print path that the .NET Framework 3.0 installs on Windows
  XP SP2 and later): the "Microsoft XPS Document Writer" printer, its print
  processor (filterpipelineprintproc.dll), its services (printfilterpipelinesvc
  .exe, xpssvcs.dll), the PrintTicket provider prntvpt.dll and the Unidrv it
  ships. The printer's rendering DLL, mxdwdrv.dll, refuses in its DllMain to
  load below Windows XP SP2 -- VerifyVersionInfoW(5.1, Service Pack 2,
  VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR,
  VER_GREATER_EQUAL each) -- and fails with ERROR_DLL_INIT_FAILED. The
  spooler then takes the driver for a kernel-mode one (localspl's IsKMPD: a
  driver DLL that does not load, or does not answer DrvQueryDriverInfo
  (DRVQUERY_USERMODE) with 1, runs in kernel mode), so CreateDC of the printer
  asks win32k to load mxdwdrv.dll as a kernel driver, which it cannot, and
  fails with ERROR_BAD_DRIVER_LEVEL (119). The pack's modules run in the
  spooler and in every program that prints to the printer (Windows 2000
  loads a user-mode printer driver into the printing program), so the module
  entry gives them Windows XP SP3 wherever they run, as Windows XP gives them
  its own version. The product is named by its build: the major number alone,
  6, is also Internet Explorer 6's and MSXML 6's, whose modules must keep
  seeing Windows 2000. No per-program entry is needed.
---------------------------------------------------------------------------*/

/*---------------------------------------------------------------------------
  adobecs4 -- the Adobe Creative Suite 4 programs built on Adobe's user
  interface library OWL 2.0 (AdobeOwl.dll, AdobeOwlCanvas.dll). OWLInitialize
  refuses any Windows older than XP: it asks VerifyVersionInfoW for version
  5.1 or later (VER_MAJORVERSION | VER_MINORVERSION, VER_GREATER_EQUAL) and
  throws when the answer is no, before the library's theme manager exists --
  the first themed brush the program asks for then reads through a NULL
  pointer (Photoshop CS4 11.0, AdobeOwl.dll 2.0.70: an access violation in
  OWLThemeGetBrush as its main window opens, after the splash screen). With
  Windows XP SP3 answered, the programs run on Windows 2000.

  Each program ships its own build of the library (2.0.47 to 2.0.70) beside
  it and has its own product version, so each entry is restricted to that
  program's own release -- the number Adobe gives the CS4 release of it --
  and a same-named program of another release keeps seeing Windows 2000. The
  whole program sees Windows XP SP3, as on the Windows XP it was made for.

  Photoshop CS4 (Photoshop.exe), Bridge CS4, Extension Manager CS4 and the
  ExtendScript Toolkit import AdobeOwl.dll (found on an installed Photoshop
  CS4 and run on Windows 2000). After Effects CS4 (AfterFX.exe, 9.0.0.346,
  whose Support Files folder holds the library) and Adobe Media Encoder CS4
  (4.0) were found the same way on an installed After Effects CS4: without
  its entry After Effects reports "an unknown Object Windows Library error"
  during start-up and stops as its main window opens ("After Effects has
  crashed"). Illustrator, InDesign, Flash, Dreamweaver and Fireworks CS4 and
  Adobe Drive CS4 ship the library in their payloads (the suite discs' File
  tables list AdobeOwl.dll beside each program, with the program's version);
  they are listed so they pass the same check. (After Effects' command-line
  renderer aerender.exe has no version resource, so no entry can be
  restricted to its product.)
---------------------------------------------------------------------------*/
static const EXCC_PRESET_PROGRAM kAdobeCs4Programs[] = {
    { "Photoshop.exe",                   "11" },   /* Photoshop CS4 (and Extended)  */
    { "Bridge.exe",                      "3"  },   /* Bridge CS4                    */
    { "Adobe Extension Manager CS4.exe", "2"  },   /* Extension Manager CS4         */
    { "ExtendScript Toolkit.exe",        "3"  },   /* ExtendScript Toolkit CS4      */
    { "Illustrator.exe",                 "14" },   /* Illustrator CS4               */
    { "InDesign.exe",                    "6"  },   /* InDesign CS4                  */
    { "Flash.exe",                       "10" },   /* Flash CS4 Professional        */
    { "Dreamweaver.exe",                 "10" },   /* Dreamweaver CS4               */
    { "Fireworks.exe",                   "10" },   /* Fireworks CS4                 */
    { "Adobe Drive CS4.exe",             "4"  },   /* Adobe Drive CS4 (its window)  */
    { "AfterFX.exe",                     "9"  },   /* After Effects CS4             */
    { "Adobe Media Encoder.exe",         "4"  },   /* Adobe Media Encoder CS4       */
};

/*---------------------------------------------------------------------------
  umdf -- Microsoft's User-Mode Driver Framework 1.x and WinUSB, as the driver
  kits for Windows Vista and Windows 7 (builds 6000, 6001 and 7600) give them
  to the drivers of Windows XP. Every part asks for Windows XP SP2 or later:
    * the co-installers a driver brings (WUDFUpdate_01009.dll, winusb-
      coinstaller2.dll, ...), which setupapi loads into whichever program
      installs the driver -- error 1150, "requires a newer version of Windows",
      below it. They, and the framework's other modules, carry the driver kit's
      build as their product version, which the module entry names. (The
      Kernel-Mode Driver Framework's co-installer, which runs on Windows 2000,
      has a version of its own, 1.9, and goes on seeing Windows 2000);
    * Microsoft's package installer update.exe, which the co-installer starts
      from the package it unpacks. It is the same program in every update of
      every Windows; its entry applies in the packages that hold the
      framework's or WinUSB's own files;
    * the framework's platform library WUDFPlatform.dll, which asks ntdll, so
      that the whole process must see Windows XP: the driver host WUDFHost.exe,
      a process for the framework's drivers alone, and the service host of the
      framework's one service -- the group WudfServiceGroup of svchost.exe --,
      while every other group of services goes on seeing Windows 2000.
---------------------------------------------------------------------------*/
static const EXCC_PRESET_PROGRAM kUserModeDriverPrograms[] = {
    { "WUDFHost.exe",                    "6", NULL },   /* 6.0.6000 to 6.1.7600          */
    { "svchost.exe -k WudfServiceGroup", "5", NULL },   /* Windows 2000's own svchost.exe */
    { "update.exe", NULL, "..\\wudfcustom.dll,..\\winusb.sys" },
};

/*---------------------------------------------------------------------------
  wmp10 -- Windows Media Player 10 (product version 10.0.0.3802), made for
  Windows XP. Started with Windows XP's version ("Run as newer NT"), its setup
  installs it on Windows 2000 (modules/extrust/extrust_driverpolicy.c,
  modules/exsetup/exsetup_registration.c). The player's own library, wmp.dll,
  then asks for the version in whichever program shows it: below Windows XP it
  leaves the colours of its surface out -- everything is grey -- and draws
  pictures that are transparent as black squares. It lies in the system
  directory, so a version given to wmplayer.exe does not reach it; the module
  entry does, wherever it is loaded. The player's other modules with this
  product version -- the codecs, the format runtime WMVCore.dll, the rights
  management -- are of the same release and made for the same Windows. The
  product is named with three numbers: 10.0 alone is also Visual C++ 2010's,
  whose modules run in programs for Windows 2000.
---------------------------------------------------------------------------*/

/* One preset: its name, the products it is for (NULL where each program has
   its own), the programs that get an entry of their own (none for a preset
   that relies on the module entry alone), and whether it puts its products in
   the module entry "*". */
typedef struct _EXCC_PRESET {
    const char                *name;
    const WCHAR               *productArg;
    const EXCC_PRESET_PROGRAM *programs;
    ULONG                      programCount;
    BOOL                       moduleEntry;
} EXCC_PRESET;

static const WCHAR kOffice2010Product[]          = { '1','4', 0 };
static const WCHAR kChrome49Product[]            = { '4','9', 0 };
static const WCHAR kXpsEssentialsPackProduct[]   = { '6','.','0','.','5','8','2','4', 0 };
static const WCHAR kDriverKitProducts[]          = L"6.1.7600,6.0.6001,6.0.6000";
static const WCHAR kMediaPlayer10Product[]       = L"10.0.0";

static const EXCC_PRESET kPresets[] = {
    { "office2010", kOffice2010Product,        kOffice2010Programs,
      sizeof(kOffice2010Programs) / sizeof(kOffice2010Programs[0]), TRUE },
    { "chrome49",   kChrome49Product,          NULL, 0, TRUE },
    { "xpsep",      kXpsEssentialsPackProduct, NULL, 0, TRUE },
    { "adobecs4",   NULL,                      kAdobeCs4Programs,
      sizeof(kAdobeCs4Programs) / sizeof(kAdobeCs4Programs[0]), FALSE },
    { "umdf",       kDriverKitProducts,        kUserModeDriverPrograms,
      sizeof(kUserModeDriverPrograms) / sizeof(kUserModeDriverPrograms[0]), TRUE },
    { "wmp10",      kMediaPlayer10Product,     NULL, 0, TRUE },
};
#define EXCC_PRESET_COUNT (sizeof(kPresets) / sizeof(kPresets[0]))

/* The Windows version every preset gives: XP SP3. FALSE only if the shared
   preset table lost its XP SP3 row. */
static BOOL PresetVersion(WCHAR *stored, DWORD storedChars)
{
    static const WCHAR kXpSp3[] = { 'x','p','s','p','3', 0 };
    return ResolveVersion(kXpSp3, stored, storedChars);
}

/* The value a preset writes into the module entry "*": XP SP3, restricted to
   the preset's products. FALSE for a preset without one. */
static BOOL PresetValue(const EXCC_PRESET *preset, WCHAR *stored, DWORD storedChars)
{
    return preset->productArg != NULL && PresetVersion(stored, storedChars) &&
           AppendProductQualifier(stored, storedChars, preset->productArg);
}

/* The value a preset writes for one of its programs: XP SP3, restricted to
   the files the row names, or to the program's own product, or to the preset's
   products when the row names neither. */
static BOOL PresetProgramValue(const EXCC_PRESET *preset, const EXCC_PRESET_PROGRAM *program,
                               WCHAR *stored, DWORD storedChars)
{
    WCHAR ownProduct[EXC_PRODUCT_TEXT_CHARS + 1];
    ULONG i;

    if (program->companions != NULL)
        return PresetVersion(stored, storedChars) && AppendText(stored, storedChars, " with=") &&
               AppendText(stored, storedChars, program->companions);
    if (program->product == NULL) return PresetValue(preset, stored, storedChars);
    for (i = 0; program->product[i] != 0 && i < EXC_PRODUCT_TEXT_CHARS; i++)
        ownProduct[i] = (WCHAR)program->product[i];
    ownProduct[i] = 0;
    return PresetVersion(stored, storedChars) && AppendProductQualifier(stored, storedChars, ownProduct);
}

/* Write "<version> product=<p1>,<p2>,..." into stored, from the version text
   at the start of versionText (up to its first blank) and the list. FALSE,
   with nothing usable in stored, when the entry needs more than storedChars
   characters with its NUL. */
static BOOL FormatModuleEntry(const WCHAR *versionText, const EXC_PRODUCT_LIST *products,
                              WCHAR *stored, DWORD storedChars)
{
    static const char kQualifier[] = " product=";
    ULONG pos = 0, i, k;

    for (i = 0; versionText[i] != 0 && versionText[i] != ' ' && versionText[i] != '\t'; i++) {
        if (pos + 1 >= storedChars) return FALSE;
        stored[pos++] = versionText[i];
    }
    if (pos + AsciiLen(kQualifier) + 1 > storedChars) return FALSE;
    for (i = 0; kQualifier[i] != 0; i++) stored[pos++] = (WCHAR)kQualifier[i];
    for (i = 0; i < products->count; i++) {
        WCHAR productText[EXC_PRODUCT_TEXT_CHARS + 1];
        ULONG length = ExcFormatProduct(&products->products[i], productText);
        /* the separating comma, the product and the final NUL must fit */
        if (pos + (i > 0 ? 1 : 0) + length + 1 > storedChars) return FALSE;
        if (i > 0) stored[pos++] = ',';
        for (k = 0; k < length; k++) stored[pos++] = productText[k];
    }
    stored[pos] = 0;
    return TRUE;
}

/* Two entries giving the same Windows version. */
static BOOL SameEntryVersion(const WCHAR *a, const WCHAR *b)
{
    EXC_VERSION first, second;
    return ExcEntryVersion(a, &first) && ExcEntryVersion(b, &second) &&
           first.major == second.major && first.minor == second.minor &&
           first.build == second.build && first.servicePack == second.servicePack;
}

/* Put the preset's products in the module entry "*" (remove == FALSE) or take
   them out (remove == TRUE). The entry is shared by the presets: the products
   other presets put there stay. An entry that gives another version than the
   preset's is the administrator's own and is left alone. Counts what changed
   and what was kept. */
static void UpdateModuleEntry(HANDLE key, const WCHAR *presetValue, BOOL remove, ULONG *changed, ULONG *kept)
{
    WCHAR            existing[128], updated[128];
    EXC_PRODUCT_LIST products, presetProducts;
    ULONG            own, i, at;
    BOOL             differs = FALSE;

    ExcEntryProducts(presetValue, &presetProducts);         /* the preset's own products */
    if (!ReadSz(key, kModuleEntryName, existing, 128)) {
        if (!remove && WriteSz(key, kModuleEntryName, presetValue)) (*changed)++;
        return;
    }
    if (!SameEntryVersion(existing, presetValue)) {
        (*kept)++;                                          /* the administrator's own module entry */
        return;
    }
    ExcEntryProducts(existing, &products);
    for (own = 0; own < presetProducts.count; own++) {
        for (at = 0; at < products.count; at++)
            if (ExcProductsEqual(&products.products[at], &presetProducts.products[own])) break;
        if (!remove) {
            if (at < products.count) continue;              /* the product is there already */
            if (products.count >= EXC_ENTRY_PRODUCTS_MAX) { (*kept)++; break; }
            products.products[products.count++] = presetProducts.products[own];
        } else {
            if (at == products.count) continue;             /* not there: nothing to take out */
            for (i = at; i + 1 < products.count; i++) products.products[i] = products.products[i + 1];
            products.count--;
        }
        differs = TRUE;
    }
    if (!differs) return;
    if (products.count == 0) {
        if (RegDeleteValueW(key, kModuleEntryName) == 0) (*changed)++;
    } else if (FormatModuleEntry(existing, &products, updated, 128) && WriteSz(key, kModuleEntryName, updated)) {
        (*changed)++;
    }
}

/* /preset <name> (remove == FALSE) or /unpreset <name> (remove == TRUE). */
static int CmdPreset(const WCHAR *presetName, BOOL remove)
{
    const EXCC_PRESET *preset = NULL;
    HANDLE key;
    WCHAR  version[64], value[64], moduleValue[64], existing[64], name[64], moduleEntry[128];
    ULONG  changed = 0, kept = 0, i, k;

    for (i = 0; presetName != NULL && i < EXCC_PRESET_COUNT; i++)
        if (WEqualAsciiI(presetName, kPresets[i].name)) preset = &kPresets[i];
    if (preset == NULL) {
        PrintA("ExCompatCfg: unknown preset (known: office2010, chrome49, xpsep, adobecs4, umdf, wmp10).\r\n");
        return 1;
    }
    if (!PresetVersion(version, 64) || (preset->moduleEntry && !PresetValue(preset, moduleValue, 64))) {
        PrintA("ExCompatCfg: internal error (preset value).\r\n");
        return 1;
    }
    key = OpenHklm(kAppCompatKey, !remove);
    if (key == NULL) {
        if (remove) { PrintA("ExCompatCfg: no saved entries.\r\n"); return 0; }
        PrintA("ExCompatCfg: cannot open the AppCompat key.\r\n");
        return 1;
    }
    for (i = 0; i < preset->programCount; i++) {
        const EXCC_PRESET_PROGRAM *program = &preset->programs[i];
        for (k = 0; program->name[k] != 0 && k < 63; k++) name[k] = (WCHAR)program->name[k];
        name[k] = 0;
        if (!PresetProgramValue(preset, program, value, 64)) continue;   /* (the table is checked) */
        if (remove) {
            /* only an entry the preset wrote, unchanged since */
            if (ReadSz(key, name, existing, 64) && WEqualI(existing, value) &&
                RegDeleteValueW(key, name) == 0)
                changed++;
        } else if (ReadSz(key, name, existing, 64)) {
            kept++;                                   /* the administrator's own entry */
        } else if (WriteSz(key, name, value)) {
            changed++;
        }
    }
    if (preset->moduleEntry) UpdateModuleEntry(key, moduleValue, remove, &changed, &kept);
    if (!ReadSz(key, kModuleEntryName, moduleEntry, 128)) moduleEntry[0] = 0;
    RegCloseKey(key);
    /* e.g. "preset office2010: 37 entries saved as 5.1.2600.3 product=14, 2 existing kept;
       module entry * = 5.1.2600.3 product=14,49,6.0.5824." -- or, for a preset whose
       programs have each their own product, "preset adobecs4: 12 entries saved as
       5.1.2600.3, each for its program's own product." */
    PrintA("ExCompatCfg: preset ");
    PrintA(preset->name);
    PrintA(": ");
    PrintU(changed);
    PrintA(changed == 1 ? " entry " : " entries ");
    if (remove) {
        PrintA("removed");
    } else {
        PrintA("saved as ");
        PrintW(version);
        if (preset->productArg != NULL) { PrintA(" product="); PrintW(preset->productArg); }
        else                            PrintA(", each for its program's own product");
        if (kept != 0) { PrintA(", "); PrintU(kept); PrintA(" existing kept"); }
    }
    if (preset->moduleEntry) {
        PrintA("; module entry * ");
        if (moduleEntry[0] != 0) { PrintA("= "); PrintW(moduleEntry); }
        else                     PrintA("absent");
    }
    PrintA(".\r\n");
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
        PrintA("  "); PrintW(name); PrintA("  ->  "); PrintW(data);
        if (IsModuleEntryName(name)) PrintA("   (every module of that product, in every program)");
        PrintA("\r\n");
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
           "  /set <image.exe> [ver] [/product P]\r\n"
           "                            save compat (ver: xpsp3|xpsp2|.. or 5.1.2600.3);\r\n"
           "                            /product P: only for product version P (14 = 14.x,\r\n"
           "                            6.0.5824 = 6.0.5824.x)\r\n"
           "  /set * <ver> /product P   every module of product P sees ver (in any program)\r\n"
           "  /preset office2010        save the Office 2010 programs and modules (XP SP3,\r\n"
           "                            product 14)\r\n"
           "  /preset chrome49          Google Chrome 49's modules see XP SP3 (product 49)\r\n"
           "  /preset xpsep             the XPS Essentials Pack's modules see XP SP3\r\n"
           "                            (product 6.0.5824, installed by the .NET Framework 3.0)\r\n"
           "  /preset adobecs4          the Creative Suite 4 programs built on Adobe's OWL\r\n"
           "                            (Photoshop CS4, Bridge CS4, ...: XP SP3, each for\r\n"
           "                            its own CS4 product version)\r\n"
           "  /preset umdf              the User-Mode Driver Framework and WinUSB for\r\n"
           "                            Windows XP: their installers, their service and their\r\n"
           "                            driver hosts see XP SP3\r\n"
           "  /preset wmp10             Windows Media Player 10's modules see XP SP3\r\n"
           "                            (product 10.0.0)\r\n"
           "  /unpreset <preset>        remove that preset's entries\r\n"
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

    g_log = OpenDiagnosticLog();

    TokenizeCommandLine();
    if (g_ntok == 0) { Usage(); ExitProcess(0); }

    cmd = g_tok[0];
    if      (WEqualAsciiI(cmd, "/status")  || WEqualAsciiI(cmd, "status"))   rc = CmdStatus();
    else if (WEqualAsciiI(cmd, "/enable")  || WEqualAsciiI(cmd, "enable"))   rc = CmdEnable();
    else if (WEqualAsciiI(cmd, "/disable") || WEqualAsciiI(cmd, "disable"))  rc = CmdDisable();
    else if (WEqualAsciiI(cmd, "/clear")   || WEqualAsciiI(cmd, "clear"))    rc = CmdClear();
    else if (WEqualAsciiI(cmd, "/baseline")|| WEqualAsciiI(cmd, "baseline")) rc = CmdBaseline();
    else if (WEqualAsciiI(cmd, "/set")     || WEqualAsciiI(cmd, "set")) {
        /* /set <image> [version] [/product N], the version and the option in
           either order */
        const WCHAR *version = NULL, *product = NULL;
        int t;
        for (t = 2; t < g_ntok; t++) {
            if (WEqualAsciiI(g_tok[t], "/product") && t + 1 < g_ntok) product = g_tok[++t];
            else if (version == NULL)                                 version = g_tok[t];
        }
        rc = CmdSet(g_ntok > 1 ? g_tok[1] : NULL, version, product);
    }
    else if (WEqualAsciiI(cmd, "/preset")  || WEqualAsciiI(cmd, "preset"))
        rc = CmdPreset(g_ntok > 1 ? g_tok[1] : NULL, FALSE);
    else if (WEqualAsciiI(cmd, "/unpreset")|| WEqualAsciiI(cmd, "unpreset"))
        rc = CmdPreset(g_ntok > 1 ? g_tok[1] : NULL, TRUE);
    else if (WEqualAsciiI(cmd, "/del")     || WEqualAsciiI(cmd, "del"))
        rc = CmdDel(g_ntok > 1 ? g_tok[1] : NULL);
    else if (WEqualAsciiI(cmd, "/relax")   || WEqualAsciiI(cmd, "relax"))
        rc = CmdRelax(g_ntok > 1 ? g_tok[1] : NULL);
    else if (WEqualAsciiI(cmd, "/unrelax") || WEqualAsciiI(cmd, "unrelax"))
        rc = CmdUnrelax(g_ntok > 1 ? g_tok[1] : NULL);
    else { Usage(); rc = 1; }

    ExitProcess((UINT)rc);
}
