/*===========================================================================
  exuser_sysparams.c -- SystemParametersInfoW / SystemParametersInfoA with the
                        per-user DWORD parameters Windows XP added.

      BOOL SystemParametersInfoW(UINT uiAction, UINT uiParam, PVOID pvParam,
                                 UINT fWinIni);   (and the A form)

  WHO NEEDS IT. WPF 4's text stack (wpftxt_v0400.dll, a private build of
  DirectWrite) reads the ClearType settings when it builds its rendering
  parameters: SPI_GETFONTSMOOTHINGTYPE, SPI_GETFONTSMOOTHINGCONTRAST and
  SPI_GETFONTSMOOTHINGORIENTATION. Windows 2000's SystemParametersInfo knows
  none of them and answers ERROR_INVALID_PARAMETER; DirectWrite turns the
  failed contrast query into E_INVALIDARG, the composition's display set
  cannot be created, and every WPF 4 program stopped with COMException
  0x88980406 (WGXERR_UCE_RENDERTHREADFAILURE) in DUCE.Channel.SyncFlush.
  WPF's SystemParameters, Windows XP's ClearType Tuner and programs drawing
  focus rectangles read the others.

  WINDOWS XP'S PARAMETERS (win32k.sys 5.1.2600.5512, read with its symbols,
  and measured on Windows XP SP3). Windows 2000 keeps four per-user DWORD
  parameters -- SPI_GET/SETFOREGROUNDLOCKTIMEOUT, ACTIVEWNDTRKTIMEOUT,
  FOREGROUNDFLASHCOUNT and CARETWIDTH, actions 0x2000..0x2007 -- in a table
  win32k fills from HKEY_CURRENT_USER\Control Panel\Desktop at logon
  (LoadCPUserPreferences). Windows XP's table has six more entries:

      action (GET/SET)   value under Control Panel\Desktop   default
      0x2008 / 0x2009    ClickLockTime                       1200
      0x200A / 0x200B    FontSmoothingType                   1 (standard)
      0x200C / 0x200D    FontSmoothingGamma                  0 (see below)
      0x200E / 0x200F    FocusBorderWidth                    1
      0x2010 / 0x2011    FocusBorderHeight                   1
      0x2012 / 0x2013    FontSmoothingOrientation            1 (RGB)

  and answers them by the same rules as Windows 2000's four (measured):
    * GET: uiParam must be 0 (else ERROR_INVALID_PARAMETER); the DWORD is
      written to pvParam (no pointer there: ERROR_NOACCESS); fWinIni does
      not matter. SPI_GETFONTSMOOTHINGCONTRAST answers, when its entry is 0,
      GDI's own font contrast -- 1400 until a SET changes it (GDI keeps it
      apart: GreGetFontContrast / GreSetFontContrast).
    * SET: the value is pvParam itself, uiParam must be 0 (else
      ERROR_INVALID_PARAMETER). SPI_SETFONTSMOOTHINGTYPE takes the two flags
      FE_FONTSMOOTHINGSTANDARD (1) and FE_FONTSMOOTHINGCLEARTYPE (2) only (a
      value with another bit: ERROR_INVALID_PARAMETER); SPI_SETFONTSMOOTHING-
      ORIENTATION takes FE_FONTSMOOTHINGORIENTATIONBGR (0) or ...RGB (1) only;
      the others take any value. SPIF_UPDATEINIFILE also stores it as a
      REG_DWORD under Control Panel\Desktop; with SPIF_SENDCHANGE as well,
      WM_SETTINGCHANGE (wParam = the action, lParam = an empty section name)
      is broadcast to the top-level windows, each given 100 ms (Windows XP's
      xxxSendMessageTimeout(PWND_BROADCAST, ..., SMTO_NORMAL, 100)). Without
      SPIF_UPDATEINIFILE the change lasts until the user logs off.

  WHAT EXWRAPPER DOES. The augmented user32 repoints SystemParametersInfoW
  and SystemParametersInfoA at this module (Windows 2000's originals at
  aliases, exuser_native.h); every other action goes to them unchanged. The
  six parameters live where Windows XP keeps them for good -- the user's
  Control Panel\Desktop values -- and the changes that last only until
  logoff live in a VOLATILE key of the user's hive, "HKEY_CURRENT_USER\
  ExWrapper Session" (the registry drops a volatile key when the user's hive
  is unloaded, at logoff -- exactly the lifetime of Windows XP's win32k copy,
  and nothing is left in the profile). A parameter is read from there, else
  from Control Panel\Desktop, else it is Windows XP's default -- what
  Windows XP's win32k loads at logon. The values are numbers, the same in
  every language.

  Windows 2000's GDI draws no ClearType, whatever FontSmoothingType says;
  the setting is kept and answered as Windows XP keeps it, for the programs
  that draw text themselves (WPF does).
===========================================================================*/
#include "excore.h"
#include "exuser_native.h"

typedef HANDLE HWND;
typedef HANDLE HKEY;
typedef BOOL (WINAPI *EXU_PFN_SystemParametersInfo)(UINT action, UINT uiParam, PVOID pvParam, UINT winIni);

__declspec(dllimport) VOID  WINAPI SetLastError(DWORD error);
__declspec(dllimport) BOOL  WINAPI IsBadWritePtr(PVOID address, ULONG_PTR size);
__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *result);
__declspec(dllimport) LONG  WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className,
                                                   DWORD options, DWORD access, PVOID security, HKEY *result,
                                                   DWORD *disposition);
__declspec(dllimport) LONG  WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type,
                                                    BYTE *data, DWORD *size);
__declspec(dllimport) LONG  WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type,
                                                  const BYTE *data, DWORD size);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) LONG_PTR WINAPI SendMessageTimeoutW(HWND window, UINT message, ULONG_PTR wParam,
                                                          LONG_PTR lParam, UINT flags, UINT timeout,
                                                          ULONG_PTR *result);

#define EXU_HKEY_CURRENT_USER          ((HKEY)(ULONG_PTR)0x80000001)
#define EXU_KEY_QUERY_VALUE            0x0001
#define EXU_KEY_SET_VALUE              0x0002
#define EXU_REG_OPTION_VOLATILE        0x00000001
#define EXU_REG_DWORD                  4
#define EXU_ERROR_SUCCESS              0
#define EXU_ERROR_INVALID_PARAMETER    87
#define EXU_ERROR_PROC_NOT_FOUND       127
#define EXU_ERROR_NOACCESS             998

#define EXU_SPIF_UPDATEINIFILE         0x0001
#define EXU_SPIF_SENDCHANGE            0x0002
#define EXU_HWND_BROADCAST             ((HWND)(ULONG_PTR)0xFFFF)
#define EXU_WM_SETTINGCHANGE           0x001A
#define EXU_SMTO_NORMAL                0x0000
#define EXU_SETTINGCHANGE_TIMEOUT_MS   100

/* The actions: the GET of each parameter is even, its SET the next odd one. */
#define EXU_SPI_GETMOUSECLICKLOCKTIME       0x2008
#define EXU_SPI_GETFONTSMOOTHINGTYPE        0x200A
#define EXU_SPI_GETFONTSMOOTHINGCONTRAST    0x200C
#define EXU_SPI_GETFOCUSBORDERWIDTH         0x200E
#define EXU_SPI_GETFOCUSBORDERHEIGHT        0x2010
#define EXU_SPI_GETFONTSMOOTHINGORIENTATION 0x2012
#define EXU_SPI_FIRST_XP_DWORD_ACTION       0x2008
#define EXU_SPI_LAST_XP_DWORD_ACTION        0x2013

/* Value rules of the two SETs that check their value. */
#define EXU_FONTSMOOTHINGTYPE_VALID_BITS    0x00000003   /* FE_FONTSMOOTHINGSTANDARD | ...CLEARTYPE */
#define EXU_FONTSMOOTHINGORIENTATION_MAX    1            /* FE_FONTSMOOTHINGORIENTATIONRGB */
/* GDI's font contrast until a SET changes it (Windows XP's default). */
#define EXU_GDI_DEFAULT_FONT_CONTRAST       1400

typedef enum _EXU_VALUE_RULE {
    ExuAnyValue = 0,
    ExuFontSmoothingTypeFlags,
    ExuFontSmoothingOrientation
} EXU_VALUE_RULE;

typedef struct _EXU_DWORD_PARAMETER {
    UINT           GetAction;      /* the SET is GetAction + 1            */
    const WCHAR   *ValueName;      /* under Control Panel\Desktop          */
    DWORD          DefaultValue;   /* Windows XP's, when no value is kept  */
    EXU_VALUE_RULE Rule;
} EXU_DWORD_PARAMETER;

static const EXU_DWORD_PARAMETER kXpDwordParameters[] = {
    { EXU_SPI_GETMOUSECLICKLOCKTIME,       L"ClickLockTime",            1200, ExuAnyValue },
    { EXU_SPI_GETFONTSMOOTHINGTYPE,        L"FontSmoothingType",        1,    ExuFontSmoothingTypeFlags },
    { EXU_SPI_GETFONTSMOOTHINGCONTRAST,    L"FontSmoothingGamma",       0,    ExuAnyValue },
    { EXU_SPI_GETFOCUSBORDERWIDTH,         L"FocusBorderWidth",         1,    ExuAnyValue },
    { EXU_SPI_GETFOCUSBORDERHEIGHT,        L"FocusBorderHeight",        1,    ExuAnyValue },
    { EXU_SPI_GETFONTSMOOTHINGORIENTATION, L"FontSmoothingOrientation", 1,    ExuFontSmoothingOrientation },
};
#define EXU_XP_DWORD_PARAMETER_COUNT (sizeof(kXpDwordParameters) / sizeof(kXpDwordParameters[0]))

static const WCHAR kDesktopKey[]        = L"Control Panel\\Desktop";
static const WCHAR kSessionKey[]        = L"ExWrapper Session";
/* GDI's font contrast as a SET left it (the session's only). */
static const WCHAR kGdiFontContrastName[] = L"FontSmoothingGdiContrast";

static const EXU_DWORD_PARAMETER *ExuFindParameter(UINT action)
{
    UINT getAction = action & ~1u;
    unsigned i;
    for (i = 0; i < EXU_XP_DWORD_PARAMETER_COUNT; i++)
        if (kXpDwordParameters[i].GetAction == getAction) return &kXpDwordParameters[i];
    return NULL;
}

/* A REG_DWORD of the user's hive: TRUE and *value when it is there. */
static BOOL ExuReadUserDword(const WCHAR *subKey, const WCHAR *valueName, DWORD *value)
{
    HKEY key;
    DWORD type = 0, data = 0, size = sizeof(data);
    LONG status;
    if (RegOpenKeyExW(EXU_HKEY_CURRENT_USER, subKey, 0, EXU_KEY_QUERY_VALUE, &key) != EXU_ERROR_SUCCESS)
        return FALSE;
    status = RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)&data, &size);
    RegCloseKey(key);
    if (status != EXU_ERROR_SUCCESS || type != EXU_REG_DWORD || size != sizeof(data)) return FALSE;
    *value = data;
    return TRUE;
}

/* Store a REG_DWORD in the user's hive; volatile: the session key, which goes
   at logoff. Returns the registry's status. */
static LONG ExuWriteUserDword(const WCHAR *subKey, BOOL volatileKey, const WCHAR *valueName, DWORD value)
{
    HKEY key;
    DWORD disposition;
    LONG status = RegCreateKeyExW(EXU_HKEY_CURRENT_USER, subKey, 0, NULL,
                                  volatileKey ? EXU_REG_OPTION_VOLATILE : 0, EXU_KEY_SET_VALUE, NULL,
                                  &key, &disposition);
    if (status != EXU_ERROR_SUCCESS) return status;
    status = RegSetValueExW(key, valueName, 0, EXU_REG_DWORD, (const BYTE *)&value, sizeof(value));
    RegCloseKey(key);
    return status;
}

/* The parameter's current value: the session's change, else the user's kept
   value, else Windows XP's default. */
static DWORD ExuCurrentValue(const EXU_DWORD_PARAMETER *parameter)
{
    DWORD value;
    if (ExuReadUserDword(kSessionKey, parameter->ValueName, &value)) return value;
    if (ExuReadUserDword(kDesktopKey, parameter->ValueName, &value)) return value;
    return parameter->DefaultValue;
}

static BOOL ExuValueAllowed(const EXU_DWORD_PARAMETER *parameter, DWORD value)
{
    switch (parameter->Rule) {
    case ExuFontSmoothingTypeFlags:   return (value & ~EXU_FONTSMOOTHINGTYPE_VALID_BITS) == 0;
    case ExuFontSmoothingOrientation: return value <= EXU_FONTSMOOTHINGORIENTATION_MAX;
    default:                          return TRUE;
    }
}

static BOOL ExuGetParameter(const EXU_DWORD_PARAMETER *parameter, UINT uiParam, PVOID pvParam)
{
    DWORD value;
    if (uiParam != 0) { SetLastError(EXU_ERROR_INVALID_PARAMETER); return FALSE; }
    if (pvParam == NULL || IsBadWritePtr(pvParam, sizeof(DWORD))) { SetLastError(EXU_ERROR_NOACCESS); return FALSE; }
    value = ExuCurrentValue(parameter);
    if (parameter->GetAction == EXU_SPI_GETFONTSMOOTHINGCONTRAST && value == 0 &&
        !ExuReadUserDword(kSessionKey, kGdiFontContrastName, &value))
        value = EXU_GDI_DEFAULT_FONT_CONTRAST;               /* GDI's own contrast */
    *(DWORD *)pvParam = value;
    return TRUE;
}

static BOOL ExuSetParameter(const EXU_DWORD_PARAMETER *parameter, UINT action, UINT uiParam, PVOID pvParam,
                            UINT winIni)
{
    DWORD value = (DWORD)(ULONG_PTR)pvParam;
    LONG status;
    if (uiParam != 0 || !ExuValueAllowed(parameter, value)) {
        SetLastError(EXU_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (winIni & EXU_SPIF_UPDATEINIFILE) {
        status = ExuWriteUserDword(kDesktopKey, FALSE, parameter->ValueName, value);
        if (status != EXU_ERROR_SUCCESS) { SetLastError((DWORD)status); return FALSE; }
    }
    status = ExuWriteUserDword(kSessionKey, TRUE, parameter->ValueName, value);
    if (status == EXU_ERROR_SUCCESS && parameter->GetAction == EXU_SPI_GETFONTSMOOTHINGCONTRAST)
        status = ExuWriteUserDword(kSessionKey, TRUE, kGdiFontContrastName, value);   /* GDI's copy too */
    if (status != EXU_ERROR_SUCCESS) { SetLastError((DWORD)status); return FALSE; }

    if ((winIni & EXU_SPIF_UPDATEINIFILE) && (winIni & EXU_SPIF_SENDCHANGE)) {
        static const WCHAR emptySection[] = { 0 };
        ULONG_PTR result;
        SendMessageTimeoutW(EXU_HWND_BROADCAST, EXU_WM_SETTINGCHANGE, action, (LONG_PTR)emptySection,
                            EXU_SMTO_NORMAL, EXU_SETTINGCHANGE_TIMEOUT_MS, &result);
    }
    return TRUE;
}

/* The six parameters, or NULL to let Windows 2000 answer. */
static const EXU_DWORD_PARAMETER *ExuXpParameter(UINT action)
{
    if (action < EXU_SPI_FIRST_XP_DWORD_ACTION || action > EXU_SPI_LAST_XP_DWORD_ACTION) return NULL;
    return ExuFindParameter(action);
}

static BOOL ExuSystemParametersInfo(EX_NATIVE_USER32_ROUTINE nativeRoutine, UINT action, UINT uiParam,
                                    PVOID pvParam, UINT winIni)
{
    const EXU_DWORD_PARAMETER *parameter = ExuXpParameter(action);
    EXU_PFN_SystemParametersInfo native;
    if (parameter != NULL)
        return (action & 1) ? ExuSetParameter(parameter, action, uiParam, pvParam, winIni)
                            : ExuGetParameter(parameter, uiParam, pvParam);
    native = (EXU_PFN_SystemParametersInfo)ExUserNativeRoutine(nativeRoutine);
    if (native == NULL) { SetLastError(EXU_ERROR_PROC_NOT_FOUND); return FALSE; }
    return native(action, uiParam, pvParam, winIni);
}

BOOL WINAPI ExUserSystemParametersInfoW(UINT action, UINT uiParam, PVOID pvParam, UINT winIni)
{
    return ExuSystemParametersInfo(ExNativeSystemParametersInfoW, action, uiParam, pvParam, winIni);
}

/* The six parameters carry no text: the ANSI form answers them alike. */
BOOL WINAPI ExUserSystemParametersInfoA(UINT action, UINT uiParam, PVOID pvParam, UINT winIni)
{
    return ExuSystemParametersInfo(ExNativeSystemParametersInfoA, action, uiParam, pvParam, winIni);
}
