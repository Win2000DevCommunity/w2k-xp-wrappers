/*===========================================================================
  packageversionreport.h -- a program, or a DLL in one, writes down the Windows
                            version it sees. Shared by PKGVER.EXE and the
                            custom actions of its packages.
===========================================================================*/
#ifndef PACKAGEVERSIONREPORT_H
#define PACKAGEVERSIONREPORT_H

#include "excore.h"

#define REPORT_KEY              L"SOFTWARE\\ExWrapper Package Version Test"
#define REPORT_VERSION_CHARS    40u              /* room for "major.minor.build.servicepack" */
#define REPORT_TEXT_CHARS       80u              /* room for a value of the report */

__declspec(dllimport) BOOL WINAPI GetVersionExW(void *versionInformation);
__declspec(dllimport) LONG WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
__declspec(dllimport) LONG WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG WINAPI RegCloseKey(HANDLE);

/* OSVERSIONINFOEXW */
typedef struct _SEEN_VERSION {
    DWORD Size, Major, Minor, Build, Platform;
    WCHAR ServicePackText[128];
    WORD  ServicePackMajor, ServicePackMinor, SuiteMask;
    BYTE  ProductType, Reserved;
} SEEN_VERSION;

static __inline WCHAR *PutVersionField(WCHAR *to, DWORD number, WCHAR after)
{
    WCHAR digits[10];
    DWORD count = 0;
    do { digits[count++] = (WCHAR)('0' + number % 10); number /= 10; } while (number != 0);
    while (count != 0) *to++ = digits[--count];
    *to++ = after;
    return to;
}

/* "5.1.2600.3"; empty when Windows does not say. */
static __inline void SeenVersionText(WCHAR text[REPORT_VERSION_CHARS])
{
    SEEN_VERSION seen;
    WCHAR *end = text;
    seen.Size = sizeof(seen);
    text[0] = 0;
    if (!GetVersionExW(&seen)) return;
    end = PutVersionField(end, seen.Major, '.');
    end = PutVersionField(end, seen.Minor, '.');
    end = PutVersionField(end, seen.Build & 0xFFFF, '.');
    PutVersionField(end, seen.ServicePackMajor, 0);
}

/* Write a text down for a package and an action. An action's failure is no
   reason for the installation to fail: the test sees that the value is missing. */
static __inline UINT ReportText(LPCWSTR package, LPCWSTR action, LPCWSTR text)
{
    WCHAR  key[128];
    DWORD  characters = 0, i, k = 0;
    HANDLE handle;

    while (text[characters++] != 0) { }
    for (i = 0; REPORT_KEY[i] != 0; i++) key[k++] = REPORT_KEY[i];
    key[k++] = '\\';
    for (i = 0; package[i] != 0 && k + 1 < sizeof(key) / sizeof(key[0]); i++) key[k++] = package[i];
    key[k] = 0;
    if (RegCreateKeyExW((HANDLE)(ULONG_PTR)0x80000002u, key, 0, NULL, 0, 2 /* KEY_SET_VALUE */, NULL, &handle, NULL) == 0) {
        RegSetValueExW(handle, action, 0, 1 /* REG_SZ */, (const BYTE *)text, characters * sizeof(WCHAR));
        RegCloseKey(handle);
    }
    return 0;
}

static __inline UINT ReportSeenVersion(LPCWSTR package, LPCWSTR action)
{
    WCHAR text[REPORT_VERSION_CHARS];
    SeenVersionText(text);
    return ReportText(package, action, text);
}

#endif /* PACKAGEVERSIONREPORT_H */
