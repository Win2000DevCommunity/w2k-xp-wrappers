/*===========================================================================
  exwminame.h -- whether two names are the same for WMI: classes, properties, namespaces,
                 providers, the words of a query.

  Capitals and small letters are the same, in every language alike (wbemcomn.dll,
  wbem_wcsicmp). lstrcmpiW would go by the user's language: in Turkish "WIN32_Process" is
  not "Win32_Process", because the small letter to I is a dotless one there.
===========================================================================*/
#ifndef EXWMINAME_H
#define EXWMINAME_H

#include "excore.h"

__declspec(dllimport) INT WINAPI LCMapStringW(DWORD locale, DWORD flags, LPCWSTR text, INT length, LPWSTR mapped, INT room);

#define EXWMI_LOCALE_SYSTEM_DEFAULT     0x0800UL
#define EXWMI_LCMAP_LOWERCASE           0x0100UL        /* by the table of characters, not by a language */

static __inline WCHAR ExWmiSmallLetter(WCHAR character)
{
    WCHAR small;
    if (character >= 'A' && character <= 'Z') return (WCHAR)(character | 0x20);
    if (character < 0x80 || LCMapStringW(EXWMI_LOCALE_SYSTEM_DEFAULT, EXWMI_LCMAP_LOWERCASE, &character, 1, &small, 1) != 1) return character;
    return small;
}

static __inline BOOL ExWmiSameName(LPCWSTR one, LPCWSTR other)
{
    while (*one != 0 && (*one == *other || ExWmiSmallLetter(*one) == ExWmiSmallLetter(*other))) {
        one++;
        other++;
    }
    return *one == 0 && *other == 0;
}

/* Whether the word stands anywhere in the text, or a part of one. */
static __inline BOOL ExWmiHasWord(LPCWSTR text, LPCWSTR word)
{
    DWORD index;
    for (; *text != 0; text++) {
        for (index = 0; word[index] != 0 && (text[index] == word[index] || ExWmiSmallLetter(text[index]) == ExWmiSmallLetter(word[index])); ) index++;
        if (word[index] == 0) return TRUE;
    }
    return FALSE;
}

#endif /* EXWMINAME_H */
