/*===========================================================================
  exsetup_actualsection.c -- Windows XP's SetupDiGetActualSectionToInstallExW / A.

  A driver's INF may have an install section in several forms, for all systems and
  for some: [Echo.NTx86], [Echo.NT], [Echo]. Windows 2000 has
  SetupDiGetActualSectionToInstall, which names the one for the running system;
  Windows XP added this function, which can be asked for another system too
  (SP_ALTPLATFORM_INFO). The co-installers of Microsoft's driver frameworks call it:
  the one of the User-Mode Driver Framework (WUDFCoinstaller.dll) imports it, and
  does not load without it.

  Windows XP's code (setupapi 5.1.2600.5512, 7794B3CD and 7794EC92), step for step:
    * Reserved must be NULL, the platform's information of one of its two sizes, and
      its processor one that Windows XP knows: else ERROR_INVALID_PARAMETER; a name of
      255 characters or more: ERROR_SECTION_NAME_TOO_LONG;
    * for Windows NT the section with the processor's name is tried, then the one with
      ".NT"; for Windows 95 the one with ".Win"; then it is the name as it is. A name
      that would become too long with the first addition is taken as it is;
    * the buffer and the size needed: as the older function gives them. Extension is
      the place of the addition in the caller's buffer, or NULL without one.
  The caller's pointers are used inside an exception handler, as on Windows XP.
===========================================================================*/
#include "exsetup_private.h"

#define EXS_ERROR_SECTION_NAME_TOO_LONG     0xE0000002u
#define EXS_MAX_SECTION_CHARACTERS          255u        /* MAX_SECT_NAME_LEN, with the NUL */
#define EXS_NO_SUCH_SECTION                 (-1)

#define EXS_PLATFORM_WINDOWS_NT             2u          /* VER_PLATFORM_WIN32_NT */

__declspec(dllimport) LONG WINAPI SetupGetLineCountW(HANDLE inf, PCWSTR section);

/* What sections for Windows NT on a processor end with. */
static const struct { WORD Architecture; PCWSTR Suffix; } kProcessorSuffixes[] = {
    { 0, L".NTx86"   },                                 /* PROCESSOR_ARCHITECTURE_INTEL   */
    { 2, L".NTAlpha" },                                 /* PROCESSOR_ARCHITECTURE_ALPHA   */
    { 6, L".NTIA64"  },                                 /* PROCESSOR_ARCHITECTURE_IA64    */
    { 7, L".NTAXP64" },                                 /* PROCESSOR_ARCHITECTURE_ALPHA64 */
    { 9, L".NTAMD64" },                                 /* PROCESSOR_ARCHITECTURE_AMD64   */
};

/* One call, for the exception handler. */
typedef struct _EXS_SECTION_REQUEST {
    HANDLE                      Inf;
    PCWSTR                      SectionName;
    const EXS_ALTPLATFORM_INFO *Platform;
    PWSTR                       Buffer;
    DWORD                       BufferCharacters;
    DWORD                      *RequiredSize;
    PWSTR                      *Extension;
    DWORD                       Error;
} EXS_SECTION_REQUEST;

static void __cdecl FindActualSection(void *argument)
{
    EXS_SECTION_REQUEST        *request = (EXS_SECTION_REQUEST *)argument;
    const EXS_ALTPLATFORM_INFO *platform = request->Platform;
    PCWSTR suffixes[2];
    WCHAR  section[EXS_MAX_SECTION_CHARACTERS + 1];
    DWORD  suffixCount = 0, nameLength = (DWORD)lstrlenW(request->SectionName), length, suffix, i;
    WORD   architecture;
    BOOL   hasSuffix = FALSE;

    request->Error = EXS_ERROR_SECTION_NAME_TOO_LONG;
    if (nameLength >= EXS_MAX_SECTION_CHARACTERS) return;
    request->Error = EXS_ERROR_INVALID_PARAMETER;
    if (platform != NULL && platform->cbSize != EXS_ALTPLATFORM_INFO_SIZE_2 && platform->cbSize != EXS_ALTPLATFORM_INFO_SIZE_1)
        return;

    if (platform == NULL || platform->Platform == EXS_PLATFORM_WINDOWS_NT) {
        architecture = platform != NULL ? platform->ProcessorArchitecture : 0;
        for (i = 0; i < sizeof(kProcessorSuffixes) / sizeof(kProcessorSuffixes[0]); i++)
            if (kProcessorSuffixes[i].Architecture == architecture) suffixes[suffixCount++] = kProcessorSuffixes[i].Suffix;
        if (suffixCount == 0) return;
        suffixes[suffixCount++] = L".NT";
    } else {
        suffixes[suffixCount++] = L".Win";
    }

    lstrcpyW(section, request->SectionName);
    for (suffix = 0; suffix < suffixCount && !hasSuffix; suffix++) {
        if (nameLength + (DWORD)lstrlenW(suffixes[suffix]) + 1 > EXS_MAX_SECTION_CHARACTERS) break;
        lstrcpyW(section + nameLength, suffixes[suffix]);
        hasSuffix = SetupGetLineCountW(request->Inf, section) != EXS_NO_SUCH_SECTION;
    }
    if (!hasSuffix) section[nameLength] = 0;
    length = (DWORD)lstrlenW(section) + 1;

    request->Error = EXS_NO_ERROR;
    if (request->RequiredSize != NULL) *request->RequiredSize = length;
    if (request->Buffer == NULL) return;
    if (request->BufferCharacters < length) { request->Error = EXS_ERROR_INSUFFICIENT_BUFFER; return; }
    for (i = 0; i < length; i++) request->Buffer[i] = section[i];
    if (request->Extension != NULL) *request->Extension = hasSuffix ? request->Buffer + nameLength : NULL;
}

BOOL WINAPI ExSetupSetupDiGetActualSectionToInstallExW(HANDLE inf, PCWSTR sectionName, const EXS_ALTPLATFORM_INFO *platform,
                                                       PWSTR buffer, DWORD bufferCharacters, DWORD *requiredSize,
                                                       PWSTR *extension, PVOID reserved)
{
    EXS_SECTION_REQUEST request;

    request.Inf = inf;
    request.SectionName = sectionName;
    request.Platform = platform;
    request.Buffer = buffer;
    request.BufferCharacters = bufferCharacters;
    request.RequiredSize = requiredSize;
    request.Extension = extension;
    request.Error = EXS_ERROR_INVALID_PARAMETER;
    if (reserved == NULL && ExCoreGuardedCall(FindActualSection, &request) != 0) request.Error = EXS_ERROR_INVALID_PARAMETER;
    SetLastError(request.Error);
    return request.Error == EXS_NO_ERROR;
}

/* The answer in the system's ANSI code page, for the exception handler. */
typedef struct _EXS_ANSI_ANSWER {
    PCWSTR Section;
    PCWSTR Extension;                                   /* in Section, or NULL */
    PSTR   Buffer;
    DWORD  BufferBytes;
    DWORD *RequiredSize;
    PSTR  *ExtensionInBuffer;
    DWORD  Error;
} EXS_ANSI_ANSWER;

static void __cdecl GiveAnsiAnswer(void *argument)
{
    EXS_ANSI_ANSWER *answer = (EXS_ANSI_ANSWER *)argument;
    DWORD length = (DWORD)ExCoreWideToAnsi(answer->Section, -1, NULL, 0), nameBytes = 0;

    answer->Error = length != 0 ? EXS_NO_ERROR : EXS_ERROR_NOT_ENOUGH_MEMORY;
    if (length == 0) return;
    if (answer->RequiredSize != NULL) *answer->RequiredSize = length;
    if (answer->Buffer != NULL) {
        if (answer->BufferBytes < length) { answer->Error = EXS_ERROR_INSUFFICIENT_BUFFER; return; }
        ExCoreWideToAnsi(answer->Section, -1, answer->Buffer, (INT)length);
    }
    if (answer->ExtensionInBuffer == NULL) return;
    if (answer->Extension != NULL && answer->Extension != answer->Section)
        nameBytes = (DWORD)ExCoreWideToAnsi(answer->Section, (INT)(answer->Extension - answer->Section), NULL, 0);
    *answer->ExtensionInBuffer = answer->Extension != NULL && answer->Buffer != NULL ? answer->Buffer + nameBytes : NULL;
}

BOOL WINAPI ExSetupSetupDiGetActualSectionToInstallExA(HANDLE inf, PCSTR sectionName, const EXS_ALTPLATFORM_INFO *platform,
                                                       PSTR buffer, DWORD bufferBytes, DWORD *requiredSize,
                                                       PSTR *extension, PVOID reserved)
{
    WCHAR           section[EXS_MAX_SECTION_CHARACTERS];
    EXS_ANSI_ANSWER answer;
    PWSTR           wideName, wideExtension = NULL;

    answer.Error = CaptureAndConvertAnsiArg(sectionName, &wideName);
    if (answer.Error == EXS_NO_ERROR) {
        if (ExSetupSetupDiGetActualSectionToInstallExW(inf, wideName, platform, section, EXS_MAX_SECTION_CHARACTERS, NULL,
                                                       &wideExtension, reserved)) {
            answer.Section = section;
            answer.Extension = wideExtension;
            answer.Buffer = buffer;
            answer.BufferBytes = bufferBytes;
            answer.RequiredSize = requiredSize;
            answer.ExtensionInBuffer = extension;
            if (ExCoreGuardedCall(GiveAnsiAnswer, &answer) != 0) answer.Error = EXS_ERROR_INVALID_PARAMETER;
        } else {
            answer.Error = GetLastError();
        }
        MyFree(wideName);
    }
    SetLastError(answer.Error);
    return answer.Error == EXS_NO_ERROR;
}
