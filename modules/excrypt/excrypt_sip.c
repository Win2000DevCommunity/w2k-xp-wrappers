/*===========================================================================
  excrypt_sip.c -- Windows XP's CryptSIPRetrieveSubjectGuidForCatalogFile
                   (crypt32 5.131.2600.5512, reverse engineered with REA's
                   Ghidra), for Windows 2000.

  Windows XP added CryptSIPRetrieveSubjectGuidForCatalogFile: which Subject
  Interface Package a file is hashed with when it is verified as a catalog
  member -- the portable executable package for a PE image, the cabinet
  package for a cabinet, the flat package for anything else. Windows 2000's
  crypt32 has CryptSIPRetrieveSubjectGuid, which asks every registered
  package and also knows catalogs, structured storage and more; catalog
  members are only ever hashed one of the three ways, and that is what this
  function answers. Kaspersky Anti-Virus 2019's crypto helper plug-in
  (crpthlpr.ppl) imports it; a module importing a name crypt32 lacks does not
  load at all.

  WINDOWS XP'S CODE, STEP FOR STEP (77AEE94F)
  ---------------------------------------------
    * pgSubject NULL: ERROR_INVALID_PARAMETER, FALSE; else zeroed;
    * the file: hFileIn when it is a handle (neither NULL nor
      INVALID_HANDLE_VALUE), else FileName opened (GENERIC_READ,
      FILE_SHARE_READ, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL; NULL:
      ERROR_INVALID_PARAMETER; a failure: its error, FALSE) -- and closed
      again at the end;
    * a read-only mapping of the whole file (none: its error, FALSE), a view
      of it, the mapping handle closed, the file's size;
    * fewer than 4 bytes: the flat package
      {DE351A42-8E59-11D0-8C47-00C04FC295EE}, TRUE;
    * no view: its error, FALSE;
    * within an exception frame (a fault reading the view is the error,
      FALSE):
        - "MZ" at the start and a PE image (at least 64 bytes, e_lfanew + 64
          within the file, "PE\0\0" at e_lfanew): the PE package
          {C689AAB8-8E78-11D0-8C47-00C04FC295EE};
        - else "MSCF" at the start: the cabinet package
          {C689AABA-8E78-11D0-8C47-00C04FC295EE};
        - else the flat package;
      TRUE;
    * the view unmapped (a fault doing so is passed over).

  Windows 2000 has every call this makes; nothing differs. Windows XP's
  exception frames are ExCoreGuardedCall's (ExWrapper is built without a C
  runtime, so without compiler-generated __try): the exception's code comes
  back the same way.
===========================================================================*/
#include "excrypt_private.h"

#define EXC_ERROR_INVALID_PARAMETER     87u
#define EXC_GENERIC_READ                0x80000000u
#define EXC_FILE_SHARE_READ             0x00000001u
#define EXC_OPEN_EXISTING               3u
#define EXC_FILE_ATTRIBUTE_NORMAL       0x00000080u
#define EXC_PAGE_READONLY               0x02u
#define EXC_FILE_MAP_READ               0x0004u
#define EXC_INVALID_HANDLE              ((HANDLE)(LONG_PTR)-1)
#define EXC_PE_HEADER_MINIMUM           0x40u       /* an MS-DOS header */

/* GUID (guiddef.h). */
typedef struct _EXC_GUID {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
} EXC_GUID;

/* The three Subject Interface Packages of catalog members (mssip.h /
   wintrust's registrations). */
static const EXC_GUID kFlatImageSubject =       /* CRYPT_SUBJTYPE_FLAT_IMAGE    */
    { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const EXC_GUID kPeImageSubject =         /* CRYPT_SUBJTYPE_PE_IMAGE      */
    { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const EXC_GUID kCabinetImageSubject =    /* CRYPT_SUBJTYPE_CABINET_IMAGE */
    { 0xC689AABA, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR fileName, DWORD access, DWORD share, PVOID security,
                                               DWORD disposition, DWORD flags, HANDLE templateFile);
__declspec(dllimport) HANDLE WINAPI CreateFileMappingA(HANDLE file, PVOID security, DWORD protect,
                                                      DWORD maximumSizeHigh, DWORD maximumSizeLow, LPCSTR name);
__declspec(dllimport) PVOID  WINAPI MapViewOfFile(HANDLE mapping, DWORD access, DWORD offsetHigh,
                                                 DWORD offsetLow, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI UnmapViewOfFile(PVOID view);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) DWORD  WINAPI GetFileSize(HANDLE file, DWORD *sizeHigh);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD errorCode);

static void CopyGuid(EXC_GUID *destination, const EXC_GUID *source)
{
    *destination = *source;
}

/* Windows XP's PE test (77AA098C): TRUE, with the PE package stored, for a
   view that holds a PE image. */
static BOOL IsPeImage(const BYTE *view, DWORD fileSize, EXC_GUID *subject)
{
    DWORD peHeaderOffset;
    if (*(const WORD *)view != 0x5A4D || fileSize < EXC_PE_HEADER_MINIMUM) return FALSE;     /* "MZ" */
    peHeaderOffset = *(const DWORD *)(view + 0x3C);                                           /* e_lfanew */
    if (peHeaderOffset + EXC_PE_HEADER_MINIMUM > fileSize) return FALSE;
    if (*(const DWORD *)(view + peHeaderOffset) != 0x00004550) return FALSE;                  /* "PE\0\0" */
    CopyGuid(subject, &kPeImageSubject);
    return TRUE;
}

static BOOL StartsWith(const BYTE *view, const char *signature)
{
    for (; *signature != 0; view++, signature++)
        if (*view != (BYTE)*signature) return FALSE;
    return TRUE;
}

/* What the guarded part reads and decides. */
typedef struct _EXC_SUBJECT_TEST {
    const BYTE *View;
    DWORD       FileSize;
    EXC_GUID   *Subject;
} EXC_SUBJECT_TEST;

/* Windows XP's __try block: the package from the file's first bytes. */
static void __cdecl ChooseSubjectPackage(void *argument)
{
    EXC_SUBJECT_TEST *test = (EXC_SUBJECT_TEST *)argument;
    if (StartsWith(test->View, "MZ") && IsPeImage(test->View, test->FileSize, test->Subject)) return;
    if (StartsWith(test->View, "MSCF")) CopyGuid(test->Subject, &kCabinetImageSubject);
    else CopyGuid(test->Subject, &kFlatImageSubject);
}

static void __cdecl UnmapView(void *argument)
{
    UnmapViewOfFile(argument);
}

BOOL WINAPI ExCryptSIPRetrieveSubjectGuidForCatalogFile(LPCWSTR fileName, HANDLE fileIn, EXC_GUID *subject)
{
    HANDLE file = fileIn, mapping;
    BOOL openedHere = FALSE, answer = TRUE;
    BYTE *view = NULL;
    DWORD fileSize;
    ULONG exceptionCode;

    if (subject == NULL) {
        SetLastError(EXC_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    subject->Data1 = 0;
    subject->Data2 = subject->Data3 = 0;
    *(DWORD *)&subject->Data4[0] = *(DWORD *)&subject->Data4[4] = 0;

    if (fileIn == NULL || fileIn == EXC_INVALID_HANDLE) {
        if (fileName == NULL) {
            SetLastError(EXC_ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        file = CreateFileW(fileName, EXC_GENERIC_READ, EXC_FILE_SHARE_READ, NULL, EXC_OPEN_EXISTING,
                           EXC_FILE_ATTRIBUTE_NORMAL, NULL);
        if (file == EXC_INVALID_HANDLE) {
            SetLastError(GetLastError());
            return FALSE;
        }
        openedHere = TRUE;
    }

    mapping = CreateFileMappingA(file, NULL, EXC_PAGE_READONLY, 0, 0, NULL);
    if (mapping == NULL || mapping == EXC_INVALID_HANDLE) {
        SetLastError(GetLastError());
        answer = FALSE;
    } else {
        view = (BYTE *)MapViewOfFile(mapping, EXC_FILE_MAP_READ, 0, 0, 0);
        CloseHandle(mapping);
        fileSize = GetFileSize(file, NULL);
        if (fileSize < 4) {
            CopyGuid(subject, &kFlatImageSubject);
        } else if (view == NULL) {
            SetLastError(GetLastError());
            answer = FALSE;
        } else {
            EXC_SUBJECT_TEST test;
            test.View = view;
            test.FileSize = fileSize;
            test.Subject = subject;
            exceptionCode = ExCoreGuardedCall(ChooseSubjectPackage, &test);
            if (exceptionCode != 0) {                       /* a fault reading the file */
                SetLastError(exceptionCode);
                answer = FALSE;
            }
        }
    }

    if (view != NULL) ExCoreGuardedCall(UnmapView, view);
    if (openedHere) CloseHandle(file);
    return answer;
}
