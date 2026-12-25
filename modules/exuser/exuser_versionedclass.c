/*===========================================================================
  exuser_versionedclass.c -- Windows XP's versioned window classes on
                             Windows 2000: the window classes of side-by-side
                             assemblies kept apart from the classes of the
                             same names, by version.

  WHY
  ---
  A window class name is global in a process. Windows 2000's comctl32.dll
  (5.81) and Windows XP's Common Controls 6.0 (comctl32.dll 6.0.2600.5512 in
  the WinSxS store) register classes of the same names -- SysListView32,
  ToolbarWindow32, ReBarWindow32, msctls_statusbar32, ComboBoxEx32,
  tooltips_class32 and two dozen more -- and the two are different
  implementations: 6.0's image lists are objects of its own, which 5.81's
  controls cannot draw, and the reverse.

  Both are loaded in Windows Explorer once Internet Explorer 6 is installed:
  explorer.exe and Windows 2000's shell32.dll import 5.81, and Internet
  Explorer 6's browseui.dll and shdocvw.dll are "isolation aware" -- they
  carry a manifest naming Common Controls 6.0 (resource 123) and, through
  ExWrapper's activation contexts, load 6.0 and create their controls under
  that context. Windows 2000's user32 knows no versions: whichever comctl32
  registered a name first owned it for the whole process. Measured in a
  folder window (lab, with a probe reading each class's module):
  ToolbarWindow32, ReBarWindow32, msctls_statusbar32 and SysListView32
  belonged to 5.81, ComboBoxEx32 to 6.0. browseui's toolbars were therefore
  5.81's, fed 6.0 image lists -- the buttons showed their text and no icons;
  with the order of a machine with more shell extensions (Office 2010's
  "Folder Sync" button), shell32's file list became 6.0's, fed 5.81's system
  image list -- an empty folder window, an animated logo drawn black, and
  Explorer crashed.

  WHAT WINDOWS XP DOES (user32.dll and win32k.sys 5.1.2600.5512, reverse
  engineered with their symbols; lab only)
  -------------------------------------------------------------------------
  * The window-class section of an activation context (section 3) maps a
    class name to a record, ACTIVATION_CONTEXT_DATA_WINDOW_CLASS_REDIRECTION:
    the VERSION-SPECIFIC name "<assembly version>!<class>"
    ("6.0.2600.5512!SysListView32") and the DLL that registers the class.
    user32's ClassNameToVersion maps a name through the calling thread's
    contexts: an atom is first turned into its name (NtUserGetAtomName); the
    name, at most 255 characters, is looked up with
    RtlFindActivationContextSectionString(0, NULL, 3, name, &data) -- the
    active frame's context, then the process default, then the system
    default; STATUS_SXS_SECTION_NOT_FOUND or STATUS_SXS_KEY_NOT_FOUND gives
    back the caller's own name (string or atom), any other failure or a data
    format other than 1 gives NULL -- the caller then fails --, a hit gives
    the version-specific name (and, on request, the DLL's name).
  * RegisterClass / RegisterClassEx (RegisterClassExWOWW, with the
    versioning flag) register the class under the mapped name; win32k keeps
    the plain name beside it (atomNVClassName) and RETURNS THE PLAIN NAME'S
    ATOM (xxxRegisterClassEx returns pcls->atomNVClassName).
  * CreateWindowEx and the dialog manager create through
    VerNtUserCreateWindowEx: the class name mapped; the window created; and,
    when the creation failed with ERROR_CANNOT_FIND_WND_CLASS and the context
    named a DLL, once: LoadLibraryW(DLL), GetProcAddress("RegisterClassNameW"),
    called with the plain name, and the creation tried again. A window created
    after such a registration keeps the DLL loaded; otherwise the DLL is
    freed. (Common Controls 6.0.2600.5512 exports no RegisterClassNameW: a
    program must have loaded comctl32 itself -- the InitCommonControls rule
    of every manifest-using program on Windows XP.)
  * UnregisterClass and GetClassInfo(Ex) map the name the same way;
    GetClassInfo(Ex) gives the caller's own lpszClassName back and returns the
    plain name's atom (_GetClassInfoEx returns pcls->atomNVClassName).
  * Names read back are the plain ones: GetClassName and RealGetWindowClass
    (NtUserGetClassName), GetClassLong / GetClassWord(GCW_ATOM) (user32's
    _GetClassData reads offset 6 of the class, atomNVClassName).
  * FindWindow / FindWindowEx map nothing: win32k's _FindWindowEx compares
    the atom of the name it is given with each window's PLAIN class atom, so
    a search for "Button" finds user32's buttons and Common Controls 6.0's
    alike (and a search for a version-specific name finds no window). With
    no parent it searches the desktop's children and then, when no
    child-after window was given, the message-only windows.
  * The context of a creation is kept with the window and activated around
    every call of its window procedure (UserCallWinProcCheckWow and its
    siblings), and the loader activates a module's own context around its
    DllMain calls.

  ON WINDOWS 2000 / WHAT EXUSER DOES
  ----------------------------------
  The activation-context engine is ExNtdll's (Windows XP's, ported), and its
  window-class sections carry Windows XP's record (modules/exkernel/exsxs.c
  builds it from each <windowClass> of an assembly's manifest; the DLL is
  named by its full path in the assembly's folder). The augmented user32.dll
  repoints the class functions at ExUser, which does what XP's user32 does
  above, through Windows 2000's own routines:
    * ExUserMapClassName is ClassNameToVersion; an atom's name is read from
      the atom table window classes share with the registered clipboard
      formats (GetClipboardFormatNameW); integer atoms (below 0xC000) name
      no assembly class and pass unchanged.
    * RegisterClass(Ex)W/A, UnregisterClassW/A and GetClassInfo(Ex)W/A
      (exuser_dropshadow.c) and CreateWindowExW/A (exuser_composited.c)
      map; the plain name's atom given back is that name's atom in the same
      table (RegisterClipboardFormatW), which a versioned registration
      creates as win32k does.
    * GetClassNameW/A, RealGetWindowClassW/A and GetClassWord / GetClassLong
      (GCW_ATOM) give the plain name (the "<version>!" prefix taken off) and
      its atom; FindWindowW/A and FindWindowExW/A compare plain names, in
      Windows XP's order.
    * The dialog functions give the dialog manager the template with its
      classes mapped (exuser_dialogtemplate.c): Windows 2000's dialog manager
      creates its controls through its own internal path.
    * A module unregistering a class it registered under a version-specific
      name without its context active -- the DllMain calls Windows 2000's
      loader makes without the module's context -- reaches that class (the
      registrations are remembered per module). Without this, Common Controls
      6.0 unloaded by a FreeLibrary would leave its classes behind, pointing
      into a freed DLL -- and, since win32k finds a global class by its name
      alone, its UnregisterClass of "Button" would take user32's class away
      from the process.

  WHERE IT DIFFERS FROM WINDOWS XP
    * A version-specific class nobody registered yet is registered at its
      first use by loading the DLL the context names for it, also when that
      DLL has no RegisterClassNameW: Common Controls 6.0 registers all its
      classes in its DllMain, under the context active on the loading thread
      (ExUserEnsureVersionedClassRegistered; the dialog functions make each
      mapped class of a template registered before the dialog manager
      creates the controls). Windows XP fails such a creation with
      ERROR_CLASS_DOES_NOT_EXIST -- there the program loaded the DLL first:
      Office 2010's mso.dll loads comctl32.dll under its own context once
      FindActCtxSectionStringW says that context names it, long before
      EXCEL.EXE creates its first combo box under the context of its own
      resource-3 manifest. Windows 2000's kernel32 must not export that name
      (the Visual C++ 2005/2008 runtimes installed in system32 would refuse to
      start with R6034), so such code never loads the DLL, and without this
      Excel and Publisher started for automation stopped at "Not enough
      memory" (VCLSLAZY, test/versionedclasstest.c).
    * A window's creation context is not activated around its window
      procedure. Windows 2000's shell32 (5.0, which knows only 5.81) creates
      its file list from inside Internet Explorer 6's windows: with XP's rule
      it would create it under browseui's context, as Common Controls 6.0's
      -- the failure above. A Common Controls 6.0 control therefore makes the
      children it creates later (after its own creation, under no context) of
      the plain classes, Windows 2000's.
    * MessageBox's buttons, created by Windows 2000's message box through its
      internal dialog path, stay user32's in every process (Windows XP gives a
      program whose context names Common Controls 6.0 that version's); both
      draw the classic look.
    * 16-bit programs, which Windows XP keeps out of versioning, have no
      activation context on Windows 2000: nothing of theirs is mapped.
===========================================================================*/
#include "excore.h"
#include "exuser_native.h"
#include "exuser_versionedclass.h"

typedef HANDLE HWND;
typedef WORD   ATOM;

/*---------------------------------------------------------------------------
  Imports.
---------------------------------------------------------------------------*/
/* RTL_CRITICAL_SECTION, 24 bytes on i386. */
typedef struct _VERSIONED_CRITICAL_SECTION {
    PVOID     debugInfo;
    LONG      lockCount;
    LONG      recursionCount;
    HANDLE    owningThread;
    HANDLE    lockSemaphore;
    ULONG_PTR spinCount;
} VERSIONED_CRITICAL_SECTION;

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(VERSIONED_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(VERSIONED_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(VERSIONED_CRITICAL_SECTION *section);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR source, int sourceLength,
                                                         LPWSTR target, int targetLength);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR source, int sourceLength,
                                                         LPSTR target, int targetLength, LPCSTR defaultCharacter,
                                                         BOOL *usedDefaultCharacter);
__declspec(dllimport) int     WINAPI GetClipboardFormatNameW(UINT format, LPWSTR name, int maximumCharacters);
__declspec(dllimport) UINT    WINAPI RegisterClipboardFormatW(LPCWSTR name);
__declspec(dllimport) HWND    WINAPI GetDesktopWindow(void);
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND window);

/*---------------------------------------------------------------------------
  Constants.
---------------------------------------------------------------------------*/
#define ERROR_PROC_NOT_FOUND_            127UL
#define ERROR_CANNOT_FIND_WND_CLASS_    1407UL

#define GCW_ATOM_                        (-32)

/* Atoms from 0xC000 up are string atoms; below are integer atoms. */
#define FIRST_STRING_ATOM                0xC000u

/* A class name passed as an atom (MAKEINTATOM): the high word is zero. */
#define NAME_IS_ATOM(name)               ((((ULONG_PTR)(name)) >> 16) == 0)

/* HWND_MESSAGE: the parent of the message-only windows. */
#define HWND_MESSAGE_                    ((HWND)(LONG_PTR)-3)

/* The activation-context section of window classes, and the answers of a
   lookup that found no such section or no such key (ntstatus.h). */
#define WINDOW_CLASS_REDIRECTION_SECTION 3
#define STATUS_SXS_SECTION_NOT_FOUND_    ((NTSTATUS)0xC0150001)
#define STATUS_SXS_KEY_NOT_FOUND_        ((NTSTATUS)0xC0150008)

/* How many times a search restarts when the window it stood on was
   destroyed under it (another thread); a bound, not an expected count. */
#define SEARCH_RESTARTS_MAXIMUM          8

/*---------------------------------------------------------------------------
  The lookup's structures (Windows XP's ntdll and user32).
---------------------------------------------------------------------------*/
typedef struct _VERSIONED_UNICODE_STRING {
    USHORT length;              /* bytes, without the terminator */
    USHORT maximumLength;       /* bytes */
    PWSTR  buffer;
} VERSIONED_UNICODE_STRING;

/* ACTCTX_SECTION_KEYED_DATA as Windows XP's user32 passes it: 0x40 bytes,
   cbSize 0x40 (the engine reads the first ten fields). */
typedef struct _VERSIONED_SECTION_KEYED_DATA {
    ULONG  size;
    ULONG  dataFormatVersion;
    PVOID  data;
    ULONG  length;
    PVOID  sectionGlobalData;
    ULONG  sectionGlobalDataLength;
    PVOID  sectionBase;
    ULONG  sectionTotalLength;
    HANDLE activationContext;
    ULONG  assemblyRosterIndex;
    ULONG  reserved[6];
} VERSIONED_SECTION_KEYED_DATA;
typedef char VersionedSectionKeyedDataIs0x40Bytes[(sizeof(VERSIONED_SECTION_KEYED_DATA) == 0x40) ? 1 : -1];

/* ACTIVATION_CONTEXT_DATA_WINDOW_CLASS_REDIRECTION (include/exsxs.h,
   EXSXS_WINDOW_CLASS_REDIRECTION, is the engine's side of it). */
typedef struct _VERSIONED_WINDOW_CLASS_RECORD {
    ULONG size;
    ULONG flags;
    ULONG versionSpecificClassNameLength;   /* bytes, without the terminator */
    ULONG versionSpecificClassNameOffset;   /* from the record */
    ULONG dllNameLength;                    /* bytes, without the terminator */
    ULONG dllNameOffset;                    /* from the section base */
} VERSIONED_WINDOW_CLASS_RECORD;

typedef NTSTATUS (WINAPI *PFN_RtlFindActivationContextSectionString)(ULONG flags, const void *extensionGuid,
                                                                     ULONG sectionId,
                                                                     const VERSIONED_UNICODE_STRING *stringToFind,
                                                                     VERSIONED_SECTION_KEYED_DATA *returnedData);
typedef BOOLEAN  (WINAPI *PFN_RtlEqualUnicodeString)(const VERSIONED_UNICODE_STRING *first,
                                                     const VERSIONED_UNICODE_STRING *second,
                                                     BOOLEAN caseInsensitive);
typedef BOOLEAN  (WINAPI *PFN_RegisterClassNameW)(LPCWSTR className);

/* Windows 2000's own routines (the aliases of the augmented user32). */
typedef int    (WINAPI *PFN_GetClassNameW)(HWND window, LPWSTR className, int maximumCharacters);
typedef int    (WINAPI *PFN_GetClassNameA)(HWND window, LPSTR className, int maximumCharacters);
typedef UINT   (WINAPI *PFN_RealGetWindowClassW)(HWND window, LPWSTR className, UINT maximumCharacters);
typedef UINT   (WINAPI *PFN_RealGetWindowClassA)(HWND window, LPSTR className, UINT maximumCharacters);
typedef WORD   (WINAPI *PFN_GetClassWord)(HWND window, int index);
typedef HWND   (WINAPI *PFN_FindWindowW)(LPCWSTR className, LPCWSTR windowName);
typedef HWND   (WINAPI *PFN_FindWindowA)(LPCSTR className, LPCSTR windowName);
typedef HWND   (WINAPI *PFN_FindWindowExW)(HWND parent, HWND childAfter, LPCWSTR className, LPCWSTR windowName);
typedef HWND   (WINAPI *PFN_FindWindowExA)(HWND parent, HWND childAfter, LPCSTR className, LPCSTR windowName);

#define NATIVE(type, routine) ((type)ExUserNativeRoutine(routine))

/*===========================================================================
  The activation-context engine: ExNtdll's RtlFindActivationContextSectionString.
===========================================================================*/
static PFN_RtlFindActivationContextSectionString volatile g_findSectionString;
static LONG volatile g_findSectionStringState;      /* 0 not looked for, 1 found, -1 unavailable */

/* The engine's lookup, or NULL when this process has no engine (ExNtdll is
   not loaded: then no activation context exists, and no name is mapped). */
static PFN_RtlFindActivationContextSectionString SectionStringLookup(void)
{
    static const WCHAR engineModuleName[] = { 'E','x','N','t','d','l','l','.','d','l','l', 0 };
    if (g_findSectionStringState == 0) {
        HMODULE engine = GetModuleHandleW(engineModuleName);
        FARPROC lookup = (engine != NULL) ? GetProcAddress(engine, "RtlFindActivationContextSectionString") : NULL;
        if (lookup != NULL) {
            InterlockedExchange((LONG volatile *)&g_findSectionString, (LONG)(ULONG_PTR)lookup);
            InterlockedExchange(&g_findSectionStringState, 1);
        } else if (engine != NULL) {
            InterlockedExchange(&g_findSectionStringState, -1);   /* an engine without the routine */
        }
        /* no engine loaded yet: looked for again next time */
    }
    return (g_findSectionStringState == 1) ? g_findSectionString : NULL;
}

/*===========================================================================
  Version-specific names: "<version>!<class>".
===========================================================================*/

/* The prefix is the assembly's version -- decimal numbers joined by dots,
   at least two of them -- and the '!' that ends it. */
int ExUserVersionPrefixLengthW(const WCHAR *name, int length)
{
    int position, dots = 0;
    BOOL digitBefore = FALSE;
    if (name == NULL) return 0;
    for (position = 0; position < length; position++) {
        WCHAR character = name[position];
        if (character >= '0' && character <= '9') { digitBefore = TRUE; continue; }
        if (character == '.' && digitBefore) { dots++; digitBefore = FALSE; continue; }
        if (character == '!' && digitBefore && dots > 0) return position + 1;
        return 0;
    }
    return 0;
}

/* The same in an ANSI name: digits, dots and '!' are single bytes in every
   ANSI code page, and the scan stops at the first other byte (a DBCS lead
   byte included), so it never splits a character. */
int ExUserVersionPrefixLengthA(const CHAR *name, int length)
{
    int position, dots = 0;
    BOOL digitBefore = FALSE;
    if (name == NULL) return 0;
    for (position = 0; position < length; position++) {
        CHAR character = name[position];
        if (character >= '0' && character <= '9') { digitBefore = TRUE; continue; }
        if (character == '.' && digitBefore) { dots++; digitBefore = FALSE; continue; }
        if (character == '!' && digitBefore && dots > 0) return position + 1;
        return 0;
    }
    return 0;
}

static int WideLength(const WCHAR *text)
{
    int length = 0;
    while (text[length] != 0) length++;
    return length;
}

static int AnsiLength(const CHAR *text)
{
    int length = 0;
    while (text[length] != 0) length++;
    return length;
}

/*===========================================================================
  ClassNameToVersion.
===========================================================================*/

/* `className` as a wide name: the caller's own wide string, or -- made in
   `buffer` -- an ANSI name converted with the ANSI code page (as Windows
   XP's user32 converts it) or an atom's name read from the atom table window
   classes share with the registered clipboard formats. NULL when the class
   has no name to look up: an integer atom (below 0xC000, never an assembly's
   class), an atom naming nothing, a name too long to be a class name --
   Windows XP's lookup would not find any of these either. The caller's last
   error is kept. */
static LPCWSTR WideClassName(LPCVOID className, BOOL isAnsi, WCHAR buffer[EXUSER_CLASS_NAME_CHARS])
{
    DWORD callerError;
    int length;
    if (className == NULL) return NULL;
    if (NAME_IS_ATOM(className)) {
        UINT atom = (UINT)(ULONG_PTR)className;
        if (atom < FIRST_STRING_ATOM) return NULL;
        callerError = GetLastError();
        length = GetClipboardFormatNameW(atom, buffer, EXUSER_CLASS_NAME_CHARS);
        SetLastError(callerError);
        if (length <= 0) return NULL;
        buffer[length] = 0;
        return buffer;
    }
    if (isAnsi) {
        if (AnsiLength((const CHAR *)className) >= EXUSER_CLASS_NAME_CHARS * 2) return NULL;
        callerError = GetLastError();
        length = MultiByteToWideChar(CP_ACP, 0, (const CHAR *)className, -1, buffer, EXUSER_CLASS_NAME_CHARS);
        SetLastError(callerError);
        return (length > 0) ? buffer : NULL;
    }
    if (WideLength((const WCHAR *)className) >= EXUSER_CLASS_NAME_CHARS) return NULL;
    return (const WCHAR *)className;
}

BOOL ExUserMapClassName(LPCVOID className, BOOL isAnsi, EXUSER_CLASS_NAME_MAPPING *mapping)
{
    PFN_RtlFindActivationContextSectionString findSectionString = SectionStringLookup();
    VERSIONED_UNICODE_STRING lookupName;
    VERSIONED_SECTION_KEYED_DATA found;
    const VERSIONED_WINDOW_CLASS_RECORD *record;
    const WCHAR *versionedName;
    ULONG versionedBytes, index;
    NTSTATUS status;
    LPCWSTR wideName;

    mapping->name = className;
    mapping->isVersioned = FALSE;
    mapping->registeringDll = NULL;
    mapping->unversionedName = NULL;

    wideName = WideClassName(className, isAnsi, mapping->unversionedBuffer);
    mapping->unversionedName = wideName;
    if (wideName == NULL || findSectionString == NULL) return TRUE;

    lookupName.buffer = (PWSTR)wideName;
    lookupName.length = (USHORT)(WideLength(wideName) * sizeof(WCHAR));
    lookupName.maximumLength = (USHORT)(lookupName.length + sizeof(WCHAR));
    for (index = 0; index < sizeof(found) / sizeof(ULONG); index++) ((ULONG *)&found)[index] = 0;
    found.size = sizeof(found);
    status = findSectionString(0, NULL, WINDOW_CLASS_REDIRECTION_SECTION, &lookupName, &found);
    if (status == STATUS_SXS_SECTION_NOT_FOUND_ || status == STATUS_SXS_KEY_NOT_FOUND_) return TRUE;
    if (status < 0 || found.dataFormatVersion != 1 || found.data == NULL) {
        ExCoreSetLastErrorFromNtStatus(status < 0 ? status : (NTSTATUS)0xC000000D);  /* STATUS_INVALID_PARAMETER */
        return FALSE;
    }

    record = (const VERSIONED_WINDOW_CLASS_RECORD *)found.data;
    versionedName = (const WCHAR *)((const BYTE *)record + record->versionSpecificClassNameOffset);
    versionedBytes = record->versionSpecificClassNameLength;
    if (versionedBytes / sizeof(WCHAR) >= EXUSER_CLASS_NAME_CHARS) {
        /* a version-specific name longer than any class name: none such can
           be registered, and the plain name goes on as Windows XP's copy
           (bounded to its buffer) would fail to name a class */
        return TRUE;
    }
    for (index = 0; index < versionedBytes / sizeof(WCHAR); index++) mapping->versionedWide[index] = versionedName[index];
    mapping->versionedWide[index] = 0;
    if (record->dllNameLength != 0 && found.sectionBase != NULL)
        mapping->registeringDll = (LPCWSTR)((const BYTE *)found.sectionBase + record->dllNameOffset);

    if (isAnsi) {
        DWORD callerError = GetLastError();
        int bytes = WideCharToMultiByte(CP_ACP, 0, mapping->versionedWide, -1, mapping->versionedAnsi,
                                        (int)sizeof(mapping->versionedAnsi), NULL, NULL);
        SetLastError(callerError);
        if (bytes <= 0) return TRUE;                     /* cannot be said in ANSI: the plain name goes on */
        mapping->name = mapping->versionedAnsi;
    } else {
        mapping->name = mapping->versionedWide;
    }
    mapping->isVersioned = TRUE;
    return TRUE;
}

/*===========================================================================
  The plain name's atom.
===========================================================================*/

/* The atom of `unversionedName` in the atom table window classes share with
   the registered clipboard formats; registering the name keeps the atom
   (win32k adds the plain name's atom when it registers a versioned class,
   and keeps it as long as the class). The caller's last error is kept. */
static WORD PlainNameAtom(LPCWSTR unversionedName)
{
    DWORD callerError = GetLastError();
    UINT atom = RegisterClipboardFormatW(unversionedName);
    SetLastError(callerError);
    return (WORD)atom;
}

WORD ExUserUnversionedAtom(const EXUSER_CLASS_NAME_MAPPING *mapping, WORD nativeAtom)
{
    WORD atom;
    if (nativeAtom == 0 || !mapping->isVersioned || mapping->unversionedName == NULL) return nativeAtom;
    atom = PlainNameAtom(mapping->unversionedName);
    return (atom != 0) ? atom : nativeAtom;
}

/* GetClassLong / GetClassWord(GCW_ATOM) of `window`, whose class Windows
   2000 reports with the atom `nativeAtom`: the plain name's atom when the
   class carries a version-specific name. */
WORD ExUserWindowClassUnversionedAtom(HANDLE window, WORD nativeAtom)
{
    PFN_GetClassNameW getClassName = NATIVE(PFN_GetClassNameW, ExNativeGetClassNameW);
    WCHAR className[EXUSER_CLASS_NAME_CHARS];
    DWORD callerError;
    int length, prefix;
    WORD atom;
    if (nativeAtom == 0 || getClassName == NULL) return nativeAtom;
    callerError = GetLastError();
    length = getClassName((HWND)window, className, EXUSER_CLASS_NAME_CHARS);
    SetLastError(callerError);
    if (length <= 0) return nativeAtom;
    prefix = ExUserVersionPrefixLengthW(className, length);
    if (prefix == 0) return nativeAtom;
    atom = PlainNameAtom(className + prefix);
    return (atom != 0) ? atom : nativeAtom;
}

/*===========================================================================
  CreateWindowEx: VerNtUserCreateWindowEx.
===========================================================================*/
/* Is the version-specific class registered in the process (Windows 2000's
   own GetClassInfoExW; Common Controls 6.0 registers its classes global, which
   a lookup without a module handle finds)? */
static BOOL VersionedClassRegistered(const EXUSER_CLASS_NAME_MAPPING *mapping)
{
    typedef BOOL (WINAPI *PFN_GetClassInfoExW)(HINSTANCE instance, LPCWSTR className, PVOID information);
    PFN_GetClassInfoExW getClassInfo = NATIVE(PFN_GetClassInfoExW, ExNativeGetClassInfoExW);
    struct { UINT cbSize; BYTE rest[44]; } information;     /* WNDCLASSEXW, 48 bytes */
    DWORD callerError = GetLastError();
    BOOL registered;
    if (getClassInfo == NULL) return FALSE;
    information.cbSize = sizeof(information);
    registered = getClassInfo(NULL, mapping->versionedWide, &information);
    SetLastError(callerError);
    return registered;
}

/* The DLL the context names for a version-specific class that is not
   registered, loaded so that it registers the class:
     * Windows XP (VerNtUserCreateWindowEx, after a creation that failed with
       ERROR_CANNOT_FIND_WND_CLASS): LoadLibraryW of the DLL, then its
       RegisterClassNameW with the plain name;
     * Windows 2000 also takes the DLL's own initialisation for that request:
       Common Controls 6.0 (6.0.2600.5512) exports no RegisterClassNameW and
       registers every class it has in its DllMain, under the context active on
       the loading thread -- the one that mapped the name. On Windows XP the
       program's own code loads it first (Office 2010's mso.dll, under its own
       context, once FindActCtxSectionStringW says the context names
       comctl32.dll); Windows 2000's kernel32 must not export that name (the
       Visual C++ 2005/2008 runtimes installed in system32 would refuse to
       start), so such code never gets there and the class's DLL is loaded
       here, at its first use (see WHERE IT DIFFERS).
   A DLL that registered the class stays loaded, as Windows XP keeps it once a
   creation needed it; one that did not is freed. TRUE when the class is
   registered on return. */
BOOL ExUserEnsureVersionedClassRegistered(const EXUSER_CLASS_NAME_MAPPING *mapping)
{
    HMODULE registeringModule;
    PFN_RegisterClassNameW registerClassName;
    DWORD callerError;

    if (!mapping->isVersioned || VersionedClassRegistered(mapping)) return TRUE;
    if (mapping->registeringDll == NULL) return FALSE;
    callerError = GetLastError();
    registeringModule = LoadLibraryW(mapping->registeringDll);
    if (registeringModule == NULL) return FALSE;
    registerClassName = (PFN_RegisterClassNameW)GetProcAddress(registeringModule, "RegisterClassNameW");
    if (registerClassName != NULL && mapping->unversionedName != NULL)
        registerClassName(mapping->unversionedName);
    if (VersionedClassRegistered(mapping)) {
        SetLastError(callerError);
        return TRUE;                                     /* the DLL stays loaded */
    }
    FreeLibrary(registeringModule);
    SetLastError(callerError);
    return FALSE;
}

HANDLE ExUserCreateVersionedWindow(EXUSER_PFN_CREATE_WINDOW_EX nativeCreateWindowEx, BOOL isAnsi,
                                   DWORD exStyle, LPCVOID className, LPCVOID windowName, DWORD style,
                                   int x, int y, int width, int height, HANDLE parent, HANDLE menu,
                                   HINSTANCE instance, LPVOID parameter)
{
    EXUSER_CLASS_NAME_MAPPING mapping;
    HANDLE window;

    if (!ExUserMapClassName(className, isAnsi, &mapping)) return NULL;
    window = nativeCreateWindowEx(exStyle, mapping.name, windowName, style, x, y, width, height, parent,
                                  menu, instance, parameter);
    if (window != NULL || !mapping.isVersioned || mapping.registeringDll == NULL ||
        GetLastError() != ERROR_CANNOT_FIND_WND_CLASS_)
        return window;
    /* the class is not registered: the DLL the context names for it
       registers it, and the creation is tried once more */
    if (!ExUserEnsureVersionedClassRegistered(&mapping)) {
        SetLastError(ERROR_CANNOT_FIND_WND_CLASS_);
        return NULL;
    }
    return nativeCreateWindowEx(exStyle, mapping.name, windowName, style, x, y, width, height, parent,
                                menu, instance, parameter);
}

/*===========================================================================
  The class names read back: GetClassName, RealGetWindowClass.

  Windows 2000's routine reads the name into a buffer of the longest class
  name; the plain part is handed to the caller with the routine's own rule:
  as many characters as fit with the terminator, their count returned.
===========================================================================*/
static int CopyWideName(const WCHAR *name, int length, LPWSTR target, int maximumCharacters)
{
    int copied = (length < maximumCharacters - 1) ? length : maximumCharacters - 1, index;
    for (index = 0; index < copied; index++) target[index] = name[index];
    target[copied] = 0;
    return copied;
}

static int CopyAnsiName(const CHAR *name, int length, LPSTR target, int maximumCharacters)
{
    int copied = (length < maximumCharacters - 1) ? length : maximumCharacters - 1, index;
    for (index = 0; index < copied; index++) target[index] = name[index];
    target[copied] = 0;
    return copied;
}

int WINAPI ExUserGetClassNameW(HWND window, LPWSTR className, int maximumCharacters)
{
    PFN_GetClassNameW getClassName = NATIVE(PFN_GetClassNameW, ExNativeGetClassNameW);
    WCHAR fullName[EXUSER_CLASS_NAME_CHARS];
    int length, prefix;
    if (getClassName == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (className == NULL || maximumCharacters <= 0) return getClassName(window, className, maximumCharacters);
    length = getClassName(window, fullName, EXUSER_CLASS_NAME_CHARS);
    if (length <= 0) return length;
    prefix = ExUserVersionPrefixLengthW(fullName, length);
    return CopyWideName(fullName + prefix, length - prefix, className, maximumCharacters);
}

int WINAPI ExUserGetClassNameA(HWND window, LPSTR className, int maximumCharacters)
{
    PFN_GetClassNameA getClassName = NATIVE(PFN_GetClassNameA, ExNativeGetClassNameA);
    CHAR fullName[EXUSER_CLASS_NAME_CHARS * 2];
    int length, prefix;
    if (getClassName == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (className == NULL || maximumCharacters <= 0) return getClassName(window, className, maximumCharacters);
    length = getClassName(window, fullName, (int)sizeof(fullName));
    if (length <= 0) return length;
    prefix = ExUserVersionPrefixLengthA(fullName, length);
    return CopyAnsiName(fullName + prefix, length - prefix, className, maximumCharacters);
}

static UINT RealGetWindowClassThroughW(EX_NATIVE_USER32_ROUTINE routine, HWND window, LPWSTR className,
                                       UINT maximumCharacters)
{
    PFN_RealGetWindowClassW realGetWindowClass = NATIVE(PFN_RealGetWindowClassW, routine);
    WCHAR fullName[EXUSER_CLASS_NAME_CHARS];
    int length, prefix;
    if (realGetWindowClass == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (className == NULL || maximumCharacters == 0 || maximumCharacters > 0x7FFFFFFF)
        return realGetWindowClass(window, className, maximumCharacters);
    length = (int)realGetWindowClass(window, fullName, EXUSER_CLASS_NAME_CHARS);
    if (length <= 0) return (UINT)length;
    prefix = ExUserVersionPrefixLengthW(fullName, length);
    return (UINT)CopyWideName(fullName + prefix, length - prefix, className, (int)maximumCharacters);
}

static UINT RealGetWindowClassThroughA(EX_NATIVE_USER32_ROUTINE routine, HWND window, LPSTR className,
                                       UINT maximumCharacters)
{
    PFN_RealGetWindowClassA realGetWindowClass = NATIVE(PFN_RealGetWindowClassA, routine);
    CHAR fullName[EXUSER_CLASS_NAME_CHARS * 2];
    int length, prefix;
    if (realGetWindowClass == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (className == NULL || maximumCharacters == 0 || maximumCharacters > 0x7FFFFFFF)
        return realGetWindowClass(window, className, maximumCharacters);
    length = (int)realGetWindowClass(window, fullName, (UINT)sizeof(fullName));
    if (length <= 0) return (UINT)length;
    prefix = ExUserVersionPrefixLengthA(fullName, length);
    return (UINT)CopyAnsiName(fullName + prefix, length - prefix, className, (int)maximumCharacters);
}

UINT WINAPI ExUserRealGetWindowClassW(HWND window, LPWSTR className, UINT maximumCharacters)
{
    return RealGetWindowClassThroughW(ExNativeRealGetWindowClassW, window, className, maximumCharacters);
}

UINT WINAPI ExUserRealGetWindowClassA(HWND window, LPSTR className, UINT maximumCharacters)
{
    return RealGetWindowClassThroughA(ExNativeRealGetWindowClassA, window, className, maximumCharacters);
}

/* user32's undecorated RealGetWindowClass: the ANSI routine under a second
   name (both names lead to one routine in Windows 2000's user32). */
UINT WINAPI ExUserRealGetWindowClass(HWND window, LPSTR className, UINT maximumCharacters)
{
    return RealGetWindowClassThroughA(ExNativeRealGetWindowClass, window, className, maximumCharacters);
}

/* GetClassWord: GCW_ATOM is the plain name's atom (every other index is
   Windows 2000's). GetClassLong's GCW_ATOM is in exuser_dropshadow.c. */
WORD WINAPI ExUserGetClassWord(HWND window, int index)
{
    PFN_GetClassWord getClassWord = NATIVE(PFN_GetClassWord, ExNativeGetClassWord);
    WORD value;
    if (getClassWord == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    value = getClassWord(window, index);
    if (index == GCW_ATOM_ && value != 0) value = ExUserWindowClassUnversionedAtom(window, value);
    return value;
}

/*===========================================================================
  FindWindow / FindWindowEx: plain class names, in Windows XP's order.

  Windows 2000's routine compares the name's atom with each window's class
  atom, which for a class registered under a version-specific name is that
  name's. So the windows are walked with Windows 2000's own routine -- the
  window name (when one is given) still compared by it, without the class --
  and each one's class name compared without its version prefix,
  case-insensitively as atoms are.
===========================================================================*/
static PFN_RtlEqualUnicodeString EqualUnicodeStringRoutine(void)
{
    static PFN_RtlEqualUnicodeString volatile routine;
    if (routine == NULL)
        InterlockedExchange((LONG volatile *)&routine, (LONG)(ULONG_PTR)ExCoreGetNtRoutine("RtlEqualUnicodeString"));
    return routine;
}

static BOOL SameClassName(const WCHAR *first, int firstLength, const WCHAR *second, int secondLength)
{
    PFN_RtlEqualUnicodeString equal = EqualUnicodeStringRoutine();
    VERSIONED_UNICODE_STRING one, other;
    if (firstLength != secondLength) return FALSE;
    if (equal == NULL) return FALSE;
    one.buffer = (PWSTR)first;    one.length = (USHORT)(firstLength * sizeof(WCHAR));   one.maximumLength = one.length;
    other.buffer = (PWSTR)second; other.length = (USHORT)(secondLength * sizeof(WCHAR)); other.maximumLength = other.length;
    return equal(&one, &other, TRUE) != 0;
}

/* Is the plain name of `window`'s class `plainName`? */
static BOOL WindowHasPlainClassName(HWND window, const WCHAR *plainName, int plainLength)
{
    PFN_GetClassNameW getClassName = NATIVE(PFN_GetClassNameW, ExNativeGetClassNameW);
    WCHAR className[EXUSER_CLASS_NAME_CHARS];
    int length, prefix;
    if (getClassName == NULL) return FALSE;
    length = getClassName(window, className, EXUSER_CLASS_NAME_CHARS);
    if (length <= 0) return FALSE;
    prefix = ExUserVersionPrefixLengthW(className, length);
    return SameClassName(className + prefix, length - prefix, plainName, plainLength);
}

/* The first child of `parent` after `childAfter` (NULL: from the first)
   with the window name `windowName` (NULL: any) whose plain class name is
   `plainName`. A window destroyed under the walk by another thread restarts
   it from `childAfter`; the windows met again are only compared again. */
static HWND FindChildByPlainClass(PFN_FindWindowExW findWindowEx, HWND parent, HWND childAfter,
                                  const WCHAR *plainName, int plainLength, LPCWSTR windowName)
{
    HWND candidate = childAfter;
    int restarts = 0;
    for (;;) {
        HWND previous = candidate;
        candidate = findWindowEx(parent, previous, NULL, windowName);
        if (candidate == NULL) {
            if (previous != childAfter && previous != NULL && !IsWindow(previous) &&
                restarts++ < SEARCH_RESTARTS_MAXIMUM) {
                candidate = childAfter;
                continue;
            }
            return NULL;
        }
        if (WindowHasPlainClassName(candidate, plainName, plainLength)) return candidate;
    }
}

static HWND FindWindowByPlainClass(PFN_FindWindowExW findWindowEx, HWND parent, HWND childAfter,
                                   const WCHAR *plainName, LPCWSTR windowName)
{
    int plainLength = WideLength(plainName);
    HWND found;
    /* a version-specific name is no window's plain name */
    if (ExUserVersionPrefixLengthW(plainName, plainLength) != 0) return NULL;
    if (parent != NULL) return FindChildByPlainClass(findWindowEx, parent, childAfter, plainName, plainLength, windowName);
    found = FindChildByPlainClass(findWindowEx, GetDesktopWindow(), childAfter, plainName, plainLength, windowName);
    if (found == NULL && childAfter == NULL)
        found = FindChildByPlainClass(findWindowEx, HWND_MESSAGE_, NULL, plainName, plainLength, windowName);
    return found;
}

/* The class to search for as a wide plain name (WideClassName), or NULL
   when Windows 2000's own routine answers as Windows XP's would: no class
   (any window), an integer atom (no assembly class has one), an atom naming
   nothing, a name too long to be a class name. */
static LPCWSTR PlainSearchName(LPCVOID className, BOOL isAnsi, WCHAR buffer[EXUSER_CLASS_NAME_CHARS])
{
    return WideClassName(className, isAnsi, buffer);
}

/* A window name in ANSI, made wide for the walk (Windows 2000's ANSI routine
   converts it the same way); NULL stays NULL. FALSE when it cannot be. */
static BOOL WideWindowName(LPCSTR windowName, LPWSTR *wideName)
{
    int length;
    *wideName = NULL;
    if (windowName == NULL) return TRUE;
    length = MultiByteToWideChar(CP_ACP, 0, windowName, -1, NULL, 0);
    if (length <= 0) return FALSE;
    *wideName = (LPWSTR)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)length * sizeof(WCHAR));
    if (*wideName == NULL) return FALSE;
    MultiByteToWideChar(CP_ACP, 0, windowName, -1, *wideName, length);
    return TRUE;
}

HWND WINAPI ExUserFindWindowExW(HWND parent, HWND childAfter, LPCWSTR className, LPCWSTR windowName)
{
    PFN_FindWindowExW findWindowEx = NATIVE(PFN_FindWindowExW, ExNativeFindWindowExW);
    WCHAR plainBuffer[EXUSER_CLASS_NAME_CHARS];
    LPCWSTR plainName;
    if (findWindowEx == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    plainName = PlainSearchName(className, FALSE, plainBuffer);
    if (plainName == NULL) return findWindowEx(parent, childAfter, className, windowName);
    return FindWindowByPlainClass(findWindowEx, parent, childAfter, plainName, windowName);
}

HWND WINAPI ExUserFindWindowExA(HWND parent, HWND childAfter, LPCSTR className, LPCSTR windowName)
{
    PFN_FindWindowExA findWindowExA = NATIVE(PFN_FindWindowExA, ExNativeFindWindowExA);
    PFN_FindWindowExW findWindowEx = NATIVE(PFN_FindWindowExW, ExNativeFindWindowExW);
    WCHAR plainBuffer[EXUSER_CLASS_NAME_CHARS];
    LPCWSTR plainName;
    LPWSTR wideWindowName;
    HWND found;
    if (findWindowExA == NULL || findWindowEx == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    plainName = PlainSearchName(className, TRUE, plainBuffer);
    if (plainName == NULL) return findWindowExA(parent, childAfter, className, windowName);
    if (!WideWindowName(windowName, &wideWindowName)) return findWindowExA(parent, childAfter, className, windowName);
    found = FindWindowByPlainClass(findWindowEx, parent, childAfter, plainName, wideWindowName);
    if (wideWindowName != NULL) {
        DWORD searchError = GetLastError();
        HeapFree(GetProcessHeap(), 0, wideWindowName);
        SetLastError(searchError);
    }
    return found;
}

HWND WINAPI ExUserFindWindowW(LPCWSTR className, LPCWSTR windowName)
{
    PFN_FindWindowW findWindow = NATIVE(PFN_FindWindowW, ExNativeFindWindowW);
    PFN_FindWindowExW findWindowEx = NATIVE(PFN_FindWindowExW, ExNativeFindWindowExW);
    WCHAR plainBuffer[EXUSER_CLASS_NAME_CHARS];
    LPCWSTR plainName;
    if (findWindow == NULL || findWindowEx == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    plainName = PlainSearchName(className, FALSE, plainBuffer);
    if (plainName == NULL) return findWindow(className, windowName);
    return FindWindowByPlainClass(findWindowEx, NULL, NULL, plainName, windowName);
}

HWND WINAPI ExUserFindWindowA(LPCSTR className, LPCSTR windowName)
{
    PFN_FindWindowA findWindowA = NATIVE(PFN_FindWindowA, ExNativeFindWindowA);
    PFN_FindWindowExW findWindowEx = NATIVE(PFN_FindWindowExW, ExNativeFindWindowExW);
    WCHAR plainBuffer[EXUSER_CLASS_NAME_CHARS];
    LPCWSTR plainName;
    LPWSTR wideWindowName;
    HWND found;
    if (findWindowA == NULL || findWindowEx == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    plainName = PlainSearchName(className, TRUE, plainBuffer);
    if (plainName == NULL) return findWindowA(className, windowName);
    if (!WideWindowName(windowName, &wideWindowName)) return findWindowA(className, windowName);
    found = FindWindowByPlainClass(findWindowEx, NULL, NULL, plainName, wideWindowName);
    if (wideWindowName != NULL) {
        DWORD searchError = GetLastError();
        HeapFree(GetProcessHeap(), 0, wideWindowName);
        SetLastError(searchError);
    }
    return found;
}

/*===========================================================================
  The versioned registrations of each module.

  Windows XP's loader activates a module's own activation context (the one
  active when it was loaded) around each of its DllMain calls, so a DLL that
  registered its classes under its context unregisters the same
  version-specific names when it is unloaded. Windows 2000's loader calls
  DllMain under no context: Common Controls 6.0's UnregisterClassW of its
  classes at DLL_PROCESS_DETACH would name the plain classes -- another
  module's, or none -- and leave its own registered, pointing into the
  unloaded DLL; the next creation of such a window would run code that is no
  longer there; and win32k finds a global class by its name alone (the module
  is compared only for a local class), so that UnregisterClassW("Button")
  would take user32's own class away from the process. So each registration
  under a version-specific name is kept here with its module, and an
  UnregisterClass of the plain name by the module that holds such a
  registration, made with no context naming the class, reaches the module's
  own class first (exuser_dropshadow.c).
===========================================================================*/
typedef struct _VERSIONED_REGISTRATION {
    struct _VERSIONED_REGISTRATION *next;
    HINSTANCE module;
    WCHAR     plainName[EXUSER_CLASS_NAME_CHARS];
    WCHAR     versionedName[EXUSER_CLASS_NAME_CHARS];
} VERSIONED_REGISTRATION;

static VERSIONED_CRITICAL_SECTION g_registrationLock;
static BOOL                       g_registrationLockReady;
static VERSIONED_REGISTRATION    *g_registrations;

void ExUserVersionedClassProcessAttach(void)
{
    InitializeCriticalSection(&g_registrationLock);
    g_registrationLockReady = TRUE;
}

/* RegisterClass's module: the process's executable when none is given. */
static HINSTANCE RegistrationModule(HINSTANCE instance)
{
    return (instance != NULL) ? instance : (HINSTANCE)GetModuleHandleW(NULL);
}

static BOOL SameWideName(const WCHAR *first, const WCHAR *second)
{
    return SameClassName(first, WideLength(first), second, WideLength(second));
}

void ExUserRememberVersionedClass(const EXUSER_CLASS_NAME_MAPPING *mapping, HINSTANCE instance)
{
    VERSIONED_REGISTRATION *registration;
    HINSTANCE module = RegistrationModule(instance);
    if (!g_registrationLockReady || !mapping->isVersioned || mapping->unversionedName == NULL) return;
    EnterCriticalSection(&g_registrationLock);
    for (registration = g_registrations; registration != NULL; registration = registration->next)
        if (registration->module == module && SameWideName(registration->versionedName, mapping->versionedWide))
            break;
    if (registration == NULL) {
        registration = (VERSIONED_REGISTRATION *)HeapAlloc(GetProcessHeap(), 0, sizeof(*registration));
        if (registration != NULL) {
            int length = WideLength(mapping->unversionedName);
            registration->module = module;
            CopyWideName(mapping->unversionedName, length, registration->plainName, EXUSER_CLASS_NAME_CHARS);
            CopyWideName(mapping->versionedWide, WideLength(mapping->versionedWide), registration->versionedName,
                         EXUSER_CLASS_NAME_CHARS);
            registration->next = g_registrations;
            g_registrations = registration;
        }
    }
    LeaveCriticalSection(&g_registrationLock);
}

void ExUserForgetVersionedClass(const EXUSER_CLASS_NAME_MAPPING *mapping, HINSTANCE instance)
{
    VERSIONED_REGISTRATION **link, *registration;
    HINSTANCE module = RegistrationModule(instance);
    if (!g_registrationLockReady || !mapping->isVersioned) return;
    EnterCriticalSection(&g_registrationLock);
    for (link = &g_registrations; (registration = *link) != NULL; link = &registration->next) {
        if (registration->module == module && SameWideName(registration->versionedName, mapping->versionedWide)) {
            *link = registration->next;
            HeapFree(GetProcessHeap(), 0, registration);
            break;
        }
    }
    LeaveCriticalSection(&g_registrationLock);
}

BOOL ExUserFindRememberedVersionedClass(const EXUSER_CLASS_NAME_MAPPING *unmapped, HINSTANCE instance,
                                        BOOL isAnsi, EXUSER_CLASS_NAME_MAPPING *remembered)
{
    const VERSIONED_REGISTRATION *registration;
    HINSTANCE module = RegistrationModule(instance);
    BOOL found = FALSE;
    if (!g_registrationLockReady || unmapped->isVersioned || unmapped->unversionedName == NULL ||
        g_registrations == NULL)
        return FALSE;
    EnterCriticalSection(&g_registrationLock);
    for (registration = g_registrations; registration != NULL; registration = registration->next) {
        if (registration->module == module && SameWideName(registration->plainName, unmapped->unversionedName)) {
            CopyWideName(registration->versionedName, WideLength(registration->versionedName),
                         remembered->versionedWide, EXUSER_CLASS_NAME_CHARS);
            CopyWideName(registration->plainName, WideLength(registration->plainName),
                         remembered->unversionedBuffer, EXUSER_CLASS_NAME_CHARS);
            found = TRUE;
            break;
        }
    }
    LeaveCriticalSection(&g_registrationLock);
    if (!found) return FALSE;
    remembered->unversionedName = remembered->unversionedBuffer;
    remembered->registeringDll = NULL;
    remembered->isVersioned = TRUE;
    remembered->name = remembered->versionedWide;
    if (isAnsi) {
        DWORD callerError = GetLastError();
        int bytes = WideCharToMultiByte(CP_ACP, 0, remembered->versionedWide, -1, remembered->versionedAnsi,
                                        (int)sizeof(remembered->versionedAnsi), NULL, NULL);
        SetLastError(callerError);
        if (bytes <= 0) return FALSE;
        remembered->name = remembered->versionedAnsi;
    }
    return TRUE;
}
