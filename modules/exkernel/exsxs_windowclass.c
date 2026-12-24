/*===========================================================================
  exsxs_windowclass.c -- the window classes a side-by-side assembly provides
                         for its process: Common Controls 6.0's own Button,
                         Edit, Static, ListBox, ComboBox, ComboLBox and
                         ScrollBar for the programs whose manifest asks for it.

  WHY
  ---
  Common Controls 6.0 implements the user controls itself -- its manifest
  lists Button, Edit, Static, Listbox, Combobox, ComboLBox and ScrollBar among
  its <windowClass> entries, and its DllMain registers each one
  (InitButtonClass and its siblings, comctl32 6.0.2600.5512 read with its
  symbols: RegisterClassW with CS_GLOBALCLASS, ERROR_CLASS_ALREADY_EXISTS
  tolerated). A program written for it meets those controls: their button
  messages (BCM_GETIDEALSIZE, BCM_SETIMAGELIST, ...), the edit control's cue
  banner and balloon tips, and their drawing. But user32 registers its own
  classes of the same names in every process, as application-global classes
  of user32's own instance -- measured on both systems: a program's
  RegisterClassExW of a global "Button" fails with ERROR_CLASS_ALREADY_EXISTS
  on Windows XP SP3 and on Windows 2000, and UnregisterClassW("Button",
  user32) succeeds on both. So comctl32 6.0's registrations fail, and every
  "Button" window stays user32's.

  WHAT WINDOWS XP DOES (user32 5.1.2600.5512, read with its symbols)
  --------------------------------------------------------------------
  Windows XP versions the class names of side-by-side assemblies: a class
  registered while an activation context with that name in its window-class
  section is active is registered as "<assembly version>!<name>"
  (RegisterClassExWOWW with the versioning flag, ClassNameToVersion), and
  CreateWindowEx, the dialog manager and the class functions map a name
  through the caller's active context the same way (VerNtUserCreateWindowEx).
  comctl32 6.0's DllMain runs with its own context active, so it registers
  "6.0.2600.5512!Button" beside user32's "Button"; a program whose context
  names Common Controls 6.0 creates the 6.0 button when it asks for "Button",
  every other program keeps user32's.

  ON WINDOWS 2000
  ---------------
  Windows 2000's user32 maps no class names, and its dialog manager creates
  controls through its own internal path, which no user-mode layer can
  reach. What it can give is XP's outcome for the process whose activation
  context names the assembly: there the assembly's comctl32.dll is the
  process's only comctl32 (exntos_knowndlls.c makes the loader take it in
  place of the Known DLL), so the plain names belong to it. Before its own
  registration of a class its manifest lists fails because user32 holds the
  name, user32's per-process class of that name is unregistered and the
  registration is made again:
    * the assembly's module is the one comctl32.dll -- the process default
      context's redirection of its name, the only loaded module of that base
      name -- and the class is one of its manifest's <windowClass> entries;
    * the module is loaded at process start (a static import -- the case of
      every program whose manifest names Common Controls 6.0 and whose
      imports reach comctl32.dll, directly or through shell32.dll or
      comdlg32.dll) and is given an import interposition on its
      RegisterClassW and RegisterClassExW (in its import table, in memory)
      before its DllMain runs: ExKernel's process start runs inside user32's
      initialisation, which precedes comctl32's;
    * user32's class is unregistered only once the module's own registration
      was refused for that reason, its description kept: should the module's
      second registration fail as well, user32's class is registered again,
      so the process is never left without the class.
  Every other process, every other class, and every refusal (a class that
  still has windows cannot be unregistered) keep Windows 2000's behaviour --
  user32's controls. So does a module loaded later by LoadLibrary: Windows
  2000's loader runs its DllMain inside the load, with no moment for an
  interposition, and taking user32's classes away before a load that might
  fail could leave the process without them. A process that holds Windows
  2000's comctl32.dll as well (it was loaded before any context redirected
  the name) keeps user32's classes too: the assembly's module is not the
  process's only copy.
===========================================================================*/
#include "exsxs_private.h"

#define EXSXS_ERROR_CLASS_ALREADY_EXISTS 1410u
#define EXSXS_WINDOW_CLASS_MODULES_MAX   4

/* user32's WNDCLASSW / WNDCLASSEXW, as far as this file reads them. */
typedef struct EXSXS_WNDCLASSW {
    UINT style; PVOID windowProcedure; int classExtra, windowExtra;
    HMODULE instance; PVOID icon, cursor, background; const WCHAR *menuName, *className;
} EXSXS_WNDCLASSW;
typedef struct EXSXS_WNDCLASSEXW {
    UINT size, style; PVOID windowProcedure; int classExtra, windowExtra;
    HMODULE instance; PVOID icon, cursor, background; const WCHAR *menuName, *className; PVOID smallIcon;
} EXSXS_WNDCLASSEXW;
typedef WORD (WINAPI *EXSXS_PFN_RegisterClassW)(const EXSXS_WNDCLASSW *windowClass);
typedef WORD (WINAPI *EXSXS_PFN_RegisterClassExW)(const EXSXS_WNDCLASSEXW *windowClass);
typedef BOOL (WINAPI *EXSXS_PFN_UnregisterClassW)(const WCHAR *className, HMODULE instance);
typedef BOOL (WINAPI *EXSXS_PFN_GetClassInfoExW)(HMODULE instance, const WCHAR *className,
                                                 EXSXS_WNDCLASSEXW *windowClass);

/* The assembly modules given their classes in this process (the full path
   each was loaded from), and the genuine registration routines they call. */
static HMODULE                   g_classModule[EXSXS_WINDOW_CLASS_MODULES_MAX];
static WCHAR                    *g_classModulePath[EXSXS_WINDOW_CLASS_MODULES_MAX];
static LONG volatile             g_classModuleCount;
static EXSXS_PFN_RegisterClassW   g_realRegisterClassW;
static EXSXS_PFN_RegisterClassExW g_realRegisterClassExW;

static const WCHAR kUser32Name[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };

/* The process default context with a reference (release through the engine). */
static PVOID ExSxsAcquireProcessDefault(void)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    if (engine == NULL || engine->getProcessDefault == NULL) return NULL;
    ExSxsEnsureProcessDefaultContext();
    return engine->getProcessDefault();
}

/* Does `context`'s window-class section give `className` to the file
   `modulePath` (a <windowClass> entry of that file's assembly)? */
static BOOL ExSxsContextGivesClassTo(const EXSXS_ACTCTX *context, const WCHAR *modulePath, const WCHAR *className)
{
    const EXSXS_ENTRY *entry;
    if (context == NULL || context->data == NULL || modulePath == NULL || className == NULL) return FALSE;
    if (((ULONG_PTR)className >> 16) == 0) return FALSE;                /* an atom, not a name */
    for (entry = context->data->entries; entry != NULL; entry = entry->next)
        if (entry->sectionId == EXSXS_SECTION_WINDOW_CLASS_REDIRECTION && entry->value != NULL &&
            ExSxsWcsICmp(entry->key, className) == 0 && ExSxsWcsICmp(entry->value, modulePath) == 0)
            return TRUE;
    return FALSE;
}

/* Is `module` one of the assembly modules this process gave classes to? The
   path it was recorded with, or NULL. */
static const WCHAR *ExSxsClassModulePath(HMODULE module)
{
    LONG i, count = g_classModuleCount;
    for (i = 0; i < count && i < EXSXS_WINDOW_CLASS_MODULES_MAX; i++)
        if (g_classModule[i] == module) return g_classModulePath[i];
    return NULL;
}

/* user32's routines this file calls, resolved where user32 is loaded. */
static FARPROC ExSxsUser32Routine(const char *name)
{
    HMODULE user32 = GetModuleHandleW(kUser32Name);
    return (user32 != NULL) ? GetProcAddress(user32, name) : NULL;
}

/* Is the refused registration of `className` by `instance` one this process
   makes good -- the class is the calling assembly module's by its manifest? */
static BOOL ExSxsClassBelongsToAssemblyModule(HMODULE instance, const WCHAR *className)
{
    const WCHAR *modulePath = ExSxsClassModulePath(instance);
    PVOID processDefault;
    BOOL given;
    if (modulePath == NULL || GetLastError() != EXSXS_ERROR_CLASS_ALREADY_EXISTS) return FALSE;
    processDefault = ExSxsAcquireProcessDefault();
    given = ExSxsContextGivesClassTo((const EXSXS_ACTCTX *)processDefault, modulePath, className);
    if (processDefault != NULL) ExSxsEngine()->release(processDefault);
    return given;
}

/* Take user32's per-process class `className` away and let `registerAgain`
   (the module's own registration, repeated) have the name; user32's class is
   put back when that registration is refused again. The module's atom, or 0. */
typedef WORD (*EXSXS_REGISTER_AGAIN)(const void *windowClass);
static WORD ExSxsTakeClassFromUser32(const WCHAR *className, EXSXS_REGISTER_AGAIN registerAgain,
                                     const void *windowClass)
{
    HMODULE user32 = GetModuleHandleW(kUser32Name);
    EXSXS_PFN_UnregisterClassW unregisterClass = (EXSXS_PFN_UnregisterClassW)ExSxsUser32Routine("UnregisterClassW");
    EXSXS_PFN_GetClassInfoExW getClassInfo = (EXSXS_PFN_GetClassInfoExW)ExSxsUser32Routine("GetClassInfoExW");
    EXSXS_WNDCLASSEXW user32Class;
    WORD atom;
    if (user32 == NULL || unregisterClass == NULL || getClassInfo == NULL || g_realRegisterClassExW == NULL)
        return 0;
    user32Class.size = sizeof(user32Class);
    if (!getClassInfo(user32, className, &user32Class)) return 0;     /* not user32's: nothing to take */
    if (!unregisterClass(className, user32)) return 0;                /* still in use: user32 keeps it */
    atom = registerAgain(windowClass);
    if (atom == 0) {
        DWORD refusal = GetLastError();
        user32Class.size = sizeof(user32Class);
        user32Class.instance = user32;
        user32Class.className = className;
        g_realRegisterClassExW(&user32Class);                         /* the process keeps the class */
        SetLastError(refusal);
    }
    return atom;
}

static WORD ExSxsRegisterAgainW(const void *windowClass)
{
    return g_realRegisterClassW((const EXSXS_WNDCLASSW *)windowClass);
}

static WORD ExSxsRegisterAgainExW(const void *windowClass)
{
    return g_realRegisterClassExW((const EXSXS_WNDCLASSEXW *)windowClass);
}

static WORD WINAPI ExSxsAssemblyRegisterClassW(const EXSXS_WNDCLASSW *windowClass)
{
    WORD atom = g_realRegisterClassW(windowClass);
    if (atom == 0 && windowClass != NULL &&
        ExSxsClassBelongsToAssemblyModule(windowClass->instance, windowClass->className))
        atom = ExSxsTakeClassFromUser32(windowClass->className, ExSxsRegisterAgainW, windowClass);
    return atom;
}

static WORD WINAPI ExSxsAssemblyRegisterClassExW(const EXSXS_WNDCLASSEXW *windowClass)
{
    WORD atom = g_realRegisterClassExW(windowClass);
    if (atom == 0 && windowClass != NULL &&
        ExSxsClassBelongsToAssemblyModule(windowClass->instance, windowClass->className))
        atom = ExSxsTakeClassFromUser32(windowClass->className, ExSxsRegisterAgainExW, windowClass);
    return atom;
}

/* Record `module` (loaded from `modulePath`) as an assembly module of this
   process and interpose on its class registrations. */
static void ExSxsAdoptClassModule(HMODULE module, const WCHAR *modulePath)
{
    LONG slot;
    WCHAR *path;
    PVOID original;
    if (ExSxsClassModulePath(module) != NULL) return;
    slot = g_classModuleCount;
    if (slot >= EXSXS_WINDOW_CLASS_MODULES_MAX || (path = ExSxsWcsDup(modulePath)) == NULL) return;
    g_classModulePath[slot] = path;
    g_classModule[slot] = module;
    g_classModuleCount = slot + 1;
    /* One genuine routine each, whichever module's slot is redirected first;
       RegisterClassExW is also how user32's class is put back, so it is
       resolved from user32 when the module does not import it. */
    if (g_realRegisterClassExW == NULL &&
        ExCoreFindImportSlot(module, "user32.dll", "RegisterClassExW") == NULL)
        g_realRegisterClassExW = (EXSXS_PFN_RegisterClassExW)ExSxsUser32Routine("RegisterClassExW");
    original = NULL;
    if (ExCoreRedirectImport(module, "user32.dll", "RegisterClassW", (PVOID)ExSxsAssemblyRegisterClassW, &original) &&
        original != NULL && original != (PVOID)ExSxsAssemblyRegisterClassW && g_realRegisterClassW == NULL)
        g_realRegisterClassW = (EXSXS_PFN_RegisterClassW)original;
    original = NULL;
    if (ExCoreRedirectImport(module, "user32.dll", "RegisterClassExW", (PVOID)ExSxsAssemblyRegisterClassExW, &original) &&
        original != NULL && original != (PVOID)ExSxsAssemblyRegisterClassExW && g_realRegisterClassExW == NULL)
        g_realRegisterClassExW = (EXSXS_PFN_RegisterClassExW)original;
}

/* The file the process default context gives a DLL name to, and whether that
   file provides window classes at all. */
static const WCHAR *ExSxsClassProvidingFile(const EXSXS_ACTCTX *context, const WCHAR *dllName)
{
    const WCHAR *file = ExSxsContextRedirectDll(context, dllName);
    const EXSXS_ENTRY *entry;
    if (file == NULL) return NULL;
    for (entry = context->data->entries; entry != NULL; entry = entry->next)
        if (entry->sectionId == EXSXS_SECTION_WINDOW_CLASS_REDIRECTION && entry->value != NULL &&
            ExSxsWcsICmp(entry->value, file) == 0)
            return file;
    return NULL;
}

/*
 * ExSxsPrepareAssemblyWindowClasses -- at process start (ExKernel's process
 * initialisation, inside user32's): every DLL the process default context
 * redirects to an assembly file that provides window classes, already loaded
 * by the static imports as the only module of its name, gets its classes
 * before its DllMain registers them.
 */
void ExSxsPrepareAssemblyWindowClasses(void)
{
    PVOID processDefault = ExSxsAcquireProcessDefault();
    const EXSXS_ACTCTX *context = (const EXSXS_ACTCTX *)processDefault;
    const EXSXS_ENTRY *entry;
    if (context == NULL) return;
    if (context->data != NULL)
        for (entry = context->data->entries; entry != NULL; entry = entry->next) {
            const WCHAR *file;
            HMODULE byPath, byName;
            if (entry->sectionId != EXSXS_SECTION_DLL_REDIRECTION || entry->key == NULL) continue;
            file = ExSxsClassProvidingFile(context, entry->key);
            if (file == NULL) continue;
            byPath = GetModuleHandleW(file);
            byName = GetModuleHandleW(entry->key);
            if (byPath != NULL && byPath == byName) ExSxsAdoptClassModule(byPath, file);
        }
    ExSxsEngine()->release(processDefault);
}
