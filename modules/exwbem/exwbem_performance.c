/*===========================================================================
  exwbem_performance.c -- when the formatted performance classes are to be made.

  WHY
  ---
  Which performance counters a computer has changes with what is installed on it.
  Windows XP's WMI writes two classes for each kind of them when that happens, one
  with the raw data and one with the formatted (Win32_PerfFormattedData_...); a
  program the service starts does it, wmiadap.exe. Windows 2000's service starts
  such a program, too -- a second WinMgmt.exe with "-RESYNCPERF" on its command
  line, ten seconds after its own start and when counters are installed or
  removed --, but that one writes the raw classes only. wmicookr.dll makes the
  formatted ones of them (exwmicookr_maker.c), and it has to know when.

  HOW IT IS DONE
  --------------
  What that program tells the service goes through this module's proxy of a
  namespace (exwbem_namespace.c). In that program, and in no other,
      * a raw class that is written or deleted is noted in the registry: the
        formatted classes are due;
      * when the program reports the end of its work -- the last thing it does with
        WMI is to write the instance __ADAPStatus with the Status 4 -- and they are
        due, wmicookr.dll makes them, and the note goes.
  So it happens in the moment and in the process in which it happens on Windows
  XP. The note outlives a program that is ended in the middle of its work: the
  one that runs after the service's next start finds it. DllRegisterServer of
  wmicookr.dll leaves the same note, for the classes that are there already when
  ExWrapper is installed.
===========================================================================*/
#include "exwbem.h"
#include "exwmiperf.h"

__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD characters);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);

#define REG_DWORD_                    4u
#define WORK_IS_DONE                  4         /* __ADAPStatus.Status: Finished */

typedef HRESULT (WINAPI *MAKE_FORMATTED_CLASSES)(void);

static const WCHAR kRawClassBeginning[] = L"Win32_PerfRawData_";

/*---------------------------------------------------------------------------
  Texts.
---------------------------------------------------------------------------*/
static WCHAR UpperCase(WCHAR character) { return character >= 'a' && character <= 'z' ? (WCHAR)(character - 'a' + 'A') : character; }

/* Whether `text` begins with `beginning`; both are plain ASCII, in any case of letters. */
static BOOL BeginsWith(LPCWSTR text, LPCWSTR beginning)
{
    for (; *beginning != 0; text++, beginning++) if (UpperCase(*text) != UpperCase(*beginning)) return FALSE;
    return TRUE;
}

static BOOL Contains(LPCWSTR text, LPCWSTR part)
{
    for (; *text != 0; text++) if (BeginsWith(text, part)) return TRUE;
    return FALSE;
}

/* The file's name behind the last "\" of a path. */
static WCHAR *FileNameIn(WCHAR *path)
{
    WCHAR *name = path;
    for (; *path != 0; path++) if (*path == '\\') name = path + 1;
    return name;
}

/*---------------------------------------------------------------------------
  Where this is, and what is due.
---------------------------------------------------------------------------*/
/* Whether this process is the program that writes the raw classes. */
static BOOL IsSynchronizer(void)
{
    static LONG volatile answer;                /* 0: not looked yet, 1: no, 2: yes */
    WCHAR path[MAX_PATH + 1];
    if (answer == 0) {
        DWORD length = GetModuleFileNameW(NULL, path, MAX_PATH);
        path[length < MAX_PATH ? length : MAX_PATH] = 0;
        answer = lstrcmpiW(FileNameIn(path), L"winmgmt.exe") == 0 && Contains(GetCommandLineW(), L"RESYNCPERF") ? 2 : 1;
    }
    return answer == 2;
}

static void NoteThatClassesAreDue(void)
{
    static LONG volatile isNoted;
    static const DWORD areDue = 1;
    HKEY key;
    if (isNoted) return;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, EXWMI_PERFORMANCE_CLASSES_KEY, 0, NULL, REG_OPTION_NON_VOLATILE_, KEY_SET_VALUE_, NULL, &key,
                        NULL) != 0) return;
    isNoted = RegSetValueExW(key, EXWMI_PERFORMANCE_CLASSES_DUE, 0, REG_DWORD_, (const BYTE *)&areDue, sizeof(areDue)) == 0;
    RegCloseKey(key);
}

/* wmicookr.dll stands beside this module. */
static HRESULT MakeClasses(void)
{
    WCHAR path[MAX_PATH + 1];
    DWORD length = GetModuleFileNameW(g_module, path, MAX_PATH), index;
    static const WCHAR fileName[] = L"wmicookr.dll";
    MAKE_FORMATTED_CLASSES make;
    WCHAR *name;
    HMODULE module;
    HRESULT result = E_UNEXPECTED_;

    path[length < MAX_PATH ? length : MAX_PATH] = 0;
    name = FileNameIn(path);
    if (length == 0 || name + sizeof(fileName) / sizeof(fileName[0]) > path + MAX_PATH) return result;
    for (index = 0; index < sizeof(fileName) / sizeof(fileName[0]); index++) name[index] = fileName[index];
    module = LoadLibraryW(path);
    if (module == NULL) return result;
    make = (MAKE_FORMATTED_CLASSES)GetProcAddress(module, "ExMakeFormattedClasses");
    if (make != NULL) result = make();
    FreeLibrary(module);
    return result;
}

static void MakeClassesIfDue(void)
{
    DWORD areDue = 0, type = 0, bytes = sizeof(areDue);
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, EXWMI_PERFORMANCE_CLASSES_KEY, 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) != 0) return;
    if (RegQueryValueExW(key, EXWMI_PERFORMANCE_CLASSES_DUE, NULL, &type, (BYTE *)&areDue, &bytes) == 0 && type == REG_DWORD_ &&
        areDue != 0 && EXWMI_SUCCEEDED(MakeClasses())) RegDeleteValueW(key, EXWMI_PERFORMANCE_CLASSES_DUE);
    RegCloseKey(key);
}

/*---------------------------------------------------------------------------
  What the proxy tells of successful calls.
---------------------------------------------------------------------------*/
/* The class an object is, or is of; the caller frees it with VariantClear. */
static BOOL ClassOf(PVOID object, WMI_VALUE *name)
{
    WBEM_OBJECT *asObject = (WBEM_OBJECT *)object;
    name->Kind = VT_EMPTY_;
    return EXWMI_SUCCEEDED(asObject->Methods->Get(asObject, L"__CLASS", 0, name, NULL, NULL)) && name->Kind == VT_BSTR_;
}

void ExwbemClassIsDeleted(LPCWSTR className)
{
    if (className != NULL && IsSynchronizer() && BeginsWith(className, kRawClassBeginning)) NoteThatClassesAreDue();
}

void ExwbemClassIsWritten(PVOID object)
{
    WMI_VALUE name;
    if (object == NULL || !IsSynchronizer()) return;
    if (ClassOf(object, &name) && BeginsWith(name.Text, kRawClassBeginning)) NoteThatClassesAreDue();
    VariantClear(&name);
}

void ExwbemInstanceIsWritten(PVOID object)
{
    WBEM_OBJECT *instance = (WBEM_OBJECT *)object;
    WMI_VALUE name, status;
    BOOL isDone;
    if (object == NULL || !IsSynchronizer()) return;
    status.Kind = VT_EMPTY_;
    isDone = ClassOf(object, &name) && lstrcmpiW(name.Text, L"__ADAPStatus") == 0 &&
             EXWMI_SUCCEEDED(instance->Methods->Get(instance, L"Status", 0, &status, NULL, NULL)) && status.Kind == VT_I4_ &&
             status.Number == WORK_IS_DONE;
    VariantClear(&status);
    VariantClear(&name);
    if (isDone) MakeClassesIfDue();
}
