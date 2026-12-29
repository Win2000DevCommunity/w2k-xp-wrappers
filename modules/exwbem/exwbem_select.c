/*===========================================================================
  exwbem_select.c -- an answer with the properties the program has asked for, and no more.

  WHY
  ---
      SELECT Name FROM Win32_Process WHERE CommandLine LIKE '%.txt'
  The condition is looked at in the program (exwbem_query.c), so the service gives
  CommandLine, too. The program has asked for Name: whoever lists an answer's properties
  finds that one only, on Windows XP.

  HOW IT IS DONE HERE
  -------------------
  An instance has the properties of its class; none of them can be taken away through the
  object's interface. The service does it all the same, with every query that names
  properties (wbemcore.dll, CProjectingSink): a CLimitationMapping says which ones stay
  where, and GetLimitedVersion makes the smaller object. In Windows 2000 both are in
  wbemcomn.dll, the library every WMI object of a program comes from, which exports its
  classes with all their methods. Here the same methods are called in the same way.

  Without them -- an object of another library's, no memory -- the program gets the object
  as it is, with a property more.
===========================================================================*/
#include "exwbem_query.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) PVOID   WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID address, MEMORY_BASIC_INFORMATION *memory, SIZE_T bytes);

#define THISCALL                        __attribute__((thiscall))
#define ROOM_FOR_AN_OBJECT              128u            /* CWStringArray has 16 bytes, CLimitationMapping 64 */
#define GENUS_CLASS                     1               /* __GENUS: a class, not an instance */

/* The methods, in the order of their names below. */
typedef struct {
    PVOID   (THISCALL *MakeNames)(PVOID names, INT room, INT growth);
    void    (THISCALL *EndNames)(PVOID names);
    INT     (THISCALL *AddName)(PVOID names, LPCWSTR name);
    PVOID   (THISCALL *MakeMapping)(PVOID mapping);
    void    (THISCALL *EndMapping)(PVOID mapping);
    INT     (__cdecl  *MapDecoration)(PVOID names, PVOID mapping);              /* server and namespace */
    PVOID   (THISCALL *ClassPartOf)(WBEM_OBJECT *instance);
    INT     (THISCALL *MapClassPart)(PVOID classPart, LONG flags, PVOID names, PVOID mapping);
    HRESULT (THISCALL *LimitInstance)(WBEM_OBJECT *instance, PVOID mapping, WBEM_OBJECT **limited);
    INT     (THISCALL *MapClass)(WBEM_OBJECT *classObject, LONG flags, PVOID names, PVOID mapping);
    HRESULT (THISCALL *LimitClass)(WBEM_OBJECT *classObject, PVOID mapping, WBEM_OBJECT **limited);
} OBJECT_LIBRARY;
static const LPCSTR kMethodNames[] = {
    "??0CWStringArray@@QAE@HH@Z", "??1CWStringArray@@QAE@XZ", "?Add@CWStringArray@@QAEHPBG@Z",
    "??0CLimitationMapping@@QAE@XZ", "??1CLimitationMapping@@QAE@XZ",
    "?MapLimitation@CDecorationPart@@SAHPAVCWStringArray@@PAVCLimitationMapping@@@Z",
    "?GetClassPart@CWbemInstance@@MAEPAVCClassPart@@XZ",
    "?MapLimitation@CClassPart@@QAEHJPAVCWStringArray@@PAVCLimitationMapping@@@Z",
    "?GetLimitedVersion@CWbemInstance@@QAEJPAVCLimitationMapping@@PAPAV1@@Z",
    "?MapLimitation@CWbemClass@@QAEHJPAVCWStringArray@@PAVCLimitationMapping@@@Z",
    "?GetLimitedVersion@CWbemClass@@QAEJPAVCLimitationMapping@@PAPAV1@@Z",
};
#define METHOD_COUNT (sizeof(kMethodNames) / sizeof(kMethodNames[0]))
_Static_assert(sizeof(OBJECT_LIBRARY) == METHOD_COUNT * sizeof(PVOID), "a name for each method");

/* The library may go and come again as long as the program has no WMI object: each time anew. */
static BOOL FindLibrary(OBJECT_LIBRARY *library)
{
    HMODULE module = GetModuleHandleW(L"wbemcomn.dll");
    PVOID *methods = (PVOID *)library;
    DWORD index;
    if (module == NULL) return FALSE;
    for (index = 0; index < METHOD_COUNT; index++) {
        methods[index] = GetProcAddress(module, kMethodNames[index]);
        if (methods[index] == NULL) return FALSE;
    }
    return TRUE;
}

/* Whether the object is that library's: its table of methods is in it. */
static BOOL IsOfTheLibrary(const WBEM_OBJECT *object)
{
    MEMORY_BASIC_INFORMATION memory;
    return VirtualQuery(object->Methods, &memory, sizeof(memory)) != 0 && memory.AllocationBase == (PVOID)GetModuleHandleW(L"wbemcomn.dll");
}

typedef struct { const LIKE_QUERY *Query; WBEM_OBJECT *Object, *Limited; } SELECTION;

/* The library's methods throw C++ exceptions when there is no memory: a guarded call's. */
static void LimitObject(void *argument)
{
    SELECTION *selection = (SELECTION *)argument;
    ULONGLONG names[ROOM_FOR_AN_OBJECT / sizeof(ULONGLONG)], mapping[ROOM_FOR_AN_OBJECT / sizeof(ULONGLONG)];
    const QUERY_PROPERTY *asked;
    WMI_VALUE genus = { VT_EMPTY_, { 0, 0, 0 }, { 0 } };
    OBJECT_LIBRARY library;
    BOOL isClass, isMapped;
    if (!FindLibrary(&library) || EXWMI_FAILED(selection->Object->Methods->Get(selection->Object, L"__GENUS", 0, &genus, NULL, NULL))) return;
    isClass = genus.Kind == VT_I4_ && genus.Number == GENUS_CLASS;
    library.MakeNames(names, 0, 100);
    for (asked = selection->Query->Asked; asked != NULL; asked = asked->Next) library.AddName(names, asked->Name.Words);
    if (selection->Query->IsLocatable) library.AddName(names, L"__PATH");
    library.MakeMapping(mapping);
    if (isClass) isMapped = library.MapClass(selection->Object, 0, names, mapping);
    else isMapped = library.MapDecoration(names, mapping) && library.MapClassPart(library.ClassPartOf(selection->Object), 0, names, mapping);
    if (isMapped && EXWMI_FAILED(isClass ? library.LimitClass(selection->Object, mapping, &selection->Limited)
                                         : library.LimitInstance(selection->Object, mapping, &selection->Limited))) selection->Limited = NULL;
    library.EndMapping(mapping);
    library.EndNames(names);
}

WBEM_OBJECT *SelectAsked(const LIKE_QUERY *query, WBEM_OBJECT *object)
{
    SELECTION selection = { query, object, NULL };
    if (query->Asked != NULL && (query->Added != NULL || query->HasAll) && IsOfTheLibrary(object) && ExCoreGuardedCall(LimitObject, &selection) == 0 && selection.Limited != NULL) return selection.Limited;
    object->Methods->AddRef(object);
    return object;
}
