/*===========================================================================
  xpwmiclassestest.h -- what the parts of XPWMIC.EXE share: the report's lines
                        and WMI in a few calls (xpwmiclassestest.c).
===========================================================================*/
#ifndef XPWMICLASSESTEST_H
#define XPWMICLASSESTEST_H
#include "exwmi.h"

typedef HANDLE HKEY;

__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, LPVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(VOID);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(VOID);
__declspec(dllimport) DWORD   WINAPI GetVersion(VOID);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(VOID);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(VOID);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(VOID);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(VOID);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, PVOID);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);
__declspec(dllimport) INT     WINAPI lstrcmpW(LPCWSTR, LPCWSTR);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *, LONG, LONG);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, DWORD *);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, DWORD *);
__declspec(dllimport) DWORD   WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetSystemDirectoryW(LPWSTR, UINT);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HKEY *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HKEY, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY);

__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID, DWORD);
__declspec(dllimport) HRESULT WINAPI CoRegisterPSClsid(const EXWMI_GUID *, const EXWMI_GUID *);
__declspec(dllimport) VOID    WINAPI CoUninitialize(VOID);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *, PVOID, DWORD, const EXWMI_GUID *, PVOID *);
__declspec(dllimport) HRESULT WINAPI CoSetProxyBlanket(PVOID, DWORD, DWORD, LPCWSTR, DWORD, DWORD, PVOID, DWORD);
__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR);
__declspec(dllimport) VOID    WINAPI SysFreeString(BSTR);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *);

#define IS_WINDOWS_XP()             ((WORD)GetVersion() == 0x0105)
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define HKEY_LOCAL_MACHINE_         ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                   0x00020019UL
#define KEY_ALL_ACCESS_             0x000F003FUL
#define REG_SZ_                     1u
#define REG_DWORD_                  4u
#define REG_MULTI_SZ_               7u
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define SHARE_READ_WRITE_           3UL
#define OPEN_EXISTING_              3UL
#define CREATE_ALWAYS_              2UL
#define WAIT_OBJECT_0_              0UL
#define WBEM_FLAG_FORWARD_ONLY_     0x20
#define WBEM_FLAG_RETURN_IMMEDIATELY_ 0x10
#define WBEM_INFINITE_              (-1)
#define WBEM_S_TIMEDOUT_            ((HRESULT)0x00040004L)
#define WBEM_E_INVALID_CLASS_       ((HRESULT)0x80041010L)
#define WBEM_E_PROVIDER_NOT_CAPABLE_ ((HRESULT)0x80041024L)

void *memcpy(void *target, const void *source, unsigned int bytes);
void *memset(void *target, int value, unsigned int bytes);

/*---------------------------------------------------------------------------
  The report: one line for a check, whose outcome is returned.
---------------------------------------------------------------------------*/
extern const char *g_part;                      /* which part the checks belong to */
BOOL Check(BOOL passed, const char *check, DWORD value);
DWORD FailedChecks(void);
/* The result's line, and the end of the program: for a check after which nothing can be asked any more. */
void EndTest(void);
BOOL Same(const char *check, DWORD value, DWORD expected);
BOOL SameText(const char *check, LPCWSTR value, LPCWSTR expected);
/* A check about a class or a property, whose name is shown. */
BOOL CheckNamed(BOOL passed, const char *check, LPCWSTR name, DWORD value);
void Info(const char *what, DWORD value);
void InfoText(const char *what, LPCWSTR text);

/*---------------------------------------------------------------------------
  Texts.
---------------------------------------------------------------------------*/
#define TEXT_CHARACTERS 1024
DWORD Length(LPCWSTR text);
void  SetText(WCHAR *text, LPCWSTR value);      /* in a buffer of TEXT_CHARACTERS */
void  Append(WCHAR *text, LPCWSTR more);        /* ... behind what stands there   */
void  AppendNumber(WCHAR *text, DWORD number);
BOOL  Contains(LPCWSTR text, LPCWSTR part);     /* capitals and small letters are the same */
DWORD NumberOf(LPCWSTR digits);
/* What stands behind a switch on the command line, or NULL when it is not there. */
LPCWSTR SwitchValue(LPCWSTR name);
/* A function of a DLL the program does not import. */
FARPROC Function(LPCWSTR module, LPCSTR name);

/*---------------------------------------------------------------------------
  WMI.
---------------------------------------------------------------------------*/
extern WBEM_SERVICES *g_cimv2;                  /* root\cimv2, with this program's identity at "impersonate" */
HRESULT Connect(LPCWSTR namespacePath, WBEM_SERVICES **services);
HRESULT ConnectAtLevel(LPCWSTR namespacePath, DWORD impersonationLevel, WBEM_SERVICES **services);

/* An enumerator needs the identity by itself. */
void GiveIdentity(PVOID proxy);

#define FOUND_AT_MOST 600
typedef struct { WBEM_OBJECT *Object[FOUND_AT_MOST]; DWORD Count, Milliseconds; HRESULT Result; } FOUND;
/* Every answer to a query; the objects are released by Forget. */
void Find(WBEM_SERVICES *services, LPCWSTR query, FOUND *found);
void Forget(FOUND *found);
/* The same in two steps: the question, which comes back at once, and its answers (the enumerator
   is released). */
HRESULT AskFor(WBEM_SERVICES *services, LPCWSTR text, WBEM_ENUMERATOR **answers);
void ReadAnswers(WBEM_ENUMERATOR *answers, FOUND *found);
/* The first answer to a query, the caller's to release, or NULL. */
WBEM_OBJECT *FindOne(WBEM_SERVICES *services, LPCWSTR query);
void Release(PVOID object);                     /* any COM object, or NULL */

/* An object by its path, or NULL. */
WBEM_OBJECT *GetOne(WBEM_SERVICES *services, LPCWSTR path);
/* A property: as a text (freed with SysFreeString; NULL when it has none), as
   a number (0 when it has none), or whether it has a value at all. */
BSTR  TextOf(WBEM_OBJECT *object, LPCWSTR property);
DWORD NumberIn(WBEM_OBJECT *object, LPCWSTR property);
BOOL  HasValue(WBEM_OBJECT *object, LPCWSTR property);
BOOL  HasProperty(WBEM_OBJECT *object, LPCWSTR property);
BOOL  HasMethod(WBEM_OBJECT *classObject, LPCWSTR method);
HRESULT PutText(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR text);
HRESULT PutNumber(WBEM_OBJECT *object, LPCWSTR property, DWORD number);
HRESULT PutTruth(WBEM_OBJECT *object, LPCWSTR property, BOOL isTrue);

/* A new instance of a class of root\cimv2, to be filled in. */
WBEM_OBJECT *NewInstance(LPCWSTR className);
/* A property that holds an object, one that holds a list of one object, one that
   holds a list of any kind (texts, BSTR, belong to it from then on), and one that
   holds bytes. */
void PutObject(WBEM_OBJECT *object, LPCWSTR property, WBEM_OBJECT *held);
void PutListOfOneObject(WBEM_OBJECT *object, LPCWSTR property, WBEM_OBJECT *held);
void PutList(WBEM_OBJECT *object, LPCWSTR property, WORD kind, const void *elements, DWORD bytesOfOne, DWORD count);
void PutBytes(WBEM_OBJECT *object, LPCWSTR property, const BYTE *bytes, DWORD count);
/* An object a property holds; with a list, the one at `place`. The caller's to release, or NULL. */
WBEM_OBJECT *HeldObject(WBEM_OBJECT *object, LPCWSTR property, DWORD place);
/* A list of bytes, copied into a buffer: how many there are, 0 when it has none. */
DWORD BytesIn(WBEM_OBJECT *object, LPCWSTR property, BYTE *buffer, DWORD capacity);

/* A method's call: the class's definition gives the input object to fill in
   (NULL when the method takes nothing); Call answers the method's ReturnValue,
   or the HRESULT when WMI could not call it. */
WBEM_OBJECT *MethodInput(LPCWSTR className, LPCWSTR method);
DWORD Call(LPCWSTR path, LPCWSTR method, WBEM_OBJECT *input, WBEM_OBJECT **output);
/* The same in another namespace than root\cimv2. */
WBEM_OBJECT *MethodInputIn(WBEM_SERVICES *services, LPCWSTR className, LPCWSTR method);
DWORD CallIn(WBEM_SERVICES *services, LPCWSTR path, LPCWSTR method, WBEM_OBJECT *input, WBEM_OBJECT **output);

/* A sink of this program's for the asynchronous methods: counts the objects it
   gets, hands each to a function of the test's, and remembers how it ended. */
typedef struct _TEST_SINK TEST_SINK;                                    /* IWbemObjectSink */
typedef struct {
    EXWMI_UNKNOWN_METHODS(TEST_SINK);
    HRESULT (WINAPI *Indicate)(TEST_SINK *self, LONG count, WBEM_OBJECT **objects);
    HRESULT (WINAPI *SetStatus)(TEST_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object);
} TEST_SINK_METHODS;
#define RESULTS_KEPT                    8
struct _TEST_SINK {
    const TEST_SINK_METHODS *Methods;
    LONG volatile References, Objects;
    HANDLE        Done;                         /* set when the call is over */
    HRESULT       Result;                       /* the last one it has been told, ... */
    HRESULT       Results[RESULTS_KEPT];        /* ... and the first ones, one after the other */
    LONG volatile ResultCount;
    void        (*OnObject)(WBEM_OBJECT *object, PVOID context);
    PVOID         Context;
};
TEST_SINK *MakeSink(void (*onObject)(WBEM_OBJECT *, PVOID), PVOID context);
/* The call's end is waited for; its result, WBEM_S_TIMEDOUT_ when it does not come. */
HRESULT WaitForSink(TEST_SINK *sink, DWORD milliseconds);

/* Switches a privilege of this program on, when the user has it. */
void AllowPrivilege(LPCWSTR name);

/* What the process has that a WQL condition finds: "Name='WinMgmt.exe'". */
typedef struct { DWORD Handles, Kilobytes; } HELD;
HELD HeldBy(LPCWSTR condition);

/* Class definitions put into WMI's database, as mofcomp does. */
BOOL CompileText(const char *definitions, const char *check);

/* This program started once more with other switches. */
HANDLE StartSelf(LPCWSTR arguments, DWORD *processId);

/* The WMI service stopped and started again at once, with the services that need it.
   g_cimv2 is a new connection then; any other one is dead (xpwmiclassestest_services.c). */
BOOL RestartWmi(void);
/* The same with another time after which the service lets go of an event provider nobody listens
   to; `formerTime`: the one there was, the caller's to free, or NULL. */
#define PROVIDER_LET_GO_AFTER   L"00000000000003.000000:000"    /* 3 seconds */
#define PROVIDER_IS_LET_GO_MS   10000                           /* then it is, also on a slow machine */
BOOL RestartWmiWith(LPCWSTR letGoTime, BSTR *formerTime);

/* A permanent subscription's parts, all called SUBSCRIPTION_NAME: a new object, written
   (and released), bound to the filter, and gone again (xpwmiclassestest_consumers.c). */
#define SUBSCRIPTION_NAME           L"XPWMICTest"
WBEM_OBJECT *NewIn(WBEM_SERVICES *services, LPCWSTR className);
HRESULT PutInto(WBEM_SERVICES *services, WBEM_OBJECT *object);
HRESULT Bind(WBEM_SERVICES *services, LPCWSTR consumersClass);
void DeleteBindings(WBEM_SERVICES *services);
void DeleteFrom(WBEM_SERVICES *services, LPCWSTR path);

/* Somebody begins to listen; what he learns: 0, or the error, whichever way it comes. And what
   an event says that the administrators may get, the system among them, or only the account of
   network services, which is nobody here: a security descriptor (xpwmiclassestest_guard.c). */
HRESULT BeginListening(WBEM_SERVICES *services, LPCWSTR text, WBEM_ENUMERATOR **events);
DWORD ProtectionFor(BOOL isForNobodyHere, BYTE *bytes, DWORD room);

/* A file in the Windows folder that a consumer writes: whether it is there, after how many
   seconds, and whether it says what is expected (NULL: anything). */
typedef struct { LPCWSTR FileName; const char *Check; WCHAR Path[TEXT_CHARACTERS]; DWORD Seconds; BOOL IsThere; } MARK;
void PrepareMark(MARK *mark);
BOOL ReadMark(const MARK *mark, WCHAR *content, DWORD capacity);
BOOL LookForMarks(MARK *marks, DWORD count, DWORD seconds);             /* TRUE: all are there */
void CheckMark(MARK *mark, LPCWSTR expected);

/* The clock, and which second it will show in `ahead` seconds. */
typedef struct { WORD Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds; } CLOCK;
__declspec(dllimport) VOID WINAPI GetLocalTime(CLOCK *);
DWORD SecondAhead(DWORD ahead);

/*---------------------------------------------------------------------------
  The parts.
---------------------------------------------------------------------------*/
void CheckDnsConfiguration(void);               /* xpwmiclassestest.c         */
void CheckClasses(void);                        /* xpwmiclassestest_classes.c */
void CheckValues(void);
/* The names in `members`, each a property of the class or, with "()", a method. */
void CheckMembers(WBEM_OBJECT *classObject, LPCWSTR members);
void CheckDrivers(void);                        /* xpwmiclassestest_drivers.c */
DWORD AskDriversOnce(WBEM_SERVICES *drivers, FOUND *found);
void CheckMachine(void);                        /* xpwmiclassestest_machine.c */
DWORD AskMachineOnce(WBEM_SERVICES *drivers, FOUND *found);
void CheckUsbDevices(void);                     /* xpwmiclassestest_usb.c     */
void CheckNetwork(void);                        /* xpwmiclassestest_network.c */
void CheckNetworkAsUser(void);                  /* "/asnetworkuser": started by /network as an ordinary user */
void CheckStrings(void);                        /* xpwmiclassestest_proxy.c   */
void CheckUsers(void);
void CheckAsUser(void);                         /* "/asuser": /users runs the program as an ordinary user */
/* This program run with other switches by an ordinary user, who is made for it and
   removed again; FALSE when it could not. */
BOOL RunAsNewUser(LPCWSTR switches, DWORD *exitCode);
void CheckMethods(void);                        /* xpwmiclassestest_methods.c */
void CheckEvents(void);                         /* xpwmiclassestest_events.c  */
void ListenAndShow(DWORD seconds, LPCWSTR query);
void CheckWhileClassesChange(void);
/* A thread that makes a class in a namespace and deletes it again and again: each time the event system
   builds itself anew. When it does not come to an end, EndClassChanges ends the test. */
typedef struct { LPCWSTR Namespace; HANDLE Thread; BOOL volatile IsOver; LONG volatile Changes; } CLASS_CHANGER;
void BeginClassChanges(CLASS_CHANGER *changer, LPCWSTR namespacePath);
void EndClassChanges(CLASS_CHANGER *changer);
void CheckConsumers(void);                      /* xpwmiclassestest_consumers.c */
void CheckTriggers(void);
void CheckFilters(void);                        /* xpwmiclassestest_filters.c */
void CheckTimes(void);
void CheckPerformance(void);                    /* xpwmiclassestest_performance.c */
void CheckUnderStress(DWORD seconds);           /* xpwmiclassestest_stress.c  */
/* Every process of the providers: ended, or their memory and handles added up. It takes
   the privilege SeDebugPrivilege. */
typedef struct { DWORD Processes, Kilobytes, Handles, ProcessId; } HOSTS;
HOSTS LookAtHosts(BOOL endThem);
void CheckNoCom(void);                          /* xpwmiclassestest_nocom.c  */
DWORD RunAsNoComProgram(LPCWSTR behaviour);     /* xpwmiclassestest_pipe.c: "/nocomprogram", started by /nocom */
void CheckServices(void);                       /* xpwmiclassestest_services.c */
void RunAsService(LPCWSTR behaviour);           /* "/service": one of the services /services has made */
void CheckLike(void);                           /* xpwmiclassestest_like.c */
void CheckSessions(void);                       /* xpwmiclassestest_sessions.c */
void CheckProviders(void);                      /* xpwmiclassestest_providers.c */
void CheckProvidersAsUser(void);                /* ... what /asuser sees of them */
void CheckEventSystem(void);                    /* xpwmiclassestest_eventsystem.c */
void CheckScenarios(void);                      /* xpwmiclassestest_scenarios.c */
void CheckForwarding(void);
void CheckBlocks(void);                         /* xpwmiclassestest_blocks.c */
void CheckAskedAgain(void);                     /* xpwmiclassestest_again.c */
void CheckDecoupled(void);                      /* xpwmiclassestest_decoupled.c */
DWORD RunAsRequester(LPCWSTR line);             /* "/ask": /decoupled has somebody else ask */
DWORD RunAsProgram(LPCWSTR line);               /* xpwmiclassestest_program.c: "/program", started by /decoupled */
COM_UNKNOWN *MakeProgramsProvider(void);        /* ... and the provider such a program has */

#endif /* XPWMICLASSESTEST_H */
