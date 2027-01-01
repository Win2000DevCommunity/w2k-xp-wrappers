/*===========================================================================
  xpwmiclassestest_again.c -- the part "/again" of XPWMIC.EXE: a provider that fails while many
                              programs ask.

  The provider is XPWMICF.DLL, next to this program (xpwmiclassestest_failingprovider.c). It
  refuses every second call with an error after which the service loads it anew and asks once
  more. Many threads ask it at the same time, and others ask other classes. What must hold:
  every question ends, with all the answers or with the provider's own error, and the service
  is the same process afterwards and answers as before.

  Windows 2000's core puts a request into its queue a second time for this, and has its list
  of requests broken by it (modules/exwbem/exwbem_requestqueue.c): without ExWrapper the
  service stands still or ends within seconds here.
===========================================================================*/
#include "xpwmiclassestest.h"
#include "xpwmiclassestest_again.h"

#define WIDE_OF(text)           L##text
#define WIDE_TEXT(text)         WIDE_OF(text)
#define AGAIN_NAMESPACE         L"root\\XPWMICAgain"
#define SERVER_KEY              L"SOFTWARE\\Classes\\CLSID\\" WIDE_TEXT(FAILING_PROVIDER_CLSID_TEXT)
#define LIBRARY_KEY             SERVER_KEY L"\\InprocServer32"
#define THREADING               L"Both"
#define ASKING_THE_FAILING      16
#define QUESTIONS_AT_ONCE       8
#define ASKING_OTHERS           8
#define ALL_THREADS             (ASKING_THE_FAILING + ASKING_OTHERS)
#define ASKING_MS               20000u
#define LAST_ANSWERS_MS         120000u

static const char kAgainClasses[] =
    "#pragma namespace(\"\\\\\\\\.\\\\root\")\r\n"
    "instance of __Namespace { Name = \"XPWMICAgain\"; };\r\n"
    "#pragma namespace(\"\\\\\\\\.\\\\root\\\\XPWMICAgain\")\r\n"
    "instance of __Win32Provider as $P { Name = \"XpwmicAgain\"; CLSID = \"" FAILING_PROVIDER_CLSID_TEXT "\"; };\r\n"
    "instance of __InstanceProviderRegistration { Provider = $P; SupportsEnumeration = TRUE; };\r\n"
    "[dynamic, provider(\"XpwmicAgain\")] class XPWMIC_Again { [key] sint32 Number; };\r\n";

static BOOL volatile g_isOver;
static LONG volatile g_complete, g_refused, g_wrong, g_others, g_othersWrong;
static HRESULT volatile g_lastWrong;

/*---------------------------------------------------------------------------
  The provider and its class.
---------------------------------------------------------------------------*/
static BOOL PutDefault(LPCWSTR keyName, LPCWSTR valueName, LPCWSTR text)
{
    HKEY key;
    BOOL isPut;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) != 0) return FALSE;
    isPut = RegSetValueExW(key, valueName, 0, REG_SZ_, (const BYTE *)text, (Length(text) + 1) * sizeof(WCHAR)) == 0;
    RegCloseKey(key);
    return isPut;
}

static BOOL RegisterProvider(void)
{
    static WCHAR path[TEXT_CHARACTERS];
    DWORD end = GetModuleFileNameW(NULL, path, TEXT_CHARACTERS);
    while (end != 0 && path[end - 1] != '\\') end--;
    path[end] = 0;
    Append(path, FAILING_LIBRARY);
    InfoText("the provider", path);
    return Check(LoadLibraryW(path) != NULL, "the provider's library", GetLastError()) &&
           Check(PutDefault(LIBRARY_KEY, NULL, path) && PutDefault(LIBRARY_KEY, L"ThreadingModel", THREADING), "its class", 0);
}

static void RemoveAll(void)
{
    WBEM_SERVICES *root;
    BSTR path = SysAllocString(L"__Namespace.Name=\"XPWMICAgain\"");
    HRESULT result = Connect(L"root", &root);
    if (EXWMI_SUCCEEDED(result)) {
        result = root->Methods->DeleteInstance(root, path, 0, NULL, NULL);
        Release(root);
    }
    SysFreeString(path);
    Same("the namespace is gone", (DWORD)result, 0);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, LIBRARY_KEY);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, SERVER_KEY);
}

/*---------------------------------------------------------------------------
  Those who ask.
---------------------------------------------------------------------------*/
static void Count(const FOUND *found)
{
    if (EXWMI_SUCCEEDED(found->Result) && found->Count == ANSWERS_OF_THE_FAILING) InterlockedIncrement(&g_complete);
    else if (found->Result == E_OUTOFMEMORY_ && found->Count == 0) InterlockedIncrement(&g_refused);
    else { g_lastWrong = found->Result; InterlockedIncrement(&g_wrong); }
}

/* Several questions are under way for each thread: more than the service has threads, so that
   some of them always wait in its queue. */
static DWORD WINAPI AskTheFailing(PVOID parameter)
{
    FOUND *found = (FOUND *)HeapAlloc(GetProcessHeap(), 0, sizeof(*found));
    WBEM_ENUMERATOR *answers[QUESTIONS_AT_ONCE];
    WBEM_SERVICES *services = NULL;
    DWORD index;
    (void)parameter;
    CoInitializeEx(NULL, 0);
    if (found == NULL || EXWMI_FAILED(Connect(AGAIN_NAMESPACE, &services))) InterlockedIncrement(&g_wrong);
    while (!g_isOver && services != NULL) {
        for (index = 0; index < QUESTIONS_AT_ONCE; index++) {
            HRESULT result = AskFor(services, L"SELECT * FROM " FAILING_CLASS, &answers[index]);
            if (EXWMI_SUCCEEDED(result)) continue;
            answers[index] = NULL;
            g_lastWrong = result;
            InterlockedIncrement(&g_wrong);
        }
        for (index = 0; index < QUESTIONS_AT_ONCE; index++) {
            if (answers[index] == NULL) continue;
            ReadAnswers(answers[index], found);
            Count(found);
            Forget(found);
        }
    }
    Release(services);
    HeapFree(GetProcessHeap(), 0, found);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI AskOthers(PVOID parameter)
{
    static const LPCWSTR questions[] = { L"SELECT * FROM Win32_OperatingSystem", L"SELECT * FROM Win32_LocalTime", L"SELECT Handle FROM Win32_Process" };
    FOUND *found = (FOUND *)HeapAlloc(GetProcessHeap(), 0, sizeof(*found));
    WBEM_SERVICES *services = NULL;
    DWORD at = (DWORD)(ULONG_PTR)parameter;
    CoInitializeEx(NULL, 0);
    if (found == NULL || EXWMI_FAILED(Connect(L"root\\cimv2", &services))) InterlockedIncrement(&g_othersWrong);
    for (; !g_isOver && services != NULL; at++) {
        Find(services, questions[at % (sizeof(questions) / sizeof(questions[0]))], found);
        InterlockedIncrement(&g_others);
        if (EXWMI_FAILED(found->Result) || found->Count == 0) { g_lastWrong = found->Result; InterlockedIncrement(&g_othersWrong); }
        Forget(found);
    }
    Release(services);
    HeapFree(GetProcessHeap(), 0, found);
    CoUninitialize();
    return 0;
}

/* FALSE: a question has not come back; nothing can be asked any more. */
static BOOL AskAtOnce(void)
{
    HANDLE threads[ALL_THREADS];
    DWORD index, threadId, start;
    BOOL allEnd = TRUE;
    for (index = 0; index < ALL_THREADS; index++)
        threads[index] = CreateThread(NULL, 0, index < ASKING_THE_FAILING ? AskTheFailing : AskOthers, (PVOID)(ULONG_PTR)index, 0, &threadId);
    Sleep(ASKING_MS);
    g_isOver = TRUE;
    start = GetTickCount();
    for (index = 0; index < ALL_THREADS; index++) {
        DWORD passed = GetTickCount() - start;
        if (WaitForSingleObject(threads[index], passed < LAST_ANSWERS_MS ? LAST_ANSWERS_MS - passed : 0) != WAIT_OBJECT_0_) allEnd = FALSE;
        CloseHandle(threads[index]);
    }
    return Check(allEnd, "every question has come to an end", GetTickCount() - start);
}

/*---------------------------------------------------------------------------
  The part.
---------------------------------------------------------------------------*/
static DWORD ProcessOfWmi(void)
{
    WBEM_OBJECT *service = FindOne(g_cimv2, L"SELECT ProcessId FROM Win32_Service WHERE Name='winmgmt'");
    DWORD processId = NumberIn(service, L"ProcessId");
    Release(service);
    return processId;
}

void CheckAskedAgain(void)
{
    DWORD processId;
    g_part = "again";
    if (!RegisterProvider() || !CompileText(kAgainClasses, "a class whose provider fails")) return;
    processId = ProcessOfWmi();
    Check(processId != 0, "the service's process", processId);
    if (!AskAtOnce()) EndTest();
    Check(g_complete > 0, "answers of the failing provider", (DWORD)g_complete);
    Info("questions with its error", (DWORD)g_refused);
    Same("questions with anything else", (DWORD)g_wrong, 0);
    if (g_wrong != 0 || g_othersWrong != 0) Info("the last one", (DWORD)g_lastWrong);
    Check(g_others > 0, "questions to others", (DWORD)g_others);
    Same("... without an answer", (DWORD)g_othersWrong, 0);
    Same("the service is the same process", ProcessOfWmi(), processId);
    RemoveAll();
}
