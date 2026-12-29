/*===========================================================================
  xpwmiclassestest_like.c -- part "/like": queries with Windows XP's LIKE
                             (modules/exwbem/exwbem_query.c, _condition.c, _select.c and
                             _answers.c on Windows 2000).

  Each check runs on both systems. The table of queries and answers is what Windows XP SP3
  has said. For the queries of chance this file has the rules once more, in its own words:
  on Windows XP the test shows that they are right, on Windows 2000 that they are kept.

    - a class of the test's own with a property of every kind: the pattern's signs, LIKE
      under NOT, AND and OR, properties without a value, wrong queries
    - which properties an answer has when the query names some
    - Windows XP's classes: processes, services, the list of classes
    - the enumerator: several answers at a time, once more from the beginning, copies, its
      security, answers for a sink, another thread
    - a sink: answers, a wrong query, a query that is cancelled, UNSECAPP.EXE between
    - events
    - patterns and texts of chance, alone and from four threads at once
===========================================================================*/
#include "xpwmiclassestest.h"

__declspec(dllimport) HRESULT WINAPI CoQueryProxyBlanket(PVOID, DWORD *, DWORD *, LPWSTR *, DWORD *, DWORD *, PVOID *, DWORD *);
__declspec(dllimport) HRESULT WINAPI CoCopyProxy(PVOID, PVOID *);
__declspec(dllimport) HRESULT WINAPI CoMarshalInterThreadInterfaceInStream(const EXWMI_GUID *, PVOID, PVOID *);
__declspec(dllimport) HRESULT WINAPI CoGetInterfaceAndReleaseStream(PVOID, const EXWMI_GUID *, PVOID *);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD);

#define WBEM_FLAG_ENSURE_LOCATABLE_ 0x100
#define WBEM_FLAG_PROTOTYPE_        2
#define WBEM_E_CALL_CANCELLED_      ((HRESULT)0x80041032L)
#define CLSCTX_INPROC_SERVER_       1u
#define CLSCTX_LOCAL_SERVER_        4u
#define SEMISYNCHRONOUS             (WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_)

static const EXWMI_GUID kIidUnknown =    EXWMI_IID_UNKNOWN;
static const EXWMI_GUID kIidEnumerator = EXWMI_IID_WBEM_ENUMERATOR;
static WBEM_SERVICES *g_items;                  /* the test's namespace */

/*---------------------------------------------------------------------------
  The test's classes.
---------------------------------------------------------------------------*/
static const char kClasses[] =
    "#pragma namespace(\"\\\\\\\\.\\\\root\")\r\n"
    "instance of __Namespace { Name = \"XPWMICLike\"; };\r\n"
    "#pragma namespace(\"\\\\\\\\.\\\\root\\\\XPWMICLike\")\r\n"
    "class XPWMIC_Item\r\n"
    "{\r\n"
    "    [key] uint32 Id;\r\n"
    "    string Text; sint16 Small; uint32 Number; sint64 Big; uint64 Bigger; real32 Narrow; real64 Wide; boolean Truth; datetime Time;\r\n"
    "    char16 Letter; string List[]; XPWMIC_Item ref Other;\r\n"
    "};\r\n"
    "class XPWMIC_More : XPWMIC_Item { string More; };\r\n"
    "class XPWMIC_Chance { [key] uint32 Id; string Text; uint32 Number; };\r\n"
    "instance of XPWMIC_Item\r\n"
    "{\r\n"
    "    Id = 1; Text = \"one\"; Small = -5; Number = 10; Big = -10000000000; Bigger = 18446744073709551615; Narrow = 0.5; Wide = 1.25;\r\n"
    "    Truth = TRUE; Time = \"20261229101500.000000+060\"; Letter = 65; List = {\"one\", \"uno\"};\r\n"
    "};\r\n"
    "instance of XPWMIC_Item\r\n"
    "{\r\n"
    "    Id = 2; Text = \"two\"; Small = 5; Number = 4294967295; Big = 10000000000; Bigger = 1; Narrow = -0.5; Wide = -1.25;\r\n"
    "    Truth = FALSE; Time = \"20250101000000.000000+000\"; Letter = 98; List = {\"two\"}; Other = \"XPWMIC_Item.Id=1\";\r\n"
    "};\r\n"
    "instance of XPWMIC_Item { Id = 3; Text = \"\"; Small = 0; Number = 0; };\r\n"
    "instance of XPWMIC_Item { Id = 4; };\r\n"
    "instance of XPWMIC_Item { Id = 5; Text = \"100%\"; Number = 100; };\r\n"
    "instance of XPWMIC_Item { Id = 6; Text = \"a_b\"; Number = 101; };\r\n"
    "instance of XPWMIC_Item { Id = 7; Text = \"a[b]c\"; Number = 111; };\r\n"
    "instance of XPWMIC_Item { Id = 8; Text = \"C:\\\\Dir\\\\File.txt\"; Number = 7; };\r\n"
    "instance of XPWMIC_Item { Id = 9; Text = \"it's \\\"quoted\\\"\"; Number = 9; };\r\n"
    "instance of XPWMIC_Item { Id = 10; Text = \"ONE hundred one\"; Number = 1100; };\r\n"
    "instance of XPWMIC_Item { Id = 11; Text = \"\\x00C4\\x00D6\\x00DC\\x00E4\\x00F6\\x00FC\\x00DF\"; Number = 11; };\r\n"
    "instance of XPWMIC_Item { Id = 12; Text = \"\\x0430\\x0431\\x0432 \\x0410\\x0411\\x0412\"; Number = 12; };\r\n"
    "instance of XPWMIC_Item { Id = 13; Text = \"a-c^d=e\"; Number = 13; };\r\n"
    "instance of XPWMIC_Item { Id = 14; Text = \"%\"; Number = 14; };\r\n"
    "instance of XPWMIC_More { Id = 20; Text = \"more one\"; More = \"yes\"; Number = 20; };\r\n"
    "instance of XPWMIC_More { Id = 21; Text = \"none\"; More = \"no\"; Number = 21; };\r\n";

static BOOL CompileItems(void)
{
    static const EXWMI_GUID compilerClass = EXWMI_CLSID_MOF_COMPILER, compilerInterface = EXWMI_IID_MOF_COMPILER;
    MOF_COMPILER *compiler;
    MOF_COMPILER_STATUS status;
    HRESULT result = CoCreateInstance(&compilerClass, NULL, CLSCTX_INPROC_SERVER_, &compilerInterface, (PVOID *)&compiler);
    if (!Same("the class compiler", (DWORD)result, 0)) return FALSE;
    memset(&status, 0, sizeof(status));
    result = compiler->Methods->CompileBuffer(compiler, sizeof(kClasses) - 1, (BYTE *)kClasses, NULL, NULL, NULL, NULL, 0, 0, 0, &status);
    Release(compiler);
    if (result != S_OK_) Info("the classes' line", (DWORD)status.FirstLine);
    return Same("the test's classes", (DWORD)(result != S_OK_ ? status.Result : result), 0) &&
           Same("the test's namespace", (DWORD)Connect(L"root\\XPWMICLike", &g_items), 0);
}

static void RemoveItems(BOOL isChecked)
{
    WBEM_SERVICES *root;
    BSTR path = SysAllocString(L"__Namespace.Name=\"XPWMICLike\"");
    HRESULT result = Connect(L"root", &root);
    if (EXWMI_SUCCEEDED(result)) {
        result = root->Methods->DeleteInstance(root, path, 0, NULL, NULL);
        Release(root);
    }
    SysFreeString(path);
    if (isChecked) Same("the namespace is gone", (DWORD)result, 0);
}

/*---------------------------------------------------------------------------
  Questions and answers.
---------------------------------------------------------------------------*/
#define IDS_AT_MOST 100

/* The numbers of the answers, from the smallest on, each once more as often as it came. */
static void ListIds(FOUND *found, LPCWSTR property, WCHAR *text)
{
    DWORD ids[IDS_AT_MOST], count = 0, index, place;
    text[0] = 0;
    for (index = 0; index < found->Count && count < IDS_AT_MOST; index++) {
        DWORD id = NumberIn(found->Object[index], property);
        for (place = count++; place != 0 && ids[place - 1] > id; place--) ids[place] = ids[place - 1];
        ids[place] = id;
    }
    for (index = 0; index < count; index++) {
        if (index != 0) Append(text, L" ");
        AppendNumber(text, ids[index]);
    }
}

/* What Windows XP SP3 has said; "!": it refuses the query (WBEM_E_INVALID_QUERY). */
static const struct { LPCWSTR Condition, Ids; } kQuestions[] = {
    /* the pattern */
    { L"Text LIKE 'one'", L"1" },
    { L"Text LIKE 'ONE'", L"1" },
    { L"Text LIKE '%one%'", L"1 10 20 21" },
    { L"Text LIKE 'one%'", L"1 10" },
    { L"Text LIKE '%one'", L"1 10 20 21" },
    { L"Text LIKE '%'", L"1 2 3 5 6 7 8 9 10 11 12 13 14 20 21" },
    { L"Text LIKE ''", L"3" },
    { L"Text LIKE '%%'", L"1 2 3 5 6 7 8 9 10 11 12 13 14 20 21" },
    { L"Text LIKE '_'", L"14" },
    { L"Text LIKE '___'", L"1 2 6" },
    { L"Text LIKE 'o_e'", L"1" },
    { L"Text LIKE '_n_'", L"1" },
    { L"Text LIKE '[ot]%'", L"1 2 10" },
    { L"Text LIKE '[^ot]%'", L"5 6 7 8 9 11 12 13 14 20 21" },
    { L"Text LIKE '[a-o]%'", L"1 6 7 8 9 10 13 20 21" },
    { L"Text LIKE '[^a-o]%'", L"2 5 11 12 14" },
    { L"Text LIKE '[a=o]%'", L"1 6 7 10 13" },
    { L"Text LIKE '[%]'", L"" },
    { L"Text LIKE '100[%]'", L"" },
    { L"Text LIKE 'a[_]b'", L"6" },
    { L"Text LIKE 'a_b'", L"6" },
    { L"Text LIKE 'a[[]b]c'", L"7" },
    { L"Text LIKE 'a[[]b[]]c'", L"" },
    { L"Text LIKE 'a[b]c'", L"" },
    { L"Text LIKE '[a-'", L"" },
    { L"Text LIKE '[a'", L"" },
    { L"Text LIKE '['", L"" },
    { L"Text LIKE '[]'", L"" },
    { L"Text LIKE '[]]%'", L"" },
    { L"Text LIKE '[^]%'", L"1 2 5 6 7 8 9 10 11 12 13 14 20 21" },
    { L"Text LIKE 'a[-]c%'", L"13" },
    { L"Text LIKE 'a-c[^x]d%'", L"13" },
    { L"Text LIKE '%[z-a]%'", L"" },
    /* a backslash in a query stands for itself when there are two of it */
    { L"Text LIKE 'C:\\\\Dir\\\\%'", L"8" },
    { L"Text LIKE 'C:\\\\\\\\Dir\\\\\\\\%'", L"" },
    { L"Text LIKE '%\\\\%'", L"8" },
    { L"Text LIKE '%\\\\\\\\%'", L"" },
    { L"Text LIKE \"it's%\"", L"9" },
    { L"Text LIKE 'it\\'s%'", L"9" },
    { L"Text LIKE '%\\\"%'", L"!" },
    /* NOT, AND, OR; number 4 has no text */
    { L"NOT Text LIKE '%one%'", L"2 3 5 6 7 8 9 11 12 13 14" },
    { L"NOT (Text LIKE '%one%')", L"2 3 5 6 7 8 9 11 12 13 14" },
    { L"Text NOT LIKE '%one%'", L"!" },
    { L"Text LIKE '%one%' AND Number > 10", L"10 20 21" },
    { L"Text LIKE '%one%' OR Number = 0", L"1 3 10 20 21" },
    { L"(Text LIKE 'o%' OR Text LIKE 't%') AND NOT Id = 2", L"1 10" },
    { L"Text LIKE '%one%' AND Text LIKE 'm%'", L"20" },
    { L"NOT Text LIKE '%'", L"" },
    { L"Text = 'one' OR Text LIKE 'tw%'", L"1 2" },
    /* other kinds: LIKE is "=" there, and what is no such value is a wrong query */
    { L"Number LIKE '1%'", L"!" },
    { L"Number LIKE '10_'", L"!" },
    { L"Number LIKE 10", L"1" },
    { L"Number LIKE '4294967295'", L"2" },
    { L"Small LIKE '-%'", L"!" },
    { L"Small LIKE '5'", L"2" },
    { L"Big LIKE '%000'", L"!" },
    { L"Big LIKE '-%'", L"!" },
    { L"Bigger LIKE '18%'", L"!" },
    { L"Narrow LIKE '%5'", L"!" },
    { L"Wide LIKE '1%'", L"!" },
    { L"Truth LIKE '%'", L"!" },
    { L"Truth LIKE 'TRUE'", L"!" },
    { L"Truth LIKE 'T%'", L"!" },
    { L"Truth LIKE '-1'", L"!" },
    { L"Truth LIKE TRUE", L"!" },
    { L"Time LIKE '2026%'", L"!" },
    { L"Time LIKE '20261229%'", L"!" },
    { L"Letter LIKE 'A'", L"1" },
    { L"Letter LIKE '6%'", L"!" },
    { L"Letter LIKE '%'", L"" },
    { L"Other LIKE '%Id=1'", L"!" },
    { L"Other LIKE '%'", L"!" },
    { L"List LIKE 'one'", L"!" },
    { L"List LIKE '%'", L"!" },
    { L"Nothing LIKE '%'", L"!" },
    /* the other side */
    { L"Text LIKE NULL", L"!" },
    { L"Text LIKE Text", L"1 2 3 5 6 8 9 10 11 12 13 14 20 21" },
    { L"'one' LIKE Text", L"1" },
    { L"'%one%' LIKE Text", L"1 10 20 21" },
    { L"Text LIKE 5", L"" },
    { L"Id LIKE '1%'", L"!" },
    { L"Id LIKE '1_'", L"!" },
    /* WMI's own properties */
    { L"__CLASS LIKE '%More'", L"20 21" },
    { L"__RELPATH LIKE '%=1'", L"1" },
    { L"__PATH LIKE '%=1'", L"1" },
    /* no queries */
    { L"Text LIKE 'one' AND", L"!" },
    { L"Text LIKE", L"!" },
    { L"LIKE 'one'", L"!" },
    { L"Text LIKE one", L"!" },
    { L"Text LIKE '[one'", L"" },
    /* capitals and small letters */
    { L"Text like '%hundred%'", L"10" },
    { L"Text LiKe '%HUNDRED%'", L"10" },
    { L"More LIKE 'y%'", L"!" },
    { L"__THIS ISA 'XPWMIC_More' AND Text LIKE '%one%'", L"!" },
};

static void CheckConditions(void)
{
    static WCHAR query[TEXT_CHARACTERS], ids[TEXT_CHARACTERS];
    static FOUND found;
    DWORD index;
    for (index = 0; index < sizeof(kQuestions) / sizeof(kQuestions[0]); index++) {
        SetText(query, L"SELECT * FROM XPWMIC_Item WHERE ");
        Append(query, kQuestions[index].Condition);
        Find(g_items, query, &found);
        if (kQuestions[index].Ids[0] == '!') {
            CheckNamed(found.Result == WBEM_E_INVALID_QUERY_ && found.Count == 0, "a wrong query:", kQuestions[index].Condition, (DWORD)found.Result);
        } else {
            ListIds(&found, L"Id", ids);
            if (!CheckNamed(found.Result == S_OK_ && lstrcmpW(ids, kQuestions[index].Ids) == 0, "WHERE", kQuestions[index].Condition, found.Count)) {
                InfoText("... the answers", ids);
                InfoText("... Windows XP's", kQuestions[index].Ids);
            }
        }
        Forget(&found);
    }
}

/* Letters beyond the English ones, capitals and small. */
static void CheckLetters(void)
{
    static const struct { LPCWSTR Pattern, Id; } letters[] = {
        { L"%\u00C4%", L"11" }, { L"%\u00FC%", L"11" }, { L"%\u0431\u0412 \u0410%", L"12" }, { L"[\u00E0-\u00E5]%", L"11" }, { L"[\u0430-\u0432]%", L"12" }, { L"\u00C4", L"" }
    };
    static WCHAR query[TEXT_CHARACTERS], ids[TEXT_CHARACTERS];
    static FOUND found;
    DWORD index;
    for (index = 0; index < sizeof(letters) / sizeof(letters[0]); index++) {
        SetText(query, L"SELECT * FROM XPWMIC_Item WHERE Text LIKE '");
        Append(query, letters[index].Pattern);
        Append(query, L"'");
        Find(g_items, query, &found);
        ListIds(&found, L"Id", ids);
        CheckNamed(found.Result == S_OK_ && lstrcmpW(ids, letters[index].Id) == 0, "letters:", letters[index].Pattern, found.Count);
        Forget(&found);
    }
}

static HRESULT AskWith(WBEM_SERVICES *services, LPCWSTR query, LONG flags, WBEM_ENUMERATOR **answers)
{
    BSTR language = SysAllocString(L"WQL"), text = SysAllocString(query);
    HRESULT result;
    *answers = NULL;
    result = services->Methods->ExecQuery(services, language, text, flags, NULL, (PVOID *)answers);
    SysFreeString(text);
    SysFreeString(language);
    return result;
}

/* The names of an object's properties, but WMI's own, one behind the other. */
static void ListProperties(WBEM_OBJECT *object, WCHAR *names)
{
    BSTR name;
    names[0] = 0;
    object->Methods->BeginEnumeration(object, 0x40 /* WBEM_FLAG_NONSYSTEM_ONLY */);
    while (object->Methods->Next(object, 0, &name, NULL, NULL, NULL) == S_OK_) {
        if (names[0] != 0) Append(names, L" ");
        Append(names, name);
        SysFreeString(name);
    }
    object->Methods->EndEnumeration(object);
}

static const struct { LPCWSTR Query; LONG Flags; LPCWSTR Names, Path; } kSelections[] = {
    { L"SELECT Text FROM XPWMIC_Item WHERE Text LIKE 'on_'", 0, L"Text", NULL },
    { L"SELECT Number FROM XPWMIC_Item WHERE Text LIKE 'on_'", 0, L"Number", NULL },
    { L"SELECT Number FROM XPWMIC_Item WHERE Text LIKE 'on_'", WBEM_FLAG_ENSURE_LOCATABLE_, L"Id Number", L"XPWMIC_Item.Id=1" },
    { L"SELECT Id FROM XPWMIC_Item WHERE Text LIKE 'on_'", 0, L"Id", L"XPWMIC_Item.Id=1" },
    { L"SELECT Text, Id FROM XPWMIC_Item WHERE Text LIKE 'on_' AND Small < 0", 0, L"Id Text", L"XPWMIC_Item.Id=1" },
    { L"SELECT More FROM XPWMIC_More WHERE Text LIKE 'non%' OR Number LIKE 21", 0, L"More", NULL },
    { L"SELECT Text FROM XPWMIC_Item WHERE __CLASS LIKE '%More' AND Text LIKE 'non%'", 0, L"Text", NULL },
    { L"SELECT __RELPATH FROM XPWMIC_Item WHERE Text LIKE 'on_'", 0, L"Id", L"XPWMIC_Item.Id=1" },
    { L"SELECT Text FROM XPWMIC_Item WHERE NOT (Text LIKE '%' AND Number != 101)", 0, L"Text", NULL },
};

static void CheckSelections(void)
{
    WCHAR names[TEXT_CHARACTERS];
    DWORD index;
    for (index = 0; index < sizeof(kSelections) / sizeof(kSelections[0]); index++) {
        WBEM_ENUMERATOR *answers;
        WBEM_OBJECT *object = NULL;
        ULONG returned = 0;
        BSTR path;
        HRESULT result = AskWith(g_items, kSelections[index].Query, SEMISYNCHRONOUS | kSelections[index].Flags, &answers);
        if (EXWMI_SUCCEEDED(result)) result = answers->Methods->Next(answers, WBEM_INFINITE_, 1, &object, &returned);
        if (!CheckNamed(result == S_OK_ && returned == 1, "an answer to", kSelections[index].Query, (DWORD)result)) {
            Release(answers);
            continue;
        }
        ListProperties(object, names);
        SameText("... its properties", names, kSelections[index].Names);
        path = TextOf(object, L"__RELPATH");
        if (kSelections[index].Path == NULL) CheckNamed(path == NULL, "... has no path without its key", path, 0);
        else SameText("... its path", path, kSelections[index].Path);
        SysFreeString(path);
        Release(object);
        Release(answers);
    }
}

/*---------------------------------------------------------------------------
  Windows XP's classes.
---------------------------------------------------------------------------*/
static WCHAR Large(WCHAR letter) { return letter >= 'a' && letter <= 'z' ? (WCHAR)(letter - 0x20) : letter; }

/* The rules of the pattern. A set nothing follows has no character in it: so it is on
   Windows XP. */
static BOOL IsLike(LPCWSTR text, LPCWSTR pattern)
{
    while (*pattern == '%') {
        if (*++pattern == 0) return TRUE;
        if (*pattern == '%') continue;
        for (; *text != 0; text++) if (IsLike(text, pattern)) return TRUE;
        return FALSE;
    }
    if (*pattern == 0 || *text == 0) return *pattern == *text;
    if (*pattern == '[') {
        BOOL isTurned = *++pattern == '^', isIn = FALSE;
        WCHAR letter = Large(*text), from = 0;
        for (pattern += isTurned; *pattern != 0 && *pattern != ']'; pattern++) {
            if (*pattern == '-' && from != 0) {
                if (pattern[1] == 0 || pattern[1] == ']') continue;
                pattern++;
                isIn |= letter >= from && letter <= Large(*pattern);
            } else {
                isIn |= letter == Large(*pattern);
            }
            from = Large(*pattern);
        }
        if (*pattern != 0) pattern++;
        return (isIn && *pattern != 0) != isTurned && IsLike(text + 1, pattern);
    }
    return (*pattern == '_' || Large(*pattern) == Large(*text)) && IsLike(text + 1, pattern + 1);
}

/* The texts of answers in their alphabetical order: the service has none for its answers. */
typedef struct { DWORD Count; BSTR Text[FOUND_AT_MOST]; } TEXT_LIST;

/* `text` is the list's from now on. */
static void AddText(TEXT_LIST *list, BSTR text)
{
    DWORD at = list->Count++;
    for (; at != 0 && lstrcmpiW(list->Text[at - 1], text) > 0; at--) list->Text[at] = list->Text[at - 1];
    list->Text[at] = text;
}

static BOOL AreSame(const TEXT_LIST *left, const TEXT_LIST *right)
{
    DWORD index;
    for (index = 0; index < left->Count && index < right->Count; index++) if (lstrcmpiW(left->Text[index], right->Text[index]) != 0) return FALSE;
    return left->Count == right->Count;
}

static void InfoList(const char *name, const TEXT_LIST *list)
{
    static WCHAR line[TEXT_CHARACTERS];
    DWORD index;
    line[0] = 0;
    for (index = 0; index < list->Count && Length(line) < TEXT_CHARACTERS - 200; index++) { Append(line, list->Text[index]); Append(line, L" "); }
    InfoText(name, line);
}

static void ForgetTexts(TEXT_LIST *list) { while (list->Count != 0) SysFreeString(list->Text[--list->Count]); }

/* Everything `all` finds, looked at with this file's rules, against what the service finds. */
static void CheckClass(LPCWSTR all, LPCWSTR property, LPCWSTR pattern, LPCWSTR like, DWORD least)
{
    static TEXT_LIST wanted, got;
    static FOUND found;
    DWORD index, others = 0;
    Find(g_cimv2, all, &found);
    for (index = 0; index < found.Count; index++) {
        BSTR text = TextOf(found.Object[index], property);
        if (text != NULL && IsLike(text, pattern)) {
            AddText(&wanted, text);
        } else {
            others++;
            SysFreeString(text);
        }
    }
    Forget(&found);
    Find(g_cimv2, like, &found);
    for (index = 0; index < found.Count; index++) {
        BSTR text = TextOf(found.Object[index], property);
        if (text != NULL) AddText(&got, text);
    }
    if (!CheckNamed(found.Result == S_OK_ && wanted.Count >= least && others != 0 && AreSame(&got, &wanted), "", like, found.Count)) {
        InfoList("... all of them", &wanted);
        InfoList("... the answers", &got);
    }
    Forget(&found);
    ForgetTexts(&wanted);
    ForgetTexts(&got);
}

static void CheckClassesOfWindows(void)
{
    WBEM_OBJECT *object;
    CheckClass(L"SELECT * FROM Win32_Process", L"Name", L"s%", L"SELECT * FROM Win32_Process WHERE Name LIKE 's%'", 4);
    CheckClass(L"SELECT * FROM Win32_Process", L"Name", L"%[ch]%.exe", L"SELECT Handle, Name FROM Win32_Process WHERE Name LIKE '%[ch]%.exe'", 3);
    CheckClass(L"SELECT * FROM Win32_Service WHERE State = 'Running'", L"Name", L"_[a-m]%",
               L"SELECT * FROM Win32_Service WHERE Name LIKE '_[a-m]%' AND State = 'Running'", 2);
    CheckClass(L"SELECT * FROM meta_class WHERE __this ISA 'CIM_LogicalDevice'", L"__CLASS", L"Win32_[a-m]%",
               L"SELECT * FROM meta_class WHERE __this ISA 'CIM_LogicalDevice' AND __CLASS LIKE 'Win32_[a-m]%'", 10);
    CheckClass(L"SELECT * FROM meta_class WHERE __this ISA 'CIM_LogicalDevice'", L"__SUPERCLASS", L"CIM_%Controller",
               L"SELECT * FROM meta_class WHERE __this ISA 'CIM_LogicalDevice' AND __SUPERCLASS LIKE 'CIM_%Controller'", 3);
    CheckClass(L"SELECT * FROM meta_class WHERE __DYNASTY = '__SystemClass'", L"__CLASS", L"__%Event", L"SELECT * FROM meta_class WHERE __CLASS LIKE '__%Event' AND __DYNASTY = '__SystemClass'", 5);
    object = FindOne(g_cimv2, L"SELECT Name FROM Win32_Process WHERE Name LIKE 'xpwmic%' AND Priority > 1");
    if (Check(object != NULL, "this program", 0)) {
        WCHAR names[TEXT_CHARACTERS];
        ListProperties(object, names);
        SameText("... its properties", names, L"Name");
    }
    Release(object);
}

/*---------------------------------------------------------------------------
  The enumerator.
---------------------------------------------------------------------------*/
#define TEN_ANSWERS L"SELECT * FROM XPWMIC_Item WHERE Text LIKE '%' AND Id < 12"

static DWORD Count(WBEM_ENUMERATOR *answers, ULONG atOnce, HRESULT *result)
{
    WBEM_OBJECT *objects[50];
    DWORD count = 0;
    ULONG returned;
    do {
        returned = 0;
        *result = answers->Methods->Next(answers, WBEM_INFINITE_, atOnce, objects, &returned);
        count += returned;
        while (returned != 0) Release(objects[--returned]);
    } while (*result == S_OK_);
    return count;
}

static void CheckSecurity(WBEM_ENUMERATOR *answers)
{
    DWORD authentication = 0, authorization = 0, level = 0, impersonation = 0;
    COM_UNKNOWN *identity = NULL, *again = NULL;
    WBEM_ENUMERATOR *copy = NULL;
    HRESULT result;
    Same("CoSetProxyBlanket", (DWORD)CoSetProxyBlanket(answers, 10, 0, NULL, 6, 3, NULL, 0), 0);
    Same("CoQueryProxyBlanket", (DWORD)CoQueryProxyBlanket(answers, &authentication, &authorization, NULL, &level, &impersonation, NULL, NULL), 0);
    Check(authentication == 10 && level == 6 && impersonation == 3, "... what has been set", authentication << 16 | level << 8 | impersonation);
    if (Same("CoCopyProxy", (DWORD)CoCopyProxy(answers, (PVOID *)&copy), 0)) {
        Same("... the copy has answers", Count(copy, 7, &result), 10);
        Same("... they are the same ones", Count(answers, 7, &result), 0);
        Release(copy);
    }
    Same("its identity", (DWORD)answers->Methods->QueryInterface(answers, &kIidUnknown, (PVOID *)&identity), 0);
    answers->Methods->QueryInterface(answers, &kIidUnknown, (PVOID *)&again);
    Check(identity != NULL && identity == again, "... is always the same", 0);
    Release(identity);
    Release(again);
}

static DWORD WINAPI CountInAnotherThread(PVOID stream)
{
    WBEM_ENUMERATOR *answers = NULL;
    HRESULT result;
    DWORD count = 1000;
    CoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    result = CoGetInterfaceAndReleaseStream(stream, &kIidEnumerator, (PVOID *)&answers);
    if (EXWMI_SUCCEEDED(result)) {
        count = Count(answers, 3, &result);
        Release(answers);
    }
    CoUninitialize();
    return count;
}

/* How many ends of a call without an error, one more for each answer. */
static void CheckNextAsync(WBEM_ENUMERATOR *answers)
{
    TEST_SINK *sink = MakeSink(NULL, NULL);
    HRESULT result = answers->Methods->NextAsync(answers, 4, sink);
    if (Same("NextAsync", (DWORD)result, 0)) {
        Same("... has come to its end", (DWORD)WaitForSink(sink, 20000), 0);
        Same("... with as many answers", (DWORD)sink->Objects, 4);
    }
    Release(sink);
    sink = MakeSink(NULL, NULL);
    result = answers->Methods->NextAsync(answers, 100, sink);
    if (Same("NextAsync for more than there are", (DWORD)result, 0)) {
        Same("... has come to its end", (DWORD)WaitForSink(sink, 20000), WBEM_S_FALSE_);
        Same("... with the rest", (DWORD)sink->Objects, 6);
    }
    Release(sink);
}

static void CheckEnumerator(void)
{
    WBEM_ENUMERATOR *answers, *copy = NULL;
    WBEM_OBJECT *objects[4] = { NULL };
    ULONG returned = 0;
    HRESULT result;
    DWORD count, code = 0, waits = 0;
    PVOID stream;
    HANDLE thread;

    if (!Same("a query for ten answers", (DWORD)AskWith(g_items, TEN_ANSWERS, 0, &answers), 0)) return;
    Same("one after the other", Count(answers, 1, &result), 10);
    Same("... and no more", (DWORD)result, WBEM_S_FALSE_);
    Same("from the beginning", (DWORD)answers->Methods->Reset(answers), 0);
    Same("all at once", Count(answers, 50, &result), 10);
    answers->Methods->Reset(answers);
    result = answers->Methods->Next(answers, WBEM_INFINITE_, 3, objects, &returned);
    Check(result == S_OK_ && returned == 3, "three", returned);
    while (returned != 0) Release(objects[--returned]);
    Same("a copy of the enumerator", (DWORD)answers->Methods->Clone(answers, &copy), 0);
    if (copy != NULL) {
        Same("... goes on from there", Count(copy, 4, &result), 7);
        Release(copy);
    }
    Same("two are left out", (DWORD)answers->Methods->Skip(answers, WBEM_INFINITE_, 2), 0);
    Same("... five are left", Count(answers, 4, &result), 5);
    Same("more than there are", (DWORD)answers->Methods->Skip(answers, WBEM_INFINITE_, 2), WBEM_S_FALSE_);
    answers->Methods->Reset(answers);
    CheckSecurity(answers);
    answers->Methods->Reset(answers);
    CheckNextAsync(answers);
    answers->Methods->Reset(answers);
    if (Same("on the way to another thread", (DWORD)CoMarshalInterThreadInterfaceInStream(&kIidEnumerator, answers, &stream), 0)) {
        thread = CreateThread(NULL, 0, CountInAnotherThread, stream, 0, NULL);
        WaitForSingleObject(thread, 30000);
        GetExitCodeThread(thread, &code);
        CloseHandle(thread);
        Same("... its answers", code, 10);
    }
    result = answers->Methods->Next(answers, WBEM_INFINITE_, 1, objects, NULL);
    Check(EXWMI_FAILED(result), "no place for the number of answers", (DWORD)result);
    Release(answers);

    /* without waiting */
    AskWith(g_items, TEN_ANSWERS, SEMISYNCHRONOUS, &answers);
    for (count = 0; waits < 500; ) {
        returned = 0;
        result = answers->Methods->Next(answers, 0, 4, objects, &returned);
        count += returned;
        while (returned != 0) Release(objects[--returned]);
        if (result == WBEM_S_TIMEDOUT_) { waits++; Sleep(20); }
        else if (result != S_OK_) break;
    }
    Same("without waiting", count, 10);
    Same("... to the end", (DWORD)result, WBEM_S_FALSE_);
    Release(answers);
    result = AskWith(g_items, L"SELECT Text FROM XPWMIC_Item WHERE Number LIKE 'x%'", 0, &answers);
    Same("a wrong query that is waited for", (DWORD)result, WBEM_E_INVALID_QUERY_);
    Release(answers);
    result = AskWith(g_items, L"SELECT Text FROM XPWMIC_Item WHERE Text LIKE 'x%'", WBEM_FLAG_PROTOTYPE_, &answers);
    if (Same("the class of the answers", (DWORD)result, 0)) {
        result = answers->Methods->Next(answers, WBEM_INFINITE_, 1, objects, &returned);
        if (Check(result == S_OK_ && returned == 1, "... is one object", (DWORD)result)) {
            WCHAR names[TEXT_CHARACTERS];
            ListProperties(objects[0], names);
            SameText("... with these properties", names, L"Text");
            Same("... a class", NumberIn(objects[0], L"__GENUS"), 1);
            Release(objects[0]);
        }
        Release(answers);
    }
}

/*---------------------------------------------------------------------------
  Sinks.
---------------------------------------------------------------------------*/
typedef struct _UNSECURED_APARTMENT UNSECURED_APARTMENT;                /* IUnsecuredApartment */
typedef struct {
    EXWMI_UNKNOWN_METHODS(UNSECURED_APARTMENT);
    HRESULT (WINAPI *CreateObjectStub)(UNSECURED_APARTMENT *self, PVOID object, COM_UNKNOWN **stub);
} UNSECURED_APARTMENT_METHODS;
struct _UNSECURED_APARTMENT { const UNSECURED_APARTMENT_METHODS *Methods; };

/* The sink as a program gives it that takes no calls itself: behind one in UNSECAPP.EXE. */
static PVOID BehindUnsecapp(TEST_SINK *sink)
{
    static const EXWMI_GUID apartmentClass = { 0x49BD2028, 0x1523, 0x11D1, { 0xAD, 0x79, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
    static const EXWMI_GUID apartmentInterface = { 0x1CFABA8C, 0x1523, 0x11D1, { 0xAD, 0x79, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
    static const EXWMI_GUID sinkInterface = EXWMI_IID_WBEM_OBJECT_SINK;
    UNSECURED_APARTMENT *apartment;
    COM_UNKNOWN *stub = NULL;
    PVOID behind = NULL;
    HRESULT result = CoCreateInstance(&apartmentClass, NULL, CLSCTX_LOCAL_SERVER_, &apartmentInterface, (PVOID *)&apartment);
    if (!Same("UNSECAPP.EXE", (DWORD)result, 0)) return NULL;
    result = apartment->Methods->CreateObjectStub(apartment, sink, &stub);
    if (EXWMI_SUCCEEDED(result)) result = stub->Methods->QueryInterface(stub, &sinkInterface, &behind);
    Same("... has a sink for this one", (DWORD)result, 0);
    Release(stub);
    Release(apartment);
    return behind;
}

static HRESULT AskWithSink(WBEM_SERVICES *services, LPCWSTR query, PVOID sink, BOOL isForEvents)
{
    BSTR language = SysAllocString(L"WQL"), text = SysAllocString(query);
    HRESULT result = isForEvents ? services->Methods->ExecNotificationQueryAsync(services, language, text, 0, NULL, sink)
                                 : services->Methods->ExecQueryAsync(services, language, text, 0, NULL, sink);
    SysFreeString(text);
    SysFreeString(language);
    return result;
}

static void PutItem(DWORD id, LPCWSTR text)
{
    WBEM_OBJECT *class = GetOne(g_items, L"XPWMIC_Item"), *item = NULL;
    HRESULT result = class != NULL ? class->Methods->SpawnInstance(class, 0, &item) : WBEM_E_NOT_FOUND_;
    if (EXWMI_SUCCEEDED(result)) {
        PutNumber(item, L"Id", id);
        PutText(item, L"Text", text);
        result = g_items->Methods->PutInstance(g_items, item, 0, NULL, NULL);
    }
    if (EXWMI_FAILED(result)) Same("a new object", (DWORD)result, 0);
    Release(item);
    Release(class);
}

static void CheckSinks(void)
{
    static const char *const names[] = { "a sink:", "a sink behind UNSECAPP.EXE:" };
    int way;
    for (way = 0; way < 2; way++) {
        TEST_SINK *sink = MakeSink(NULL, NULL);
        PVOID passed = way == 0 ? (PVOID)sink : BehindUnsecapp(sink);
        HRESULT result;
        if (passed == NULL) {
            Release(sink);
            continue;
        }
        result = AskWithSink(g_items, TEN_ANSWERS, passed, FALSE);
        CheckNamed(result == S_OK_, names[way], L"it is asked", (DWORD)result);
        result = WaitForSink(sink, 20000);
        CheckNamed(result == S_OK_, names[way], L"the end", (DWORD)result);
        CheckNamed(sink->Objects == 10, names[way], L"the answers", (DWORD)sink->Objects);
        if (way != 0) Release(passed);
        Release(sink);

        sink = MakeSink(NULL, NULL);
        passed = way == 0 ? (PVOID)sink : BehindUnsecapp(sink);
        result = AskWithSink(g_items, L"SELECT * FROM XPWMIC_Item WHERE Number LIKE 'x%'", passed, FALSE);
        if (EXWMI_SUCCEEDED(result)) result = WaitForSink(sink, 20000);
        CheckNamed(result == WBEM_E_INVALID_QUERY_ && sink->Objects == 0, names[way], L"a wrong query", (DWORD)result);
        if (way != 0) Release(passed);
        Release(sink);

        sink = MakeSink(NULL, NULL);
        passed = way == 0 ? (PVOID)sink : BehindUnsecapp(sink);
        result = AskWithSink(g_items, L"SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA 'XPWMIC_Item' AND TargetInstance.Text LIKE 'new%'", passed, TRUE);
        CheckNamed(result == S_OK_, names[way], L"it listens", (DWORD)result);
        Sleep(500);
        PutItem(100, L"new one");
        PutItem(101, L"an old one");
        PutItem(102, L"NEW");
        Sleep(3000);
        CheckNamed(sink->Objects == 2, names[way], L"the events", (DWORD)sink->Objects);
        result = g_items->Methods->CancelAsyncCall(g_items, passed);
        CheckNamed(result == S_OK_, names[way], L"it has heard enough", (DWORD)result);
        result = WaitForSink(sink, 20000);
        CheckNamed(result == WBEM_E_CALL_CANCELLED_, names[way], L"... and is told so", (DWORD)result);
        PutItem(103, L"new too");
        Sleep(1500);
        CheckNamed(sink->Objects == 2, names[way], L"... and hears no more", (DWORD)sink->Objects);
        if (way != 0) Release(passed);
        Sleep(500);
        CheckNamed(sink->References == 1, names[way], L"nobody has it any more", (DWORD)sink->References);
        Release(sink);
        {
            FOUND found;
            DWORD index;
            Find(g_items, L"SELECT * FROM XPWMIC_Item WHERE Id >= 100", &found);
            for (index = 0; index < found.Count; index++) {
                BSTR path = TextOf(found.Object[index], L"__RELPATH");
                g_items->Methods->DeleteInstance(g_items, path, 0, NULL, NULL);
                SysFreeString(path);
            }
            Forget(&found);
        }
    }
}

/*---------------------------------------------------------------------------
  Events, one after the other.
---------------------------------------------------------------------------*/
static HRESULT Listen(LPCWSTR query, WBEM_ENUMERATOR **events)
{
    BSTR language = SysAllocString(L"WQL"), text = SysAllocString(query);
    HRESULT result;
    *events = NULL;
    result = g_cimv2->Methods->ExecNotificationQuery(g_cimv2, language, text, SEMISYNCHRONOUS, NULL, (PVOID *)events);
    SysFreeString(text);
    SysFreeString(language);
    return result;
}

static void CheckEventQueries(void)
{
    /* `Alike`: the same without LIKE, when the two systems have different errors for it. */
    static const struct { LPCWSTR Query; HRESULT Result; LPCWSTR Alike; } wrong[] = {
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Nothing LIKE 'x%'", WBEM_E_NOT_FOUND_, NULL },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Priority LIKE 'x%'", 0,
          L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Priority >= 'x%'" },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance LIKE 'x%'", WBEM_E_NOT_SUPPORTED_, NULL },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name LIKE", (HRESULT)0x80041058L, NULL },
    };
    WBEM_ENUMERATOR *events;
    WBEM_OBJECT *event = NULL, *process;
    ULONG returned = 0;
    DWORD index, processId = 0, begun;
    HANDLE child;
    HRESULT result;
    for (index = 0; index < sizeof(wrong) / sizeof(wrong[0]); index++) {
        HRESULT expected = wrong[index].Result;
        if (wrong[index].Alike != NULL) {
            expected = Listen(wrong[index].Alike, &events);
            Release(events);
        }
        result = Listen(wrong[index].Query, &events);
        CheckNamed(EXWMI_FAILED(result) && result == expected, "nobody can listen to", wrong[index].Query, (DWORD)result);
        Release(events);
    }
    result = Listen(L"SELECT TargetInstance FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name LIKE 'xpwm_c%.exe'", &events);
    if (!Same("the processes that begin", (DWORD)result, 0)) return;
    begun = GetTickCount();
    result = events->Methods->Next(events, 2000, 1, &event, &returned);
    Check(result == WBEM_S_TIMEDOUT_ && returned == 0, "... none for two seconds", (DWORD)result);
    begun = GetTickCount() - begun;
    Check(begun >= 1900 && begun < 4000, "... and no longer", begun);
    child = StartSelf(L"/wait 4000", &processId);
    result = events->Methods->Next(events, 15000, 1, &event, &returned);
    if (Check(result == S_OK_ && returned == 1, "... this program", (DWORD)result)) {
        WCHAR names[TEXT_CHARACTERS];
        process = HeldObject(event, L"TargetInstance", 0);
        if (process != NULL) Same("... the one that was started", NumberIn(process, L"ProcessId"), processId);
        ListProperties(event, names);
        SameText("... the event's properties", names, L"TargetInstance");
        Release(process);
        Release(event);
    }
    WaitForSingleObject(child, 20000);
    CloseHandle(child);
    Release(events);
}

/* Events that are not given one by one but counted, which the service does. */
static void CheckCountedEvents(void)
{
    WBEM_ENUMERATOR *events;
    WBEM_OBJECT *event = NULL, *first;
    ULONG returned = 0;
    HANDLE programs[2];
    DWORD index, processId;
    HRESULT result = Listen(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name LIKE 'xpwm_c%.exe' "
                            L"GROUP WITHIN 6 HAVING NumberOfEvents > 1", &events);
    if (!Same("the processes that begin, counted", (DWORD)result, 0)) return;
    Sleep(3000);
    for (index = 0; index < 2; index++) programs[index] = StartSelf(L"/wait 4000", &processId);
    result = events->Methods->Next(events, 30000, 1, &event, &returned);
    if (Check(result == S_OK_ && returned == 1, "... are told", (DWORD)result)) {
        Same("... how many", NumberIn(event, L"NumberOfEvents"), 2);
        first = HeldObject(event, L"Representative", 0);
        if (Check(first != NULL, "... with one of them", 0)) {
            WBEM_OBJECT *process = HeldObject(first, L"TargetInstance", 0);
            BSTR name = process != NULL ? TextOf(process, L"Name") : NULL;
            CheckNamed(name != NULL && IsLike(name, L"xpwm_c%.exe"), "... a process like that", name, 0);
            SysFreeString(name);
            Release(process);
        }
        Release(first);
        Release(event);
    }
    for (index = 0; index < 2; index++) {
        WaitForSingleObject(programs[index], 20000);
        CloseHandle(programs[index]);
    }
    Release(events);
}

/*---------------------------------------------------------------------------
  Chance.
---------------------------------------------------------------------------*/
#define CHANCE_ITEMS            60
#define CHANCE_THREADS          4
#define QUERIES_ALONE           250
#define QUERIES_OF_A_THREAD     100
static WCHAR g_texts[CHANCE_ITEMS][12];         /* the objects' texts; the first has none */

static DWORD Random(DWORD *seed, DWORD below)
{
    *seed = *seed * 214013u + 2531011u;
    return (*seed >> 16 & 0x7FFF) % below;
}

static void PutChanceItems(void)
{
    static const WCHAR letters[] = L"abcABC-^]_% ";
    WBEM_OBJECT *class = GetOne(g_items, L"XPWMIC_Chance");
    DWORD seed = 1, id, index, length, put = 0;
    if (!Check(class != NULL, "the class for texts of chance", 0)) return;
    for (id = 0; id < CHANCE_ITEMS; id++) {
        WBEM_OBJECT *item = NULL;
        length = Random(&seed, 7);
        for (index = 0; index < length; index++) g_texts[id][index] = letters[Random(&seed, 12)];
        if (length != 0 && g_texts[id][length - 1] == ' ') g_texts[id][length - 1] = 'a';
        class->Methods->SpawnInstance(class, 0, &item);
        PutNumber(item, L"Id", id);
        PutNumber(item, L"Number", id % 7);
        if (id != 0) PutText(item, L"Text", g_texts[id]);
        if (g_items->Methods->PutInstance(g_items, item, 0, NULL, NULL) == S_OK_) put++;
        Release(item);
    }
    Same("texts of chance", put, CHANCE_ITEMS);
    Release(class);
}

static void PatternOfChance(DWORD *seed, WCHAR *pattern)
{
    static const LPCWSTR parts[] = { L"%", L"%", L"_", L"a", L"b", L"C", L"A", L"-", L"^", L"]", L" ", L"[ab]", L"[^a]", L"[a-c]", L"[^b-]", L"[%_]", L"[-a]", L"[c-a]", L"[^]", L"[]", L"[a" };
    DWORD count = Random(seed, 5) + 1;
    pattern[0] = 0;
    while (count-- != 0) Append(pattern, parts[Random(seed, sizeof(parts) / sizeof(parts[0]))]);
}

/* One thread's. */
typedef struct {
    WBEM_SERVICES *Services;
    DWORD          Seed, Queries, Wrong, Answers;
    WCHAR          FirstWrong[TEXT_CHARACTERS];
    WCHAR          Query[TEXT_CHARACTERS], Pattern[TEXT_CHARACTERS], Other[TEXT_CHARACTERS], Ids[TEXT_CHARACTERS], Wanted[TEXT_CHARACTERS];
    FOUND          Found;
} CHANCE;

/* One query: a pattern alone, turned round, or with something else. */
static void AskByChance(CHANCE *chance)
{
    WCHAR *query = chance->Query, *first = chance->Pattern, *second = chance->Other, *ids = chance->Ids, *wanted = chance->Wanted;
    DWORD form = Random(&chance->Seed, 6), number = Random(&chance->Seed, 7), id;
    FOUND *found = &chance->Found;
    PatternOfChance(&chance->Seed, first);
    PatternOfChance(&chance->Seed, second);
    SetText(query, form == 5 ? L"SELECT Id FROM XPWMIC_Chance WHERE " : L"SELECT * FROM XPWMIC_Chance WHERE ");
    Append(query, form == 1 ? L"NOT Text LIKE '" : L"Text LIKE '");
    Append(query, first);
    Append(query, L"'");
    if (form == 2 || form == 3) {
        Append(query, form == 2 ? L" AND Number != " : L" OR Number = ");
        AppendNumber(query, number);
    } else if (form == 4) {
        Append(query, L" AND NOT (Number = ");
        AppendNumber(query, number);
        Append(query, L" OR Text LIKE '");
        Append(query, second);
        Append(query, L"')");
    }
    wanted[0] = 0;
    for (id = 0; id < CHANCE_ITEMS; id++) {
        BOOL hasText = id != 0, isLike = hasText && IsLike(g_texts[id], first), isAnswer = isLike;
        if (form == 1) isAnswer = hasText && !isLike;
        if (form == 2) isAnswer = isLike && id % 7 != number;
        if (form == 3) isAnswer = isLike || id % 7 == number;
        if (form == 4) isAnswer = isLike && id % 7 != number && !IsLike(g_texts[id], second);
        if (!isAnswer) continue;
        if (wanted[0] != 0) Append(wanted, L" ");
        AppendNumber(wanted, id);
    }
    Find(chance->Services, query, found);
    ListIds(found, L"Id", ids);
    chance->Queries++;
    chance->Answers += found->Count;
    if (found->Result != S_OK_ || lstrcmpW(ids, wanted) != 0) {
        if (chance->Wrong++ == 0) {
            SetText(chance->FirstWrong, query);
            Append(chance->FirstWrong, L" = ");
            Append(chance->FirstWrong, ids);
            Append(chance->FirstWrong, L", not ");
            Append(chance->FirstWrong, wanted);
        }
    }
    Forget(found);
}

static DWORD WINAPI AskInThread(PVOID parameter)
{
    CHANCE *chance = (CHANCE *)parameter;
    DWORD index;
    CoInitializeEx(NULL, 0);
    if (EXWMI_SUCCEEDED(Connect(L"root\\XPWMICLike", &chance->Services))) {
        for (index = 0; index < QUERIES_OF_A_THREAD; index++) AskByChance(chance);
        Release(chance->Services);
    }
    CoUninitialize();
    return 0;
}

static void CheckChance(void)
{
    static CHANCE chances[CHANCE_THREADS + 1];
    CHANCE *alone = &chances[CHANCE_THREADS];
    HANDLE threads[CHANCE_THREADS];
    DWORD index, asked = 0, wrong = 0;
    PutChanceItems();
    alone->Services = g_items;
    alone->Seed = 20261229;
    for (index = 0; index < QUERIES_ALONE; index++) AskByChance(alone);
    if (!Same("patterns of chance: wrong answers", alone->Wrong, 0)) InfoText("... the first", alone->FirstWrong);
    Check(alone->Answers > QUERIES_ALONE, "... how many answers there were", alone->Answers);
    for (index = 0; index < CHANCE_THREADS; index++) {
        chances[index].Seed = index + 77;
        threads[index] = CreateThread(NULL, 0, AskInThread, &chances[index], 0, NULL);
    }
    WaitForMultipleObjects(CHANCE_THREADS, threads, TRUE, 300000);
    for (index = 0; index < CHANCE_THREADS; index++) {
        CloseHandle(threads[index]);
        asked += chances[index].Queries;
        wrong += chances[index].Wrong;
        if (chances[index].Wrong != 0) InfoText("a thread's first wrong answer", chances[index].FirstWrong);
    }
    Same("four threads at once: queries", asked, CHANCE_THREADS * QUERIES_OF_A_THREAD);
    Same("... wrong answers", wrong, 0);
}

void CheckLike(void)
{
    g_part = "like";
    RemoveItems(FALSE);                         /* what a run that was ended has left */
    if (!CompileItems()) return;
    CheckConditions();
    CheckLetters();
    CheckSelections();
    CheckClassesOfWindows();
    CheckEnumerator();
    CheckSinks();
    CheckEventQueries();
    CheckCountedEvents();
    CheckChance();
    Release(g_items);
    RemoveItems(TRUE);
}
