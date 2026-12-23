/*===========================================================================
  vistaehtest_async.cpp -- the asynchronous-exception part of VISTAEHT.EXE
  (vistaehtest.c): C++ code compiled for structured exceptions too (/EHa:
  clang's -fasync-exceptions), whose FuncInfo lacks the /EHs flag, so
  __CxxFrameHandler3 offers it every exception:

    async-catch-all-seh     catch (...) takes a structured exception
                            (RaiseException)
    async-translator        a _set_se_translator translator turns the
                            structured exception into a C++ object; the
                            catch clause of that type takes it
    async-translator-outer  a frame that does not catch the translated type:
                            the object is destroyed, the structured exception
                            goes on, and the translator is asked again for the
                            frame outside, which catches it; nothing leaks
===========================================================================*/

extern "C" {
    /* Not noexcept: a call that may raise is what moves a function into
       the state of its try block. */
    __declspec(dllimport) void __stdcall RaiseException(unsigned long code, unsigned long flags,
                                                        unsigned long count, const unsigned long *arguments);
    void VistaEhVerdict(int passed, const char *check) noexcept;
    void RunAsyncCxxTests(void);
}

/* The runtime's _set_se_translator (its C++ name names the structure
   _EXCEPTION_POINTERS). */
struct _EXCEPTION_POINTERS;
typedef void (__cdecl *SeTranslator)(unsigned int code, struct _EXCEPTION_POINTERS *pointers);
__declspec(dllimport) SeTranslator __cdecl _set_se_translator(SeTranslator translator);

#define TEST_SEH_CODE        0xE0004322UL
#define TEST_TRANSLATED_CODE 0xE0005555UL

struct Translated {
    static int live;
    static int translatorCalls;
    unsigned int code;
    explicit Translated(unsigned int value) : code(value) { live++; }
    Translated(const Translated &other) : code(other.code) { live++; }
    ~Translated() { live--; }
};
int Translated::live;
int Translated::translatorCalls;

static void __cdecl Translator(unsigned int code, struct _EXCEPTION_POINTERS *)
{
    Translated::translatorCalls++;
    throw Translated(code);
}

static void TestCatchAllSeh(void)
{
    int caught = 0;
    try {
        RaiseException(TEST_SEH_CODE, 0, 0, 0);
    } catch (...) {
        caught = 1;
    }
    VistaEhVerdict(caught == 1, "async-catch-all-seh");
}

static void TestTranslator(void)
{
    unsigned int caughtCode = 0;
    SeTranslator previous = _set_se_translator(Translator);
    Translated::live = 0;
    Translated::translatorCalls = 0;
    try {
        RaiseException(TEST_TRANSLATED_CODE, 0, 0, 0);
    } catch (Translated &caught) {
        caughtCode = caught.code;
    }
    _set_se_translator(previous);
    VistaEhVerdict(caughtCode == TEST_TRANSLATED_CODE && Translated::translatorCalls == 1 && Translated::live == 0,
                   "async-translator");
}

static int g_innerCatchRan;

static void __declspec(noinline) RaiseUncaughtHere(void)
{
    try {
        RaiseException(TEST_TRANSLATED_CODE, 0, 0, 0);
    } catch (int) {
        g_innerCatchRan = 1;
    }
}

static void TestTranslatorOuterFrame(void)
{
    unsigned int caughtCode = 0;
    SeTranslator previous = _set_se_translator(Translator);
    Translated::live = 0;
    Translated::translatorCalls = 0;
    g_innerCatchRan = 0;
    try {
        RaiseUncaughtHere();
    } catch (Translated &caught) {
        caughtCode = caught.code;
    }
    _set_se_translator(previous);
    VistaEhVerdict(caughtCode == TEST_TRANSLATED_CODE && !g_innerCatchRan && Translated::translatorCalls == 2 &&
                       Translated::live == 0,
                   "async-translator-outer");
}

void RunAsyncCxxTests(void)
{
    TestCatchAllSeh();
    TestTranslator();
    TestTranslatorOuterFrame();
}
