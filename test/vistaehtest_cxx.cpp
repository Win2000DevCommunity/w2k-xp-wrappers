/*===========================================================================
  vistaehtest_cxx.cpp -- the C++ part of VISTAEHT.EXE (vistaehtest.c): C++
  exception handling as a program built for Windows Vista with the system C
  runtime has it. Compiled by clang for the Microsoft ABI with synchronous
  exceptions (/EHs): every function with try/catch or destructors gets a
  FuncInfo of magic 0x19930522 with the /EHs flag, and its registration
  node's handler jumps to msvcrt.dll's __CxxFrameHandler3 -- on Windows
  2000 the augmented msvcrt's forwarder to ExMsvcrt. Throws go through the
  runtime's own _CxxThrowException.

  Every check states standard C++ behavior, which Vista's msvcrt.dll gives:

    cxx-int                 throw 42; catch (int) -> 42
    cxx-catch-by-value      a class with a copy constructor caught by value:
                            the catch object is a copy; every object made is
                            destroyed by the end
    cxx-catch-by-reference  caught by reference: no copy is made
    cxx-base-class          a derived object caught as its base class (by
                            reference, the virtual function of the derived)
    cxx-pointer-adjust      a pointer to an object with two bases caught as a
                            pointer to the second base: the pointer adjusted
    cxx-reference-adjust    the object caught by reference to the second base
    cxx-virtual-base        an object with a virtual base caught as the
                            virtual base by value (located through the
                            virtual base table) and as a class with that
                            virtual base by value (the copy constructor with
                            its "most derived" flag)
    cxx-catch-all           catch (...) takes a double
    cxx-const-pointer       a pointer to const is not caught as a pointer to
                            non-const, and is as a pointer to const
    cxx-rethrow             "throw;" in a catch block: the outer catch block
                            gets the same object, destroyed once, after it
    cxx-throw-in-catch      an exception thrown and caught inside a catch
                            block (catch depth 1); the outer catch block goes
                            on
    cxx-unwind-order        the objects of the frames between the throw and
                            the catch destroyed innermost first
    cxx-uncaught-exception  __uncaught_exception() true in a destructor run
                            by the unwinding, false outside
    cxx-runtime-bad-cast    a failed dynamic_cast to a reference: the
                            runtime's (Windows 2000's) __RTDynamicCast throws
                            bad_cast, caught by this code as bad_cast and
                            as exception, what() its text
    cxx-ehs-skips-seh       a structured exception passes a /EHs catch (...)
                            and reaches the __except around it
    cxx-exception-spec-bad-exception
                            a function whose exception specification lists
                            std::bad_exception (vistaehtest_es.S, Visual C++
                            2003's /d1ESrt data, __CxxFrameHandler2) lets a
                            Widget out: unexpected() runs, its handler throws
                            an int, which the specification does not allow
                            either -- so the caller gets std::bad_exception,
                            what() "bad exception"
    cxx-exception-spec-allowed
                            the same with a specification listing int: the
                            int from unexpected() reaches the caller
===========================================================================*/

/* The runtime's C++ classes (msvcrt.dll exports them) and helpers. */
class __declspec(dllimport) exception {
public:
    exception();
    exception(const char *const &message);
    exception(const exception &other);
    exception &operator=(const exception &other);
    virtual ~exception();
    virtual const char *what() const;
private:
    const char *whatText;
    int freeWhatText;
};

class __declspec(dllimport) bad_cast : public exception {
public:
    bad_cast(const char *const &message);
    bad_cast(const bad_cast &other);
    virtual ~bad_cast();
};

/* What a violated exception specification turns an exception into. */
namespace std {
class bad_exception : public ::exception {
public:
    virtual ~bad_exception();
};
}

/* The runtime's set_unexpected (C++ name). */
typedef void (__cdecl *UnexpectedHandler)(void);
__declspec(dllimport) UnexpectedHandler __cdecl set_unexpected(UnexpectedHandler handler);

extern "C" {
    __declspec(dllimport) bool __cdecl __uncaught_exception(void) noexcept;
    /* Not noexcept: a call that may raise is what moves a function into
       the state of its try block. */
    __declspec(dllimport) void __stdcall RaiseException(unsigned long code, unsigned long flags,
                                                        unsigned long count, const unsigned long *arguments);

    /* vistaehtest.c */
    void VistaEhVerdict(int passed, const char *check) noexcept;
    void VistaEhInfo(const char *name, unsigned long value) noexcept;
    int VistaEhGuardedCall(void (*routine)(void), unsigned long *exceptionCode) noexcept;
    void RunCxxTests(void);

    /* For the structured-exception tests of vistaehtest.c. */
    void ThrowCountedForSeh(void);
    int CountedLive(void) noexcept;
    void CountedReset(void) noexcept;

    /* vistaehtest_es.S: call ThrowWidget under an exception specification
       of std::bad_exception / of int. */
    void EsViolatorBadException(void);
    void EsViolatorAllowsInt(void);
    void ThrowWidget(void);
}

static int StringsEqual(const char *first, const char *second)
{
    while (*first == *second) {
        if (*first == 0)
            return 1;
        first++;
        second++;
    }
    return 0;
}

/*---------------------------------------------------------------------------
  Counted: an exception class that counts what is made and destroyed.
---------------------------------------------------------------------------*/
struct Counted {
    static int constructed;
    static int copied;
    static int destroyed;
    int value;

    explicit Counted(int initial) : value(initial) { constructed++; }
    Counted(const Counted &other) : value(other.value) { copied++; }
    ~Counted() { destroyed++; }
    static void Reset() { constructed = copied = destroyed = 0; }
    static int Live() { return constructed + copied - destroyed; }
};
int Counted::constructed;
int Counted::copied;
int Counted::destroyed;

static void __declspec(noinline) ThrowCounted(int value)
{
    throw Counted(value);
}

static void TestInt(void)
{
    int caught = 0;
    try {
        throw 42;
    } catch (int value) {
        caught = value;
    }
    VistaEhVerdict(caught == 42, "cxx-int");
}

static void TestCatchByValue(void)
{
    int caughtValue = 0, copiesInCatch = 0;
    Counted::Reset();
    try {
        ThrowCounted(5);
    } catch (Counted caught) {
        caughtValue = caught.value;
        copiesInCatch = Counted::copied;
    }
    VistaEhVerdict(caughtValue == 5 && copiesInCatch >= 1 && Counted::Live() == 0, "cxx-catch-by-value");
}

static void TestCatchByReference(void)
{
    int caughtValue = 0, copiesInCatch = -1, liveInCatch = 0;
    Counted::Reset();
    try {
        ThrowCounted(6);
    } catch (Counted &caught) {
        caughtValue = caught.value;
        copiesInCatch = Counted::copied;
        liveInCatch = Counted::Live();
    }
    VistaEhVerdict(caughtValue == 6 && copiesInCatch == 0 && liveInCatch == 1 && Counted::Live() == 0,
                   "cxx-catch-by-reference");
}

/*---------------------------------------------------------------------------
  Class hierarchies.
---------------------------------------------------------------------------*/
struct Base {
    int baseValue;
    Base() : baseValue(10) {}
    virtual ~Base() {}
    virtual int Kind() const { return 1; }
};
struct Derived : Base {
    int derivedValue;
    Derived() : derivedValue(20) {}
    virtual int Kind() const { return 2; }
};

static void TestBaseClass(void)
{
    int kind = 0, baseValue = 0;
    try {
        throw Derived();
    } catch (Base &caught) {
        kind = caught.Kind();
        baseValue = caught.baseValue;
    }
    VistaEhVerdict(kind == 2 && baseValue == 10, "cxx-base-class");
}

struct FirstBase { int first; FirstBase() : first(111) {} };
struct SecondBase { int second; SecondBase() : second(222) {} };
struct TwoBases : FirstBase, SecondBase { int own; TwoBases() : own(333) {} };

static TwoBases g_twoBases;

static void TestPointerAdjust(void)
{
    SecondBase *caught = 0;
    try {
        throw &g_twoBases;
    } catch (SecondBase *pointer) {
        caught = pointer;
    }
    VistaEhVerdict(caught == static_cast<SecondBase *>(&g_twoBases) && caught != (void *)&g_twoBases &&
                       caught->second == 222,
                   "cxx-pointer-adjust");
}

static void TestReferenceAdjust(void)
{
    int second = 0;
    try {
        throw TwoBases();
    } catch (SecondBase &caught) {
        second = caught.second;
    }
    VistaEhVerdict(second == 222, "cxx-reference-adjust");
}

struct VirtualBase {
    int shared;
    VirtualBase() : shared(77) {}
    VirtualBase(const VirtualBase &other) : shared(other.shared) {}
};
struct LeftPart : virtual VirtualBase {
    int left;
    LeftPart() : left(1) {}
    LeftPart(const LeftPart &other) : VirtualBase(other), left(other.left) {}
};
struct RightPart : virtual VirtualBase {
    int right;
    RightPart() : right(2) {}
};
struct Diamond : LeftPart, RightPart {
    int own;
    Diamond() : own(3) {}
};

static void TestVirtualBase(void)
{
    int sharedByValue = 0, sharedThroughLeft = 0, left = 0;
    try {
        Diamond diamond;
        diamond.shared = 78;
        throw diamond;
    } catch (VirtualBase caught) {
        sharedByValue = caught.shared;
    }
    try {
        Diamond diamond;
        diamond.shared = 79;
        throw diamond;
    } catch (LeftPart caught) {
        sharedThroughLeft = caught.shared;
        left = caught.left;
    }
    VistaEhVerdict(sharedByValue == 78 && sharedThroughLeft == 79 && left == 1, "cxx-virtual-base");
}

static void TestCatchAll(void)
{
    int reached = 0;
    try {
        throw 2.5;
    } catch (int) {
        reached = -1;
    } catch (...) {
        reached = 1;
    }
    VistaEhVerdict(reached == 1, "cxx-catch-all");
}

static void TestConstPointer(void)
{
    static const char text[] = "constant";
    int answer = 0;
    try {
        throw static_cast<const char *>(text);
    } catch (char *) {
        answer = -1;
    } catch (const char *caught) {
        answer = StringsEqual(caught, "constant") ? 1 : -2;
    }
    VistaEhVerdict(answer == 1, "cxx-const-pointer");
}

static void TestRethrow(void)
{
    const Counted *innerAddress = 0, *outerAddress = 0;
    int liveInOuter = 0;
    Counted::Reset();
    try {
        try {
            ThrowCounted(9);
        } catch (Counted &inner) {
            innerAddress = &inner;
            throw;
        }
    } catch (Counted &outer) {
        outerAddress = &outer;
        liveInOuter = Counted::Live();
    }
    VistaEhVerdict(innerAddress != 0 && innerAddress == outerAddress && liveInOuter == 1 && Counted::Live() == 0 &&
                       Counted::destroyed == Counted::constructed + Counted::copied,
                   "cxx-rethrow");
}

static void TestThrowInCatch(void)
{
    double inner = 0;
    int outer = 0, after = 0;
    try {
        throw 1;
    } catch (int first) {
        try {
            throw 2.0;
        } catch (double second) {
            inner = second;
        }
        outer = first;
        after = 1;
    }
    VistaEhVerdict(inner == 2.0 && outer == 1 && after == 1, "cxx-throw-in-catch");
}

/*---------------------------------------------------------------------------
  Unwinding through frames.
---------------------------------------------------------------------------*/
static int g_destroyOrder[8];
static int g_destroyCount;

struct OrderProbe {
    int id;
    explicit OrderProbe(int identity) : id(identity) {}
    ~OrderProbe() { if (g_destroyCount < 8) g_destroyOrder[g_destroyCount++] = id; }
};

static void __declspec(noinline) Level3(void)
{
    OrderProbe probe(3);
    throw 3;
}
static void __declspec(noinline) Level2(void)
{
    OrderProbe first(21);
    OrderProbe second(22);
    Level3();
}
static void __declspec(noinline) Level1(void)
{
    OrderProbe probe(1);
    Level2();
}

static void TestUnwindOrder(void)
{
    int caught = 0;
    g_destroyCount = 0;
    try {
        Level1();
    } catch (int value) {
        caught = value;
    }
    VistaEhVerdict(caught == 3 && g_destroyCount == 4 && g_destroyOrder[0] == 3 && g_destroyOrder[1] == 22 &&
                       g_destroyOrder[2] == 21 && g_destroyOrder[3] == 1,
                   "cxx-unwind-order");
}

static int g_uncaughtInDestructor = -1;

struct UncaughtProbe {
    ~UncaughtProbe() { g_uncaughtInDestructor = __uncaught_exception() ? 1 : 0; }
};

static void TestUncaughtException(void)
{
    int outside = __uncaught_exception() ? 1 : 0;
    int inCatch = -1;
    try {
        UncaughtProbe probe;
        throw 4;
    } catch (int) {
        inCatch = __uncaught_exception() ? 1 : 0;
    }
    VistaEhVerdict(outside == 0 && g_uncaughtInDestructor == 1 && inCatch == 0 && !__uncaught_exception(),
                   "cxx-uncaught-exception");
}

/*---------------------------------------------------------------------------
  A throw by the runtime itself (Windows 2000's msvcrt).
---------------------------------------------------------------------------*/
/* Polymorphic through a virtual function, with no destructor to register:
   the global object needs no start-up code. */
struct Shape { virtual int Sides() const { return 0; } };
struct Circle : Shape { int radius; virtual int Sides() const { return 1; } };
struct Square : Shape { int side; virtual int Sides() const { return 4; } };

static Square g_square;

__declspec(noinline) static Shape *MakeSquare(void)
{
    return &g_square;
}

static void TestRuntimeBadCast(void)
{
    int asBadCast = 0, asException = 0;
    try {
        Circle &circle = dynamic_cast<Circle &>(*MakeSquare());
        (void)circle;
    } catch (bad_cast &caught) {
        asBadCast = caught.what() != 0 && caught.what()[0] != 0;
    }
    try {
        Circle &circle = dynamic_cast<Circle &>(*MakeSquare());
        (void)circle;
    } catch (exception &caught) {
        asException = caught.what() != 0 && caught.what()[0] != 0;
    }
    VistaEhVerdict(asBadCast && asException, "cxx-runtime-bad-cast");
}

/*---------------------------------------------------------------------------
  A structured exception passes /EHs code: catch (...) must not take it.
---------------------------------------------------------------------------*/
#define TEST_SEH_CODE 0xE0004321UL

static int g_ehsCatchAllRan;

static void RaiseInsideCatchAll(void)
{
    try {
        RaiseException(TEST_SEH_CODE, 0, 0, 0);
    } catch (...) {
        g_ehsCatchAllRan = 1;
    }
}

static void TestEhsSkipsSeh(void)
{
    unsigned long code = 0;
    int handled;
    g_ehsCatchAllRan = 0;
    handled = VistaEhGuardedCall(RaiseInsideCatchAll, &code);
    VistaEhVerdict(handled && code == TEST_SEH_CODE && !g_ehsCatchAllRan, "cxx-ehs-skips-seh");
}

/*---------------------------------------------------------------------------
  Exception specifications (vistaehtest_es.S).
---------------------------------------------------------------------------*/
struct Widget {
    int size;
    Widget() : size(1) {}
};

void ThrowWidget(void)
{
    throw Widget();
}

static void __cdecl ThrowIntFromUnexpected(void)
{
    throw 7;
}

static void TestExceptionSpecBadException(void)
{
    UnexpectedHandler previous = set_unexpected(ThrowIntFromUnexpected);
    int caught = 0, whatMatches = 0;
    try {
        EsViolatorBadException();
    } catch (std::bad_exception &badException) {
        /* The text belongs to the object, which ends with the catch block. */
        const char *what = badException.what();
        caught = 1;
        whatMatches = what != 0 && StringsEqual(what, "bad exception");
    } catch (int) {
        caught = -1;
    } catch (Widget &) {
        caught = -2;
    }
    set_unexpected(previous);
    VistaEhVerdict(caught == 1 && whatMatches, "cxx-exception-spec-bad-exception");
    if (caught != 1)
        VistaEhInfo("exception-spec-caught", (unsigned long)caught);
}

static void TestExceptionSpecAllowed(void)
{
    UnexpectedHandler previous = set_unexpected(ThrowIntFromUnexpected);
    int caught = 0;
    try {
        EsViolatorAllowsInt();
    } catch (std::bad_exception &) {
        caught = -1;
    } catch (int value) {
        caught = value;
    } catch (Widget &) {
        caught = -2;
    }
    set_unexpected(previous);
    VistaEhVerdict(caught == 7, "cxx-exception-spec-allowed");
}

/*---------------------------------------------------------------------------
  For vistaehtest.c's structured-exception tests: a C++ object thrown into
  an __except block, which must destroy it.
---------------------------------------------------------------------------*/
void ThrowCountedForSeh(void)
{
    throw Counted(12);
}

int CountedLive(void) noexcept
{
    return Counted::Live();
}

void CountedReset(void) noexcept
{
    Counted::Reset();
}

void RunCxxTests(void)
{
    TestInt();
    TestCatchByValue();
    TestCatchByReference();
    TestBaseClass();
    TestPointerAdjust();
    TestReferenceAdjust();
    TestVirtualBase();
    TestCatchAll();
    TestConstPointer();
    TestRethrow();
    TestThrowInCatch();
    TestUnwindOrder();
    TestUncaughtException();
    TestRuntimeBadCast();
    TestEhsSkipsSeh();
    TestExceptionSpecBadException();
    TestExceptionSpecAllowed();
}
