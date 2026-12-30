/*===========================================================================
  xpwmiclassestest_nocom.h -- what the two files of XPWMIC.EXE /nocom share:
                                xpwmiclassestest_nocom.c  a program that keeps to the
                                                          rules, and its events
                                xpwmiclassestest_pipe.c   other programs, and a
                                                          provider host that ends
===========================================================================*/
#ifndef XPWMICLASSESTEST_NOCOM_H
#define XPWMICLASSESTEST_NOCOM_H

#include "xpwmiclassestest.h"

/* The test's namespace, its provider and two of its classes. */
#define NOCOM_NAMESPACE                 L"root\\XPWMICNoCom"
#define NOCOM_PROVIDER                  L"XPWMICNoCom"
#define EVERYTHING                      L"XPWMIC_Everything"
#define COUNTED                         L"XPWMIC_Counted"
#define COUNTED_FORMAT                  L"Thread!u! Number!u! Text!s!"

/* ncobjapi.dll. */
typedef HRESULT (WINAPI *CALLBACK_FUNCTION)(HANDLE source, DWORD message, PVOID user, PVOID data);
typedef struct {
    HANDLE (WINAPI *Connect)(LPCWSTR namespaceName, LPCWSTR provider, BOOL isBatched, DWORD bufferBytes, DWORD latency, PVOID user,
                             CALLBACK_FUNCTION callback);
    void   (WINAPI *Disconnect)(HANDLE source);
    HANDLE (WINAPI *Create)(HANDLE source, LPCWSTR className, DWORD flags);
    HANDLE (WINAPI *CreateWithFormat)(HANDLE source, LPCWSTR className, DWORD flags, LPCWSTR format);
    HANDLE (WINAPI *CreateWithProps)(HANDLE source, LPCWSTR className, DWORD flags, DWORD count, LPCWSTR *names, LONG *types);
    BOOL   (WINAPI *AddProp)(HANDLE object, LPCWSTR name, LONG type, DWORD *index);
    BOOL   (WINAPI *Destroy)(HANDLE object);
    BOOL   (WINAPI *IsActive)(HANDLE object);
    BOOL   (WINAPI *Commit)(HANDLE object);
    BOOL   (__cdecl *SetAndCommit)(HANDLE object, DWORD flags, ...);
} NOCOM_LIBRARY;
extern NOCOM_LIBRARY g_library;
DWORD FindLibrary(void);                        /* how many of its functions there are, each by its name and its ordinal */
#define LIBRARY_FUNCTIONS               10u

/* What the library has told the program (TakeMessage is its callback, &g_told what it is given). */
typedef struct {
    LONG volatile Starts, Stops, NewQueries, CancelledQueries, AccessChecks, Others;
    HANDLE Source;
    WCHAR LastQuery[TEXT_CHARACTERS];
    /* Who may listen: what the program answers, and what it was asked last. */
    HRESULT Answer;
    WCHAR AskedQuery[TEXT_CHARACTERS];
    LONG ToldBefore;                            /* the queries it knew then */
    DWORD SidBytes;
    BOOL HasSid;
} TOLD;
extern TOLD g_told;
HRESULT WINAPI TakeMessage(HANDLE source, DWORD message, PVOID user, PVOID data);

HANDLE ConnectSource(PVOID user, CALLBACK_FUNCTION callback);

/* Until a number has reached a value, or an object is active or not, or the time is over. */
BOOL Await(LONG volatile *number, LONG value, DWORD milliseconds);
BOOL AwaitActive(HANDLE object, BOOL isActive, DWORD milliseconds);

/* A listener, and its events one after the other. */
WBEM_ENUMERATOR *ListenTo(WBEM_SERVICES *services, LPCWSTR query);
WBEM_OBJECT *NextEvent(WBEM_ENUMERATOR *events, LONG milliseconds);

/* xpwmiclassestest_pipe.c */
void BeginWithNewHost(void);                    /* one that knows all listeners, whatever was before */
void AwaitOldWmi(void);                         /* until WMI's start is so long ago that nobody is waited for */
void CheckOtherPrograms(WBEM_SERVICES *services);
void CheckSilentProgram(WBEM_SERVICES *services);

#endif /* XPWMICLASSESTEST_NOCOM_H */
