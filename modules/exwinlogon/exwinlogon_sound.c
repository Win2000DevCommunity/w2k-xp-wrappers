/*===========================================================================
  exwinlogon_sound.c -- a logon that does not wait for the sound card, as on
                        Windows XP: what winlogon's main thread asks of the
                        sound system on Windows 2000 goes to other threads.

  WHAT WINDOWS 2000 DOES
  ----------------------
  winmm answers no question before it has looked for the machine's sound devices
  (ClientUpdatePnpInfo), and while Windows starts that means loading the audio
  drivers. winlogon looks early, on a thread of the lowest priority -- but its
  main thread asks, too, and stands still behind the same lock (read in
  5.0.2195.6997, the same calls in 5.0.2195.6714):

    PlaySoundW         (0x01001F63) the sounds of windows. win32k asks winlogon
                       to play them -- a window opens or closes, a menu pops
                       up, a message box asks something --, and winlogon's SAS
                       window procedure calls PlaySoundW(name, NULL, SND_ALIAS |
                       SND_NODEFAULT | SND_ASYNC), and Beep when one of the five
                       message sounds cannot be played. SND_ASYNC is about the
                       playing alone. winlogon's own first windows are such
                       events, with or without a sound for them.
    MigrateAllDrivers  (0x01004AF3) at every logon, as the user: winmm brings the
                       machine's list of MIDI devices up to date
                       (HKLM\SYSTEM\CurrentControlSet\Control\MediaResources\Midi)
                       and remembers the user's token, with which it reads the
                       preferred devices when a sound card arrives later.

  A machine that logs on by itself waits in the first call it comes to. In the
  recording of a user's machine (test/logonrecorder.c) that is 1.3 of the 2.6
  seconds from winlogon's start to the user's first program; on the test machine
  with an AC'97 card 3.1 of 3.8.

  WHAT WINDOWS XP DOES
  --------------------
  winlogon 5.1.2600.5512, read with Microsoft's symbols:
    * SasQueueSoundEvent (0x01024F92) and its worker (0x01024C28): before a
      logon the sound of a window goes into a queue, and a worker -- one at a
      time, started when it is needed and gone when the queue is empty -- plays
      what is in it, beeping for a message sound that cannot be played. While a
      user is logged on the main thread makes the same PlaySoundW call as Windows
      2000, as that user; Windows XP's winmm looks for no devices then (its audio
      service does), so nobody waits.
    * MigrateAllDrivers is not called; winmm 5.1's is an empty function.

  WHAT EXWRAPPER DOES
  -------------------
  winlogon gets winmm's functions with GetProcAddress (it delay-loads winmm);
  exwinlogon_startup.c gives it the two below in place of winmm's:
    * PlaySoundW has Windows XP's queue, for as long as winmm has not yet come
      back from its search once: before the logon, and in the first moments after
      it, too, because Windows 2000's winmm can still be searching then. A sound
      remembers the user it was asked for, and the worker plays it as that user,
      with the very call winlogon's main thread makes on Windows 2000 -- a new
      sound takes the place of the one before it, as ever. (Windows XP's worker
      plays each sound to its end and has the main thread cut it short with
      PlaySound(NULL), a call that could wait for the sound card in Windows
      2000's winmm.) From then on winlogon calls winmm itself again.
    * MigrateAllDrivers does all it did, on a thread that acts for the same user.
      Nothing in the logon uses its result.
  Every other call goes to winmm as it is.
===========================================================================*/
#include "excore.h"
#include "exwinlogon.h"

typedef struct { DWORD opaque[6]; } CRITICAL_SECTION_;
typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);

__declspec(dllimport) VOID   WINAPI InitializeCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID   WINAPI EnterCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID   WINAPI LeaveCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) HANDLE WINAPI CreateThread(PVOID security, SIZE_T stackBytes, THREAD_ROUTINE routine,
                                                 PVOID parameter, DWORD flags, DWORD *threadId);
__declspec(dllimport) HANDLE WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) DWORD  WINAPI GetTickCount(void);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID block);
__declspec(dllimport) BOOL   WINAPI Beep(DWORD frequency, DWORD milliseconds);
__declspec(dllimport) BOOL   WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL   WINAPI SetThreadToken(HANDLE *thread, HANDLE token);

typedef BOOL (WINAPI *PLAY_SOUND)(LPCWSTR sound, HMODULE module, DWORD flags);
typedef VOID (WINAPI *MIGRATE_ALL_DRIVERS)(void);

#define TOKEN_IMPERSONATE_        0x0004UL
#define TOKEN_QUERY_              0x0008UL
#define ERROR_NO_TOKEN_           1008L

/* How winlogon plays the sound of a window event, and only that:
   SND_ALIAS | SND_NODEFAULT | SND_ASYNC (mmsystem.h). */
#define WINDOW_EVENT_SOUND        (0x00010000UL | 0x0002UL | 0x0001UL)

/* winmm's PlaySoundW gives the search for the sound devices this long. */
#define WINMM_PATIENCE_MS         30000

/* More sounds than this wait for no device: one that comes so late says nothing
   any more. */
#define MAXIMUM_WAITING_SOUNDS    16

/* winlogon's beep for a message sound that cannot be played. */
#define BEEP_FREQUENCY            440
#define BEEP_MILLISECONDS         125

/* winmm.dll's own functions. They bring sound drivers, other people's code, into
   winlogon, where a fault ends Windows. winlogon makes these calls inside an
   exception handler and takes a fault for a call that failed; the threads here
   do the same (ExCoreGuardedCall). */
static PLAY_SOUND          g_winmmPlaySound;
static MIGRATE_ALL_DRIVERS g_winmmMigrateAllDrivers;

/* A new thread for one of the routines here; it ends by itself. */
static BOOL StartThread(THREAD_ROUTINE routine, PVOID parameter)
{
    DWORD  threadId;
    HANDLE thread = CreateThread(NULL, 0, routine, parameter, 0, &threadId);
    if (thread == NULL) return FALSE;
    CloseHandle(thread);
    return TRUE;
}

/*---------------------------------------------------------------------------
  The sounds of windows, until winmm knows the sound devices.
---------------------------------------------------------------------------*/

/* The sounds of message boxes, the first five of winlogon's table: registry
   names, the same in every language of Windows. */
static const LPCWSTR kMessageSounds[] = {
    L".Default", L"SystemHand", L"SystemQuestion", L"SystemExclamation", L"SystemAsterisk"
};

/* A sound that waits for its turn. The name is a constant of winlogon's. */
typedef struct WAITING_SOUND {
    struct WAITING_SOUND *next;
    LPCWSTR               eventName;
    HANDLE                userToken;            /* who winlogon acted for; NULL: for nobody */
} WAITING_SOUND;

/* winmm has come back from its search for the sound devices once -- with some or
   with none, but not because it lost patience: it answers at once from now on. */
static BOOL volatile     g_soundDevicesSearched;

static CRITICAL_SECTION_ g_soundLock;                               /* for the four below */
static WAITING_SOUND    *g_firstSound;
static WAITING_SOUND   **g_endOfSounds = &g_firstSound;
static ULONG             g_waitingSounds;
static BOOL              g_soundThreadPresent;

static BOOL IsMessageSound(LPCWSTR eventName)
{
    ULONG index, position;
    for (index = 0; index < sizeof(kMessageSounds) / sizeof(kMessageSounds[0]); index++) {
        for (position = 0; eventName[position] == kMessageSounds[index][position]; position++)
            if (eventName[position] == 0) return TRUE;
    }
    return FALSE;
}

/* The next waiting sound; NULL ends the thread that asks: the next sound finds
   none and starts another. */
static WAITING_SOUND *TakeSound(void)
{
    WAITING_SOUND *sound;
    EnterCriticalSection(&g_soundLock);
    sound = g_firstSound;
    if (sound != NULL) {
        g_firstSound = sound->next;
        if (g_firstSound == NULL) g_endOfSounds = &g_firstSound;
        g_waitingSounds--;
    } else {
        g_soundThreadPresent = FALSE;
    }
    LeaveCriticalSection(&g_soundLock);
    return sound;
}

static VOID ForgetSound(WAITING_SOUND *sound)
{
    if (sound->userToken != NULL) CloseHandle(sound->userToken);
    HeapFree(GetProcessHeap(), 0, sound);
}

typedef struct { LPCWSTR eventName; BOOL played; } SOUND_CALL;

static void __cdecl CallPlaySound(void *argument)
{
    SOUND_CALL *call = (SOUND_CALL *)argument;
    call->played = g_winmmPlaySound(call->eventName, NULL, WINDOW_EVENT_SOUND);
}

static DWORD WINAPI SoundThread(PVOID parameter)
{
    WAITING_SOUND *sound;
    (void)parameter;
    while ((sound = TakeSound()) != NULL) {
        /* A thread without the user's identity would play another user's
           sound, the default user's: none is better. */
        if (sound->userToken == NULL || SetThreadToken(NULL, sound->userToken)) {
            SOUND_CALL call = { sound->eventName, FALSE };
            DWORD askedAt = GetTickCount();
            ExCoreGuardedCall(CallPlaySound, &call);
            if (GetTickCount() - askedAt < WINMM_PATIENCE_MS) g_soundDevicesSearched = TRUE;
            if (sound->userToken != NULL) SetThreadToken(NULL, NULL);
            if (!call.played && IsMessageSound(sound->eventName)) Beep(BEEP_FREQUENCY, BEEP_MILLISECONDS);
        }
        ForgetSound(sound);
    }
    return 0;
}

/* Leaves a sound to the sound thread. FALSE when that cannot be done: there is
   no memory, no way to act for the same user, or no thread. */
static BOOL QueueSound(LPCWSTR eventName)
{
    WAITING_SOUND *sound = (WAITING_SOUND *)HeapAlloc(GetProcessHeap(), 0, sizeof(*sound));
    BOOL accepted = TRUE;

    if (sound == NULL) return FALSE;
    sound->next = NULL;
    sound->eventName = eventName;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_IMPERSONATE_ | TOKEN_QUERY_, TRUE, &sound->userToken)) {
        sound->userToken = NULL;
        if (GetLastError() != ERROR_NO_TOKEN_) {
            ForgetSound(sound);
            return FALSE;
        }
    }
    EnterCriticalSection(&g_soundLock);
    if (g_waitingSounds == MAXIMUM_WAITING_SOUNDS) {
        ForgetSound(sound);
    } else if (g_soundThreadPresent || StartThread(SoundThread, NULL)) {
        /* A thread started just now waits for the lock, and finds the sound. */
        g_soundThreadPresent = TRUE;
        *g_endOfSounds = sound;
        g_endOfSounds = &sound->next;
        g_waitingSounds++;
    } else {
        ForgetSound(sound);
        accepted = FALSE;
    }
    LeaveCriticalSection(&g_soundLock);
    return accepted;
}

/* winlogon.exe's PlaySoundW. */
static BOOL WINAPI ExWinlogonPlaySound(LPCWSTR sound, HMODULE module, DWORD flags)
{
    if (!g_soundDevicesSearched && flags == WINDOW_EVENT_SOUND && module == NULL && sound != NULL && QueueSound(sound))
        return TRUE;
    return g_winmmPlaySound(sound, module, flags);
}

/*---------------------------------------------------------------------------
  The list of MIDI devices at a logon.
---------------------------------------------------------------------------*/

static void __cdecl CallMigrateAllDrivers(void *argument)
{
    (void)argument;
    g_winmmMigrateAllDrivers();
}

/* The parameter is the user's token, which this thread acts with and closes. A
   thread that cannot act for the user does nothing: winmm would remember that
   there is no user. */
static DWORD WINAPI MigrationThread(PVOID parameter)
{
    HANDLE userToken = (HANDLE)parameter;
    if (SetThreadToken(NULL, userToken)) {
        ExCoreGuardedCall(CallMigrateAllDrivers, NULL);
        SetThreadToken(NULL, NULL);
    }
    CloseHandle(userToken);
    return 0;
}

/* winlogon.exe's MigrateAllDrivers. */
static VOID WINAPI ExWinlogonMigrateAllDrivers(void)
{
    HANDLE userToken;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_IMPERSONATE_ | TOKEN_QUERY_, TRUE, &userToken)) {
        if (StartThread(MigrationThread, (PVOID)userToken)) return;
        CloseHandle(userToken);
    }
    g_winmmMigrateAllDrivers();
}

/*---------------------------------------------------------------------------
  What exwinlogon_startup.c calls.
---------------------------------------------------------------------------*/
static BOOL SameName(LPCSTR first, LPCSTR second)
{
    while (*first == *second) {
        if (*first == 0) return TRUE;
        first++;
        second++;
    }
    return FALSE;
}

PVOID ExWinlogonSoundRoutine(LPCSTR functionName, PVOID winmmRoutine)
{
    if (SameName(functionName, "PlaySoundW")) {
        g_winmmPlaySound = (PLAY_SOUND)winmmRoutine;
        return (PVOID)ExWinlogonPlaySound;
    }
    if (SameName(functionName, "MigrateAllDrivers")) {
        g_winmmMigrateAllDrivers = (MIGRATE_ALL_DRIVERS)winmmRoutine;
        return (PVOID)ExWinlogonMigrateAllDrivers;
    }
    return winmmRoutine;
}

void ExWinlogonPrepareSounds(void)
{
    InitializeCriticalSection(&g_soundLock);
}
