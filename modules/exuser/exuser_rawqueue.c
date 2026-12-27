/*===========================================================================
  exuser_rawqueue.c -- Windows XP's QS_RAWINPUT in the functions that ask a
                       thread's message queue what waits in it:
                       GetQueueStatus, PeekMessageW/A and
                       MsgWaitForMultipleObjects(Ex).

  WHY
  ---
  Windows XP gave raw input a queue status of its own, QS_RAWINPUT (0x0400),
  and its winuser.h made it part of QS_INPUT, and so of QS_ALLINPUT and
  PM_QS_INPUT. Every program built for Windows XP that asks for "all input" or
  "input only" passes the bit, whether it uses raw input or not. Windows 2000
  knows nothing of it:

    GetQueueStatus(QS_ALLINPUT)       user32 allows 0x41FF: 0 with
                                      ERROR_INVALID_FLAGS. A loop that looks at
                                      the queue this way never sees a message.
    PeekMessage(.., PM_QS_INPUT)      win32k allows 0x00FF in the upper word
                                      (NtUserPeekMessage): FALSE with
                                      ERROR_INVALID_FLAGS, always.
    MsgWaitForMultipleObjects(Ex)     takes the bit, and never wakes for it.

  WHAT WINDOWS XP DOES (user32 and win32k 5.1.2600.5512)
  ------------------------------------------------------
  GetQueueStatus allows 0x45FF and NtUserPeekMessage 0x04FF. _GetQueueStatus
  answers from two words of the thread's client information: the kinds of input
  that arrived since they were last asked for (low word; asking for a kind
  resets it), and the kinds that are waiting (high word). QS_RAWINPUT is set
  in both when a WM_INPUT is queued. PeekMessage takes one kind of input for
  all of them: any bit of QS_INPUT (0x0407) in the upper word becomes the whole
  of it (xxxRealInternalGetMessage, 0xBF8020F4), and the input events are taken
  in their order, WM_INPUT among them -- also for a program that asks for keys
  alone.

  HERE
  ----
  ExUser posts its WM_INPUT messages (exuser_rawdata.c) and knows, for every
  thread, which of them wait and whether one arrived since the thread last
  looked. The functions below pass everything without the bit straight on to
  Windows 2000's; with it they add that knowledge:

    GetQueueStatus    Windows 2000's answer for the other kinds, and
                      QS_RAWINPUT from ExUser's records.
    PeekMessage       asked for a kind of input: a waiting WM_INPUT first --
                      an event's raw input is queued before the messages
                      Windows makes of the same event --, then the other
                      input, and the other kinds the caller asked for.
    MsgWait..(Ex)     wakes for posted messages in the place of raw input,
                      which arrives as one, in a process that registered for it.

  The names are repointed at this file by tools/augment_sysrepl_office.py
  (USER32_REDIRECTS); Windows 2000's own routines are reached through
  ExUserNativeRoutine.
===========================================================================*/
#include "exuser_rawinput.h"
#include "exuser_native.h"

#define QS_INPUT_2000            0x0007        /* keys, movements, buttons and the wheel: Windows 2000's QS_INPUT */
#define QS_POSTMESSAGE_          0x0008
#define QS_RAWINPUT_             0x0400
#define QS_VALID_XP              0x45FF        /* what Windows XP's GetQueueStatus allows     */
#define PM_QS_SHIFT              16            /* PeekMessage's kinds of input: the upper word */
#define PM_QS_VALID_XP           0x04FF        /* ... and those Windows XP allows there       */
#define WAIT_FAILED_             0xFFFFFFFFUL
#define ERROR_PROC_NOT_FOUND_    127UL

typedef DWORD (WINAPI *GET_QUEUE_STATUS)(UINT flags);
typedef BOOL  (WINAPI *PEEK_MESSAGE)(EXRAW_MSG *message, HWND window, UINT first, UINT last, UINT remove);
typedef DWORD (WINAPI *MSG_WAIT)(DWORD count, const HANDLE *handles, BOOL waitAll, DWORD milliseconds, DWORD wakeMask);
typedef DWORD (WINAPI *MSG_WAIT_EX)(DWORD count, const HANDLE *handles, DWORD milliseconds, DWORD wakeMask, DWORD flags);

DWORD WINAPI ExUserGetQueueStatus(UINT flags)
{
    GET_QUEUE_STATUS getQueueStatus = (GET_QUEUE_STATUS)ExUserNativeRoutine(ExNativeGetQueueStatus);
    if (getQueueStatus == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    /* Windows 2000 refuses what is no kind of input on Windows XP either. */
    if ((flags & QS_RAWINPUT_) == 0 || (flags & ~(UINT)QS_VALID_XP) != 0) return getQueueStatus(flags);
    return getQueueStatus(flags & ~(UINT)QS_RAWINPUT_) | ExRawQueueStatus(QS_RAWINPUT_);
}

/* PeekMessage's filter: 0, 0 lets every message through. */
static BOOL FilterAdmitsRawInput(UINT first, UINT last)
{
    return (first == 0 && last == 0) || (first <= WM_INPUT_ && WM_INPUT_ <= last);
}

static BOOL PeekMessageWithRawInput(PEEK_MESSAGE peekMessage, EXRAW_MSG *message, HWND window, UINT first, UINT last,
                                    UINT remove)
{
    UINT kinds = remove >> PM_QS_SHIFT, options = remove & 0xFFFF;

    if ((kinds & (QS_INPUT_2000 | QS_RAWINPUT_)) == 0 || (kinds & ~(UINT)PM_QS_VALID_XP) != 0)
        return peekMessage(message, window, first, last, remove);
    /* Asked for posted messages, too, Windows 2000 finds WM_INPUT itself. */
    if ((kinds & QS_POSTMESSAGE_) == 0 && ExRawInputWaits() && FilterAdmitsRawInput(first, last) &&
        peekMessage(message, window, WM_INPUT_, WM_INPUT_, options | (QS_POSTMESSAGE_ << PM_QS_SHIFT)))
        return TRUE;
    kinds = (kinds & ~(UINT)QS_RAWINPUT_) | QS_INPUT_2000;
    return peekMessage(message, window, first, last, options | (kinds << PM_QS_SHIFT));
}

BOOL WINAPI ExUserPeekMessageW(EXRAW_MSG *message, HWND window, UINT first, UINT last, UINT remove)
{
    PEEK_MESSAGE peekMessage = (PEEK_MESSAGE)ExUserNativeRoutine(ExNativePeekMessageW);
    if (peekMessage == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return FALSE; }
    return PeekMessageWithRawInput(peekMessage, message, window, first, last, remove);
}

BOOL WINAPI ExUserPeekMessageA(EXRAW_MSG *message, HWND window, UINT first, UINT last, UINT remove)
{
    PEEK_MESSAGE peekMessage = (PEEK_MESSAGE)ExUserNativeRoutine(ExNativePeekMessageA);
    if (peekMessage == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return FALSE; }
    return PeekMessageWithRawInput(peekMessage, message, window, first, last, remove);
}

/* The kinds of input to wait for, as Windows 2000 knows them. */
static DWORD WakeMaskFor2000(DWORD wakeMask)
{
    BOOL registered;
    if ((wakeMask & QS_RAWINPUT_) == 0) return wakeMask;
    ExRawLock();
    registered = ExRawRequestCount() != 0;
    ExRawUnlock();
    return (wakeMask & ~(DWORD)QS_RAWINPUT_) | (registered ? QS_POSTMESSAGE_ : 0);
}

DWORD WINAPI ExUserMsgWaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitAll, DWORD milliseconds,
                                             DWORD wakeMask)
{
    MSG_WAIT msgWait = (MSG_WAIT)ExUserNativeRoutine(ExNativeMsgWaitForMultipleObjects);
    if (msgWait == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return WAIT_FAILED_; }
    return msgWait(count, handles, waitAll, milliseconds, WakeMaskFor2000(wakeMask));
}

DWORD WINAPI ExUserMsgWaitForMultipleObjectsEx(DWORD count, const HANDLE *handles, DWORD milliseconds, DWORD wakeMask,
                                               DWORD flags)
{
    MSG_WAIT_EX msgWaitEx = (MSG_WAIT_EX)ExUserNativeRoutine(ExNativeMsgWaitForMultipleObjectsEx);
    if (msgWaitEx == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return WAIT_FAILED_; }
    return msgWaitEx(count, handles, milliseconds, WakeMaskFor2000(wakeMask), flags);
}
