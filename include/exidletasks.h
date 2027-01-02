/*============================================================================
 * exidletasks.h -- Windows XP's idle tasks (RegisterIdleTask,
 *                  UnregisterIdleTask, ProcessIdleTasks), as ExWrapper
 *                  provides them on Windows 2000.
 *
 * WHAT WINDOWS XP DOES
 * --------------------
 * A program that has work for the time when nobody uses the computer registers
 * an idle task and gets two events (manual reset): while "start" is set it may
 * work; when "stop" is set somebody needs the computer. Reverse-engineered from
 * Windows XP SP3's advapi32 (ItCli...) and schedsvc.dll, the Task Scheduler
 * service, which keeps the tasks (ItSrv..., ItSp...):
 *   - only administrators and the system have idle tasks, and only on this
 *     computer. The task's number (IT_IDLE_TASK_ID) is 0 to 5,
 *     ERROR_BAD_FORMAT otherwise; there are 512 tasks at most,
 *     ERROR_TOO_MANY_OPEN_FILES for one more;
 *   - twelve minutes after the first task has come, and every twelve minutes,
 *     the service compares the computer with how it was the last time. It was
 *     idle if nobody used the keyboard or the mouse, it runs on mains and is
 *     not about to go to sleep, and either a screen saver is on or nothing needs
 *     the display and the processors and each disk were idle for 90 % of the
 *     time. Five looks, 30 seconds apart, confirm it;
 *   - then the tasks run, one after the other, in the order they came. A task is
 *     done when its program unregisters it; the computer must be idle for 30
 *     seconds more before the next one gets its turn;
 *   - input (looked for every 250 ms), the battery, or sleep: the running task's
 *     "start" is reset, its "stop" set, and it is the last one in the list;
 *   - a program that ends has unregistered its tasks;
 *   - ProcessIdleTasks ("rundll32 advapi32.dll,ProcessIdleTasks") lets all of
 *     them run now, whatever the computer does, and returns when none is left.
 *     (On Windows XP the prefetcher of that service does its own work then, too.)
 * System Restore, the prefetcher and the disk defragmenter of Windows XP work
 * this way.
 *
 * ON WINDOWS 2000
 * ---------------
 * Its Task Scheduler knows no such tasks. The ExSvcHost service keeps them
 * (modules/exsvchost/exsvchost_idletasks.c) by Windows XP's rules, and ExAdvapi
 * (modules/exadvapi/exadvapi_idletask.c) asks it over the named pipe below. Both
 * include this header, so the protocol is written down once.
 *
 * The events are made by the program, as on Windows XP; the service takes
 * handles of its own to them from the program's process, which it opens as the
 * client: a request can only name a process the client could open itself.
 *============================================================================*/
#ifndef EXIDLETASKS_H
#define EXIDLETASKS_H

#define EXIDLETASKS_PIPE_NAME           L"\\\\.\\pipe\\ExWrapperIdleTasks"

/* Bumped whenever the layout of a message changes. */
#define EXIDLETASKS_PROTOCOL_VERSION    1u

/* How long a program waits for the pipe when others are asking: each of them takes about a
   millisecond. */
#define EXIDLETASKS_CLIENT_WAIT_MILLISECONDS 60000u

/* What is asked for. */
#define EXIDLETASKS_REGISTER            1u
#define EXIDLETASKS_UNREGISTER          2u
#define EXIDLETASKS_PROCESS             3u      /* run them now; the answer comes when none is left */

/* Windows XP's task numbers are 0 to 5 (IT_IDLE_TASK_ID). */
#define EXIDLETASKS_TASK_NUMBERS        6u

/* Handles and process identifiers travel as 32-bit numbers. */
typedef struct _EXIDLETASKS_REQUEST {
    unsigned long Version;              /* EXIDLETASKS_PROTOCOL_VERSION                         */
    unsigned long Operation;
    unsigned long ProcessId;            /* REGISTER: whose events these are                     */
    unsigned long TaskNumber;           /* REGISTER                                             */
    unsigned long StartEvent;           /* REGISTER: handles in that process                    */
    unsigned long StopEvent;
    unsigned long Registration;         /* UNREGISTER: what REGISTER has answered               */
} EXIDLETASKS_REQUEST;

typedef struct _EXIDLETASKS_ANSWER {
    unsigned long Version;              /* EXIDLETASKS_PROTOCOL_VERSION                         */
    unsigned long Error;                /* Win32 error code; 0: done                            */
    unsigned long Registration;         /* REGISTER: the task, never 0                          */
} EXIDLETASKS_ANSWER;

#endif /* EXIDLETASKS_H */
