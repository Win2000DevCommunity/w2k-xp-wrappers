/*============================================================================
 * exsvchost_pipe.h -- a named pipe of the ExSvcHost service's: programs ask,
 *                     the service answers.
 *
 * What Windows XP's kernel or services do for a program and Windows 2000's do
 * not, this service does in several places. The programs reach each of them by
 * a named pipe of its own: one message, the request, one message, the answer.
 * Named pipes live in one system-wide namespace, so that every session's
 * programs reach them, and the service can look at the client's identity.
 *
 * One thread serves a pipe (ExsServePipe), one client after the other. An
 * answer that has to wait for something keeps its client's instance of the
 * pipe (the Answer routine returns FALSE) and is sent when it is there
 * (ExsSendLateAnswer), while the next clients are served.
 *============================================================================*/
#ifndef EXSVCHOST_PIPE_H
#define EXSVCHOST_PIPE_H

#include "excore.h"

/* One request of a client's, which is connected to `pipe`. TRUE: the answer is in `answer`.
   FALSE: the routine has kept the pipe; it is its own to answer with ExsSendLateAnswer. */
typedef BOOL (*EXS_ANSWER_ROUTINE)(HANDLE pipe, const void *request, void *answer);

typedef struct _EXS_SERVED_PIPE {
    const WCHAR       *Name;                /* "\\.\pipe\..."                                            */
    BOOL               IsForAdministrators; /* only they (and the system) get in; otherwise everybody
                                               on this computer. Nobody does over the network            */
    DWORD              RequestBytes;
    DWORD              AnswerBytes;
    DWORD              ClientMilliseconds;  /* a client that does not send its request or take its
                                               answer in this time is dropped                            */
    EXS_ANSWER_ROUTINE Answer;
} EXS_SERVED_PIPE;

/* The thread of one pipe; `stopEvent` ends it. 1 when the pipe could not be served at all. */
DWORD ExsServePipe(const EXS_SERVED_PIPE *servedPipe, HANDLE stopEvent);

/* The answer for a client whose pipe was kept. Afterwards the pipe is gone. */
void ExsSendLateAnswer(HANDLE pipe, const void *answer, DWORD answerBytes);

/* The process a client speaks for, opened with the client's own rights: a request can only name
   a process that the client could open itself. NULL and why in *error. */
HANDLE ExsOpenClientsProcess(HANDLE pipe, DWORD processId, DWORD desiredAccess, DWORD *error);

#endif /* EXSVCHOST_PIPE_H */
