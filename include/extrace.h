/*============================================================================
 * extrace.h -- Windows XP's event tracing on Windows 2000: what ntdll's
 *              NtTraceEvent (advapi32's TraceMessage and TraceEvent) and
 *              advapi32's FlushTrace hand to ExNtos.sys
 *              (modules/exntos/exntos_trace.c).
 *
 * Windows XP added a second kind of trace event, the message event of WPP
 * software tracing: a header of eight bytes, the parts the caller asks for
 * (a sequence number, the message's GUID or a component number, the time, the
 * thread and the process) and the message's arguments, one after another. The
 * event goes into the buffers of the trace session its logger handle names --
 * on Windows XP through the system service NtTraceEvent, which Windows 2000
 * does not have, here through a request to \Device\ExNtos. The classic event
 * of Windows 2000 goes the same way: Windows XP writes the process into its
 * header as well as the thread, Windows 2000's kernel the thread alone.
 *
 * Requests to \Device\ExNtos, open to every program as Windows XP's service
 * is. The two events are METHOD_NEITHER and served without a request packet
 * (fast I/O): the driver takes them from the caller's own memory, on the
 * caller's thread, as the system service does.
 *
 * IOCTL_EXTRACE_MESSAGE  in: EXTRACE_MESSAGE, what the caller of Windows XP's
 *   NtTraceEvent fills (MESSAGE_TRACE_USER), with DataSize bytes of arguments
 *   behind it. The event is written into the session's buffers; the status
 *   is Windows XP's (STATUS_INVALID_HANDLE for a session that does not run,
 *   STATUS_NO_MEMORY when no buffer is free).
 * IOCTL_EXTRACE_EVENT    in: an EVENT_TRACE_HEADER or EVENT_INSTANCE_HEADER
 *   whose first 64 bits after the class are the session's handle, with the
 *   event's data, or MOF_FIELDs that name it, behind it.
 * IOCTL_EXTRACE_FLUSH    in: the session's logger id (ULONG). Every buffer
 *   with an event in it is handed to the session's writer, and the request
 *   ends when they are written -- Windows XP's EVENT_TRACE_CONTROL_FLUSH.
 *============================================================================*/
#ifndef EXTRACE_H
#define EXTRACE_H

/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830 / 0x832, METHOD_NEITHER, FILE_ANY_ACCESS)
   and CTL_CODE(FILE_DEVICE_UNKNOWN, 0x831, METHOD_BUFFERED, FILE_ANY_ACCESS). */
#define IOCTL_EXTRACE_MESSAGE       0x002220C3UL
#define IOCTL_EXTRACE_EVENT         0x002220CBUL
#define IOCTL_EXTRACE_FLUSH         0x002220C4UL

/* What a message event is to carry (wmistr.h / evntrace.h, TRACE_MESSAGE_xxx). */
#define EXTRACE_MESSAGE_SEQUENCE                1u
#define EXTRACE_MESSAGE_GUID                    2u
#define EXTRACE_MESSAGE_COMPONENTID             4u
#define EXTRACE_MESSAGE_TIMESTAMP               8u
#define EXTRACE_MESSAGE_PERFORMANCE_TIMESTAMP   16u
#define EXTRACE_MESSAGE_SYSTEMINFO              32u
#define EXTRACE_MESSAGE_FLAG_MASK               0x3Fu
/* The most bytes of arguments one message may have (TRACE_MESSAGE_MAXIMUM_SIZE). */
#define EXTRACE_MESSAGE_MAXIMUM_SIZE            8192u

/* What NtTraceEvent's flags say about its fields (evntrace's ETW_NT_FLAGS). */
#define EXTRACE_NT_FLAG_HEADER                  1u      /* an EVENT_TRACE_HEADER              */
#define EXTRACE_NT_FLAG_MESSAGE                 2u      /* an EXTRACE_MESSAGE                 */

/* A message on its way to its session. */
typedef struct _EXTRACE_MESSAGE {
    ULONG  Marker;                  /* 0x90000000: a message event                        */
    USHORT MessageNumber;
    USHORT OptionFlags;             /* the kernel's                                       */
    ULONG  MessageFlags;            /* EXTRACE_MESSAGE_xxx                                */
    ULONG  Reserved;
    ULONG  LoggerHandle[2];         /* the TRACEHANDLE: its low word is the logger's id   */
    ULONG  MessageGuid[4];          /* the GUID; with ..._COMPONENTID its first ULONG     */
    ULONG  DataSize;                /* the arguments' bytes, right behind this structure  */
} EXTRACE_MESSAGE;
/* The least NtTraceEvent takes: a caller always gives four bytes more than
   the structure. An event's header has the same 48 bytes. */
#define EXTRACE_MESSAGE_SMALLEST_BYTES          0x30u
#define EXTRACE_EVENT_HEADER_BYTES              0x30u

#endif /* EXTRACE_H */
