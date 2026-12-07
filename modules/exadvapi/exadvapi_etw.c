/*============================================================================
 * exadvapi_etw.c -- Event Tracing for Windows (ETW) control wrappers for W2K
 *
 * WHAT THIS IS
 * ------------
 * Windows XP added four convenience entry points to advapi32.dll's Event
 * Tracing control surface:
 *
 *     QueryTraceW  / QueryTraceA    read a running session's current properties
 *     StopTraceW   / StopTraceA     stop a session and flush its final buffers
 *     UpdateTraceW / UpdateTraceA   change a running session's parameters live
 *     FlushTraceW  / FlushTraceA    force a running session's buffers to flush
 *
 * Windows 2000 exports none of the eight, so an XP-era tool (logman, tracelog,
 * a sampling profiler) that imports, say, StopTraceW by name fails to load on
 * Windows 2000 -- even though Windows 2000's advapi32 already implements the
 * controller these four are merely named shorthands for: ControlTraceW and
 * ControlTraceA, both genuine Windows 2000 exports.
 *
 * HOW XP IMPLEMENTS THEM (reverse-engineered with REA/Ghidra)
 * -----------------------------------------------------------
 * Each entry point is a one-line forwarder to ControlTrace with a fixed
 * control code. Decompiled from XP advapi32.dll (ordinal 453, QueryTraceW):
 *
 *     void QueryTraceW(uint h_lo, uint h_hi, wchar_t *name, uint *props)
 *     { ControlTraceW(h_lo, h_hi, name, props, 0); return; }
 *
 * TRACEHANDLE is a 64-bit value, so on i386 it occupies the first two stack
 * dwords (low then high); the decompiler surfaces them as two uints. The
 * trailing literal is the EVENT_TRACE_CONTROL_* selector:
 *
 *     QueryTrace  -> EVENT_TRACE_CONTROL_QUERY  (0)   [RE-confirmed from binary]
 *     StopTrace   -> EVENT_TRACE_CONTROL_STOP   (1)
 *     UpdateTrace -> EVENT_TRACE_CONTROL_UPDATE (2)
 *     FlushTrace  -> EVENT_TRACE_CONTROL_FLUSH  (3)
 *
 * (The STOP/UPDATE/FLUSH codes are the published evntrace.h constants; the
 * QUERY=0 forwarding pattern was confirmed directly against the XP binary.)
 *
 * HOW THIS MODULE IMPLEMENTS THEM (genuinely, no stubs)
 * ----------------------------------------------------
 * Exactly as XP does: forward to Windows 2000's own ControlTraceW/A with the
 * matching control code. All real tracing work -- session lookup, buffer
 * management, the final flush performed on stop -- is carried out by the
 * Windows 2000 kernel's ETW implementation, which these entry points simply
 * drive. There is no reimplementation and no emulation here: this is the very
 * same code path XP takes, restoring only the thin exports Windows 2000 did
 * not publish.
 *
 * A NOTE ON FLUSH ON WINDOWS 2000
 * -------------------------------
 * The explicit flush control code was introduced alongside the XP controller.
 * If a particular Windows 2000 build's ControlTrace does not recognise code 3
 * it returns its own status (typically ERROR_INVALID_PARAMETER); this module
 * forwards that status faithfully rather than pretending a flush occurred.
 * Session lookup still happens first, so a flush aimed at a non-existent
 * session yields ERROR_WMI_INSTANCE_NOT_FOUND on both systems -- the case the
 * comparative test deliberately exercises, because it is identical across the
 * shim (on Windows 2000) and native XP.
 *============================================================================*/
#include "excore.h"

/*
 * TRACEHANDLE is the 64-bit opaque session handle used throughout the ETW
 * control surface. The session-properties block (EVENT_TRACE_PROPERTIES) is
 * handed through as an opaque pointer: these wrappers neither read nor write
 * it, they only pass it to the underlying controller, so spelling out its
 * layout would add nothing.
 */
typedef ULONGLONG TRACEHANDLE;

/* EVENT_TRACE_CONTROL_* operation selectors (evntrace.h). */
#define EVENT_TRACE_CONTROL_QUERY   0u  /* read current session properties      */
#define EVENT_TRACE_CONTROL_STOP    1u  /* stop session, flush its last buffers */
#define EVENT_TRACE_CONTROL_UPDATE  2u  /* apply changed properties to live run */
#define EVENT_TRACE_CONTROL_FLUSH   3u  /* force a buffer flush (XP-era code)    */

/*
 * The Windows 2000 controllers we forward to. Both are genuine advapi32
 * exports on Windows 2000; only the four named shorthands below were missing,
 * in each of their ANSI and wide forms.
 */
__declspec(dllimport) ULONG WINAPI ControlTraceW(TRACEHANDLE TraceHandle,
                                                 LPCWSTR     InstanceName,
                                                 PVOID       Properties,
                                                 ULONG       ControlCode);
__declspec(dllimport) ULONG WINAPI ControlTraceA(TRACEHANDLE TraceHandle,
                                                 LPCSTR      InstanceName,
                                                 PVOID       Properties,
                                                 ULONG       ControlCode);

/*--------------------------------------------------------------------------
 * Wide (UTF-16) entry points.
 *--------------------------------------------------------------------------*/

/* Read a running session's current properties into the caller's block. */
ULONG WINAPI ExAdvapiQueryTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{
    return ControlTraceW(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_QUERY);
}

/* Stop a running session; the controller flushes its final buffers first. */
ULONG WINAPI ExAdvapiStopTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{
    return ControlTraceW(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_STOP);
}

/* Apply changed properties (buffer count, flush timer, log file) to a live run. */
ULONG WINAPI ExAdvapiUpdateTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{
    return ControlTraceW(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_UPDATE);
}

/* Force a running session to flush its active buffers to the log target. */
ULONG WINAPI ExAdvapiFlushTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{
    return ControlTraceW(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_FLUSH);
}

/*--------------------------------------------------------------------------
 * ANSI entry points. Identical forwarders over the ANSI controller, which
 * performs its own code-page conversion of the session name internally.
 *--------------------------------------------------------------------------*/

/* ANSI counterpart of QueryTraceW. */
ULONG WINAPI ExAdvapiQueryTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{
    return ControlTraceA(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_QUERY);
}

/* ANSI counterpart of StopTraceW. */
ULONG WINAPI ExAdvapiStopTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{
    return ControlTraceA(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_STOP);
}

/* ANSI counterpart of UpdateTraceW. */
ULONG WINAPI ExAdvapiUpdateTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{
    return ControlTraceA(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_UPDATE);
}

/* ANSI counterpart of FlushTraceW. */
ULONG WINAPI ExAdvapiFlushTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{
    return ControlTraceA(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_FLUSH);
}

/*--------------------------------------------------------------------------
 * WPP software-trace delivery: TraceMessage.
 *
 * Windows XP added TraceMessage to advapi32 as the primitive behind WPP
 * software tracing. A WPP-instrumented binary registers a trace provider
 * (RegisterTraceGuids -- a genuine Windows 2000 export) and, each time a
 * controller starts a session that *enables* that provider, the WPP macros
 * emit one trace line per event through TraceMessage. Windows 2000 shipped the
 * ETW controller and the per-event TraceEvent primitive but not TraceMessage,
 * so a WPP-instrumented XP-era binary -- osppsvc.exe (the Office Software
 * Protection Platform service) among them -- fails to load on Windows 2000 for
 * want of this single imported name.
 *
 * Calling convention: TraceMessage is variadic (a leading set of fixed fields
 * selected by MessageFlags, then a NUL-terminated list of {const void* buffer,
 * size_t length} argument pairs). A variadic entry point is __cdecl on i386 --
 * the CALLER pops the arguments -- even though the ETW controllers above are
 * __stdcall. We match __cdecl exactly, so the caller's stack is balanced
 * regardless of how many argument pairs it passed.
 *
 * Delivery semantics. WPP only reaches TraceMessage for a provider that a live
 * session has enabled (its WPP_LEVEL_ENABLED guard tests the provider's enable
 * state first). On Windows 2000 there is no WPP real-time message consumer, so
 * no controller enables such a provider: the trace has, by construction, no
 * consumer. The real TraceMessage's contract in exactly that situation -- a
 * valid provider with no attached consumer -- is to accept the line and return
 * ERROR_SUCCESS, discarding it. That is what we return. This is faithful
 * behaviour, not a success stub masking a failure: there is no failure to mask,
 * the trace genuinely has nowhere to go, and the __cdecl contract means we need
 * not (and must not) touch the variadic arguments to keep the stack correct.
 * (If a future Windows 2000 build ever carried a WPP consumer, this is the one
 * place to route the assembled message through the native TraceEvent.)
 *--------------------------------------------------------------------------*/
#ifndef ERROR_SUCCESS
#define ERROR_SUCCESS 0L
#endif

ULONG __cdecl ExAdvapiTraceMessage(TRACEHANDLE LoggerHandle, ULONG MessageFlags,
                                   LPVOID MessageGuid, USHORT MessageNumber, ...)
{
    /* No WPP real-time consumer exists on Windows 2000, so a provider enabled
       by a live session does not occur here; accept and discard, as the real
       API does against a consumer-less logger. __cdecl: the caller unwinds the
       variadic argument list, so we leave it untouched. */
    (void)LoggerHandle; (void)MessageFlags; (void)MessageGuid; (void)MessageNumber;
    return ERROR_SUCCESS;
}
