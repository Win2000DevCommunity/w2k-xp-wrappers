/*============================================================================
 * exntos_dbgprint.c -- Windows XP's kernel debug print with a component and
 *                      a level, for drivers built for Windows XP: DbgPrintEx,
 *                      vDbgPrintEx, vDbgPrintExWithPrefix,
 *                      DbgQueryDebugFilterState and DbgSetDebugFilterState.
 *
 * WHY
 * ---
 * Windows XP's kernel gave the debug print a component id and a level: a
 * driver prints with DbgPrintEx(ComponentId, Level, Format, ...) and the
 * text reaches the kernel debugger only when the debug-print filter lets
 * that level of that component through. Windows 2000's kernel has DbgPrint
 * alone, and a driver that imports one of the five names does not load
 * there at all: Adobe Drive CS4's file-system driver, ADFS.SYS, imports
 * DbgPrintEx -- the only name it needs that Windows 2000's kernel and
 * ExNtos.sys's other exports do not give.
 *
 * WHAT WINDOWS XP'S KERNEL DOES (ntoskrnl 5.1.2600.5512, disassembled)
 * -------------------------------------------------------------------
 *   DbgPrintEx(ComponentId, Level, Format, ...)          (cdecl, 00467CD5)
 *       vDbgPrintExWithPrefix("", ComponentId, Level, Format, <the ...>)
 *   vDbgPrintEx(ComponentId, Level, Format, Arguments)   (stdcall, 00467CFF)
 *       vDbgPrintExWithPrefix("", ComponentId, Level, Format, Arguments)
 *   vDbgPrintExWithPrefix(Prefix, ComponentId, Level, Format, Arguments)
 *                                                        (stdcall, 00427F84)
 *     1. ComponentId other than -1: NtQueryDebugFilterState(ComponentId,
 *        Level); exactly FALSE (0) returns STATUS_SUCCESS at once, printing
 *        nothing -- TRUE, and an error such as STATUS_INVALID_PARAMETER_1
 *        for an id beyond the table, go on to print. -1 is never filtered
 *        (DbgPrint itself prints as component -1).
 *     2. Into a 512-byte buffer: the prefix, then _vsnprintf(Format,
 *        Arguments) in the room left, under __try / __except -- an exception
 *        while formatting (a bad pointer among the arguments) returns its
 *        code, printing nothing.
 *     3. _vsnprintf's -1 (the text did not fit) makes the length 512 with a
 *        new-line in the last byte.
 *     4. DebugPrint(&Output, ComponentId, Level): the kernel's debug service
 *        BREAKPOINT_PRINT; STATUS_BREAKPOINT back (Control-C was pressed in
 *        the debugger) breaks in with DBG_STATUS_CONTROL_C and returns
 *        STATUS_SUCCESS; otherwise the service's status is returned.
 *   DbgQueryDebugFilterState(ComponentId, Level)          (00467CAF)
 *       jumps to NtQueryDebugFilterState;
 *   DbgSetDebugFilterState(ComponentId, Level, State)    (00467CC4)
 *       jumps to NtSetDebugFilterState, whose SeDebugPrivilege check is made
 *       for the thread's previous mode.
 *
 * Windows 2000's DbgPrint (5.0.2195.7045, 004554DC) is steps 2 to 4 without
 * the prefix and without a component: the same 512-byte buffer, the same
 * __try / __except, the same overflow rule, DebugPrint(&Output) and the same
 * Control-C break-in. What Windows XP added is the filter (step 1) and the
 * prefix -- the component and the level it also hands the debugger serve
 * only the debugger's own filtering, which Windows 2000's debugger does not
 * have.
 *
 * HERE
 * ----
 * The filter is Windows XP's, in ExNtos.sys already: the 95 component masks
 * and Kd_WIN2000_Mask, loaded from "Debug Print Filter" when the driver
 * starts (exntos_debugfilter.c), the same table ntdll's DbgPrintEx and the
 * Nt/ZwQueryDebugFilterState services use -- so a filter set from user mode
 * applies to drivers too, as on Windows XP. vDbgPrintExWithPrefix makes the
 * filter decision, then formats prefix and text exactly as steps 2 and 3
 * do, and hands the finished text to Windows 2000's own DbgPrint as
 * "%.*s" -- Windows 2000's own way to the debugger, with its Control-C
 * break-in, from the same text. (An embedded NUL character in the formatted
 * text ends the text there; Windows XP passes the bytes after it on to the
 * debugger, which shows a string.)
 *
 * The 512-byte buffer is a local of the formatting routine only, so a
 * filtered call -- the common case in a driver that prints at its
 * informational levels -- takes a few dozen bytes of stack, not 512; a
 * printed one takes this buffer and DbgPrint's.
 *
 * Every routine here can be called at any IRQL DbgPrint can: it reads the
 * filter's masks without a lock (each is one aligned 32-bit word, as Windows
 * XP's are), allocates nothing and waits for nothing. DbgSetDebugFilterState
 * is the exception: its privilege check needs PASSIVE_LEVEL, as on Windows XP.
 *============================================================================*/
#include "exntos.h"

/*----------------------------------------------------------------------------
 * Constants of Windows XP's debug print (dpfilter.h, ntddk.h, ntstatus.h).
 *--------------------------------------------------------------------------*/
#define DEBUG_PRINT_BUFFER_SIZE         512          /* XP's and W2K's buffer (0x200)   */
#define DEBUG_PRINT_UNFILTERED_ID       0xFFFFFFFFUL /* component -1: never filtered    */
#define DEBUG_FILTER_FILTERED_OUT       0            /* the query's FALSE               */

/*----------------------------------------------------------------------------
 * Windows 2000's kernel routines used here (exported by ntoskrnl.exe;
 * build/ntoskrnl.def).
 *--------------------------------------------------------------------------*/
__declspec(dllimport) ULONG __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) int   __cdecl _vsnprintf(char *buffer, ULONG count, const char *format, char *arguments);

/*----------------------------------------------------------------------------
 * Step 1: does the filter let this component's level through?
 *--------------------------------------------------------------------------*/
static BOOLEAN DebugPrintPassesFilter(ULONG componentId, ULONG level)
{
    ULONG answer = FALSE;
    if (componentId == DEBUG_PRINT_UNFILTERED_ID) return TRUE;
    /* NtQueryDebugFilterState's own answer: an id beyond the table is
       STATUS_INVALID_PARAMETER_1, not FALSE, and so prints (step 1 above). */
    if (!NT_SUCCESS(ExnQueryDebugFilterState(componentId, level, &answer))) return TRUE;
    return answer != DEBUG_FILTER_FILTERED_OUT ? TRUE : FALSE;
}

/*----------------------------------------------------------------------------
 * Steps 2 to 4: the prefix and the formatted text into one buffer, then out
 * through Windows 2000's DbgPrint. Kept out of line so that the buffer is on
 * the stack only for a text that is printed.
 *--------------------------------------------------------------------------*/
static __declspec(noinline) ULONG FormatAndPrint(const char *prefix, const char *format, char *arguments)
{
    char text[DEBUG_PRINT_BUFFER_SIZE];
    ULONG prefixLength = 0;
    int formattedLength = 0;
    LONG totalLength;
    NTSTATUS exceptionStatus = STATUS_SUCCESS;

    /* The prefix, as Windows XP copies it: the whole string (XP's own
       callers pass "" or a short tag), bounded here by the buffer. */
    __try {
        while (prefix[prefixLength] != 0 && prefixLength < DEBUG_PRINT_BUFFER_SIZE) {
            text[prefixLength] = prefix[prefixLength];
            prefixLength++;
        }
        formattedLength = _vsnprintf(text + prefixLength, DEBUG_PRINT_BUFFER_SIZE - prefixLength,
                                     format, arguments);
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        exceptionStatus = (NTSTATUS)_exception_code();
    }
    if (!NT_SUCCESS(exceptionStatus)) return (ULONG)exceptionStatus;

    /* Windows XP adds _vsnprintf's answer to the prefix's length and takes
       only a total of -1 for "did not fit" -- with the empty prefix of every
       DbgPrintEx and vDbgPrintEx call, exactly _vsnprintf's -1. (With a
       prefix, XP's sum misses the overflow and prints the prefix alone, less
       its last character; here an overflow is one whatever the prefix: the
       full buffer, a new-line last.) */
    totalLength = (LONG)prefixLength + formattedLength;
    if (formattedLength < 0) {
        text[DEBUG_PRINT_BUFFER_SIZE - 1] = '\n';
        totalLength = DEBUG_PRINT_BUFFER_SIZE;
    }

    /* Windows 2000's own way to the debugger -- the debug service and the
       Control-C break-in included -- for exactly these bytes. */
    return DbgPrint("%.*s", (int)totalLength, text);
}

/*----------------------------------------------------------------------------
 * The five exports (exntos_exports.c publishes them under Windows XP's
 * names).
 *--------------------------------------------------------------------------*/

/* vDbgPrintExWithPrefix: the one routine the two others are made of. */
ULONG __stdcall ExnVDbgPrintExWithPrefix(const char *prefix, ULONG componentId, ULONG level,
                                         const char *format, char *arguments)
{
    if (!DebugPrintPassesFilter(componentId, level)) return STATUS_SUCCESS;
    return FormatAndPrint(prefix, format, arguments);
}

/* vDbgPrintEx: no prefix. */
ULONG __stdcall ExnVDbgPrintEx(ULONG componentId, ULONG level, const char *format, char *arguments)
{
    return ExnVDbgPrintExWithPrefix("", componentId, level, format, arguments);
}

/* DbgPrintEx: no prefix, the arguments after the format. */
ULONG __cdecl ExnDbgPrintEx(ULONG componentId, ULONG level, const char *format, ...)
{
    __builtin_va_list arguments;
    ULONG status;
    __builtin_va_start(arguments, format);
    status = ExnVDbgPrintExWithPrefix("", componentId, level, format, (char *)arguments);
    __builtin_va_end(arguments);
    return status;
}

/* DbgQueryDebugFilterState: NtQueryDebugFilterState's answer as its status
   -- TRUE, FALSE or STATUS_INVALID_PARAMETER_1. */
NTSTATUS __stdcall ExnDbgQueryDebugFilterState(ULONG componentId, ULONG level)
{
    ULONG answer = FALSE;
    NTSTATUS status = ExnQueryDebugFilterState(componentId, level, &answer);
    return NT_SUCCESS(status) ? (NTSTATUS)answer : status;
}

/* DbgSetDebugFilterState: NtSetDebugFilterState for the thread's previous
   mode -- a driver running in a program's thread is checked for the
   program's SeDebugPrivilege, a system thread always passes. State is a
   BOOLEAN; only its low byte counts. */
NTSTATUS __stdcall ExnDbgSetDebugFilterState(ULONG componentId, ULONG level, ULONG state)
{
    return ExnSetDebugFilterState(componentId, level, state, ExGetPreviousMode());
}
