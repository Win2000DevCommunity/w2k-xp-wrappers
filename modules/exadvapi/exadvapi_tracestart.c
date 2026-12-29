/*============================================================================
 * exadvapi_tracestart.c -- Windows XP's beginning of an event trace session on
 *                          Windows 2000: StartTrace and EnableTrace, and the
 *                          changes of one (UpdateTrace).
 *
 * WHAT WINDOWS XP DOES (advapi32.dll and ntoskrnl.exe 5.1.2600.5512, read with
 * their symbols and asked on a running system)
 * --------------------
 * StartTrace
 *   - A name belongs to one session: for a second one with it the answer is
 *     ERROR_ALREADY_EXISTS. Programs go by that. One that has ended without
 *     StopTrace finds its session still there the next time, stops it and
 *     begins anew.
 *   - "NT Kernel Logger" is the kernel's own session, also when the program
 *     has not put its GUID into the properties; the GUID with another name is
 *     ERROR_INVALID_PARAMETER.
 *   - The file's name is completed to its whole path, and the properties have
 *     that path from then on.
 *   - What LogFileMode asks for has to go together (AreModesRight).
 *   - With EVENT_TRACE_FILE_MODE_NEWFILE the name has a place for a number
 *     ("trace%d.etl"): when a file has its MaximumFileSize, the session goes on
 *     in the next one.
 * EnableTrace asks for the session first. For a handle that is none, or one of
 * a session that has ended, it returns the error and tells the provider nothing.
 * UpdateTrace completes a file's name like StartTrace, and does not look at the
 * numbers that cannot be changed: a program may ask for the session, change one
 * number and give everything back.
 *
 * ON WINDOWS 2000
 * ---------------
 * Its StartTrace begins a second session with the same name; there can be 32 of
 * them, and a program that is ended by force again and again uses them up. A
 * file's name stays as it is, so StopTrace in a program with another current
 * folder does not find the file whose header it is to complete. It does not look
 * at modes it does not know. Its EnableTrace tells the provider to write into a
 * session that is not there, and reports success. Its UpdateTrace leaves a file's
 * name as it is, too, does not see one that stands directly behind the properties,
 * and refuses a call that has the size of the buffers, the least number of them, the
 * size of the file or the age limit in it (ERROR_INVALID_PARAMETER).
 *
 * HOW IT IS DONE HERE
 * -------------------
 * The augmented advapi32 sends the functions here (ADVAPI32_TRACE_REDIRECTS in
 * tools/augment_sysrepl_office.py; UpdateTrace comes through exadvapi_etw.c). What
 * Windows XP looks at is looked at, and then Windows 2000's own StartTraceW begins
 * the session, for a program that calls StartTraceA, too. A session with several
 * files is noted for ExWrapper's service, which gives it the next one
 * (include/extracefiles.h).
 *
 * Different from Windows XP: it also refuses a session when the disk has not as much
 * room as the file may take, and 200 MB more on the disk with Windows. The disks of
 * Windows 2000's computers are smaller than that; here a session that runs out of
 * room ends, as always on Windows 2000. EVENT_TRACE_FILE_MODE_PREALLOCATE is allowed
 * where Windows XP allows it, but the file grows with its events.
 *============================================================================*/
#include "extracefiles.h"
#include "exadvapi_tracereader.h"

typedef HANDLE HKEY;

__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);
__declspec(dllimport) DWORD   WINAPI GetFullPathNameW(LPCWSTR fileName, DWORD characters, LPWSTR path, LPWSTR *filePart);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className, DWORD options, DWORD access,
                                                     PVOID security, HKEY *result, DWORD *disposition);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR valueName, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

#define HEAP_ZERO_MEMORY_               0x00000008u
#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_SET_VALUE_                  0x0002u
#define REG_OPTION_VOLATILE_            1u
#define REG_BINARY_                     3u
#define ERROR_CALL_NOT_IMPLEMENTED_     120u

#define TOO_LONG                        0xFFFFFFFFu

ULONG WINAPI ExAdvapiStartTraceW(ULONGLONG *TraceHandle, LPCWSTR InstanceName, PVOID Properties);
ULONG WINAPI ExAdvapiStartTraceA(ULONGLONG *TraceHandle, LPCSTR InstanceName, PVOID Properties);
ULONG WINAPI ExAdvapiEnableTrace(ULONG Enable, ULONG EnableFlag, ULONG EnableLevel, const EXTR_GUID *ControlGuid, ULONGLONG SessionHandle);

static ULONG Answer(ULONG error)
{
    SetLastError(error);
    return error;
}

static PVOID Allocate(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, bytes); }
static void  Release(PVOID memory)  { if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory); }

/*----------------------------------------------------------------------------
 * The kernel's own session.
 *----------------------------------------------------------------------------*/
const EXTR_GUID kExtrSystemTraceControlGuid = { 0x9E814AAD, 0x3204, 0x11D2, { 0x9A, 0x82, 0x00, 0x60, 0x08, 0xA8, 0x69, 0x39 } };
static const CHAR kKernelLoggerName[] = "NT Kernel Logger";

BOOL ExtrIsKernelLoggerW(LPCWSTR sessionName)
{
    ULONG index = 0;
    while (kKernelLoggerName[index] != 0 && sessionName[index] == (WCHAR)kKernelLoggerName[index]) index++;
    return kKernelLoggerName[index] == 0 && sessionName[index] == 0;
}

BOOL ExtrIsKernelLoggerA(LPCSTR sessionName)
{
    ULONG index = 0;
    while (kKernelLoggerName[index] != 0 && sessionName[index] == kKernelLoggerName[index]) index++;
    return kKernelLoggerName[index] == 0 && sessionName[index] == 0;
}

BOOL ExtrMatchKernelLogger(EXTR_SESSION_PROPERTIES *session, BOOL hasItsName, BOOL hasAnotherName)
{
    if (hasItsName) session->Guid = kExtrSystemTraceControlGuid;
    return !hasAnotherName || !ExtrSameGuid(&session->Guid, &kExtrSystemTraceControlGuid);
}

/*----------------------------------------------------------------------------
 * What Windows XP looks at before it begins a session.
 *----------------------------------------------------------------------------*/

/* Bits 24 to 31 of a handle: 0 for one of the kernel's sessions, 1 for one inside a program. */
BOOL ExtrIsHandle(ULONGLONG sessionHandle)           { return (ULONG)sessionHandle >> 24 <= 1; }
BOOL ExtrIsOfPrivateSession(ULONGLONG sessionHandle) { return (ULONG)sessionHandle >> 24 == 1; }

/* What LogFileMode asks for has to go together. */
static BOOL AreModesRight(const EXTR_SESSION_PROPERTIES *session, BOOL hasFile)
{
    ULONG mode = session->LogFileMode;
    BOOL isLimited = session->MaximumFileSize != 0;
    if ((mode & EXTR_MODE_REAL_TIME) != 0 && (mode & EXTR_MODE_PRIVATE_LOGGER) != 0) return FALSE;
    if ((mode & EXTR_MODE_FILE_APPEND) != 0 && (mode & (EXTR_MODE_FILE_CIRCULAR | EXTR_MODE_REAL_TIME)) != 0) return FALSE;
    if ((mode & EXTR_MODE_FILE_PREALLOCATE) != 0 && (!isLimited || !hasFile || (mode & EXTR_MODE_FILE_NEWFILE) != 0)) return FALSE;
    if ((mode & EXTR_MODE_FILE_NEWFILE) != 0 && (!isLimited || !hasFile || (mode & EXTR_MODE_FILE_CIRCULAR) != 0)) return FALSE;
    return (mode & EXTR_MODE_RELOG) == 0 || ((mode & EXTR_MODE_PRIVATE_LOGGER) != 0 &&
           (mode & (EXTR_MODE_FILE_CIRCULAR | EXTR_MODE_FILE_APPEND | EXTR_MODE_FILE_NEWFILE)) == 0);
}

/* Whether there is a session of this name, also one this program may not ask about. */
static BOOL IsNameTaken(LPCWSTR sessionName)
{
    struct { EXTR_SESSION_PROPERTIES Is; WCHAR Rest[2]; } session;
    ULONG error;
    ExtrClear(&session, sizeof(session));
    session.Is.WnodeBufferSize = sizeof(session);
    error = ExtrNativeControlTraceW(0, sessionName, &session.Is, EXTR_CONTROL_QUERY);
    return error == EXTR_ERROR_SUCCESS || error == EXTR_ERROR_ACCESS_DENIED;
}

/*----------------------------------------------------------------------------
 * A session is begun.
 *----------------------------------------------------------------------------*/
typedef ULONG (WINAPI *PFN_StartTraceW)(ULONGLONG *TraceHandle, LPCWSTR InstanceName, PVOID Properties);

static ULONG LengthOf(LPCWSTR text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* The session's files are called like `pattern`, and it writes the first one: for ExWrapper's
   service (include/extracefiles.h). */
static ULONG NoteFiles(LPCWSTR sessionName, LPCWSTR pattern)
{
    EXTF_SESSION session;
    ULONG length = LengthOf(pattern), error;
    HKEY key;
    session.Number = 1;
    ExtrCopy(session.Pattern, pattern, (length + 1) * sizeof(WCHAR));
    error = (ULONG)RegCreateKeyExW(HKEY_LOCAL_MACHINE_, EXTF_SESSIONS_KEY, 0, NULL, REG_OPTION_VOLATILE_, KEY_SET_VALUE_, NULL, &key, NULL);
    if (error != EXTR_ERROR_SUCCESS) return error;
    error = (ULONG)RegSetValueExW(key, sessionName, 0, REG_BINARY_, (const BYTE *)&session, EXTF_SESSION_BYTES(length));
    RegCloseKey(key);
    return error;
}

/* The file a session writes. */
typedef struct {
    WCHAR Path[EXTF_NAME_CHARACTERS];                       /* empty: none */
    WCHAR Pattern[EXTF_NAME_CHARACTERS];                    /* what all of them are called, when there will be several */
} SESSION_FILE;

/* `fileName` as the program has it, or NULL. */
static ULONG FindFile(LPCWSTR fileName, const EXTR_SESSION_PROPERTIES *session, SESSION_FILE *file)
{
    ULONG length;
    file->Path[0] = 0;
    if (fileName != NULL) {
        length = GetFullPathNameW(fileName, EXTF_NAME_CHARACTERS, file->Path, NULL);
        if (length == 0 || length >= EXTF_NAME_CHARACTERS) return EXTR_ERROR_BAD_PATHNAME;
    }
    if (!AreModesRight(session, fileName != NULL)) return EXTR_ERROR_INVALID_PARAMETER;
    if ((session->LogFileMode & EXTR_MODE_FILE_NEWFILE) == 0) return EXTR_ERROR_SUCCESS;
    ExtrCopy(file->Pattern, file->Path, (length + 1) * sizeof(WCHAR));
    return ExTraceFileName(file->Pattern, 1, file->Path, EXTF_NAME_CHARACTERS) ? EXTR_ERROR_SUCCESS : EXTR_ERROR_INVALID_PARAMETER;
}

/* `session`: the program's properties, before and after; its names are not looked at. */
static ULONG BeginSession(ULONGLONG *sessionHandle, LPCWSTR sessionName, LPCWSTR fileName, EXTR_SESSION_PROPERTIES *session, SESSION_FILE *file)
{
    PFN_StartTraceW native = (PFN_StartTraceW)ExtrNativeRoutine(EXTR_ALIAS_START_TRACE_W, "StartTraceW", (FARPROC)ExAdvapiStartTraceW);
    ULONG nameBytes = (LengthOf(sessionName) + 1) * sizeof(WCHAR), pathBytes, error = FindFile(fileName, session, file);
    EXTR_SESSION_PROPERTIES *begun;

    if (error != EXTR_ERROR_SUCCESS) return error;
    if (native == NULL) return ERROR_CALL_NOT_IMPLEMENTED_;
    /* One inside the program has no name in the kernel. */
    if ((session->LogFileMode & EXTR_MODE_PRIVATE_LOGGER) == 0 && IsNameTaken(sessionName)) return EXTR_ERROR_ALREADY_EXISTS;

    pathBytes = fileName != NULL ? (LengthOf(file->Path) + 1) * sizeof(WCHAR) : 0;
    begun = (EXTR_SESSION_PROPERTIES *)Allocate(sizeof(*begun) + nameBytes + pathBytes);
    if (begun == NULL) return EXTR_ERROR_OUTOFMEMORY;
    ExtrCopy(begun, session, sizeof(*begun));
    begun->WnodeBufferSize = sizeof(*begun) + nameBytes + pathBytes;
    begun->LoggerNameOffset = sizeof(*begun);
    begun->LogFileNameOffset = fileName != NULL ? sizeof(*begun) + nameBytes : 0;
    ExtrCopy((BYTE *)begun + sizeof(*begun), sessionName, nameBytes);
    ExtrCopy((BYTE *)begun + sizeof(*begun) + nameBytes, file->Path, pathBytes);
    error = native(sessionHandle, sessionName, begun);
    if (error == EXTR_ERROR_SUCCESS && (session->LogFileMode & EXTR_MODE_FILE_NEWFILE) != 0) {
        error = NoteFiles(sessionName, file->Pattern);
        if (error != EXTR_ERROR_SUCCESS) ExtrNativeControlTraceW(0, sessionName, begun, EXTR_CONTROL_STOP);
    }
    if (error == EXTR_ERROR_SUCCESS) {
        begun->WnodeBufferSize = session->WnodeBufferSize;
        begun->LoggerNameOffset = session->LoggerNameOffset;
        begun->LogFileNameOffset = session->LogFileNameOffset;
        ExtrCopy(session, begun, sizeof(*begun));
    }
    Release(begun);
    return error;
}

/*----------------------------------------------------------------------------
 * A program's names, in Unicode or in ANSI. The session's is a parameter, the file's
 * stands somewhere behind the properties; both come back there.
 *----------------------------------------------------------------------------*/

/* Windows 2000's ControlTrace has room for this many characters and does not look. */
typedef struct {
    WCHAR        Session[EXTF_NAME_CHARACTERS], File[EXTF_NAME_CHARACTERS];
    SESSION_FILE Files;
    CHAR         InAnsi[2 * EXTF_NAME_CHARACTERS];
} NAMES;

/* The characters before the NUL; TOO_LONG: there is none among the first `room`. */
static ULONG LengthIn(BOOL unicode, const void *text, ULONG room)
{
    ULONG length = 0;
    while (length < room && (unicode ? ((LPCWSTR)text)[length] != 0 : ((LPCSTR)text)[length] != 0)) length++;
    return length < room ? length : TOO_LONG;
}

BOOL ExtrIsNameTooLong(BOOL unicode, const void *sessionName)
{
    return sessionName != NULL && LengthIn(unicode, sessionName, EXTF_NAME_CHARACTERS) == TOO_LONG;
}

/* The place of a file's name is inside the properties. */
static ULONG FileNameLength(BOOL unicode, const EXTR_SESSION_PROPERTIES *session)
{
    if (session->LogFileNameOffset == 0) return 0;
    return LengthIn(unicode, (const BYTE *)session + session->LogFileNameOffset,
                    (session->WnodeBufferSize - session->LogFileNameOffset) / (unicode ? sizeof(WCHAR) : sizeof(CHAR)));
}

static BOOL TakeName(BOOL unicode, const void *text, ULONG length, WCHAR *name)
{
    if (length >= EXTF_NAME_CHARACTERS) return FALSE;
    if (!unicode) return ExCoreAnsiToWide((LPCSTR)text, -1, name, EXTF_NAME_CHARACTERS) > 0;
    ExtrCopy(name, text, (length + 1) * sizeof(WCHAR));
    return TRUE;
}

/* A name to its place in the program's properties, when it has one there and fits: from
   there to the other name's place behind it, or to the end. */
static void PutName(BOOL unicode, EXTR_SESSION_PROPERTIES *session, ULONG offset, ULONG otherOffset, LPCWSTR name, NAMES *names)
{
    const void *text = name;
    ULONG room = (otherOffset > offset ? otherOffset : session->WnodeBufferSize) - offset, bytes = (LengthOf(name) + 1) * sizeof(WCHAR);
    if (offset == 0) return;
    if (!unicode) {
        INT converted = ExCoreWideToAnsi(name, -1, names->InAnsi, sizeof(names->InAnsi));
        if (converted <= 0) return;
        text = names->InAnsi;
        bytes = (ULONG)converted;
    }
    if (bytes <= room) ExtrCopy((BYTE *)session + offset, text, bytes);
}

/*----------------------------------------------------------------------------
 * StartTrace.
 *----------------------------------------------------------------------------*/

/* The file's name as the program gets it back: of several files what they are called. */
static LPCWSTR CalledIn(const EXTR_SESSION_PROPERTIES *session, const SESSION_FILE *file)
{
    return (session->LogFileMode & EXTR_MODE_FILE_NEWFILE) != 0 ? file->Pattern : file->Path;
}

/* Each name's place: none, or behind the properties and not behind their end. */
static BOOL ArePlacesRight(const EXTR_SESSION_PROPERTIES *session)
{
    return (session->LoggerNameOffset == 0 || (session->LoggerNameOffset >= sizeof(*session) && session->LoggerNameOffset <= session->WnodeBufferSize)) &&
           (session->LogFileNameOffset == 0 || (session->LogFileNameOffset >= sizeof(*session) && session->LogFileNameOffset <= session->WnodeBufferSize));
}

/* The bytes both names need, against those there are; a file's name without an end needs more. */
static ULONG CheckLengths(const EXTR_SESSION_PROPERTIES *session, ULONG nameLength, ULONG fileLength, ULONG characterBytes)
{
    ULONG needed = sizeof(*session) + (nameLength + 1) * characterBytes;
    if (nameLength == TOO_LONG || fileLength == TOO_LONG) return EXTR_ERROR_BAD_LENGTH;
    if (session->LogFileNameOffset != 0) needed += (fileLength + 1) * characterBytes;
    if (session->WnodeBufferSize < needed) return EXTR_ERROR_BAD_LENGTH;
    if (nameLength == 0) return EXTR_ERROR_INVALID_NAME;
    if (fileLength == 0 && (session->LogFileMode & EXTR_MODE_REAL_TIME) == 0) return EXTR_ERROR_BAD_PATHNAME;
    return EXTR_ERROR_SUCCESS;
}

static ULONG StartSession(BOOL unicode, ULONGLONG *sessionHandle, const void *sessionName, BOOL isKernelLogger, EXTR_SESSION_PROPERTIES *session)
{
    ULONG nameLength = LengthIn(unicode, sessionName, EXTF_NAME_CHARACTERS), fileLength, error;
    NAMES *names;
    if (!ExtrMatchKernelLogger(session, isKernelLogger, !isKernelLogger) || !ArePlacesRight(session)) return EXTR_ERROR_INVALID_PARAMETER;
    fileLength = FileNameLength(unicode, session);
    error = CheckLengths(session, nameLength, fileLength, unicode ? sizeof(WCHAR) : sizeof(CHAR));
    if (error != EXTR_ERROR_SUCCESS) return error;
    names = (NAMES *)Allocate(sizeof(*names));
    if (names == NULL) return EXTR_ERROR_OUTOFMEMORY;
    if (!TakeName(unicode, sessionName, nameLength, names->Session)) error = EXTR_ERROR_INVALID_NAME;
    else if (fileLength != 0 && !TakeName(unicode, (const BYTE *)session + session->LogFileNameOffset, fileLength, names->File)) error = EXTR_ERROR_BAD_PATHNAME;
    else error = BeginSession(sessionHandle, names->Session, fileLength != 0 ? names->File : NULL, session, &names->Files);
    if (error == EXTR_ERROR_SUCCESS) {
        PutName(unicode, session, session->LoggerNameOffset, session->LogFileNameOffset, names->Session, names);
        PutName(unicode, session, session->LogFileNameOffset, session->LoggerNameOffset, CalledIn(session, &names->Files), names);
    }
    Release(names);
    return error;
}

ULONG WINAPI ExAdvapiStartTraceW(ULONGLONG *TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{
    if (TraceHandle == NULL || Properties == NULL) return Answer(EXTR_ERROR_INVALID_PARAMETER);
    if (InstanceName == NULL) return Answer(EXTR_ERROR_INVALID_NAME);
    return Answer(StartSession(TRUE, TraceHandle, InstanceName, ExtrIsKernelLoggerW(InstanceName), (EXTR_SESSION_PROPERTIES *)Properties));
}

ULONG WINAPI ExAdvapiStartTraceA(ULONGLONG *TraceHandle, LPCSTR InstanceName, PVOID Properties)
{
    if (TraceHandle == NULL || Properties == NULL) return Answer(EXTR_ERROR_INVALID_PARAMETER);
    if (InstanceName == NULL) return Answer(EXTR_ERROR_INVALID_NAME);
    return Answer(StartSession(FALSE, TraceHandle, InstanceName, ExtrIsKernelLoggerA(InstanceName), (EXTR_SESSION_PROPERTIES *)Properties));
}

/*----------------------------------------------------------------------------
 * UpdateTrace, and StopTrace for a session with several files.
 *----------------------------------------------------------------------------*/

/* A session's properties with room for its names. */
typedef struct {
    EXTR_SESSION_PROPERTIES Is;
    WCHAR Session[EXTF_NAME_CHARACTERS], File[EXTF_NAME_CHARACTERS];
} WHOLE_SESSION;

/* What such a call works with. */
typedef struct {
    LPCWSTR       SessionName;                              /* NULL: the session is named by its handle */
    NAMES         Names;
    WHOLE_SESSION Whole;
} CONTROL_CALL;

/* NULL without memory. The numbers are the program's; `session` NULL: none yet. */
static CONTROL_CALL *NewCall(BOOL unicode, const void *sessionName, const EXTR_SESSION_PROPERTIES *session)
{
    CONTROL_CALL *call = (CONTROL_CALL *)Allocate(sizeof(*call));
    ULONG nameLength = sessionName != NULL ? LengthIn(unicode, sessionName, EXTF_NAME_CHARACTERS) : 0;
    if (call == NULL) return NULL;
    if (session != NULL) ExtrCopy(&call->Whole.Is, session, sizeof(call->Whole.Is));
    call->Whole.Is.WnodeBufferSize = sizeof(call->Whole);
    call->Whole.Is.LoggerNameOffset = (ULONG)((BYTE *)call->Whole.Session - (BYTE *)&call->Whole);
    call->Whole.Is.LogFileNameOffset = (ULONG)((BYTE *)call->Whole.File - (BYTE *)&call->Whole);
    if (nameLength != 0 && TakeName(unicode, sessionName, nameLength, call->Names.Session)) call->SessionName = call->Names.Session;
    return call;
}

/* The session's numbers and names to the program. A name without a place gets the one both
   systems give it: directly behind the numbers, or behind the session's name. */
static void GiveBack(BOOL unicode, EXTR_SESSION_PROPERTIES *session, CONTROL_CALL *call)
{
    ULONG bytes = session->WnodeBufferSize, nameOffset = session->LoggerNameOffset, fileOffset = session->LogFileNameOffset;
    ExtrCopy(session, &call->Whole.Is, sizeof(*session));
    session->WnodeBufferSize = bytes;
    session->LoggerNameOffset = nameOffset != 0 ? nameOffset : sizeof(*session);
    session->LogFileNameOffset = fileOffset;
    PutName(unicode, session, session->LoggerNameOffset, fileOffset, call->Whole.Session, &call->Names);
    if (fileOffset == 0)
        session->LogFileNameOffset = session->LoggerNameOffset + (LengthOf(call->Whole.Session) + 1) * (unicode ? sizeof(WCHAR) : sizeof(CHAR));
    if (session->LogFileNameOffset < session->WnodeBufferSize)
        PutName(unicode, session, session->LogFileNameOffset, session->LoggerNameOffset, call->Whole.File, &call->Names);
}

/* The file's name to its whole path. */
static ULONG FindUpdatedFile(BOOL unicode, const EXTR_SESSION_PROPERTIES *session, CONTROL_CALL *call)
{
    ULONG fileLength = FileNameLength(unicode, session), pathLength;
    if (fileLength == 0) return EXTR_ERROR_SUCCESS;                         /* it stays the same */
    if (!TakeName(unicode, (const BYTE *)session + session->LogFileNameOffset, fileLength, call->Names.File)) return EXTR_ERROR_BAD_PATHNAME;
    pathLength = GetFullPathNameW(call->Names.File, EXTF_NAME_CHARACTERS, call->Whole.File, NULL);
    return pathLength != 0 && pathLength < EXTF_NAME_CHARACTERS ? EXTR_ERROR_SUCCESS : EXTR_ERROR_BAD_PATHNAME;
}

ULONG ExtrUpdateSession(BOOL unicode, ULONGLONG sessionHandle, const void *sessionName, EXTR_SESSION_PROPERTIES *session)
{
    CONTROL_CALL *call = ArePlacesRight(session) ? NewCall(unicode, sessionName, session) : NULL;
    ULONG error;
    if (call == NULL) return Answer(ArePlacesRight(session) ? EXTR_ERROR_OUTOFMEMORY : EXTR_ERROR_INVALID_PARAMETER);
    error = FindUpdatedFile(unicode, session, call);
    call->Whole.Is.LoggerHandle = sessionHandle;                            /* Windows 2000 looks for it there */
    call->Whole.Is.BufferSizeInKilobytes = call->Whole.Is.MinimumBuffers = call->Whole.Is.MaximumFileSize = 0;
    call->Whole.Is.AgeLimit = 0;
    if (error == EXTR_ERROR_SUCCESS) error = ExtrNativeControlTraceW(sessionHandle, call->SessionName, &call->Whole.Is, EXTR_CONTROL_UPDATE);
    if (error == EXTR_ERROR_SUCCESS) GiveBack(unicode, session, call);
    Release(call);
    return Answer(error);
}

BOOL ExtrHasSeveralFiles(BOOL unicode, ULONGLONG sessionHandle, const void *sessionName)
{
    CONTROL_CALL *call = !ExtrIsOfPrivateSession(sessionHandle) ? NewCall(unicode, sessionName, NULL) : NULL;
    BOOL hasSeveral = call != NULL && ExtrNativeControlTraceW(sessionHandle, call->SessionName, &call->Whole.Is, EXTR_CONTROL_QUERY) == EXTR_ERROR_SUCCESS &&
                      (call->Whole.Is.LogFileMode & EXTR_MODE_FILE_NEWFILE) != 0;
    Release(call);
    return hasSeveral;
}

ULONG ExtrStopSeveralFiles(BOOL unicode, ULONGLONG sessionHandle, const void *sessionName, EXTR_SESSION_PROPERTIES *session)
{
    CONTROL_CALL *call = ArePlacesRight(session) ? NewCall(unicode, sessionName, session) : NULL;
    ULONG error;
    if (call == NULL) return Answer(ArePlacesRight(session) ? EXTR_ERROR_OUTOFMEMORY : EXTR_ERROR_INVALID_PARAMETER);
    error = ExtrNativeControlTraceW(sessionHandle, call->SessionName, &call->Whole.Is, EXTR_CONTROL_STOP);
    if (error == EXTR_ERROR_SUCCESS) {
        ExTraceCompleteHeader(call->Whole.File, &call->Whole.Is);
        GiveBack(unicode, session, call);
    }
    Release(call);
    return Answer(error);
}

/*----------------------------------------------------------------------------
 * EnableTrace.
 *----------------------------------------------------------------------------*/
typedef ULONG (WINAPI *PFN_EnableTrace)(ULONG Enable, ULONG EnableFlag, ULONG EnableLevel, const EXTR_GUID *ControlGuid, ULONGLONG SessionHandle);

/* Of one inside a program Windows XP does not learn more than Windows 2000. */
static ULONG AskForSession(ULONGLONG sessionHandle)
{
    struct { EXTR_SESSION_PROPERTIES Is; WCHAR Rest[2]; } session;
    if (sessionHandle == 0 || !ExtrIsHandle(sessionHandle)) return EXTR_ERROR_INVALID_HANDLE;
    if (ExtrIsOfPrivateSession(sessionHandle)) return EXTR_ERROR_SUCCESS;
    ExtrClear(&session, sizeof(session));
    session.Is.WnodeBufferSize = sizeof(session);
    return ExtrNativeControlTraceW(sessionHandle, NULL, &session.Is, EXTR_CONTROL_QUERY);
}

ULONG WINAPI ExAdvapiEnableTrace(ULONG Enable, ULONG EnableFlag, ULONG EnableLevel, const EXTR_GUID *ControlGuid, ULONGLONG SessionHandle)
{
    PFN_EnableTrace native = (PFN_EnableTrace)ExtrNativeRoutine(EXTR_ALIAS_ENABLE_TRACE, "EnableTrace", (FARPROC)ExAdvapiEnableTrace);
    BOOL isRight = ControlGuid != NULL && EnableLevel <= 0xFF && Enable <= TRUE;            /* else Windows 2000's says so */
    if (native == NULL) return Answer(ERROR_CALL_NOT_IMPLEMENTED_);
    if (isRight && !ExtrSameGuid(ControlGuid, &kExtrSystemTraceControlGuid)) {              /* the kernel's needs no handle */
        ULONG error = AskForSession(SessionHandle);
        if (error != EXTR_ERROR_SUCCESS) return Answer(error);
    }
    return native(Enable, EnableFlag, EnableLevel, ControlGuid, SessionHandle);
}
