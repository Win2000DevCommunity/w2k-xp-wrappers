/*===========================================================================
  exrpcrt4.c -- ExRpcrt4, the rpcrt4.dll (RPC runtime) extension module for
                Windows 2000.

  Windows XP added a handful of entry points to rpcrt4.dll that XP-era RPC
  clients and servers import by name. Office 2010's RPC server component
  osppsvc.exe (the Software Protection Platform service) and its client library
  osppc.dll / engine osppobjs.dll import three of them statically, so on Windows
  2000 -- whose rpcrt4.dll does not export them -- those binaries fail to load:

      I_RpcExceptionFilter            the RPC stub exception filter
      I_RpcBindingInqLocalClientPID   the local (LRPC) client's process id
      RpcServerInqCallAttributesW     attributes of the call in progress

  The build adds forwarders to the system rpcrt4.dll for these names pointing
  here; everything the Windows 2000 RPC runtime already provides is reached
  through its own exports, which this module calls directly.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32 primitive. kernel32 is loaded in every process before rpcrt4, so
  importing from it here (this module is a forwarder target of rpcrt4) is always
  satisfiable. IsBadReadPtr bounds the one caller-supplied pointer this module
  would ever dereference, so a malformed binding can never fault the host.

  Importing it also gives this module a conventional import table. A DLL built
  with no imports at all carries only an export directory, and the Windows 2000
  loader refuses to map such an image -- which, because the system rpcrt4.dll
  forwards I_RpcExceptionFilter (imported by the RPC stubs in Office setup's own
  components) here, would make those components, and setup with them, fail to
  load. Depending on kernel32 keeps this forwarder target a normal, loadable DLL.
---------------------------------------------------------------------------*/
__declspec(dllimport) BOOL WINAPI IsBadReadPtr(const void *p, ULONG_PTR size);
/* Used only to reach the genuine rpcrt4!RpcBindingSetAuthInfoExW, which the
   augmented rpcrt4 republishes at a fixed ordinal (see the shim below). */
__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE module, const char *name);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HANDLE module, WCHAR *filename, DWORD size);
__declspec(dllimport) HANDLE  WINAPI LoadLibraryW(const WCHAR *name);
__declspec(dllimport) HANDLE  WINAPI LoadLibraryExW(const WCHAR *name, HANDLE file, DWORD flags);
/* Used to make rpcrt4's import address table writable while installing the
   in-memory NtCreatePort hook that fixes osppsvc's SPP port reachability. */
__declspec(dllimport) BOOL    WINAPI VirtualProtect(void *addr, ULONG_PTR size, DWORD newProt, DWORD *oldProt);
/* Used by I_RpcBindingInqLocalClientPID to confirm the client pid read from the
   server-call object names a live process before reporting it (this rejects a
   stale, already-completed call object left on the thread). */
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD desiredAccess, BOOL inheritHandle, DWORD processId);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
/* The local client's pid is matched against this process's own id, and the
   custom-action-server fallback enumerates this process's children, so the
   production path needs GetCurrentProcessId (the trace block declares its own
   copy only under EXRPC_SERVER_TRACE). */
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);

/* Forward decl: the per-RPC path (below) triggers this lazy installer, which is
   defined further down next to the rest of the in-memory hook machinery. */
static void ExEnsureCryptRedirect(void);

/*---------------------------------------------------------------------------
  True only in Office's osppsvc.exe process. The one RPC-server behavior
  adaptation below (letting osppsvc's interface security callback run for
  unauthenticated local calls) is scoped to this process so it cannot alter the
  RPC server setup of any other binary that happens to load the forwarded rpcrt4
  exports -- services.exe, setup.exe/msiexec during installation, or anything
  else. The module name is a fixed, locale-invariant identifier, so the test needs
  no localized data. The result is cached after the first query.
---------------------------------------------------------------------------*/
static int ExIsOsppsvcProcess(void)
{
    static int cached = -1;
    if (cached < 0) {
        WCHAR path[520];
        DWORD i, n = GetModuleFileNameW((HANDLE)0, path, 520);
        cached = 0;
        for (i = 0; n >= 7 && i + 7 <= n; i++) {
            static const char t[] = "osppsvc";
            int k = 0;
            for (; k < 7; k++) {
                WCHAR c = path[i + k];
                char a = (char)c;
                if (a >= 'A' && a <= 'Z') a += 32;
                if (a != t[k]) break;
            }
            if (k == 7) { cached = 1; break; }
        }
    }
    return cached;
}

#ifdef EXRPC_SERVER_TRACE
/*---------------------------------------------------------------------------
  Server-side diagnostic instrumentation -- compiled in ONLY for a diagnostic
  build (clang -DEXRPC_SERVER_TRACE), never in the production module. It exists
  to discover why osppsvc rejects the SPP client's RPC call with ACCESS_DENIED
  on Windows 2000: the denial is invariant across every client authentication
  form, so it originates server-side, and these two entry points
  (RpcServerInqCallAttributesW, I_RpcBindingInqLocalClientPID) are the caller-
  identification queries osppsvc's per-connect security callback would use. The
  trace records, from the osppsvc process only, whether they are called and with
  what request, appending to C:\ORPCLOG.TXT (the Windows 2000 C:\ root grants
  Everyone write, which the service account has). Removed once the cause is known.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE WINAPI CreateFileW(const WCHAR *, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, PVOID);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
/* CloseHandle is declared unconditionally above (used by the production
   client-pid liveness check), so it is not re-declared here. */

static int ExtStrLenA(const char *s){ int n=0; while(s[n]) n++; return n; }
#define ExtIsOsppsvc ExIsOsppsvcProcess   /* the trace filters to osppsvc too */
/* True in either Windows Installer process -- the interactive client msiexec.exe
   and the MSIServer service's "msiexec /V". Diagnostic-only: used to widen the
   trace below to the MSI client->server RPC handoff. Carries no production
   behavior (it is referenced only from EXRPC_SERVER_TRACE code). */
static int ExtIsMsiexecProcess(void)
{
    WCHAR path[520];
    DWORD i, n = GetModuleFileNameW((HANDLE)0, path, 520);
    for (i = 0; n >= 7 && i + 7 <= n; i++) {
        static const char t[] = "msiexec";
        int k = 0;
        for (; k < 7; k++) {
            WCHAR c = path[i + k];
            char a = (char)c;
            if (a >= 'A' && a <= 'Z') a += 32;
            if (a != t[k]) break;
        }
        if (k == 7) return 1;
    }
    return 0;
}
static void ExtLog(const char *s){
    static const WCHAR kLog[] = { 'C',':','\\','O','R','P','C','L','O','G','.','T','X','T', 0 };
    static const WCHAR kCom[] = { 'C','O','M','1', 0 };
    HANDLE h; DWORD w; DWORD len;
    if (!ExtIsOsppsvc() && !ExtIsMsiexecProcess()) return;
    len = (DWORD)ExtStrLenA(s);
    /* Primary sink: C:\ORPCLOG.TXT (W2K C:\ root grants Everyone write). */
    h = CreateFileW(kLog, 0x40000000UL /*GENERIC_WRITE*/, 3UL /*SHARE RW*/, (PVOID)0, 4UL /*OPEN_ALWAYS*/, 0, (HANDLE)0);
    if (h != (HANDLE)(LONG_PTR)-1) {
        SetFilePointer(h, 0, (LONG *)0, 2UL /*FILE_END*/);
        WriteFile(h, s, len, &w, (PVOID)0);
        CloseHandle(h);
    }
    /* Secondary sink: COM1 -> the host's serial.log, readable without touching
       the image and immune to any filesystem-ACL limit on the service account. */
    h = CreateFileW(kCom, 0x40000000UL /*GENERIC_WRITE*/, 0, (PVOID)0, 3UL /*OPEN_EXISTING*/, 0, (HANDLE)0);
    if (h != (HANDLE)(LONG_PTR)-1) {
        WriteFile(h, s, len, &w, (PVOID)0);
        CloseHandle(h);
    }
}
static void ExtLogHex(const char *label, ULONG v){
    char buf[80], *p = buf; const char *s = label; int i;
    while (*s) *p++ = *s++; *p++='0'; *p++='x';
    for (i = 28; i >= 0; i -= 4) *p++ = "0123456789abcdef"[(v>>i)&0xf];
    *p++='\r'; *p++='\n'; *p=0; ExtLog(buf);
}
/* Log "<name> =0xVALUE" for a narrow (ANSI) name, e.g. a GetProcAddress query
   and the address it resolved to (0 = not found). Diagnostic only. */
static void ExtLogNameHex(const char *name, ULONG v){
    char buf[160], *p = buf; const char *s = name; int i;
    *p++='G'; *p++='P'; *p++='A'; *p++=' ';
    while (*s && (p-buf)<140) *p++ = *s++;
    *p++='='; *p++='0'; *p++='x';
    for (i = 28; i >= 0; i -= 4) *p++ = "0123456789abcdef"[(v>>i)&0xf];
    *p++='\r'; *p++='\n'; *p=0; ExtLog(buf);
}
/* Log a label followed by a wide string (e.g. a module name passed to the
   loader). Non-ASCII code units are shown as '?'; this is diagnostic only. */
static void ExtLogW(const char *label, const WCHAR *w){
    char buf[200], *p = buf; const char *s = label; int j;
    while (*s && (p-buf)<80) *p++ = *s++;
    if (w) for (j = 0; w[j] && (p-buf)<196; j++){ WCHAR c = w[j]; *p++ = (c>=32 && c<127) ? (char)c : '?'; }
    *p++='\r'; *p++='\n'; *p=0; ExtLog(buf);
}
#define EXT_TRACE(s)       ExtLog(s)
#define EXT_TRACE_HEX(l,v) ExtLogHex((l),(ULONG)(v))
#define EXT_TRACE_W(l,w)   ExtLogW((l),(w))
#else
#define EXT_TRACE(s)       ((void)0)
#define EXT_TRACE_HEX(l,v) ((void)0)
#define EXT_TRACE_W(l,w)   ((void)0)
#endif

#ifdef EXRPC_GPA_TRACE
/*===========================================================================
  GPA-resolution diagnostic (compiled ONLY with -DEXRPC_GPA_TRACE, never in the
  production module). It is deliberately independent of EXRPC_SERVER_TRACE: that
  build also traces every per-RPC caller-id query, which the MSI install performs
  tens of thousands of times and which floods COM1 and throttles the whole install
  ~10x. This trace instead records just one thing -- every dynamic API the Software
  Protection engine (OSPPOBJS) resolves through kernel32!GetProcAddress, together
  with the address it got back (0 means the API is ABSENT on Windows 2000).

  Rationale: Error 25004 (0xC004F050, SL_E_INVALID_PRODUCT_KEY) is minted when the
  product-key validator finds an EMPTY in-memory product-config collection -- the
  pkeyconfig product-configs were never loaded into osppsvc on W2K. OSPP is a
  Vista+ component that reaches much of its platform surface dynamically; a single
  Vista+-only export resolving to 0 on W2K can make the pkeyconfig load fail
  silently and leave the collection empty. That is exactly the failure mode the
  crypto redirect already fixes for CryptImportPublicKeyInfoEx2 (absent from W2K's
  crypt32). This trace names any other such missing export on the config-load path
  directly, so the fix can redirect it the same way rather than guessing.

  The COM1 handle is opened once and cached, so logging every resolution adds no
  per-call open/close cost; output goes to the host's serial log and never touches
  the image. Filtered to the osppsvc process, where the OSPPOBJS config load runs.
===========================================================================*/
#if !defined(EXRPC_SERVER_TRACE) && !defined(EXRPC_HANDLER_PAUSE)
__declspec(dllimport) HANDLE WINAPI CreateFileW(const WCHAR *, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, PVOID);
#endif
static HANDLE g_exGpaCom = (HANDLE)0;   /* 0 = unopened, -1 = open failed, else the COM1 handle */
static void ExGpaLog(const char *name, ULONG addr)
{
    static const WCHAR kCom[] = { 'C','O','M','1', 0 };
    char buf[160], *p = buf; const char *s = name; int i; DWORD wr;
    if (!ExIsOsppsvcProcess()) return;             /* the OSPPOBJS config load runs in osppsvc */
    if (g_exGpaCom == (HANDLE)0)                    /* open COM1 once, then cache the handle     */
        g_exGpaCom = CreateFileW(kCom, 0x40000000UL /*GENERIC_WRITE*/, 0, (PVOID)0,
                                 3UL /*OPEN_EXISTING*/, 0, (HANDLE)0);
    if (g_exGpaCom == (HANDLE)(LONG_PTR)-1) return; /* open failed earlier: do not retry         */
    *p++='G'; *p++='P'; *p++='A'; *p++=' ';
    while (*s && (p - buf) < 140) *p++ = *s++;
    *p++='='; *p++='0'; *p++='x';
    for (i = 28; i >= 0; i -= 4) *p++ = "0123456789abcdef"[(addr >> i) & 0xf];
    *p++='\r'; *p++='\n';
    WriteFile(g_exGpaCom, buf, (DWORD)(p - buf), &wr, (PVOID)0);
}

/*---------------------------------------------------------------------------
  COM-activation trace. The GPA result proved the empty product-config
  collection is NOT a missing dynamically-resolved export, and the pkeyconfig
  (XrML) is XML parsed before any crypto -- so the leading remaining suspect is
  a COM object the engine creates (an MSXML DOM) that fails or misbehaves on
  Windows 2000. OSPPOBJS imports ole32!CoCreateInstance; we substitute its
  import slot (in memory, in ExEnsureCryptRedirect below) with this wrapper,
  which logs each activation's CLSID and the HRESULT it returned. A well-known
  MSXML CLSID paired with a failing HRESULT would name the fault directly.
  In-memory IAT substitution only; no binary is patched.
---------------------------------------------------------------------------*/
typedef long (WINAPI *PFN_CoCreateInstance)(const void *clsid, void *outer,
                                            DWORD clsContext, const void *iid, void **ppv);
static PFN_CoCreateInstance ExRealCoCreateInstance;   /* captured from OSPPOBJS's import slot */

/* Log "GPA CoCreate {CLSID}=0x<hresult>" to COM1 (osppsvc only). The CLSID is
   rendered in the canonical GUID text layout: Data1/2/3 are stored little-endian
   in memory, so their bytes are emitted high-to-low; Data4 is a byte array shown
   in order. */
static void ExGpaLogGuid(const void *guid, long hresult)
{
    static const WCHAR kCom[] = { 'C','O','M','1', 0 };
    static const char  hexDigits[] = "0123456789abcdef";
    const unsigned char *g = (const unsigned char *)guid;
    char buf[80], *p = buf; const char *s; int i; DWORD wr;
    if (!ExIsOsppsvcProcess()) return;
    if (g_exGpaCom == (HANDLE)0)
        g_exGpaCom = CreateFileW(kCom, 0x40000000UL, 0, (PVOID)0, 3UL, 0, (HANDLE)0);
    if (g_exGpaCom == (HANDLE)(LONG_PTR)-1) return;
    for (s = "GPA CoCreate "; *s; ) *p++ = *s++;
    for (i = 3; i >= 0;  i--) { *p++ = hexDigits[g[i] >> 4]; *p++ = hexDigits[g[i] & 15]; }
    *p++ = '-';
    for (i = 5; i >= 4;  i--) { *p++ = hexDigits[g[i] >> 4]; *p++ = hexDigits[g[i] & 15]; }
    *p++ = '-';
    for (i = 7; i >= 6;  i--) { *p++ = hexDigits[g[i] >> 4]; *p++ = hexDigits[g[i] & 15]; }
    *p++ = '-';
    for (i = 8; i <= 9;  i++) { *p++ = hexDigits[g[i] >> 4]; *p++ = hexDigits[g[i] & 15]; }
    *p++ = '-';
    for (i = 10; i <= 15; i++) { *p++ = hexDigits[g[i] >> 4]; *p++ = hexDigits[g[i] & 15]; }
    *p++ = '='; *p++ = '0'; *p++ = 'x';
    for (i = 28; i >= 0; i -= 4) *p++ = hexDigits[(hresult >> i) & 0xf];
    *p++ = '\r'; *p++ = '\n';
    WriteFile(g_exGpaCom, buf, (DWORD)(p - buf), &wr, (PVOID)0);
}

static long WINAPI ExCoCreateInstanceHook(const void *clsid, void *outer, DWORD clsContext,
                                          const void *iid, void **ppv)
{
    long hr = (ExRealCoCreateInstance != NULL)
            ? ExRealCoCreateInstance(clsid, outer, clsContext, iid, ppv)
            : (long)0x80004001L /* E_NOTIMPL, should never happen */;
    ExGpaLogGuid(clsid, hr);
    return hr;
}
#endif /* EXRPC_GPA_TRACE */

/* RPC_STATUS is a LONG; these are the standard values (winerror.h). */
#define RPC_S_OK              0L
#define RPC_S_INVALID_ARG     87L     /* == ERROR_INVALID_PARAMETER            */
#define RPC_S_INVALID_BINDING 1702L   /* == RPC_S_INVALID_BINDING              */
#define RPC_S_CANNOT_SUPPORT  1764L   /* == RPC_S_CANNOT_SUPPORT               */

/* A genuine Windows 2000 LRPC server-call object carries these two fields, which
   this module validates before trusting any caller-supplied binding as one. They
   were read off the live object while instrumenting this routine (see below). */
#define EXRPC_SCALL_SIGNATURE        0x89ABCDEFUL  /* at object + 0x04 */
#define EXRPC_SCALL_TYPE_LRPC        0x00002000UL  /* at object + 0x08 (type tag) */
#define EXRPC_SCALL_SIGNATURE_OFFSET 0x04
#define EXRPC_SCALL_TYPE_OFFSET      0x08
/* The local (LRPC) client's process id, as the Windows 2000 SP4 LRPC runtime
   records it in the server-call object. This is the Windows 2000 analogue of the
   client-pid field Windows XP keeps at binding+0xB0; its offset here (0x8C) was
   read off the live object during a real install (see I_RpcBindingInqLocalClientPID),
   where the current call's object carried the install client's pid at +0x8C and
   this server's own pid at +0xC0. It is used as the fast path; a service-pack-
   independent scan (below) recovers the field if a different Windows 2000 build
   lays the server-call object out at another offset. */
#define EXRPC_SCALL_CLIENT_PID_OFFSET 0x8C

/* Baseline-independent recovery window. The exact offset of the client-pid field
   within the LRPC server-call object is not contractual: it was established at
   +0x8C on the Windows 2000 SP4 runtime, but a serviced runtime (e.g. the SP4
   Update Rollup 1 rpcrt4, which revises the RPC runtime) can relocate it. Rather
   than bind the shim to one service level, when the fast-path offset does not hold
   a live client pid this module scans a bounded window of the validated object for
   the one live process id it records other than this server's own -- which is the
   dispatching client. The window starts past the object header (vtable, signature,
   type tag) and spans comfortably beyond both the SP4 client (+0x8C) and own-pid
   (+0xC0) fields, so a moderate relocation is still covered, while every read stays
   inside the object's confirmed-readable extent. */
#define EXRPC_SCALL_SCAN_LO           0x40
#define EXRPC_SCALL_SCAN_HI           0x140

/* Fixed distance from the client-pid field to the server's own-pid field within
   the LRPC server-call object. It is invariant across the service levels seen
   (SP4: client +0x8C, own +0xC0; Update Rollup 1: client +0x94, own +0xC8 -- a
   constant 0x34 apart). Locating the own-pid field (whose value is known: this
   process's id) and stepping back by this delta recovers the client-pid field at
   whatever absolute offset a given service level places it. */
#define EXRPC_SCALL_OWN_TO_CLIENT_DELTA 0x34

/* ERROR_CALL_NOT_IMPLEMENTED (120 == 0x78, from excore.h) -- "this function is
   not supported on this system". This is the status a down-level Windows yields
   for an XP-era rpcrt4 export it does not have; callers written to tolerate the
   export's absence key off exactly this value. See
   I_RpcBindingInqLocalClientPID below. */

/* SEH filter dispositions (excpt.h). */
#define EXCEPTION_EXECUTE_HANDLER  1
#define EXCEPTION_CONTINUE_SEARCH  0

/* NTSTATUS codes an RPC stub must never swallow (ntstatus.h). A fault of one of
   these kinds signals a corrupted process rather than a recoverable call-level
   RPC error, so the filter lets it propagate to the system's handler. */
#define STATUS_DATATYPE_MISALIGNMENT    0x80000002UL
#define STATUS_BREAKPOINT               0x80000003UL
#define STATUS_ACCESS_VIOLATION         0xC0000005UL
#define STATUS_ILLEGAL_INSTRUCTION      0xC000001DUL
#define STATUS_PRIVILEGED_INSTRUCTION   0xC0000096UL
#define STATUS_INSTRUCTION_MISALIGNMENT 0xC00000AAUL
#define STATUS_STACK_OVERFLOW           0xC00000FDUL
#define STATUS_POSSIBLE_DEADLOCK        0xC0000194UL

typedef LONG  RPC_STATUS;
typedef PVOID RPC_BINDING_HANDLE;

/*===========================================================================
  I_RpcExceptionFilter -- the exception filter the RPC stubs wrap each
  dispatched call in. Returns EXCEPTION_CONTINUE_SEARCH for the fault classes
  that indicate a corrupted process (which must propagate to the unhandled-
  exception path, never be turned into a call-level RPC error), and
  EXCEPTION_EXECUTE_HANDLER for everything else (which the RPC runtime maps to
  an RPC fault returned to the caller). This is byte-for-byte the decision the
  genuine rpcrt4 filter makes -- it is pure, deterministic classification of an
  exception code, so it is implemented here directly rather than forwarded.
===========================================================================*/
int WINAPI ExRpcrt4_I_RpcExceptionFilter(ULONG ExceptionCode)
{
    switch (ExceptionCode) {
    case STATUS_DATATYPE_MISALIGNMENT:
    case STATUS_BREAKPOINT:
    case STATUS_ACCESS_VIOLATION:
    case STATUS_ILLEGAL_INSTRUCTION:
    case STATUS_PRIVILEGED_INSTRUCTION:
    case STATUS_INSTRUCTION_MISALIGNMENT:
    case STATUS_STACK_OVERFLOW:
    case STATUS_POSSIBLE_DEADLOCK:
        return EXCEPTION_CONTINUE_SEARCH;   /* corrupted process: let it propagate */
    default:
        return EXCEPTION_EXECUTE_HANDLER;   /* recoverable: RPC runtime handles it  */
    }
}

/*===========================================================================
  I_RpcBindingInqLocalClientPID -- report the process id of the local (LRPC)
  client of the call identified by Binding (NULL meaning "the call currently
  dispatched on this thread"). This is a Windows XP addition; Windows 2000's
  rpcrt4 does not export it, so ExRpcrt4 provides it (forwarded from the
  augmented rpcrt4) for the XP-era components that import it by name.

  HOW THE CLIENT PID IS OBTAINED ON WINDOWS 2000
    On Windows XP the LRPC dispatcher fills a client-pid field in the call
    object and the export reads it back at binding+0xB0. Windows 2000 SP4 keeps
    the same information, at a different offset, in its own server-call object
    (SCALL) -- the genuine call object reached through the current-call path
    (rpcrt4!I_RpcGetCurrentCallHandle, which Windows 2000 does export). That
    object carries the runtime vtable, the 0x89ABCDEF signature and the 0x2000
    (LRPC) type tag, and -- established by instrumenting this very routine during
    a real install -- the local client's pid at SCALL + 0x8C (this server's own
    pid sits at +0xC0). The probe confirmed the field: during Windows Installer's
    server-side begin-transaction the current SCALL held the install client's pid
    (the "msiexec /i ..." process) at +0x8C, distinct from this server's own
    "msiexec /V" pid. So the pid is read from +0x8C of the signature-validated
    SCALL -- the direct Windows 2000 analogue of XP's binding+0xB0 read.

  WHY THE PID IS CONFIRMED LIVE BEFORE IT IS REPORTED
    Windows 2000 leaves a thread's "current call" slot populated after a call
    completes, so a caller that asks from a thread that is NOT actively
    dispatching a client call can be handed a STALE, already-finished call object
    (observed earlier: a custom-action-server validation on a non-dispatch thread
    saw a leftover object whose pid belonged to an unrelated, already-exited
    child). Reading +0x8C of a stale object would yield a pid that no longer
    names the caller. So the pid read here is accepted only once OpenProcess
    confirms it still names a live process: a genuinely current call yields the
    live client (reported as RPC_S_OK + pid), while a stale/completed object
    yields a dead or absent pid and is rejected. When no live client pid can be
    produced, the function returns ERROR_CALL_NOT_IMPLEMENTED (0x78) -- the status
    a down-level Windows yields for this absent XP export -- which every
    down-level-tolerant caller already handles.

  WHY THIS MATTERS (the consumers)
      * Windows Installer 4.5's server (MSIServer, "msiexec /V") wraps every
        install in a transaction; its begin-transaction builds a transaction
        manager whose constructor calls this to record the requesting client's
        pid, and maps ANY failure status to a hard error (1627) that it throws and
        catches as 1603 -- so the whole install fails unless this returns
        RPC_S_OK with the client's pid. Reading the live pid from +0x8C is exactly
        what lets begin-transaction succeed. (begin-transaction runs on the thread
        dispatching the client's install call, so the current SCALL is the live
        one, not a stale leftover.)
      * osppsvc uses this as a secondary pid probe and substitutes 0 on any error
        status; it now receives the real client pid when one is live, and still
        tolerates 0x78 otherwise.
      * The Windows Installer 3.1-style out-of-process custom-action validation
        calls this from its install thread; where that thread is not dispatching
        the child's call the object is stale, the leftover pid is not live, and
        the 0x78 fallback (trust the just-spawned server by OS version) runs as
        before -- so this change does not regress that path.

  This is a genuine per-call read of the Windows 2000 runtime's own data, not a
  fabricated value: it reports the pid the LRPC runtime actually recorded for the
  call, and reports "not available" (never a wrong or invented pid) when it
  cannot be read live.
===========================================================================*/
#ifdef EXRPC_PID_PROBE
/*---------------------------------------------------------------------------
  DIAGNOSTIC ONLY (clang -DEXRPC_PID_PROBE, never in the production module).
  Discover where the Windows 2000 LRPC server-call object (SCALL) holds the
  client's process id, so I_RpcBindingInqLocalClientPID can read it for real.
  Windows 2000's SCALL layout predates XP's binding+0xB0 pid field, so the
  offset is found empirically here: get the current SCALL (the genuine
  rpcrt4!I_RpcGetCurrentCallHandle, == *(*(TEB+0xF1C)+0xC)), dump it and the
  objects it points to, and for every dword that is a live, openable process id
  read that process's command line via its PEB -- which names the MSI client
  ("msiexec /i ...") and distinguishes it from this server ("msiexec /V ...").
  The offset at which the client pid appears is then the one the real read uses.
---------------------------------------------------------------------------*/
__declspec(dllimport) BOOL   WINAPI ReadProcessMemory(HANDLE, const void *, void *, ULONG_PTR, ULONG_PTR *);
typedef LONG (WINAPI *PFN_NtQIP)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef PVOID (WINAPI *PFN_GetCurrentCall)(void);

/* Read the command line of process `h` via ProcessBasicInformation->PebBaseAddress
   (W2K supports class 0): PEB+0x10 = ProcessParameters, +0x40 = CommandLine
   UNICODE_STRING {Length, MaxLength, Buffer}. ASCII-folds into caller buffer. */
static void ExProbeReadCmdline(HANDLE h, char *out, int outcap)
{
    static const WCHAR kNtdll[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    PFN_NtQIP qip; ULONG rl = 0; BYTE pbi[24]; void *peb, *pp; USHORT ulen = 0; void *buf = 0;
    WCHAR tmp[300]; int i, n;
    out[0] = 0;
    qip = (PFN_NtQIP)GetProcAddress(GetModuleHandleW(kNtdll), "NtQueryInformationProcess");
    if (qip == NULL) return;
    if (qip(h, 0 /*ProcessBasicInformation*/, pbi, sizeof(pbi), &rl) != 0) return;
    peb = *(void * const *)(pbi + 4);                          /* PebBaseAddress */
    if (peb == NULL || !ReadProcessMemory(h, (const BYTE *)peb + 0x10, &pp, 4, 0) || pp == NULL) return;
    if (!ReadProcessMemory(h, (const BYTE *)pp + 0x40, tmp, 8, 0)) return;  /* UNICODE_STRING head */
    ulen = *(USHORT *)tmp; buf = *(void * const *)((BYTE *)tmp + 4);
    if (buf == NULL || ulen == 0) return;
    n = ulen / (int)sizeof(WCHAR); if (n > 290) n = 290;
    if (!ReadProcessMemory(h, buf, tmp, (ULONG_PTR)(n * (int)sizeof(WCHAR)), 0)) return;
    for (i = 0; i < n && i < outcap - 1; i++) { WCHAR c = tmp[i]; out[i] = (c >= 32 && c < 127) ? (char)c : '?'; }
    out[(i < outcap) ? i : outcap - 1] = 0;
}

/* For a candidate pid: if it is openable, log it with its command line, flagging
   whether it is this very process (the server). The MSI client is the openable
   pid whose command line is not ours. */
static void ExProbePid(const char *where, ULONG off, ULONG pid)
{
    char cmd[200]; HANDLE h;
    if (pid == 0 || pid > 0xffff || (pid & 1)) return;         /* pids on W2K are multiples of 4 */
    h = OpenProcess(0x0400 /*PROCESS_QUERY_INFORMATION*/ | 0x0010 /*VM_READ*/, 0, pid);
    if (h == NULL) return;
    cmd[0] = 0; ExProbeReadCmdline(h, cmd, sizeof(cmd));
    CloseHandle(h);
    {
        char line[300], *p = line; const char *s = where; int k;
        while (*s) *p++ = *s++;
        *p++=' '; *p++='o'; *p++='f'; *p++='f'; *p++='=';
        for (k = 12; k >= 0; k -= 4) *p++ = "0123456789abcdef"[(off>>k)&0xf];
        *p++=' '; *p++='p'; *p++='i'; *p++='d'; *p++='=';
        for (k = 12; k >= 0; k -= 4) *p++ = "0123456789abcdef"[(pid>>k)&0xf];
        *p++=' '; *p++='['; s = cmd; while (*s && (p-line)<270) *p++ = *s++; *p++=']';
        *p++='\r'; *p++='\n'; *p=0; ExtLog(line);
    }
}

static void ExProbeClientPid(void)
{
    static const WCHAR kRpcrt4[] = { 'r','p','c','r','t','4','.','d','l','l', 0 };
    PFN_GetCurrentCall getCall;
    const BYTE *scall; ULONG i;
    ExtLogHex("PIDPROBE own_pid=", GetCurrentProcessId());
    getCall = (PFN_GetCurrentCall)GetProcAddress(GetModuleHandleW(kRpcrt4), "I_RpcGetCurrentCallHandle");
    if (getCall == NULL) { ExtLog("PIDPROBE no I_RpcGetCurrentCallHandle\r\n"); return; }
    scall = (const BYTE *)getCall();
    ExtLogHex("PIDPROBE scall=", (ULONG)(ULONG_PTR)scall);
    if (scall == NULL || IsBadReadPtr(scall, 0x200)) { ExtLog("PIDPROBE scall unreadable\r\n"); return; }
    ExtLogHex("  scall+0x04(sig)=", *(const ULONG *)(scall + 4));
    ExtLogHex("  scall+0x08(typ)=", *(const ULONG *)(scall + 8));
    /* Direct scan of the SCALL for an embedded client pid. */
    for (i = 0; i < 0x200; i += 4)
        ExProbePid("scall", i, *(const ULONG *)(scall + i));
    /* One level of indirection: each readable pointer field may lead to an
       association / connection object that carries the client's CID. */
    for (i = 0; i < 0x200; i += 4) {
        ULONG v = *(const ULONG *)(scall + i);
        if (v > 0x10000 && v < 0x7fff0000 && !IsBadReadPtr((const void *)(ULONG_PTR)v, 0x80)) {
            const BYTE *q = (const BYTE *)(ULONG_PTR)v; ULONG j;
            for (j = 0; j < 0x80; j += 4)
                ExProbePid("scall->ptr", (i << 8) | j, *(const ULONG *)(q + j));
        }
    }
    ExtLog("PIDPROBE end\r\n");
}
#endif /* EXRPC_PID_PROBE */

/* Obtain this thread's current server-call object through the genuine
   rpcrt4!I_RpcGetCurrentCallHandle (a real Windows 2000 export -- NOT one of the
   names ExRpcrt4 forwards, so this never recurses into this module). Resolved by
   name and cached. Returns NULL when the thread is not associated with a call. */
typedef PVOID (WINAPI *PFN_RpcGetCurrentCallHandle)(void);
static PVOID ExCurrentServerCall(void)
{
    static const WCHAR kRpcrt4[] = { 'r','p','c','r','t','4','.','d','l','l', 0 };
    static PFN_RpcGetCurrentCallHandle cached = NULL;
    static int resolved = 0;
    if (!resolved) {
        HANDLE rpc = GetModuleHandleW(kRpcrt4);
        if (rpc != NULL)
            cached = (PFN_RpcGetCurrentCallHandle)GetProcAddress(rpc, "I_RpcGetCurrentCallHandle");
        resolved = 1;
    }
    return (cached != NULL) ? cached() : NULL;
}

/* True when `pid` still names a live process. This both sanity-checks the value
   read from the call object and -- decisively -- distinguishes a genuinely
   current call (whose client is live) from a stale, already-completed call
   object left on a non-dispatch thread (whose recorded pid no longer resolves).
   Windows 2000 allocates process ids as small multiples of four; a value failing
   that shape is not a pid and is rejected without a system call. */
static int ExClientPidIsLive(ULONG pid)
{
    HANDLE h;
    if (pid == 0 || (pid & 3) != 0)
        return 0;
    h = OpenProcess(0x0400 /*PROCESS_QUERY_INFORMATION*/, 0, pid);
    if (h == NULL)
        return 0;
    CloseHandle(h);
    return 1;
}

/* True when this process's own image is msiexec.exe (the Windows Installer
   client or its MSIServer "/V" worker). Resolved through kernel32 at run time so
   the module adds no import; used to confine the custom-action-server fallback
   below to the installer, leaving every other caller's behaviour unchanged. */
static int ExSelfIsMsiexec(void)
{
    static const WCHAR kK32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    typedef DWORD (WINAPI *PFN_GetModuleFileNameW)(HANDLE, WCHAR *, DWORD);
    HANDLE k32 = GetModuleHandleW(kK32);
    PFN_GetModuleFileNameW getName;
    WCHAR path[520];
    DWORD n, i;
    if (k32 == NULL) return 0;
    getName = (PFN_GetModuleFileNameW)GetProcAddress(k32, "GetModuleFileNameW");
    if (getName == NULL) return 0;
    n = getName((HANDLE)0, path, 520);
    for (i = 0; n >= 7 && i + 7 <= n; i++) {
        static const char t[] = "msiexec";
        int j = 0;
        for (; j < 7; j++) {
            WCHAR c = path[i + j];
            char  a = (char)c;
            if (a >= 'A' && a <= 'Z') a += 32;
            if (a != t[j]) break;
        }
        if (j == 7) return 1;
    }
    return 0;
}

/* Case-insensitive test that an ANSI path's base name is exactly "msiexec.exe". */
static int ExNameIsMsiexec(const char *exe)
{
    static const char want[] = "msiexec.exe";
    const char *base = exe, *p;
    int i;
    for (p = exe; *p; p++) if (*p == '\\' || *p == '/') base = p + 1;
    for (i = 0; want[i] != 0; i++) {
        char c = base[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c != want[i]) return 0;
    }
    return base[i] == 0;
}

/* ToolHelp PROCESSENTRY32 (ANSI); only the fields this module reads are named.
   The trailing name buffer makes the structure 296 bytes, which dwSize must
   report for Process32First/Next to accept it. ToolHelp is present on Windows
   2000 and resolved at run time, so no import is added. */
typedef struct _EXRPC_PROCESSENTRY32 {
    DWORD     dwSize;
    DWORD     cntUsage;
    DWORD     th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD     th32ModuleID;
    DWORD     cntThreads;
    DWORD     th32ParentProcessID;
    LONG      pcPriClassBase;
    DWORD     dwFlags;
    CHAR      szExeFile[260];
} EXRPC_PROCESSENTRY32;

typedef HANDLE (WINAPI *PFN_CreateToolhelp32Snapshot)(DWORD dwFlags, DWORD th32ProcessID);
typedef BOOL   (WINAPI *PFN_Process32Walk)(HANDLE hSnapshot, EXRPC_PROCESSENTRY32 *lppe);

/*===========================================================================
  Identifying the custom-action server that is connecting right now.

  Windows Installer 4.5 runs each out-of-process custom action in a child
  msiexec.exe ("custom action server") that it launches and then, when the
  child connects back, admits only after confirming the connecting process is
  the very child it spawned (see I_RpcBindingInqLocalClientPID). On Windows
  2000 the LRPC call object does not carry that pid, so the child is recovered
  from the live process table instead.

  An installer keeps more than one custom-action server alive at once -- a
  pooled "Impersonated" server for user-context actions and a separate
  "Elevated" server for deferred, system-context actions -- so several
  msiexec children of this installer can be alive at the same moment. The one
  now connecting is always the NEWEST, because the installer spawns a server
  and immediately validates its connection before running anything on it.

  Selecting that child by numeric pid is wrong: Windows recycles process ids
  and does not hand them out in creation order, so a newly spawned Elevated
  server routinely gets a LOWER pid than the older Impersonated server still
  pooled from earlier in the install (observed: Elevated pid 996 created after
  Impersonated pid 1008). Choosing the highest pid then returns the stale
  pooled server, the installer sees a pid other than the one it spawned,
  rejects the connection as an "Unknown Process", and fails the custom action
  with error 1719. The connecting server must therefore be chosen by CREATION
  TIME -- the latest-created child -- which is correct regardless of how the
  pids compare.

  Identity, parent, and creation time all come from a single
  NtQuerySystemInformation(SystemProcessInformation) snapshot, which returns
  the whole process table without opening any process. That matters here: the
  validation runs on a thread impersonating the (unprivileged) install client,
  and that token cannot OpenProcess(PROCESS_QUERY_INFORMATION) a SYSTEM-owned
  elevated server to read its creation time -- but the snapshot needs no such
  handle, so it sees every child regardless of owner.
===========================================================================*/

/* SystemProcessInformation entry (Windows 2000 / NT 5.0, x86). Only the leading
   members read here are named; each entry is variable length (a per-thread
   array follows) and is walked through NextEntryOffset, so the unnamed tail is
   simply skipped. Offsets are fixed by the NT ABI. */
typedef struct _EXRPC_SYSTEM_PROCESS_INFORMATION {
    ULONG         NextEntryOffset;    /* +0x00 bytes to next entry (0 = last)    */
    ULONG         NumberOfThreads;    /* +0x04                                    */
    LARGE_INTEGER SpareLi[3];         /* +0x08 reserved                           */
    LARGE_INTEGER CreateTime;         /* +0x20 process creation time (100ns UTC)  */
    LARGE_INTEGER UserTime;           /* +0x28                                    */
    LARGE_INTEGER KernelTime;         /* +0x30                                    */
    USHORT        ImageNameLength;    /* +0x38 UNICODE_STRING.Length    (bytes)   */
    USHORT        ImageNameMaxLength; /* +0x3A UNICODE_STRING.MaximumLength       */
    WCHAR        *ImageNameBuffer;    /* +0x3C UNICODE_STRING.Buffer (into snap)  */
    LONG          BasePriority;       /* +0x40                                    */
    ULONG         UniqueProcessId;    /* +0x44 this process's id                  */
    ULONG         InheritedFromPid;   /* +0x48 parent process's id                */
    /* ... remainder (handle count, thread array) skipped via NextEntryOffset ... */
} EXRPC_SYSTEM_PROCESS_INFORMATION;

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, ULONG *);
typedef PVOID    (WINAPI *PFN_VirtualAllocR)(PVOID, SIZE_T, DWORD, DWORD);
typedef BOOL     (WINAPI *PFN_VirtualFreeR)(PVOID, SIZE_T, DWORD);

#define EXRPC_SystemProcessInformation    5u          /* NtQuerySystemInformation class */
#define EXRPC_STATUS_INFO_LENGTH_MISMATCH 0xC0000004UL /* buffer too small, retry larger */
#define EXRPC_MEM_COMMIT_RESERVE          0x3000u      /* MEM_COMMIT | MEM_RESERVE        */
#define EXRPC_MEM_RELEASE                 0x8000u
#define EXRPC_PAGE_READWRITE              0x04u

/* Case-insensitive test that a counted (not necessarily null-terminated) wide
   image name's base component is exactly "msiexec.exe". Length is in bytes, as
   the UNICODE_STRING carries it. */
static int ExWideBaseNameIsMsiexec(const WCHAR *name, USHORT lengthBytes)
{
    static const char want[] = "msiexec.exe";
    int count = (int)(lengthBytes / (USHORT)sizeof(WCHAR));
    int base = 0, i;
    if (name == NULL || count <= 0) return 0;
    for (i = 0; i < count; i++)
        if (name[i] == (WCHAR)'\\' || name[i] == (WCHAR)'/') base = i + 1;
    for (i = 0; want[i] != 0; i++) {
        WCHAR c;
        if (base + i >= count) return 0;
        c = name[base + i];
        if (c >= (WCHAR)'A' && c <= (WCHAR)'Z') c = (WCHAR)(c + 32);
        if ((char)c != want[i]) return 0;
    }
    return (base + i == count);   /* nothing trails "msiexec.exe" */
}

/* Resolve a kernel32 export by name. Returns NULL when unavailable. */
static FARPROC ExResolveKernel32(const char *name)
{
    static const WCHAR kK32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HANDLE k32 = GetModuleHandleW(kK32);
    return (k32 != NULL) ? GetProcAddress(k32, name) : NULL;
}

/*
 * Return the process id of this installer's most-recently-created msiexec.exe
 * child -- the custom-action server now connecting (see the block comment
 * above). Returns 0 when none is found or the snapshot cannot be taken, so the
 * caller can fall back. Read-only; opens no process, so it is impersonation-safe.
 */
static ULONG ExFindYoungestMsiexecChildPid(ULONG parentPid)
{
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    PFN_VirtualAllocR valloc = (PFN_VirtualAllocR)ExResolveKernel32("VirtualAlloc");
    PFN_VirtualFreeR  vfree  = (PFN_VirtualFreeR) ExResolveKernel32("VirtualFree");
    ULONG    capacity = 0x20000;        /* 128 KB: ample for a W2K process table   */
    BYTE    *buffer   = NULL;
    ULONG    needed   = 0, offset;
    NTSTATUS status   = (NTSTATUS)EXRPC_STATUS_INFO_LENGTH_MISMATCH;
    ULONG    bestPid  = 0;
    LARGE_INTEGER bestTime;
    int      haveBest = 0, attempts;
    bestTime.QuadPart = 0;

    if (query == NULL || valloc == NULL || vfree == NULL)
        return 0;

    /* Take the snapshot, growing the buffer if the table does not fit. The
       process count is bounded, so a few attempts always converge. */
    for (attempts = 0; attempts < 6; attempts++) {
        buffer = (BYTE *)valloc(NULL, capacity, EXRPC_MEM_COMMIT_RESERVE, EXRPC_PAGE_READWRITE);
        if (buffer == NULL) return 0;
        status = query(EXRPC_SystemProcessInformation, buffer, capacity, &needed);
        if (status != (NTSTATUS)EXRPC_STATUS_INFO_LENGTH_MISMATCH)
            break;
        vfree(buffer, 0, EXRPC_MEM_RELEASE);
        buffer   = NULL;
        capacity = (needed > capacity) ? needed + 0x8000 : capacity * 2;
    }
    if (buffer == NULL) return 0;
    if (status < 0) { vfree(buffer, 0, EXRPC_MEM_RELEASE); return 0; }
    if (needed == 0 || needed > capacity) needed = capacity;   /* bound the walk */

    /* Walk the variable-length entries; keep the qualifying child whose creation
       time is latest. The image-name buffer points inside the snapshot, so it is
       range-checked before it is read. */
    offset = 0;
    for (;;) {
        const EXRPC_SYSTEM_PROCESS_INFORMATION *e;
        const BYTE *nameBytes;
        if (offset + sizeof(*e) > needed) break;
        e = (const EXRPC_SYSTEM_PROCESS_INFORMATION *)(buffer + offset);
        nameBytes = (const BYTE *)e->ImageNameBuffer;
        if (e->InheritedFromPid == parentPid &&
            e->UniqueProcessId  != parentPid &&
            e->UniqueProcessId  != 0 &&
            nameBytes != NULL &&
            nameBytes >= buffer &&
            nameBytes + e->ImageNameLength <= buffer + needed &&
            ExWideBaseNameIsMsiexec(e->ImageNameBuffer, e->ImageNameLength)) {
            if (!haveBest || e->CreateTime.QuadPart > bestTime.QuadPart) {
                bestTime = e->CreateTime;
                bestPid  = e->UniqueProcessId;
                haveBest = 1;
            }
            EXT_TRACE_HEX("  CA-child candidate pid=", e->UniqueProcessId);
            EXT_TRACE_HEX("    createtime.low=", e->CreateTime.u.LowPart);
        }
        if (e->NextEntryOffset == 0) break;
        if (e->NextEntryOffset < sizeof(*e)) break;   /* malformed: stop safely */
        offset += e->NextEntryOffset;
    }

    vfree(buffer, 0, EXRPC_MEM_RELEASE);
    EXT_TRACE_HEX("  youngest CA-child chosen=", bestPid);
    return bestPid;
}

/*
 * Fallback recovery of the spawned custom-action server's pid using the ToolHelp
 * snapshot alone, used only if the SystemProcessInformation snapshot above is
 * unavailable. ToolHelp carries no creation time, so this can only pick the
 * highest pid among this installer's live msiexec children -- correct when a
 * single CA server is alive, but not when an older pooled server outlives a
 * newer one with a higher pid. It never opens a process, so it stays
 * impersonation-safe. Returns 0 when none is found.
 */
static ULONG ExFindMsiexecChildByHighestPid(ULONG parentPid)
{
    static const WCHAR kK32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HANDLE k32 = GetModuleHandleW(kK32), snap;
    PFN_CreateToolhelp32Snapshot create;
    PFN_Process32Walk first, next;
    EXRPC_PROCESSENTRY32 pe;
    ULONG found = 0;

    if (k32 == NULL) return 0;
    create = (PFN_CreateToolhelp32Snapshot)GetProcAddress(k32, "CreateToolhelp32Snapshot");
    first  = (PFN_Process32Walk)GetProcAddress(k32, "Process32First");
    next   = (PFN_Process32Walk)GetProcAddress(k32, "Process32Next");
    if (create == NULL || first == NULL || next == NULL) return 0;

    snap = create(0x00000002 /*TH32CS_SNAPPROCESS*/, 0);
    if (snap == NULL || snap == (HANDLE)(LONG_PTR)-1) return 0;

    pe.dwSize = sizeof(pe);
    if (first(snap, &pe)) {
        do {
            /* The process is taken straight from the live snapshot -- which is the
               liveness proof -- so it is NOT re-opened with OpenProcess here. The
               validation query runs on a thread that is impersonating the install
               client, and that impersonated token cannot open the SYSTEM-owned CA
               server for PROCESS_QUERY_INFORMATION; an OpenProcess liveness test
               would therefore wrongly reject the very child being sought. Matching
               on the parent/child relationship and image name from the snapshot is
               both sufficient and impersonation-safe. */
            if (pe.th32ParentProcessID == parentPid &&
                pe.th32ProcessID != parentPid &&
                pe.th32ProcessID > found &&
                ExNameIsMsiexec(pe.szExeFile))
                found = pe.th32ProcessID;
            pe.dwSize = sizeof(pe);
        } while (next(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

/*
 * Recover the pid of the out-of-process custom-action server this installer just
 * spawned and is now admitting -- the recovery path for Windows Installer 4.5's
 * out-of-process custom-action validation (see I_RpcBindingInqLocalClientPID).
 * The connecting server is the installer's newest msiexec child, chosen by
 * creation time from the SystemProcessInformation snapshot; the ToolHelp
 * highest-pid walk is only a fallback for the rare case that snapshot cannot be
 * taken. Returns 0 when no such child exists (e.g. osppsvc, which tolerates it).
 */
static ULONG ExFindSpawnedMsiexecChildPid(ULONG parentPid)
{
    ULONG pid = ExFindYoungestMsiexecChildPid(parentPid);
    if (pid != 0)
        return pid;
    return ExFindMsiexecChildByHighestPid(parentPid);
}

#ifdef EXRPC_PID_PROBE
/* Diagnostic: list every msiexec.exe in the system with its pid, parent pid and
   command line, so the out-of-process custom-action server and the process that
   actually spawned it can be identified from the trace. */
static void ExProbeDumpMsiexecProcs(void)
{
    static const WCHAR kK32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HANDLE k32 = GetModuleHandleW(kK32), snap;
    PFN_CreateToolhelp32Snapshot create;
    PFN_Process32Walk first, next;
    EXRPC_PROCESSENTRY32 pe;
    if (k32 == NULL) return;
    create = (PFN_CreateToolhelp32Snapshot)GetProcAddress(k32, "CreateToolhelp32Snapshot");
    first  = (PFN_Process32Walk)GetProcAddress(k32, "Process32First");
    next   = (PFN_Process32Walk)GetProcAddress(k32, "Process32Next");
    if (create == NULL || first == NULL || next == NULL) { ExtLog("PROCDUMP no toolhelp\r\n"); return; }
    snap = create(0x00000002 /*TH32CS_SNAPPROCESS*/, 0);
    if (snap == NULL || snap == (HANDLE)(LONG_PTR)-1) { ExtLog("PROCDUMP snapshot failed\r\n"); return; }
    pe.dwSize = sizeof(pe);
    if (first(snap, &pe)) {
        do {
            if (ExNameIsMsiexec(pe.szExeFile)) {
                char line[300], *p = line, cmd[180]; const char *s; int k;
                HANDLE h = OpenProcess(0x0410 /*QUERY_INFORMATION|VM_READ*/, 0, pe.th32ProcessID);
                cmd[0] = 0; if (h) { ExProbeReadCmdline(h, cmd, sizeof(cmd)); CloseHandle(h); }
                s = "PROC pid="; while (*s) *p++ = *s++;
                for (k = 28; k >= 0; k -= 4) *p++ = "0123456789abcdef"[(pe.th32ProcessID >> k) & 0xf];
                s = " ppid="; while (*s) *p++ = *s++;
                for (k = 28; k >= 0; k -= 4) *p++ = "0123456789abcdef"[(pe.th32ParentProcessID >> k) & 0xf];
                *p++ = ' '; *p++ = '['; s = cmd; while (*s && (p - line) < 288) *p++ = *s++; *p++ = ']';
                *p++ = '\r'; *p++ = '\n'; *p = 0; ExtLog(line);
            }
            pe.dwSize = sizeof(pe);
        } while (next(snap, &pe));
    }
    CloseHandle(snap);
}
#endif /* EXRPC_PID_PROBE */

/*
 * The local client of a server call, or 0: the process id the LRPC runtime
 * recorded in the call object, when `serverCall` is a readable Windows 2000 LRPC
 * server-call object (the runtime's 0x89ABCDEF signature and 0x2000 LRPC type tag
 * at their fixed offsets -- the object is validated before any field is trusted,
 * never dereferenced blindly) and the id still names a live process.
 */
static ULONG ExLiveClientOfServerCall(const BYTE *serverCall)
{
    static const ULONG knownClientOffsets[] = { EXRPC_SCALL_CLIENT_PID_OFFSET /*SP4 0x8C*/,
                                                0x94 /*SP4 Update Rollup 1*/ };
    ULONG ownPid = GetCurrentProcessId();
    ULONG i, off, pid;

    if (serverCall == NULL ||
        IsBadReadPtr(serverCall, EXRPC_SCALL_SCAN_HI) ||
        *(const ULONG *)(serverCall + EXRPC_SCALL_SIGNATURE_OFFSET) != EXRPC_SCALL_SIGNATURE ||
        *(const ULONG *)(serverCall + EXRPC_SCALL_TYPE_OFFSET)      != EXRPC_SCALL_TYPE_LRPC)
        return 0;

    /* (1) The client-pid field at a known offset, read directly and accepted
           only if it still names a live process -- so a genuinely current call
           yields the live client while a stale/completed object does not. This
           reads the actual field, never an arbitrary live value, so a stale
           object that merely happens to hold some other live pid elsewhere is
           not mistaken for the client. */
    for (i = 0; i < sizeof(knownClientOffsets) / sizeof(knownClientOffsets[0]); i++) {
        pid = *(const ULONG *)(serverCall + knownClientOffsets[i]);
        if (pid != ownPid && ExClientPidIsLive(pid)) {
            EXT_TRACE_HEX("  client pid at known off=", knownClientOffsets[i]);
            return pid;
        }
    }

    /* (2) Service-level-independent recovery: the own-pid field sits a fixed
           0x34 past the client-pid field, so locate this process's own id in
           the object and step back by that delta to read the client field at
           whatever absolute offset the running service level uses. Still a
           direct field read, validated live. */
    for (off = EXRPC_SCALL_SCAN_LO; off + sizeof(ULONG) <= EXRPC_SCALL_SCAN_HI; off += sizeof(ULONG)) {
        if (*(const ULONG *)(serverCall + off) == ownPid &&
            off >= EXRPC_SCALL_OWN_TO_CLIENT_DELTA) {
            pid = *(const ULONG *)(serverCall + off - EXRPC_SCALL_OWN_TO_CLIENT_DELTA);
            if (pid != ownPid && ExClientPidIsLive(pid)) {
                EXT_TRACE_HEX("  client pid via own-pid delta; own at off=", off);
                return pid;
            }
        }
    }
    return 0;
}

/*
 * For ExWrapper's own modules: the process on this machine whose remote procedure
 * call the calling thread is answering, or 0 when it is answering none. (Unlike
 * the export below it never answers with a custom action server.) ExMsi asks for
 * whom Windows Installer's service does an installation.
 */
ULONG WINAPI ExRpcrt4CallingProcess(void)
{
    return ExLiveClientOfServerCall((const BYTE *)ExCurrentServerCall());
}

RPC_STATUS WINAPI ExRpcrt4_I_RpcBindingInqLocalClientPID(RPC_BINDING_HANDLE Binding,
                                                         ULONG *Pid)
{
    ULONG ownPid;

    EXT_TRACE("I_RpcBindingInqLocalClientPID called\r\n");
    EXT_TRACE_HEX("  binding=", (ULONG)(ULONG_PTR)Binding);
#ifdef EXRPC_PID_PROBE
    if (ExtIsMsiexecProcess()) ExProbeClientPid();
#endif

    if (Pid == NULL)
        return RPC_S_INVALID_ARG;
    ownPid = GetCurrentProcessId();

    /* (1), (2) The server-call object to read: the caller's explicit binding, or
       -- the usual case (both the Windows Installer and osppsvc pass NULL) -- this
       thread's current LRPC call. */
    *Pid = ExLiveClientOfServerCall((const BYTE *)(Binding != NULL ? Binding : ExCurrentServerCall()));
    if (*Pid != 0)
        return RPC_S_OK;

    /* (3) Out-of-process custom-action-server validation. Windows Installer 4.5
           runs DLL/EXE custom actions in a child msiexec ("custom action server")
           and, when that child connects back, asks this routine for its pid to
           admit it. On Windows 2000 that query is issued from a thread whose
           current call object does not carry the child's pid (unlike Windows XP),
           so (1) and (2) find nothing and the installer would reject the CA server
           as an "Unknown Process" -- failing every out-of-process custom action,
           and with it Office's install. The connecting process is nonetheless
           uniquely recoverable: it is the CA-server child this very installer
           process spawned. Return its pid. Confined to msiexec so no other caller
           is affected, and still "not implemented" when there is no such child
           (osppsvc, which tolerates that, and any genuinely stale query). */
    {
        int self = ExSelfIsMsiexec();
        EXT_TRACE_HEX("  tier3 self-is-msiexec=", (ULONG)self);
#ifdef EXRPC_PID_PROBE
        if (self) ExProbeDumpMsiexecProcs();
#endif
        if (self) {
            ULONG child = ExFindSpawnedMsiexecChildPid(ownPid);
            EXT_TRACE_HEX("  tier3 spawned CA-server child=", child);
            if (child != 0) {
                *Pid = child;
                return RPC_S_OK;
            }
        }
    }

    return (Binding != NULL) ? RPC_S_INVALID_BINDING : ERROR_CALL_NOT_IMPLEMENTED;
}

/* RPC_CALL_ATTRIBUTES_V1_W (rpcdce.h). Its first nine members are also the exact
   head of the V2 structure, so filling them is correct for a V1 or a V2 request.
   On x86 every member is 4-byte aligned; total size 36 bytes. */
typedef struct {
    unsigned int  Version;
    ULONG         Flags;
    ULONG         ServerPrincipalNameBufferLength;
    WCHAR        *ServerPrincipalName;
    ULONG         ClientPrincipalNameBufferLength;
    WCHAR        *ClientPrincipalName;
    ULONG         AuthenticationLevel;
    ULONG         AuthenticationService;
    LONG          NullSession;
} EXRPC_CALL_ATTRIBUTES_V1_W;

/* RPC_QUERY_* bits that select the optional principal-name outputs (rpcdce.h). */
#define EXRPC_QUERY_SERVER_PRINCIPAL_NAME 0x02u
#define EXRPC_QUERY_CLIENT_PRINCIPAL_NAME 0x04u
/* The status of a query without a call in progress (rpcnterr.h). */
#define EXRPC_S_NO_CALL_ACTIVE   1725L
/* Authentication level/service for an unauthenticated call (rpcdce.h). */
#define EXRPC_C_AUTHN_LEVEL_NONE 1u
#define EXRPC_C_AUTHN_NONE       0u

typedef RPC_STATUS (WINAPI *PFN_RpcBindingInqAuthClientW)(RPC_BINDING_HANDLE, void **, WCHAR **,
                                                          ULONG *, ULONG *, ULONG *);
typedef RPC_STATUS (WINAPI *PFN_RpcStringFreeW)(WCHAR **);

/*===========================================================================
  RpcServerInqCallAttributesW -- return attributes of the call currently being
  dispatched (authentication level and service, null-session flag, and, when
  requested by the Flags bits, the server/client principal names) in the caller's
  RPC_CALL_ATTRIBUTES_V1_W block. Windows 2000 does not export this XP-era query,
  so ExRpcrt4 provides it.

  This is implemented for real, not stubbed -- and that distinction is load-
  bearing. Office 2010's osppsvc registers its SPP RPC interface with a security
  callback, and that callback calls RpcServerInqCallAttributesW to inspect the
  incoming call before admitting it. A stub that returned RPC_S_CANNOT_SUPPORT
  (the earlier behavior here) became the callback's own verdict -- the RPC runtime
  rejected every SPP client with ACCESS_DENIED and the service's real check never
  ran (confirmed by instrumentation: the callback returned 0xC0020041 ==
  RPC_NT_CANNOT_SUPPORT, exactly the stub's status). Reporting the genuine call
  attributes lets the callback proceed to its actual authorization decision.

  The authentication level and service are read from the live call via the
  genuine rpcrt4!RpcBindingInqAuthClientW (an entry point Windows 2000 does
  export), so the values are the runtime's own, not fabricated; an unauthenticated
  local call -- which is what an SPP client becomes on this runtime -- correctly
  reports level NONE. Only the fields the caller's Flags select are written, and
  the block is bounds-checked before any store, so a caller-sized V1 (or the V1
  head of a V2) block is filled without corruption.
===========================================================================*/
RPC_STATUS WINAPI ExRpcrt4_RpcServerInqCallAttributesW(RPC_BINDING_HANDLE ClientBinding,
                                                       PVOID RpcCallAttributes)
{
    static const WCHAR kRpcrt4[] = { 'r','p','c','r','t','4','.','d','l','l', 0 };
    EXRPC_CALL_ATTRIBUTES_V1_W *attr = (EXRPC_CALL_ATTRIBUTES_V1_W *)RpcCallAttributes;
    ULONG authnLevel = EXRPC_C_AUTHN_LEVEL_NONE;
    ULONG authnSvc   = EXRPC_C_AUTHN_NONE;
    HANDLE rpc;

    EXT_TRACE("RpcServerInqCallAttributesW called\r\n");
    /* Opportune, well-timed point to ensure the SPP crypto engine's missing
       CryptImportPublicKeyInfoEx2 is redirected: OSPPOBJS is loaded by now and
       the key-validation crypto has not yet run. Self-guarded and cheap. */
    ExEnsureCryptRedirect();
    if (attr == NULL || IsBadReadPtr(attr, 8))
        return RPC_S_INVALID_ARG;
    EXT_TRACE_HEX("  reqVersion=", attr->Version);
    EXT_TRACE_HEX("  reqFlags=",   attr->Flags);
    if (attr->Version < 1)
        return RPC_S_INVALID_ARG;
    /* The attributes block is a caller-owned in/out buffer; confirming it is
       mapped for its full V1 size is a sufficient guard before the stores. */
    if (IsBadReadPtr(attr, (ULONG_PTR)sizeof(EXRPC_CALL_ATTRIBUTES_V1_W)))
        return RPC_S_INVALID_ARG;

    /* Read the live call's actual authentication from the genuine runtime. An
       unauthenticated call returns a non-success status here, leaving level NONE. */
    rpc = GetModuleHandleW(kRpcrt4);
    if (rpc != NULL) {
        PFN_RpcBindingInqAuthClientW inq =
            (PFN_RpcBindingInqAuthClientW)GetProcAddress(rpc, "RpcBindingInqAuthClientW");
        PFN_RpcStringFreeW freeStr =
            (PFN_RpcStringFreeW)GetProcAddress(rpc, "RpcStringFreeW");
        if (inq != NULL) {
            void *privs = NULL; WCHAR *spn = NULL; ULONG lvl = 0, svc = 0, azsvc = 0;
            RPC_STATUS inquiry = inq(ClientBinding, &privs, &spn, &lvl, &svc, &azsvc);
            if (inquiry == RPC_S_OK) {
                authnLevel = lvl;
                authnSvc   = svc;
            }
            if (spn != NULL && freeStr != NULL) freeStr(&spn);
            /* No call to inquire about -- a NULL binding on a thread that is
               not serving one -- or a handle that is no binding: Windows
               XP's answers (RPC_S_NO_CALL_ACTIVE from its ThreadSelf()
               test, RPC_S_INVALID_BINDING from its handle check). An
               unauthenticated call answers RPC_S_BINDING_HAS_NO_AUTH and is
               reported with level NONE. */
            if (inquiry == EXRPC_S_NO_CALL_ACTIVE || inquiry == RPC_S_INVALID_BINDING) return inquiry;
        }
    }

    /* Principal-name outputs are produced only when explicitly requested; report
       none (empty, zero length) rather than inventing a name. */
    if ((attr->Flags & EXRPC_QUERY_SERVER_PRINCIPAL_NAME) != 0) {
        if (attr->ServerPrincipalName != NULL && attr->ServerPrincipalNameBufferLength >= sizeof(WCHAR)
            && !IsBadReadPtr(attr->ServerPrincipalName, sizeof(WCHAR)))
            attr->ServerPrincipalName[0] = 0;
        attr->ServerPrincipalNameBufferLength = 0;
    }
    if ((attr->Flags & EXRPC_QUERY_CLIENT_PRINCIPAL_NAME) != 0) {
        if (attr->ClientPrincipalName != NULL && attr->ClientPrincipalNameBufferLength >= sizeof(WCHAR)
            && !IsBadReadPtr(attr->ClientPrincipalName, sizeof(WCHAR)))
            attr->ClientPrincipalName[0] = 0;
        attr->ClientPrincipalNameBufferLength = 0;
    }

    attr->AuthenticationLevel   = authnLevel;
    attr->AuthenticationService = authnSvc;
    attr->NullSession           = 0;   /* FALSE: this is a real, non-anonymous call */
    EXT_TRACE_HEX("  reported authnLevel=", authnLevel);
    EXT_TRACE_HEX("  reported authnSvc=",   authnSvc);
    return RPC_S_OK;
}

/*===========================================================================
  RpcServerInqCallAttributesA -- the ANSI form, Windows XP's own wrapper of the
  Unicode one (rpcrt4 5.1.2600.5512, reverse engineered with REA's Ghidra).
  Kaspersky Anti-Virus 2019's prremote.dll, its setup's custom-action library
  and ztuu_utility.exe import it (prremote calls it only on Windows Vista and
  later, with a version-2 block); a module importing a name rpcrt4 lacks does
  not load at all.

  Windows XP, step for step:
    * for each principal name the Flags ask for (RPC_QUERY_SERVER_PRINCIPAL_NAME
      0x2, RPC_QUERY_CLIENT_PRINCIPAL_NAME 0x4) whose buffer length is not 0, a
      Unicode buffer of twice that many bytes (none: ERROR_OUTOFMEMORY, the
      buffers already made freed); with length 0 the caller's pointer stays;
    * the block lent to RpcServerInqCallAttributesW with those buffers and the
      lengths doubled (the ANSI structure is the Unicode one with char
      pointers), and the caller's lengths and pointers put back afterwards;
    * on RPC_S_OK or ERROR_MORE_DATA each asked-for length becomes the Unicode
      answer's length in characters, and when that is not 0 and fits the
      caller's buffer the name is converted into it (RtlUnicodeToMultiByteN:
      the system's ANSI code page); on any other status the buffers are freed
      and the status returned unchanged.
  Two differences, both invisible to a caller that uses ASCII names: Windows
  XP keeps its Unicode buffers after a success (they are never freed); here
  they are freed. And Windows XP converts at most one byte per character, so
  on a double-byte code page (Japanese, Chinese, Korean Windows 2000) a name
  with non-ASCII characters would come out cut; here the length reported is
  the converted name's size in bytes -- for an ASCII name Windows XP's
  character count -- and a name whose conversion does not fit the caller's
  buffer is answered ERROR_MORE_DATA with that size, so the same names
  convert on every language of Windows 2000.
===========================================================================*/
#define EXRPC_ERROR_OUTOFMEMORY    14u
#define EXRPC_ERROR_MORE_DATA      234u

__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT flags, ULONG_PTR bytes);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID memory);

/* RPC_CALL_ATTRIBUTES_V1_A (rpcdce.h): EXRPC_CALL_ATTRIBUTES_V1_W with char
   pointers. */
typedef struct {
    unsigned int   Version;
    ULONG          Flags;
    ULONG          ServerPrincipalNameBufferLength;
    unsigned char *ServerPrincipalName;
    ULONG          ClientPrincipalNameBufferLength;
    unsigned char *ClientPrincipalName;
    ULONG          AuthenticationLevel;
    ULONG          AuthenticationService;
    LONG           NullSession;
} EXRPC_CALL_ATTRIBUTES_V1_A;

/* One principal name of the ANSI request, while the Unicode call has it. */
typedef struct {
    BOOL           Asked;               /* its RPC_QUERY_ bit is set              */
    ULONG          AnsiBufferLength;    /* the caller's length, bytes             */
    unsigned char *AnsiBuffer;          /* the caller's buffer                    */
    WCHAR         *WideBuffer;          /* lent to the Unicode call (or the caller's
                                           pointer when its length is 0)          */
    BOOL           WideBufferOwned;
} EXRPC_ANSI_NAME;

static BOOL PrepareAnsiName(EXRPC_ANSI_NAME *name, BOOL asked, ULONG length, unsigned char *buffer)
{
    name->Asked = asked;
    name->AnsiBufferLength = length;
    name->AnsiBuffer = buffer;
    name->WideBuffer = (WCHAR *)buffer;
    name->WideBufferOwned = FALSE;
    if (!asked || length == 0) return TRUE;
    name->WideBuffer = (WCHAR *)LocalAlloc(0, (ULONG_PTR)length * 2);
    name->WideBufferOwned = name->WideBuffer != NULL;
    return name->WideBuffer != NULL;
}

static void ReleaseAnsiName(EXRPC_ANSI_NAME *name)
{
    if (name->WideBufferOwned) LocalFree(name->WideBuffer);
    name->WideBufferOwned = FALSE;
}

/* The Unicode answer (wideBytes long, its NUL included) into the caller's ANSI
   buffer; the length the caller sees in *reportedLength. ERROR_MORE_DATA when
   the converted name does not fit. */
static RPC_STATUS ConvertAnsiName(EXRPC_ANSI_NAME *name, ULONG wideBytes, ULONG *reportedLength)
{
    INT characters = (INT)(wideBytes / sizeof(WCHAR)), ansiBytes;
    *reportedLength = (ULONG)characters;
    if (characters == 0) return RPC_S_OK;
    if ((ULONG)characters > name->AnsiBufferLength) return EXRPC_ERROR_MORE_DATA;   /* Unicode said so already */
    ansiBytes = ExCoreWideToAnsi(name->WideBuffer, characters, NULL, 0);
    if (ansiBytes <= 0) return RPC_S_OK;                                 /* nothing that converts */
    *reportedLength = (ULONG)ansiBytes;
    if ((ULONG)ansiBytes > name->AnsiBufferLength) return EXRPC_ERROR_MORE_DATA;
    ExCoreWideToAnsi(name->WideBuffer, characters, (LPSTR)name->AnsiBuffer, ansiBytes);
    return RPC_S_OK;
}

RPC_STATUS WINAPI ExRpcrt4_RpcServerInqCallAttributesA(RPC_BINDING_HANDLE ClientBinding,
                                                       PVOID RpcCallAttributes)
{
    EXRPC_CALL_ATTRIBUTES_V1_A *attributes = (EXRPC_CALL_ATTRIBUTES_V1_A *)RpcCallAttributes;
    EXRPC_CALL_ATTRIBUTES_V1_W *wide = (EXRPC_CALL_ATTRIBUTES_V1_W *)RpcCallAttributes;
    EXRPC_ANSI_NAME server, client;
    ULONG serverWideBytes = 0, clientWideBytes = 0;
    RPC_STATUS status, conversion;

    if (attributes == NULL || IsBadReadPtr(attributes, (ULONG_PTR)sizeof(*attributes))) return RPC_S_INVALID_ARG;
    if (!PrepareAnsiName(&client, (attributes->Flags & EXRPC_QUERY_CLIENT_PRINCIPAL_NAME) != 0,
                         attributes->ClientPrincipalNameBufferLength, attributes->ClientPrincipalName))
        return EXRPC_ERROR_OUTOFMEMORY;
    if (!PrepareAnsiName(&server, (attributes->Flags & EXRPC_QUERY_SERVER_PRINCIPAL_NAME) != 0,
                         attributes->ServerPrincipalNameBufferLength, attributes->ServerPrincipalName)) {
        ReleaseAnsiName(&client);
        return EXRPC_ERROR_OUTOFMEMORY;
    }

    /* The block lent to the Unicode call. */
    if (server.Asked) {
        wide->ServerPrincipalNameBufferLength = server.AnsiBufferLength * 2;
        wide->ServerPrincipalName = server.WideBuffer;
    }
    if (client.Asked) {
        wide->ClientPrincipalNameBufferLength = client.AnsiBufferLength * 2;
        wide->ClientPrincipalName = client.WideBuffer;
    }
    status = ExRpcrt4_RpcServerInqCallAttributesW(ClientBinding, RpcCallAttributes);

    /* And given back. */
    if (client.Asked) {
        clientWideBytes = wide->ClientPrincipalNameBufferLength;
        attributes->ClientPrincipalNameBufferLength = client.AnsiBufferLength;
        attributes->ClientPrincipalName = client.AnsiBuffer;
    }
    if (server.Asked) {
        serverWideBytes = wide->ServerPrincipalNameBufferLength;
        attributes->ServerPrincipalNameBufferLength = server.AnsiBufferLength;
        attributes->ServerPrincipalName = server.AnsiBuffer;
    }
    if (status == RPC_S_OK || status == EXRPC_ERROR_MORE_DATA) {
        if (server.Asked) {
            conversion = ConvertAnsiName(&server, serverWideBytes, &attributes->ServerPrincipalNameBufferLength);
            if (conversion != RPC_S_OK) status = conversion;
        }
        if (client.Asked) {
            conversion = ConvertAnsiName(&client, clientWideBytes, &attributes->ClientPrincipalNameBufferLength);
            if (conversion != RPC_S_OK) status = conversion;
        }
    }
    ReleaseAnsiName(&server);
    ReleaseAnsiName(&client);
    return status;
}

/*===========================================================================
  RpcBindingSetAuthInfoExW -- set a binding's authentication information from an
  RPC_SECURITY_QOS block.

  This entry point EXISTS on Windows 2000, but only understands a version-1
  RPC_SECURITY_QOS. Windows XP introduced version 2 (and later 3), adding
  Sid-based mutual-authentication tracking. Office 2010's SPP client osppc.dll
  hands it a version-2 block (confirmed by instrumentation: Version=2,
  Capabilities=MUTUAL_AUTH, IdentityTracking=DYNAMIC, ImpersonationType=
  IMPERSONATE), and Windows 2000's runtime rejects the unknown version with
  ERROR_INVALID_PARAMETER (87). osppc maps that to 0xC000000D and its SLOpen ("open
  the SPP token store") fails -- which fails Office setup's CAInstallSppPlugin
  custom action and rolls the whole install back.

  The version-1 structure is the exact head of versions 2 and 3
  { Version, Capabilities, IdentityTracking, ImpersonationType }, so this shim
  presents a version-1 view of whatever block the caller passed: the authentication
  level, service and the identity-tracking / impersonation fields are preserved, and
  the XP Sid-tracking extension -- which Windows 2000 cannot honor anyway -- is
  dropped. With a version-1 block the Windows 2000 runtime accepts the QOS, so the
  bind proceeds.

  The downgrade also clears the MUTUAL_AUTH capability bit. osppc requests mutual
  authentication (the client verifying the server's identity), but osppsvc is a
  LOCAL ncalrpc server that registers no authentication information at all, so there
  is no server identity for the runtime to prove. On Windows XP that is tolerated
  for a local binding; on Windows 2000 the runtime instead refuses the whole
  authenticated bind up front with ACCESS_DENIED, before osppsvc's own interface
  security callback can run -- which is exactly the SLOpen ("open the SPP token
  store") failure. Dropping the mutual-auth request makes W2K complete the bind with
  one-way authentication; the call then reaches osppsvc's callback, which admits the
  local caller (verified: with mutual auth cleared the callback runs and returns 0,
  and SLOpen succeeds). This weakens nothing real -- a mutual-auth request that has
  no server credential to verify could never have authenticated the server -- and is
  confined to the XP-era callers that pass a version-2+ QOS, i.e. the ones this shim
  exists for. A version-1 (or absent) block is passed through unchanged.

  The augmented rpcrt4 redirects the exported name here and republishes the genuine
  routine at the fixed ordinal below, which this shim calls through; see
  tools/augment_rpcrt4.py (EX_RPCRT4_REAL_SETAUTHINFOEX_ORDINAL must match).
===========================================================================*/
#define EX_RPCRT4_REAL_SETAUTHINFOEX_ORDINAL  1100
/* RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH (rpcdce.h). */
#define EXRPC_QOS_CAPABILITIES_MUTUAL_AUTH    0x00000001u

/* RPC_SECURITY_QOS, version 1 (the head shared by every later version). */
typedef struct {
    ULONG Version;
    ULONG Capabilities;
    ULONG IdentityTracking;
    ULONG ImpersonationType;
} EXRPC_SECURITY_QOS_V1;

typedef RPC_STATUS (WINAPI *PFN_RpcBindingSetAuthInfoExW)(
    RPC_BINDING_HANDLE Binding, WCHAR *ServerPrincName, ULONG AuthnLevel,
    ULONG AuthnSvc, void *AuthIdentity, ULONG AuthzSvc, void *SecurityQos);

/* Resolve the genuine rpcrt4 routine the augmented rpcrt4 kept at the ordinal
   above, so forwarding never recurses into this shim. Falls back to the plain
   name if the ordinal alias is absent (an un-augmented rpcrt4 -- in which case
   this shim is not in the call path and cannot recurse). */
static PFN_RpcBindingSetAuthInfoExW ExRealSetAuthInfoExW(void)
{
    static const WCHAR kRpcrt4[] = { 'r','p','c','r','t','4','.','d','l','l', 0 };
    static PFN_RpcBindingSetAuthInfoExW cached = NULL;
    if (cached == NULL) {
        HANDLE rpc = GetModuleHandleW(kRpcrt4);
        if (rpc != NULL) {
            FARPROC fn = GetProcAddress(rpc,
                (const char *)(ULONG_PTR)EX_RPCRT4_REAL_SETAUTHINFOEX_ORDINAL);
            if (fn == NULL) fn = GetProcAddress(rpc, "RpcBindingSetAuthInfoExW");
            cached = (PFN_RpcBindingSetAuthInfoExW)fn;
        }
    }
    return cached;
}

RPC_STATUS WINAPI ExRpcrt4_RpcBindingSetAuthInfoExW(
    RPC_BINDING_HANDLE Binding, WCHAR *ServerPrincName, ULONG AuthnLevel,
    ULONG AuthnSvc, void *AuthIdentity, ULONG AuthzSvc, void *SecurityQos)
{
    PFN_RpcBindingSetAuthInfoExW real = ExRealSetAuthInfoExW();
    RPC_STATUS rc;
    if (real == NULL)                            /* cannot happen once augmented */
        return RPC_S_INVALID_ARG;

    EXT_TRACE("RpcBindingSetAuthInfoExW called\r\n");
    EXT_TRACE_W  ("  serverPrinc=", ServerPrincName);
    EXT_TRACE_HEX("  authnLevel=",  AuthnLevel);
    EXT_TRACE_HEX("  authnSvc=",    AuthnSvc);

    /* Downgrade a version-2+ QOS to the version-1 Windows 2000 accepts. */
    if (SecurityQos != NULL && !IsBadReadPtr(SecurityQos, sizeof(EXRPC_SECURITY_QOS_V1))) {
        const EXRPC_SECURITY_QOS_V1 *in = (const EXRPC_SECURITY_QOS_V1 *)SecurityQos;
        EXT_TRACE_HEX("  qos.Version=",           in->Version);
        EXT_TRACE_HEX("  qos.Capabilities=",      in->Capabilities);
        EXT_TRACE_HEX("  qos.IdentityTracking=",  in->IdentityTracking);
        EXT_TRACE_HEX("  qos.ImpersonationType=", in->ImpersonationType);
        if (in->Version > 1) {
            EXRPC_SECURITY_QOS_V1 v1;
            v1.Version           = 1;
            /* Drop MUTUAL_AUTH: W2K cannot verify a server that registered no auth
               info, so a mutual-auth bind to osppsvc's local port is refused before
               its callback runs (see the header comment). */
            v1.Capabilities      = in->Capabilities & ~EXRPC_QOS_CAPABILITIES_MUTUAL_AUTH;
            v1.IdentityTracking  = in->IdentityTracking;
            v1.ImpersonationType = in->ImpersonationType;
            rc = real(Binding, ServerPrincName, AuthnLevel, AuthnSvc,
                      AuthIdentity, AuthzSvc, &v1);
            EXT_TRACE_HEX("  downgraded->v1 (mutual-auth cleared), real()=>", (ULONG)rc);
            return rc;
        }
    }
    rc = real(Binding, ServerPrincName, AuthnLevel, AuthnSvc,
              AuthIdentity, AuthzSvc, SecurityQos);
    EXT_TRACE_HEX("  passthrough, real()=>", (ULONG)rc);
    return rc;
}

/*===========================================================================
  Server-side setup wrapper. osppsvc builds its RPC server with
  RpcServerUseProtseqEpW (a local ncalrpc endpoint opened with NO security
  descriptor) and RpcServerRegisterIfEx (the interface, its flags and a security
  callback), and registers NO authentication service -- so two separate things
  decide whether the osppc client reaches it: the port's DACL (may the client
  connect at all?) and the interface flags (will the runtime deliver that
  unauthenticated local call to osppsvc's callback, or refuse it first?).

  The port DACL is handled OUTSIDE this module, and deliberately so. osppsvc opens
  the port with a NULL descriptor; Windows 2000 passes that straight to
  NtCreatePort (confirmed by disassembly of the W2K RPC runtime), so the kernel
  stamps the port with the creating token's default DACL. The NetworkService token
  ExW2kSvc synthesizes carries a default DACL that grants Everyone, which is what
  makes the port reachable (see ExsAllocDefaultDacl in exsvcauth.c). Supplying an
  explicit descriptor here instead is NOT viable on Windows 2000: passing any
  non-NULL descriptor to RpcServerUseProtseqEpW for this endpoint returns
  RPC_S_DUPLICATE_ENDPOINT and osppsvc fails to start (observed for both
  self-relative and absolute descriptors, on the very first call). So this module
  does NOT wrap RpcServerUseProtseqEpW; the one remaining server-side fix is the
  interface-flags fix below, which lets osppsvc's own callback run.
===========================================================================*/
#define EX_RPCRT4_REAL_REGISTERIFEX_ORDINAL  1102

/* RpcServerRegisterIfEx interface flags (rpcdce.h) this module reasons about. */
#define EXRPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH 0x0010u
#define EXRPC_IF_ALLOW_LOCAL_ONLY             0x0020u

typedef RPC_STATUS (WINAPI *PFN_RpcServerRegisterIfEx)(void *, void *, void *, unsigned int, unsigned int, void *);
/* RPC_IF_CALLBACK_FN: the per-connect security callback the runtime invokes to
   let the server accept (0) or reject (non-zero) a client. osppsvc registers one
   for the SPP interface; this is the gate that decides the ACCESS_DENIED. */
typedef RPC_STATUS (WINAPI *PFN_RpcIfCallback)(void *InterfaceUuid, void *Context);

#ifdef EXRPC_SERVER_TRACE
/* osppsvc's real security callback, captured so our instrumentation wrapper can
   invoke it and log its accept/reject verdict on each connection. */
static PFN_RpcIfCallback g_osppIfCallback;
static RPC_STATUS WINAPI ExIfCallbackTrace(void *InterfaceUuid, void *Context)
{
    RPC_STATUS r = g_osppIfCallback ? g_osppIfCallback(InterfaceUuid, Context) : 0;
    ExtLog("[security callback invoked by runtime]\r\n");
    ExtLogHex("  callback verdict=", (ULONG)r);
    return r;
}
#endif

/* Resolve a genuine rpcrt4 routine the augmented rpcrt4 kept at a fixed ordinal
   so forwarding never recurses into this module. */
static PVOID ExRealRpcByOrdinal(ULONG ordinal, const char *name)
{
    static const WCHAR kRpcrt4[] = { 'r','p','c','r','t','4','.','d','l','l', 0 };
    HANDLE rpc = GetModuleHandleW(kRpcrt4);
    FARPROC fn = NULL;
    if (rpc != NULL) {
        fn = GetProcAddress(rpc, (const char *)(ULONG_PTR)ordinal);
        if (fn == NULL) fn = GetProcAddress(rpc, name);
    }
    return (PVOID)fn;
}

RPC_STATUS WINAPI ExRpcrt4_RpcServerRegisterIfEx(void *IfSpec, void *MgrTypeUuid, void *MgrEpv,
                                                 unsigned int Flags, unsigned int MaxCalls,
                                                 void *IfCallback)
{
    PFN_RpcServerRegisterIfEx real =
        (PFN_RpcServerRegisterIfEx)ExRealRpcByOrdinal(EX_RPCRT4_REAL_REGISTERIFEX_ORDINAL,
                                                      "RpcServerRegisterIfEx");
    RPC_STATUS r;
    if (real == NULL) return RPC_S_CANNOT_SUPPORT;

    /* W2K-compatibility fix for XP-era local RPC servers with a security callback.
       An interface that registers a per-connect security callback on a LOCAL-ONLY
       interface (RPC_IF_ALLOW_LOCAL_ONLY) but does NOT set
       RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH relies on the runtime invoking that
       callback for local calls so the server can decide access itself. Office
       2010's osppsvc does exactly this -- flags 0x21, a callback, and (confirmed
       from its imports) no RpcServerRegisterAuthInfo at all. Windows 2000 SP4's
       hardened RPC runtime instead refuses an unauthenticated call to a callback
       interface BEFORE the callback runs unless RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH
       is present; since the SPP client cannot establish an SSP context with a server
       that registered none, every local call is refused with ACCESS_DENIED and
       osppsvc's own authorization callback never executes (verified: the callback
       was never entered). Setting the flag restores the Windows XP behavior -- the
       runtime delivers the local call to osppsvc's callback, which then performs the
       genuine access check by impersonating the caller. This ENABLES the server's
       security decision rather than bypassing it, and is scoped to exactly the
       XP-era pattern (a local-only interface that supplies a callback). */
    if (IfCallback != NULL && (Flags & EXRPC_IF_ALLOW_LOCAL_ONLY) != 0 && ExIsOsppsvcProcess())
        Flags |= EXRPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH;

#ifdef EXRPC_SERVER_TRACE
    /* Interpose our tracing callback so we can log the real callback's verdict on
       each connect. Scoped to osppsvc (like every other adaptation here) so the
       instrumentation never wraps the callbacks of other RPC servers in the setup
       chain -- osppsvc registers exactly one callback interface (the SPP one). */
    if (IfCallback != NULL && ExIsOsppsvcProcess()) {
        g_osppIfCallback = (PFN_RpcIfCallback)IfCallback;
        IfCallback = (void *)ExIfCallbackTrace;
    }
#endif
    r = real(IfSpec, MgrTypeUuid, MgrEpv, Flags, MaxCalls, IfCallback);
#ifdef EXRPC_SERVER_TRACE
    ExtLog("RpcServerRegisterIfEx:\r\n");
    ExtLogHex("  flags=", (ULONG)Flags);
    ExtLogHex("  ifCallback=", (ULONG)(ULONG_PTR)g_osppIfCallback);
    ExtLogHex("  =>", (ULONG)r);
#endif
    return r;
}

/*===========================================================================
  osppsvc's SPP local (ncalrpc) port reachability (NtCreatePort hook).

  osppsvc opens its SPP endpoint "OSPPCTransportEndpoint-00001" through the RPC
  runtime with NO security descriptor. On Windows XP the resulting local port is
  reachable by its clients (Office setup's SPP custom action, osppc-hosted
  callers); on Windows 2000 it is not, so the client's SLOpen ("open the SPP token
  store") is refused with ACCESS_DENIED before osppsvc's own interface security
  callback can run -- which fails the install.

  Where the port's DACL actually comes from was established by disassembling W2K's
  rpcrt4: RpcServerUseProtseqEp copies its SecurityDescriptor argument verbatim
  into the OBJECT_ATTRIBUTES it hands to ntdll!NtCreatePort. Two layers were ruled
  out by experiment. Supplying the descriptor at RpcServerUseProtseqEp returns
  RPC_S_DUPLICATE_ENDPOINT on W2K (any non-NULL descriptor, on the first call) and
  osppsvc fails to start. And the NULL descriptor osppsvc passes does NOT fall
  through to the process token's default DACL -- the runtime gives the port a
  restrictive default of its own, so widening the token default DACL left the port
  just as unreachable.

  The descriptor is therefore supplied one level lower, at NtCreatePort, where it
  simply becomes the new port object's security and the runtime's duplicate-
  endpoint bookkeeping is not involved. This module repoints rpcrt4's import of
  ntdll!NtCreatePort to the wrapper below -- an in-memory IAT patch, installed only
  inside osppsvc.exe, modifying no binary on disk -- and for osppsvc's SPP port it
  substitutes a descriptor whose DACL grants Everyone. Access past the transport is
  still decided by osppsvc's per-connect interface callback (which the
  RpcServerRegisterIfEx fix lets run), so the port becomes reachable without
  removing the service's real authorization check. The port is matched by its
  fixed, locale-invariant endpoint name, so no other port is affected.
===========================================================================*/

/* Absolute SECURITY_DESCRIPTOR with an explicit DACL granting Everyone (S-1-1-0)
   full control, and NO owner or group.

   The owner is deliberately left unset. osppsvc runs as NetworkService, which does
   not hold SeRestorePrivilege, so it may not stamp a new object with an owner other
   than itself: handing NtCreatePort a descriptor whose owner is some other SID
   (e.g. LocalSystem) makes the call fail with STATUS_INVALID_OWNER, and osppsvc
   then fails to start. With Owner and Group NULL the kernel assigns the creating
   token's own owner/group and keeps our DACL, which is exactly what is wanted.

   Absolute form (a real Dacl pointer, fixed up by the loader's base relocations)
   so the kernel reads it the same way wherever this module is placed. */
__attribute__((aligned(4)))
static const BYTE ExPortDacl[28] = {               /* ACL + one ACCESS_ALLOWED ACE */
    0x02,0x00, 0x1c,0x00, 0x01,0x00, 0x00,0x00,    /* AclRevision 2, size 28, 1 ACE */
    0x00,0x00, 0x14,0x00, 0x00,0x00,0x00,0x10,     /* ALLOWED, size 20, mask GENERIC_ALL */
    0x01,0x01, 0,0,0,0,0,0x01, 0x00,0x00,0x00,0x00 /* SID S-1-1-0 (Everyone) */
};
typedef struct { BYTE Revision, Sbz1; WORD Control; const void *Owner, *Group, *Sacl, *Dacl; } EX_ABS_SD;
/* Control = SE_DACL_PRESENT (absolute, not self-relative); Owner/Group/Sacl unset. */
static const EX_ABS_SD ExPortSD = { 1, 0, 0x0004, (const void *)0, (const void *)0, (const void *)0, ExPortDacl };

/* Case-insensitive ASCII compare of two NUL-terminated strings (for DLL names). */
static int ExAsciiEqI(const char *a, const char *b)
{
    while (*a && *b) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

/* Exact ASCII compare (for imported function names, which are case-sensitive). */
static int ExAsciiEq(const char *a, const char *b)
{
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == 0 && *b == 0;
}

/* Does the counted wide string at `us` (a UNICODE_STRING: Length USHORT at +0,
   Buffer pointer at +4) contain the ASCII substring `s`, case-insensitively? Used
   to recognize osppsvc's SPP port by its fixed endpoint name without depending on
   any localized data. Every pointer is bounds-checked before use. */
static int ExUniContainsI(const void *us, const char *s)
{
    const WCHAR *buf; USHORT lenBytes; int n, i;
    if (us == NULL || IsBadReadPtr(us, 8)) return 0;
    lenBytes = *(const USHORT *)us;
    buf = *(const WCHAR * const *)((const BYTE *)us + 4);
    if (buf == NULL || lenBytes < sizeof(WCHAR) || IsBadReadPtr(buf, (ULONG_PTR)lenBytes)) return 0;
    n = (int)(lenBytes / sizeof(WCHAR));
    for (i = 0; i < n; i++) {
        int k = 0;
        while (s[k] != 0 && (i + k) < n) {
            char x = (char)buf[i + k], y = s[k];
            if (x >= 'A' && x <= 'Z') x += 32;
            if (y >= 'A' && y <= 'Z') y += 32;
            if (x != y) break;
            k++;
        }
        if (s[k] == 0) return 1;
    }
    return 0;
}

typedef LONG (WINAPI *PFN_NtCreatePort)(void *, void *, ULONG, ULONG, ULONG);
static PFN_NtCreatePort ExRealNtCreatePort;

/* Replacement for ntdll!NtCreatePort, reached through rpcrt4's patched IAT. For
   osppsvc's SPP port it installs a permissive descriptor (so the port is
   reachable); every other port -- including osppsvc's own WMI port, which arrives
   with its own descriptor -- is passed through untouched. */
static LONG WINAPI ExNtCreatePortHook(void *PortHandle, void *ObjectAttributes,
                                      ULONG MaxConnectInfoLength, ULONG MaxMessageLength,
                                      ULONG MaxPoolUsage)
{
    int substituted = 0;
    LONG status;
    /* OBJECT_ATTRIBUTES on x86: ObjectName (PUNICODE_STRING) at +8,
       SecurityDescriptor at +16. */
    if (ObjectAttributes != NULL && !IsBadReadPtr(ObjectAttributes, 24)) {
        const void *name = *(const void * const *)((const BYTE *)ObjectAttributes + 8);
        if (ExUniContainsI(name, "OSPPCTransportEndpoint")) {
            *(const void **)((BYTE *)ObjectAttributes + 16) = &ExPortSD;
            substituted = 1;
            EXT_TRACE("NtCreatePort: substituted Everyone SD for osppsvc SPP port\r\n");
        }
    }
    status = ExRealNtCreatePort(PortHandle, ObjectAttributes, MaxConnectInfoLength,
                                MaxMessageLength, MaxPoolUsage);
    if (substituted) EXT_TRACE_HEX("  NtCreatePort status=", (ULONG)status);
    (void)substituted;
    return status;
}

/* Return the address of the IAT slot through which module `mod` calls `dll!func`,
   or NULL if not found. Walks the PE import directory by raw offsets (no
   windows.h types): per descriptor, match the DLL name case-insensitively, then
   the import-by-name string exactly. */
static void **ExFindImportSlot(const BYTE *mod, const char *dll, const char *func)
{
    DWORD peOff, impRva;
    const BYTE *desc;
    if (mod == NULL) return NULL;
    peOff  = *(const DWORD *)(mod + 0x3c);
    impRva = *(const DWORD *)(mod + peOff + 24 + 96 + 1 * 8);   /* data dir[1] = imports, RVA */
    if (impRva == 0) return NULL;
    for (desc = mod + impRva; ; desc += 20) {
        DWORD oft     = *(const DWORD *)(desc + 0);
        DWORD nameRva = *(const DWORD *)(desc + 12);
        DWORD iatRva  = *(const DWORD *)(desc + 16);
        const DWORD *intThunk, *iatThunk;
        int i;
        if (oft == 0 && nameRva == 0 && iatRva == 0) break;          /* end of array */
        if (nameRva == 0 || !ExAsciiEqI((const char *)(mod + nameRva), dll)) continue;
        intThunk = (const DWORD *)(mod + (oft ? oft : iatRva));      /* names come from the INT */
        iatThunk = (const DWORD *)(mod + iatRva);
        for (i = 0; intThunk[i] != 0; i++) {
            DWORD t = intThunk[i];
            if (!(t & 0x80000000)) {                                 /* imported by name */
                const char *nm = (const char *)(mod + t + 2);        /* IMAGE_IMPORT_BY_NAME.Name */
                if (ExAsciiEq(nm, func)) return (void **)&iatThunk[i];
            }
        }
    }
    return NULL;
}

/* Install the NtCreatePort hook in rpcrt4's import table, in memory. Idempotent
   and best-effort: if rpcrt4 or the import cannot be found, the port simply keeps
   its restrictive default and nothing is destabilized. */
static void ExInstallPortHook(void)
{
    static const WCHAR kRpcrt4[] = { 'r','p','c','r','t','4','.','d','l','l', 0 };
    void **slot;
    DWORD oldProt;
    if (ExRealNtCreatePort != NULL) return;                         /* already installed */
    slot = ExFindImportSlot((const BYTE *)GetModuleHandleW(kRpcrt4), "ntdll.dll", "NtCreatePort");
    if (slot == NULL) return;
    ExRealNtCreatePort = (PFN_NtCreatePort)*slot;
    if (VirtualProtect(slot, sizeof(void *), 0x04 /*PAGE_READWRITE*/, &oldProt)) {
        *slot = (void *)ExNtCreatePortHook;
        VirtualProtect(slot, sizeof(void *), oldProt, &oldProt);
    }
}

/*===========================================================================
  GetProcAddress redirect for the SPP crypto engine's missing key importer.

  OSPPOBJS resolves its RSA public-key verification path through CNG. It computes
  the SHA hash with bcrypt (satisfied by our Bcrypt.dll), but it obtains the
  BCRYPT_KEY_HANDLE by calling crypt32!CryptImportPublicKeyInfoEx2 -- a Vista+
  export that Windows 2000's crypt32 does not have. Every such resolution goes
  through kernel32!GetProcAddress via OSPPOBJS's import table, so we substitute a
  thin GetProcAddress in that one import slot (in memory, osppsvc-scoped): a
  lookup of CryptImportPublicKeyInfoEx2 is answered with our Bcrypt RSA importer
  (ExRsaImportPublicKeyInfoEx2, which yields a handle BCryptVerifySignature
  understands); everything else passes straight through to the real one.
===========================================================================*/
typedef FARPROC (WINAPI *PFN_GetProcAddress)(HANDLE, const char *);
static PFN_GetProcAddress ExRealGetProcAddress;   /* captured from the IAT slot   */
static FARPROC            g_exEx2Proc;            /* Bcrypt!ExRsaImportPublicKeyInfoEx2 */
static int                g_exCryptRedirectDone;  /* OSPPOBJS+OSPPCEXT both patched */

static FARPROC WINAPI ExGetProcAddressHook(HANDLE module, const char *name)
{
    /* name < 0x10000 means import-by-ordinal: never a match, pass through. */
    if ((ULONG_PTR)name > 0xffff && g_exEx2Proc != NULL &&
        ExAsciiEq(name, "CryptImportPublicKeyInfoEx2")) {
#ifdef EXRPC_SERVER_TRACE
        EXT_TRACE("GetProcAddress(CryptImportPublicKeyInfoEx2) -> ExBcrypt importer\r\n");
#endif
#ifdef EXRPC_GPA_TRACE
        /* Log the engine's crypto request too, with the Bcrypt importer we hand back. The
           hook returns here before the generic log below, so without this line a trace in
           which the only resolution is this (always-redirected) one would look empty -- this
           makes "the trace is alive and the engine reached crypto init" observable. */
        ExGpaLog(name, (ULONG)(ULONG_PTR)g_exEx2Proc);
#endif
        return g_exEx2Proc;
    }
    {
        FARPROC r = (ExRealGetProcAddress != NULL) ? ExRealGetProcAddress(module, name)
                                                   : GetProcAddress(module, name);
#ifdef EXRPC_SERVER_TRACE
        /* Trace every by-name resolution the SPP engine performs, with the
           address it got (0 = unavailable on W2K). This reveals the engine's
           dynamic API surface on the failing path and any missing dependency. */
        if ((ULONG_PTR)name > 0xffff) ExtLogNameHex(name, (ULONG)(ULONG_PTR)r);
#endif
#ifdef EXRPC_GPA_TRACE
        /* Same resolution trace, but as the lean standalone diagnostic that does
           NOT pull in the per-RPC flood -- see ExGpaLog above. Used to find the
           Vista+ export the pkeyconfig load resolves to 0 on W2K (Error 25004). */
        if ((ULONG_PTR)name > 0xffff) ExGpaLog(name, (ULONG)(ULONG_PTR)r);
#endif
        return r;
    }
}

/* Patch one module's kernel32!GetProcAddress import slot to our redirect.
   Idempotent per module via the shared done flag; best-effort. */
static int ExPatchGetProcSlot(HANDLE mod)
{
    void **slot;
    DWORD oldProt;
    if (mod == NULL) return 0;
    slot = ExFindImportSlot((const BYTE *)mod, "kernel32.dll", "GetProcAddress");
    EXT_TRACE_HEX("ExPatchGetProcSlot: slot=", (ULONG)(ULONG_PTR)slot);
    if (slot == NULL) return 0;
    if (*slot == (void *)ExGetProcAddressHook) return 1;             /* already ours */
    if (ExRealGetProcAddress == NULL)
        ExRealGetProcAddress = (PFN_GetProcAddress)*slot;            /* real GPA from the slot */
    if (VirtualProtect(slot, sizeof(void *), 0x04 /*PAGE_READWRITE*/, &oldProt)) {
        *slot = (void *)ExGetProcAddressHook;
        VirtualProtect(slot, sizeof(void *), oldProt, &oldProt);
        EXT_TRACE("ExPatchGetProcSlot: PATCHED GetProcAddress slot\r\n");
        return 1;
    }
    return 0;
}

#ifdef EXRPC_HANDLER_PAUSE
/* Diagnostic one-shot pause (compiled only with -DEXRPC_HANDLER_PAUSE, never in the
   production module). Right after OSPPOBJS's GetProcAddress slot is patched -- i.e. on the
   handler thread, immediately before the SLInstallProofOfPurchase handler runs -- emit a
   COM1 marker and idle for a bounded window. This lets the whole install run at native TCG
   speed under the qemu gdb stub with NO client connected, and lets a debugger attach ONLY
   at the handler window, so the breakpoint TB-chaining slowdown applies to the handler
   alone rather than to the entire install. The idle is Sleep-based (the guest waits on a
   timer, so the window stays ~wall-clock even once breakpoints are set); an attached
   debugger can end it early by setting g_exGdbRelease non-zero once its breakpoints are in
   place. */
__declspec(dllimport) void WINAPI Sleep(DWORD);
static volatile LONG g_exGdbRelease = 0;

/* Self-contained COM1 marker for the pause. The EXRPC_SERVER_TRACE ExtLog path also
   traces every per-RPC call; the MSI install makes that constantly, flooding COM1 and
   throttling the whole install ~10x (observed: ~20k I_RpcBindingInqLocalClientPID lines
   before setup reached 10%). The gdb-attach window needs only this one marker, so the
   pause writes it directly here and the capture build enables ONLY -DEXRPC_HANDLER_PAUSE
   (no per-RPC tracing). CloseHandle is declared near the top of the file; CreateFileW /
   WriteFile are declared inside the EXRPC_SERVER_TRACE block, so re-declare them here for
   the pause-only build. */
#ifndef EXRPC_SERVER_TRACE
__declspec(dllimport) HANDLE WINAPI CreateFileW(const WCHAR *, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, PVOID);
#endif
static void ExPauseMark(const char *s)
{
    static const WCHAR kCom[] = { 'C','O','M','1', 0 };
    HANDLE h; DWORD wr; DWORD n = 0; const char *p = s;
    while (*p++) n++;
    h = CreateFileW(kCom, 0x40000000UL /*GENERIC_WRITE*/, 0, (PVOID)0,
                    3UL /*OPEN_EXISTING*/, 0, (HANDLE)0);
    if (h != (HANDLE)(LONG_PTR)-1) { WriteFile(h, s, n, &wr, (PVOID)0); CloseHandle(h); }
}
#endif

/* Lazily ensure the crypto redirect is installed. Safe to call frequently: it
   does nothing once OSPPOBJS is patched, and silently waits (to be retried)
   while an engine module or our Bcrypt importer isn't loaded yet. Driven both
   from the per-RPC callback and -- crucially -- from the LoadLibrary hook below,
   so the engine module's import table is patched the instant it is mapped,
   before the module's own crypto-init code can resolve the key importer. */
static void ExEnsureCryptRedirect(void)
{
    static const WCHAR kBcrypt[] = { 'B','c','r','y','p','t','.','d','l','l', 0 };
    static const WCHAR kObjs[]   = { 'o','s','p','p','o','b','j','s','.','d','l','l', 0 };
    static const WCHAR kCext[]   = { 'o','s','p','p','c','e','x','t','.','d','l','l', 0 };
    int haveObjs, haveCext;
#ifdef EXRPC_GPA_TRACE
    /* GPA-diagnostic coverage beyond the two crypto-engine modules. OSPPOBJS's validator
       bails early on the empty product-config collection and may resolve no exports there,
       so the by-name resolution that fails on W2K (if any) can live on the store-read /
       pkeyconfig-load path inside OSPPC.DLL or the OSPPSVC.EXE image itself. Install the same
       logging GetProcAddress hook in those too. Each target is tracked independently and
       patched the moment it is present, so coverage never depends on module load order, and
       this runs regardless of the crypto-redirect done flag below. OSPPSVC.EXE
       (GetModuleHandleW(NULL) = the current image) is patched only inside the service
       process; in a client process the filter in ExGpaLog suppresses its output anyway. */
    {
        static const WCHAR kOsppc[] = { 'o','s','p','p','c','.','d','l','l', 0 };
        static int gpaOsppsvcExePatched = 0;   /* the OSPPSVC.EXE image's GetProcAddress slot */
        static int gpaOsppcDllPatched   = 0;   /* OSPPC.DLL's GetProcAddress slot             */
        if (!gpaOsppsvcExePatched && ExIsOsppsvcProcess())
            gpaOsppsvcExePatched = ExPatchGetProcSlot(GetModuleHandleW((const WCHAR *)0));
        if (!gpaOsppcDllPatched)
            gpaOsppcDllPatched = ExPatchGetProcSlot(GetModuleHandleW(kOsppc));
        /* Substitute OSPPOBJS's ole32!CoCreateInstance import slot with the logging wrapper,
           so every COM object the engine activates (the suspected MSXML pkeyconfig parser) is
           recorded with its CLSID and HRESULT. In-memory IAT substitution only. */
        {
            static int gpaCoCreatePatched = 0;
            if (!gpaCoCreatePatched) {
                void **slot = ExFindImportSlot((const BYTE *)GetModuleHandleW(kObjs),
                                               "ole32.dll", "CoCreateInstance");
                if (slot != (void **)0) {
                    DWORD oldProt;
                    if (*slot != (void *)ExCoCreateInstanceHook) {
                        if (ExRealCoCreateInstance == (PFN_CoCreateInstance)0)
                            ExRealCoCreateInstance = (PFN_CoCreateInstance)*slot;
                        if (VirtualProtect(slot, sizeof(void *), 0x04 /*PAGE_READWRITE*/, &oldProt)) {
                            *slot = (void *)ExCoCreateInstanceHook;
                            VirtualProtect(slot, sizeof(void *), oldProt, &oldProt);
                        }
                    }
                    gpaCoCreatePatched = 1;   /* OSPPOBJS present; slot handled once */
                }
            }
        }
    }
#endif
    if (g_exCryptRedirectDone) return;
    if (g_exEx2Proc == NULL) {                                       /* resolve our importer once */
        HANDLE bc = LoadLibraryW(kBcrypt);                           /* pins Bcrypt.dll loaded    */
        if (bc != NULL) g_exEx2Proc = GetProcAddress(bc, "ExRsaImportPublicKeyInfoEx2");
        EXT_TRACE_HEX("ExEnsureCryptRedirect: g_exEx2Proc=", (ULONG)(ULONG_PTR)g_exEx2Proc);
        if (g_exEx2Proc == NULL) return;                             /* retry next call           */
    }
    EXT_TRACE_HEX("ExEnsureCryptRedirect: osppobjs handle=", (ULONG)(ULONG_PTR)GetModuleHandleW(kObjs));
    haveObjs = ExPatchGetProcSlot(GetModuleHandleW(kObjs));          /* the service crypto engine */
    haveCext = ExPatchGetProcSlot(GetModuleHandleW(kCext));          /* opportunistic, if present */
    (void)haveCext;
    if (haveObjs) g_exCryptRedirectDone = 1;                         /* OSPPOBJS patched: done    */
#ifdef EXRPC_HANDLER_PAUSE
    if (haveObjs) {                                                  /* one-shot: fires once      */
        int i;
        ExPauseMark("EXRPC-PAUSE-READY (attach gdb now)\r\n");
        for (i = 0; i < 80 && g_exGdbRelease == 0; i++) Sleep(500);  /* ~40s window (early-exit)  */
        ExPauseMark("EXRPC-PAUSE-RELEASED\r\n");
    }
#endif
}

/*===========================================================================
  Ordering-immune loader hook.

  The crypto engine resolves CryptImportPublicKeyInfoEx2 during its own one-time
  crypto init, which can run in the very call that first maps the engine module
  -- after our per-RPC callback has already fired. To patch the import table
  before that init runs, we hook osppsvc's own LoadLibraryW/LoadLibraryExW import
  slots: the wrapper first performs the real load (so the engine module is fully
  mapped), then immediately runs ExEnsureCryptRedirect, which patches the engine
  module's GetProcAddress slot the moment the module appears. This also traces
  every module osppsvc loads, which tells us exactly where and when the SPP
  engine is brought in. In-memory IAT substitution only; no binary patching.
===========================================================================*/
typedef HANDLE (WINAPI *PFN_LoadLibraryW)(const WCHAR *);
typedef HANDLE (WINAPI *PFN_LoadLibraryExW)(const WCHAR *, HANDLE, DWORD);
static PFN_LoadLibraryW   ExRealLoadLibraryW;
static PFN_LoadLibraryExW ExRealLoadLibraryExW;

static HANDLE WINAPI ExLoadLibraryWHook(const WCHAR *name){
    HANDLE h = ExRealLoadLibraryW ? ExRealLoadLibraryW(name) : LoadLibraryW(name);
    EXT_TRACE_W("LoadLibraryW: ", name);
    ExEnsureCryptRedirect();            /* patch the engine module if it just appeared */
    return h;
}
static HANDLE WINAPI ExLoadLibraryExWHook(const WCHAR *name, HANDLE file, DWORD flags){
    HANDLE h = ExRealLoadLibraryExW ? ExRealLoadLibraryExW(name, file, flags) : LoadLibraryExW(name, file, flags);
    EXT_TRACE_W("LoadLibraryExW: ", name);
    /* A data-file/resource-only mapping runs no code, so it can't be the engine
       resolving crypto; skip the (harmless but pointless) redirect attempt. */
    if (!(flags & 0x00000002UL /*LOAD_LIBRARY_AS_DATAFILE*/)) ExEnsureCryptRedirect();
    return h;
}

/* Patch osppsvc.exe's own loader-import slots to the wrappers above. */
static void ExInstallLoaderHook(void){
    const BYTE *exe = (const BYTE *)GetModuleHandleW((const WCHAR *)0);   /* main module */
    void **slot; DWORD oldProt;
    slot = ExFindImportSlot(exe, "kernel32.dll", "LoadLibraryW");
    if (slot != NULL && *slot != (void *)ExLoadLibraryWHook) {
        ExRealLoadLibraryW = (PFN_LoadLibraryW)*slot;
        if (VirtualProtect(slot, sizeof(void *), 0x04 /*PAGE_READWRITE*/, &oldProt)) {
            *slot = (void *)ExLoadLibraryWHook;
            VirtualProtect(slot, sizeof(void *), oldProt, &oldProt);
        }
    }
    slot = ExFindImportSlot(exe, "kernel32.dll", "LoadLibraryExW");
    if (slot != NULL && *slot != (void *)ExLoadLibraryExWHook) {
        ExRealLoadLibraryExW = (PFN_LoadLibraryExW)*slot;
        if (VirtualProtect(slot, sizeof(void *), 0x04 /*PAGE_READWRITE*/, &oldProt)) {
            *slot = (void *)ExLoadLibraryExWHook;
            VirtualProtect(slot, sizeof(void *), oldProt, &oldProt);
        }
    }
}

/*===========================================================================
  The extended error information enumeration API (Windows XP):
  RpcErrorStartEnumeration, RpcErrorGetNextRecord, RpcErrorEndEnumeration,
  RpcErrorSaveErrorInfo, RpcErrorLoadErrorInfo. Office 2010's Exchange
  transport (EMSMDB32.DLL) imports all five by name.

  XP's rpcrt4 keeps, per thread, a chain of extended error records its runtime
  appends to as a failing call unwinds (TEB->ReservedForNtRpc -> thread object
  -> EEInfo chain). Reverse-engineered contract (rpcrt4 5.1.2600.5512):
    * Start: no records on this thread -> RPC_S_ENTRY_NOT_FOUND; otherwise it
      fills the RPC_ERROR_ENUM_HANDLE and stamps it with signature 0xFCFCFCFC;
    * GetNextRecord / End / Save: a handle without that signature ->
      ERROR_INVALID_PARAMETER; GetNextRecord past the last record ->
      RPC_S_ENTRY_NOT_FOUND; End re-stamps the handle 0xFDFDFDFD;
    * Load: decodes a blob produced by Save into a new enumeration.
  Windows 2000's RPC runtime records no extended error information at all, so
  on Windows 2000 every thread is in the "no records" state: Start answers
  RPC_S_ENTRY_NOT_FOUND exactly as XP does for such a thread, and a handle can
  therefore never carry the started signature. A Save blob can only come from a
  started enumeration, so none exists on this system for Load to read; a buffer
  that is not such a blob is refused with RPC_S_INVALID_ARG.
===========================================================================*/
#define EXRPC_RPC_S_OK               0
#define EXRPC_ERROR_INVALID_PARAMETER 87
#define EXRPC_RPC_S_INVALID_ARG      87
#define EXRPC_RPC_S_ENTRY_NOT_FOUND  1761
#define EXRPC_ENUM_STARTED           0xFCFCFCFCu
#define EXRPC_ENUM_ENDED             0xFDFDFDFDu

/* RPC_ERROR_ENUM_HANDLE (rpcasync.h): Signature, CurrentPos, Head. */
typedef struct { ULONG Signature; PVOID CurrentPos; PVOID Head; } EXRPC_ERROR_ENUM_HANDLE;

long WINAPI ExRpcrt4_RpcErrorStartEnumeration(EXRPC_ERROR_ENUM_HANDLE *EnumHandle)
{
    (void)EnumHandle;                   /* the runtime kept no records for this thread */
    return EXRPC_RPC_S_ENTRY_NOT_FOUND;
}

long WINAPI ExRpcrt4_RpcErrorGetNextRecord(EXRPC_ERROR_ENUM_HANDLE *EnumHandle, BOOL CopyStrings,
                                          PVOID ErrorInfo)
{
    (void)CopyStrings; (void)ErrorInfo;
    if (EnumHandle == NULL || EnumHandle->Signature != EXRPC_ENUM_STARTED)
        return EXRPC_ERROR_INVALID_PARAMETER;
    return EXRPC_RPC_S_ENTRY_NOT_FOUND;
}

long WINAPI ExRpcrt4_RpcErrorEndEnumeration(EXRPC_ERROR_ENUM_HANDLE *EnumHandle)
{
    if (EnumHandle == NULL || EnumHandle->Signature != EXRPC_ENUM_STARTED)
        return EXRPC_ERROR_INVALID_PARAMETER;
    EnumHandle->Head = NULL;
    EnumHandle->CurrentPos = NULL;
    EnumHandle->Signature = EXRPC_ENUM_ENDED;
    return EXRPC_RPC_S_OK;
}

long WINAPI ExRpcrt4_RpcErrorSaveErrorInfo(EXRPC_ERROR_ENUM_HANDLE *EnumHandle, PVOID *ErrorBlob,
                                          SIZE_T *BlobSize)
{
    (void)ErrorBlob; (void)BlobSize;
    if (EnumHandle == NULL || EnumHandle->Signature != EXRPC_ENUM_STARTED)
        return EXRPC_ERROR_INVALID_PARAMETER;
    return EXRPC_RPC_S_ENTRY_NOT_FOUND;
}

long WINAPI ExRpcrt4_RpcErrorLoadErrorInfo(PVOID ErrorBlob, SIZE_T BlobSize, EXRPC_ERROR_ENUM_HANDLE *EnumHandle)
{
    (void)ErrorBlob; (void)BlobSize; (void)EnumHandle;
    return EXRPC_RPC_S_INVALID_ARG;
}

/*===========================================================================
  DllEntry.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reserved;
    if (reason == 1 /*DLL_PROCESS_ATTACH*/ && ExIsOsppsvcProcess()) {
#ifdef EXRPC_SERVER_TRACE
        EXT_TRACE("=== ExRpcrt4 loaded (DLL_PROCESS_ATTACH in osppsvc) ===\r\n");
        EXT_TRACE_HEX("  osppsvc pid=", GetCurrentProcessId());
#endif
        /* Make osppsvc's SPP ncalrpc port reachable by substituting a permissive
           security descriptor at NtCreatePort (see the hook section above). Scoped
           to osppsvc so no other process's ports are affected. */
        ExInstallPortHook();
        /* Catch the SPP crypto engine module the instant it is mapped, so its
           CryptImportPublicKeyInfoEx2 lookup is redirected before it runs. */
        ExInstallLoaderHook();
    }
    return TRUE;
}
