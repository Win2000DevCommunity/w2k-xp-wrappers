/*============================================================================
 * exntos_devicerestart.c -- Windows XP's rule for a device whose driver has
 *                           reported a failure: it can be started again.
 *
 * WHY
 * ---
 * A driver whose device has stopped working says so: it answers
 * IRP_MN_QUERY_PNP_DEVICE_STATE with PNP_DEVICE_FAILED, and the Plug and Play
 * manager takes the device out of use. On Windows XP a program starts it again
 * with CM_Setup_DevNode. On Windows 2000 the same call succeeds and does
 * nothing: the device stays away until Windows is restarted or the device is
 * unplugged.
 *
 * The User-Mode Driver Framework is built on that call. Its drivers run in
 * processes of their own; when one of them crashes, the framework's kernel part
 * reports the device as failed, and the framework's service (WudfSvc) starts the
 * device again, up to five times. That is what makes the crash of such a driver
 * harmless, and on Windows 2000 it ended the device instead.
 *
 * WHAT THE TWO SYSTEMS DO (ntoskrnl.exe and umpnpmgr.dll 5.0.2195 and 5.1.2600,
 * the kernels read with their symbols)
 * ---------------------------------------------------------------------------
 * CM_Setup_DevNode is carried out by the Plug and Play service (umpnpmgr.dll),
 * the same way on both: a device that is not started and has a problem has the
 * problem cleared (NtPlugPlayControl, PlugPlayControlDeviceStatus); then the
 * kernel is asked to start it (PlugPlayControlStartDevice).
 *
 *   Windows XP     gives a failed device problem code 43
 *                  (CM_PROB_FAILED_POST_START), a problem like any other.
 *   Windows 2000   gives it no problem code but the mark DN_PRIVATE_PROBLEM
 *                  (IopQueryDeviceState 0042979E). The service does not know
 *                  that mark and clears nothing, and the kernel passes over a
 *                  device with a problem of either kind when it is asked to
 *                  start it (IopDeviceActionWorker 0042691C).
 *
 * WHAT THIS FILE DOES
 * -------------------
 * NtPlugPlayControl's entry in the kernel's service table leads here. Before a
 * device is started that is out of use because of such a mark, the mark is
 * cleared with Windows 2000's own control for it; Windows 2000's routine does
 * all the rest. Every other request passes as it is.
 *
 * While the device is out of use its status stays Windows 2000's, because
 * Windows 2000's Device Manager has a text for the mark and none for code 43.
 * WudfSvc waits up to three seconds for a problem code before it starts the
 * device; on Windows 2000 it waits all of them.
 *============================================================================*/
#include "exntos.h"

/* NtPlugPlayControl's classes and their data (Windows 2000; NtPlugPlayControl 004B1E2D). */
#define PLUG_PLAY_CONTROL_START_DEVICE  0x04
#define PLUG_PLAY_CONTROL_DEVICE_STATUS 0x0F

typedef struct _EXN_PLUG_PLAY_DEVICE {                  /* of PLUG_PLAY_CONTROL_START_DEVICE */
    UNICODE_STRING DeviceInstance;                      /* "USB\VID_0547&PID_1002\..."       */
    ULONG          Flags;
} EXN_PLUG_PLAY_DEVICE;

typedef struct _EXN_PLUG_PLAY_DEVICE_STATUS {           /* of PLUG_PLAY_CONTROL_DEVICE_STATUS */
    UNICODE_STRING DeviceInstance;
    ULONG          Operation;                           /* DEVICE_STATUS_xxx                  */
    ULONG          DeviceStatus;                        /* DN_xxx                             */
    ULONG          DeviceProblem;                       /* CM_PROB_xxx                        */
} EXN_PLUG_PLAY_DEVICE_STATUS;

#define DEVICE_STATUS_GET               0
#define DEVICE_STATUS_CLEAR             2

/* cfg.h */
#define DN_STARTED                      0x00000008UL
#define DN_HAS_PROBLEM                  0x00000400UL
#define DN_PRIVATE_PROBLEM              0x00008000UL
#define CM_PROB_FAILED_START            10

#define SE_TCB_PRIVILEGE_VALUE          7               /* "Act as part of the operating system" */
#define INSTANCE_PATH_LARGEST_BYTES     (400 * sizeof(WCHAR))   /* cfgmgr32.h's MAX_DEVICE_ID_LEN is 200 */
#define DEVICE_RESTART_POOL_TAG         0x73447845UL    /* "ExDs" (shown reversed in pool dumps) */

typedef NTSTATUS (__stdcall *EXN_NT_PLUG_PLAY_CONTROL)(ULONG controlClass, PVOID information, ULONG informationLength);

__declspec(dllimport) void __stdcall ProbeForRead(const void *address, ULONG length, ULONG alignment);

static EXN_NT_PLUG_PLAY_CONTROL g_windowsNtPlugPlayControl;     /* Windows 2000's routine */
static ULONG                    g_plugPlayControlNumber;        /* its service number     */
static volatile LONG            g_restartRuleInstalled;

/* The mark of a reported failure, taken from a device that is out of use because of it. A
   device some program still has open cannot be cleared yet, as on Windows XP: its old driver
   has not been removed. */
static void ClearReportedFailure(const UNICODE_STRING *deviceInstance)
{
    EXN_PLUG_PLAY_DEVICE_STATUS control;

    control.DeviceInstance = *deviceInstance;
    control.Operation = DEVICE_STATUS_GET;
    control.DeviceStatus = 0;
    control.DeviceProblem = 0;
    if (!NT_SUCCESS(ExnInvokeSystemService(g_plugPlayControlNumber, PLUG_PLAY_CONTROL_DEVICE_STATUS, &control,
                                           sizeof(control))) ||
        (control.DeviceStatus & (DN_STARTED | DN_HAS_PROBLEM | DN_PRIVATE_PROBLEM)) != DN_PRIVATE_PROBLEM) return;

    /* The kernel wants one of the problem codes a program may clear beside the mark, and
       looks at no device's code. */
    control.Operation = DEVICE_STATUS_CLEAR;
    control.DeviceStatus = DN_PRIVATE_PROBLEM;
    control.DeviceProblem = CM_PROB_FAILED_START;
    ExnInvokeSystemService(g_plugPlayControlNumber, PLUG_PLAY_CONTROL_DEVICE_STATUS, &control, sizeof(control));
}

/* The device a start request names, when the caller may make the request: read from the
   caller's memory as Windows 2000's routine reads it. What is wrong with a request is left
   to that routine, which answers for it. */
static void PrepareStart(const EXN_PLUG_PLAY_DEVICE *request)
{
    CHAR previousMode = ExGetPreviousMode();
    EXN_PRIVILEGE_LUID tcbPrivilege;
    UNICODE_STRING instance;
    WCHAR *path;
    BOOLEAN copied = FALSE;

    tcbPrivilege.LowPart = SE_TCB_PRIVILEGE_VALUE;
    tcbPrivilege.HighPart = 0;
    if (previousMode != KERNEL_MODE && !SeSinglePrivilegeCheck(tcbPrivilege, previousMode)) return;
    path = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, INSTANCE_PATH_LARGEST_BYTES, DEVICE_RESTART_POOL_TAG);
    if (path == NULL) return;
    __try {
        if (previousMode != KERNEL_MODE) ProbeForRead(request, sizeof(*request), sizeof(ULONG));
        instance = request->DeviceInstance;
        if (instance.Length != 0 && instance.Length <= INSTANCE_PATH_LARGEST_BYTES && (instance.Length & 1) == 0) {
            if (previousMode != KERNEL_MODE) ProbeForRead(instance.Buffer, instance.Length, sizeof(WCHAR));
            memcpy(path, instance.Buffer, instance.Length);
            copied = TRUE;
        }
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        copied = FALSE;
    }
    if (copied) {
        instance.Buffer = path;
        instance.MaximumLength = instance.Length;
        ClearReportedFailure(&instance);
    }
    ExFreePool(path);
}

/* NtPlugPlayControl. */
static NTSTATUS __stdcall ControlPlugAndPlay(ULONG controlClass, PVOID information, ULONG informationLength)
{
    if (controlClass == PLUG_PLAY_CONTROL_START_DEVICE && informationLength == sizeof(EXN_PLUG_PLAY_DEVICE))
        PrepareStart((const EXN_PLUG_PLAY_DEVICE *)information);
    return g_windowsNtPlugPlayControl(controlClass, information, informationLength);
}

/* The driver's reinitialization routine (exntos.c), once ntdll's service numbers can be read. */
void ExnStartDeviceRestartRule(void)
{
    ULONG number = ExnXpServiceNumber(EXN_XP_SERVICE_PLUG_PLAY_CONTROL), serviceCount = 0;
    const UCHAR *argumentBytes = NULL;
    PVOID *serviceTable = ExnKernelServiceTable(&serviceCount, &argumentBytes);

    if (number == EXN_SERVICE_NUMBER_UNKNOWN || InterlockedExchange(&g_restartRuleInstalled, TRUE)) return;
    g_windowsNtPlugPlayControl = (EXN_NT_PLUG_PLAY_CONTROL)serviceTable[number];
    g_plugPlayControlNumber = number;
    ExnKeepLoadedUntilRestart();                        /* the service dispatcher calls into ExNtos.sys from now on */
    ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)&serviceTable[number], (ULONG)(ULONG_PTR)ControlPlugAndPlay);
}
