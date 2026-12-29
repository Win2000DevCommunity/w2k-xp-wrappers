/*===========================================================================
  xpwmiclassestest_drivers.c -- the part "/drivers" of XPWMIC.EXE: the classes of
                                root\wmi that Windows XP's drivers have more than
                                Windows 2000's.

  Disks (modules/exntos/exntos_diskwmi.c): what the classes say is compared with
  what the disks themselves answer when they are asked past WMI -- the SMART
  values and limits by the disk driver's own control code, a log by the ATA
  pass-through. On a machine whose disks have no SMART the classes are looked at
  and nothing else.

  WriteLogSectors is the one call that Windows XP itself cannot do: its provider
  for drivers answers every call with WBEM_E_INVALID_PARAMETER. Either is right
  here, as long as the log that is read only stays what it was.
===========================================================================*/
#include "xpwmiclassestest.h"

static WBEM_SERVICES *g_drivers;                /* root\wmi */

/*---------------------------------------------------------------------------
  A disk, asked past WMI.
---------------------------------------------------------------------------*/
#define SMART_RCV_DRIVE_DATA_   0x0007C088UL
#define IOCTL_STORAGE_PREDICT_FAILURE_ 0x002D1100UL
#define IOCTL_ATA_PASS_THROUGH_ 0x0004D02CUL
#define COMMAND_SMART           0xB0
#define SMART_READ_VALUES       0xD0
#define SMART_READ_LIMITS       0xD1
#define SMART_READ_LOG          0xD5
#define SECTOR_BYTES            512u
#define DISKS_AT_MOST           8u

#pragma pack(push, 1)
typedef struct {                                /* SENDCMDINPARAMS */
    DWORD BufferLength;
    BYTE  Features, SectorCount, SectorNumber, CylinderLow, CylinderHigh, DriveHead, Command, Reserved;
    BYTE  DriveNumber, Reserved2[3];
    DWORD Reserved3[4];
    BYTE  Buffer[1];
} SMART_REQUEST;
typedef struct {                                /* SENDCMDOUTPARAMS */
    DWORD BufferLength;
    BYTE  DriverError, DriveError, Reserved[2];
    DWORD Reserved2[2];
    BYTE  Buffer[SECTOR_BYTES];
} SMART_ANSWER;
#pragma pack(pop)
typedef struct {                                /* ATA_PASS_THROUGH_EX, with its data behind it */
    WORD  Length, Flags;
    BYTE  PathId, TargetId, Lun, Reserved;
    DWORD DataLength, TimeOut, Reserved2, DataOffset;
    BYTE  Previous[8], Current[8];
    BYTE  Data[SECTOR_BYTES];
} ATA_REQUEST;

static HANDLE OpenDisk(DWORD number)
{
    WCHAR name[TEXT_CHARACTERS];
    SetText(name, L"\\\\.\\PhysicalDrive");
    AppendNumber(name, number);
    return CreateFileW(name, GENERIC_READ_ | GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
}

static BOOL AskSmart(HANDLE disk, BYTE feature, BYTE *sector)
{
    static SMART_ANSWER answer;
    SMART_REQUEST request;
    DWORD returned;
    memset(&request, 0, sizeof(request));
    request.BufferLength = SECTOR_BYTES;
    request.Features = feature;
    request.SectorCount = 1;
    request.SectorNumber = 1;
    request.CylinderLow = 0x4F;
    request.CylinderHigh = 0xC2;
    request.DriveHead = 0xA0;
    request.Command = COMMAND_SMART;
    if (!DeviceIoControl(disk, SMART_RCV_DRIVE_DATA_, &request, sizeof(request), &answer, sizeof(answer), &returned, NULL)) return FALSE;
    memcpy(sector, answer.Buffer, SECTOR_BYTES);
    return TRUE;
}

/* The verdict of a disk on itself and what stands behind it, by the control code from
   which the driver's WMI data are made. */
static BOOL AskVerdict(HANDLE disk, DWORD *verdict, BYTE *sector)
{
    static struct { DWORD PredictFailure; BYTE VendorSpecific[SECTOR_BYTES]; } answer;
    DWORD returned = 0;
    if (!DeviceIoControl(disk, IOCTL_STORAGE_PREDICT_FAILURE_, NULL, 0, &answer, sizeof(answer), &returned, NULL)) return FALSE;
    *verdict = answer.PredictFailure;
    memcpy(sector, answer.VendorSpecific, SECTOR_BYTES);
    return returned == sizeof(answer);
}

/* One sector of a log; FALSE when the disk has none at the address. */
static BOOL AskLog(HANDLE disk, BYTE address, BYTE *sector)
{
    static ATA_REQUEST request;
    DWORD returned;
    memset(&request, 0, sizeof(request));
    request.Length = 40;
    request.Flags = 3;                          /* the drive has to be ready, and gives data */
    request.DataLength = SECTOR_BYTES;
    request.TimeOut = 10;
    request.DataOffset = 40;
    request.Current[0] = SMART_READ_LOG;
    request.Current[1] = 1;
    request.Current[2] = address;
    request.Current[3] = 0x4F;
    request.Current[4] = 0xC2;
    request.Current[6] = COMMAND_SMART;
    if (!DeviceIoControl(disk, IOCTL_ATA_PASS_THROUGH_, &request, sizeof(request), &request, sizeof(request), &returned, NULL)) return FALSE;
    if ((request.Current[6] & 1) != 0) return FALSE;
    memcpy(sector, request.Data, SECTOR_BYTES);
    return TRUE;
}

static BOOL AreTheSame(const BYTE *one, const BYTE *other, DWORD bytes)
{
    DWORD index;
    for (index = 0; index < bytes; index++) if (one[index] != other[index]) return FALSE;
    return TRUE;
}

/* For the report: the first byte that differs, with both values. */
static DWORD FirstDifference(const BYTE *one, const BYTE *other, DWORD bytes)
{
    DWORD index;
    for (index = 0; index < bytes; index++) if (one[index] != other[index]) return index << 16 | one[index] << 8 | other[index];
    return 0;
}

/*---------------------------------------------------------------------------
  The classes.
---------------------------------------------------------------------------*/
static const struct { LPCWSTR Name, Members; } kDriverClasses[] = {
    { L"MSStorageDriver_FailurePredictThresholds", L"InstanceName Active VendorSpecific" },
    { L"MSStorageDriver_ATAPISmartData", L"Length VendorSpecific OfflineCollectionStatus SelfTestStatus TotalTime OfflineCollectCapability "
      L"SmartCapability ErrorLogCapability ShortPollTimeInMinutes ExtendedPollTimeInMinutes Checksum" },
    { L"MSStorageDriver_FailurePredictFunction", L"AllowPerformanceHit() EnableDisableHardwareFailurePrediction() "
      L"EnableDisableFailurePredictionPolling() GetFailurePredictionCapability() EnableOfflineDiags() ReadLogSectors() "
      L"WriteLogSectors() ExecuteSelfTest()" },
};

static void CheckDriverClasses(void)
{
    DWORD index;
    for (index = 0; index < sizeof(kDriverClasses) / sizeof(kDriverClasses[0]); index++) {
        WBEM_OBJECT *classObject = GetOne(g_drivers, kDriverClasses[index].Name);
        if (CheckNamed(classObject != NULL, "is there:", kDriverClasses[index].Name, 0)) CheckMembers(classObject, kDriverClasses[index].Members);
        Release(classObject);
    }
}

/* The name WMI has for a disk's instances: its device's, with a number behind. */
static BOOL InstanceNameOf(DWORD number, WCHAR *name)
{
    WCHAR query[TEXT_CHARACTERS];
    WBEM_OBJECT *disk;
    BSTR device;
    SetText(query, L"SELECT * FROM Win32_DiskDrive WHERE Index=");
    AppendNumber(query, number);
    disk = FindOne(g_cimv2, query);
    device = disk != NULL ? TextOf(disk, L"PNPDeviceID") : NULL;
    if (device != NULL) {
        SetText(name, device);
        Append(name, L"_0");
        SysFreeString(device);
    }
    Release(disk);
    return device != NULL;
}

/* The answer with that name, or NULL. */
static WBEM_OBJECT *AnswerNamed(const FOUND *found, LPCWSTR name)
{
    DWORD index;
    for (index = 0; index < found->Count; index++) {
        BSTR other = TextOf(found->Object[index], L"InstanceName");
        BOOL isIt = other != NULL && lstrcmpiW(name, other) == 0;
        SysFreeString(other);
        if (isIt) return found->Object[index];
    }
    return NULL;
}

/* The parts of MSStorageDriver_ATAPISmartData against the sector they stand in. */
static void CheckSmartParts(WBEM_OBJECT *parts, const BYTE *sector)
{
    static BYTE held[SECTOR_BYTES];
    Same("the sector's length", NumberIn(parts, L"Length"), SECTOR_BYTES);
    Check(BytesIn(parts, L"VendorSpecific", held, sizeof(held)) == 362 && AreTheSame(held, sector, 362), "the values", 0);
    Same("the collection's state", NumberIn(parts, L"OfflineCollectionStatus"), sector[362]);
    Same("the self-test's state", NumberIn(parts, L"SelfTestStatus"), sector[363]);
    Same("the collection's time", NumberIn(parts, L"TotalTime"), sector[364] | sector[365] << 8);
    Same("what it can do in the background", NumberIn(parts, L"OfflineCollectCapability"), sector[367]);
    Same("when it saves", NumberIn(parts, L"SmartCapability"), sector[368] | sector[369] << 8);
    Same("its log of errors", NumberIn(parts, L"ErrorLogCapability"), sector[370]);
    Same("the short test's minutes", NumberIn(parts, L"ShortPollTimeInMinutes"), sector[372]);
    Same("the extended test's minutes", NumberIn(parts, L"ExtendedPollTimeInMinutes"), sector[373]);
    Check(BytesIn(parts, L"Reserved", held, sizeof(held)) == 12 && AreTheSame(held, sector + 374, 12), "the reserved part", 0);
    Check(BytesIn(parts, L"VendorSpecific4", held, sizeof(held)) == 125 && AreTheSame(held, sector + 386, 125), "the maker's part", 0);
    Same("the checksum", NumberIn(parts, L"Checksum"), sector[511]);
}

/*---------------------------------------------------------------------------
  The methods.
---------------------------------------------------------------------------*/
static const WCHAR kFunction[] = L"MSStorageDriver_FailurePredictFunction";
#define SELF_TEST_LOG           6
#define NO_LOG_THERE            0x9F            /* of the addresses for the host: QEMU's disks and most others have none */
#define WINDOWS_XP_CANNOT       0x80041008UL    /* WBEM_E_INVALID_PARAMETER */

static void CheckLog(HANDLE disk, LPCWSTR path, BYTE address)
{
    static BYTE fromDisk[SECTOR_BYTES], fromWmi[SECTOR_BYTES];
    BOOL has = AskLog(disk, address, fromDisk);
    WBEM_OBJECT *input = MethodInputIn(g_drivers, kFunction, L"ReadLogSectors"), *output = NULL;
    DWORD result, length;
    PutNumber(input, L"LogAddress", address);
    PutNumber(input, L"SectorCount", 1);
    result = CallIn(g_drivers, path, L"ReadLogSectors", input, &output);
    Same("reading a log", result, 0);
    length = output != NULL ? NumberIn(output, L"Length") : 0;
    Same(has ? "the log's length" : "the length of a log there is not", length, has ? SECTOR_BYTES : 0);
    if (has && output != NULL && Same("the sector of the log", BytesIn(output, L"LogSectors", fromWmi, sizeof(fromWmi)), SECTOR_BYTES))
        Check(AreTheSame(fromWmi, fromDisk, SECTOR_BYTES), "the log is the disk's", FirstDifference(fromWmi, fromDisk, SECTOR_BYTES));
    Release(output);
    Release(input);
}

static void CheckSelfTest(LPCWSTR path, BYTE subcommand, DWORD expected)
{
    WBEM_OBJECT *input = MethodInputIn(g_drivers, kFunction, L"ExecuteSelfTest"), *output = NULL;
    PutNumber(input, L"Subcommand", subcommand);
    Same("a self-test's call", CallIn(g_drivers, path, L"ExecuteSelfTest", input, &output), 0);
    if (output != NULL) Same("a self-test's answer", NumberIn(output, L"ReturnCode"), expected);
    Release(output);
    Release(input);
}

static void CheckDiskMethods(HANDLE disk, WBEM_OBJECT *function)
{
    static BYTE nothing[SECTOR_BYTES], before[SECTOR_BYTES], after[SECTOR_BYTES];
    BSTR path = TextOf(function, L"__RELPATH");
    WBEM_OBJECT *input, *output = NULL;
    BOOL isLogThere;
    DWORD result;

    Same("how the disk tells its state", CallIn(g_drivers, path, L"GetFailurePredictionCapability", NULL, &output), 0);
    Same("by SMART", output != NULL ? NumberIn(output, L"Capability") : 0, 2);
    Release(output);
    output = NULL;
    Same("collecting data", CallIn(g_drivers, path, L"EnableOfflineDiags", NULL, &output), 0);
    Check(output != NULL && NumberIn(output, L"Success") != 0, "it is started", 0);
    Release(output);

    CheckLog(disk, path, 1);
    CheckLog(disk, path, SELF_TEST_LOG);
    CheckLog(disk, path, NO_LOG_THERE);
    CheckSelfTest(path, 1, 0);
    CheckLog(disk, path, SELF_TEST_LOG);        /* now it has an entry */
    CheckSelfTest(path, 0, 0);
    CheckSelfTest(path, 3, 1);                  /* conveyance: not one of the three */
    CheckSelfTest(path, 0x81, 1);               /* captive */

    /* A log nobody can write: the answer, not the call, says so. */
    isLogThere = AskLog(disk, 1, before);
    input = MethodInputIn(g_drivers, kFunction, L"WriteLogSectors");
    PutNumber(input, L"LogAddress", 1);
    PutNumber(input, L"SectorCount", 1);
    PutNumber(input, L"Length", SECTOR_BYTES);
    PutBytes(input, L"LogSectors", nothing, SECTOR_BYTES);
    output = NULL;
    result = CallIn(g_drivers, path, L"WriteLogSectors", input, &output);
    if (result != WINDOWS_XP_CANNOT) {
        Same("writing a log that is read only", result, 0);
        Same("it is refused", output != NULL ? NumberIn(output, L"Success") : 1, 0);
    }
    Release(output);
    Check(AskLog(disk, 1, after) == isLogThere && (!isLogThere || AreTheSame(before, after, SECTOR_BYTES)), "the log is as it was", 0);
    /* and a list that is shorter than it is said to be */
    PutBytes(input, L"LogSectors", nothing, SECTOR_BYTES / 2);
    output = NULL;
    Same("a list of another length", CallIn(g_drivers, path, L"WriteLogSectors", input, &output), WINDOWS_XP_CANNOT);
    Release(output);
    Release(input);
    SysFreeString(path);
}

/* For the stress part: every class asked once, and a log of the first disk read.
   Returns how many answers were wrong; `found` is the caller's room. */
DWORD AskDriversOnce(WBEM_SERVICES *drivers, FOUND *found)
{
    static const LPCWSTR queries[] = {
        L"SELECT * FROM MSStorageDriver_FailurePredictData", L"SELECT * FROM MSStorageDriver_FailurePredictThresholds",
        L"SELECT * FROM MSStorageDriver_ATAPISmartData", L"SELECT * FROM MSStorageDriver_FailurePredictFunction",
    };
    DWORD index, disks = 0, wrong = 0, result;
    BSTR path = NULL;
    for (index = 0; index < sizeof(queries) / sizeof(queries[0]); index++) {
        Find(drivers, queries[index], found);
        if (index == 0) disks = found->Count;
        if (EXWMI_FAILED(found->Result) || found->Count != disks) {
            InfoText("a wrong answer to", queries[index]);
            Info("with the result", (DWORD)found->Result);
            Info("and as many disks", found->Count);
            wrong++;
        }
        if (lstrcmpiW(queries[index], queries[3]) == 0 && found->Count != 0) path = TextOf(found->Object[0], L"__RELPATH");
        Forget(found);
    }
    if (path != NULL) {
        WBEM_OBJECT *input = MethodInputIn(drivers, kFunction, L"ReadLogSectors"), *output = NULL;
        PutNumber(input, L"LogAddress", SELF_TEST_LOG);
        PutNumber(input, L"SectorCount", 1);
        result = CallIn(drivers, path, L"ReadLogSectors", input, &output);
        if (result != 0 || output == NULL || NumberIn(output, L"Length") != SECTOR_BYTES) {
            Info("a log is not read", result);
            wrong++;
        }
        Release(output);
        Release(input);
        SysFreeString(path);
    }
    return wrong;
}

/* What cannot be: the call's result says why. */
static void CheckWrongCalls(void)
{
    static const WCHAR nobody[] = L"MSStorageDriver_FailurePredictFunction.InstanceName=\"nobody\"";
    WBEM_OBJECT *output = NULL, *object = GetOne(g_drivers, nobody);
    Check(object == NULL, "there is no such disk", 0);
    Release(object);
    Check((LONG)CallIn(g_drivers, nobody, L"GetFailurePredictionCapability", NULL, &output) < 0, "a method of a disk there is not", 0);
    Check(output == NULL, "it has no answer", 0);
    Release(output);
}

void CheckDrivers(void)
{
    static FOUND data, limits, parts, functions;
    static BYTE values[SECTOR_BYTES], thresholds[SECTOR_BYTES], held[SECTOR_BYTES];
    DWORD number, withSmart = 0;

    g_part = "drivers";
    if (!Same("root\\wmi", (DWORD)Connect(L"root\\wmi", &g_drivers), 0)) return;
    CheckDriverClasses();
    Find(g_drivers, L"SELECT * FROM MSStorageDriver_FailurePredictData", &data);
    Find(g_drivers, L"SELECT * FROM MSStorageDriver_FailurePredictThresholds", &limits);
    Find(g_drivers, L"SELECT * FROM MSStorageDriver_ATAPISmartData", &parts);
    Find(g_drivers, L"SELECT * FROM MSStorageDriver_FailurePredictFunction", &functions);
    Info("disks with SMART values", data.Count);
    Same("limits for each", limits.Count, data.Count);
    Same("parts for each", parts.Count, data.Count);
    for (number = 0; number < DISKS_AT_MOST; number++) {
        HANDLE disk = OpenDisk(number);
        static WCHAR name[TEXT_CHARACTERS];
        WBEM_OBJECT *limit, *value, *part, *function;
        DWORD verdict;
        if (disk == INVALID_HANDLE_VALUE_) continue;
        if (AskSmart(disk, SMART_READ_VALUES, values) && AskSmart(disk, SMART_READ_LIMITS, thresholds)) {
            withSmart++;
            Info("disk", number);
            if (Check(InstanceNameOf(number, name), "its name", number)) {
                limit = AnswerNamed(&limits, name);
                if (Check(limit != NULL, "its limits are there", 0))
                    Check(BytesIn(limit, L"VendorSpecific", held, sizeof(held)) == SECTOR_BYTES && AreTheSame(held, thresholds, SECTOR_BYTES),
                          "they are the disk's", 0);
                value = AnswerNamed(&data, name);
                if (Check(value != NULL, "its values are there", 0)) {
                    Same("their length", NumberIn(value, L"Length"), SECTOR_BYTES);
                    Check(BytesIn(value, L"VendorSpecific", held, sizeof(held)) == SECTOR_BYTES, "all of them", 0);
                    Check(AreTheSame(held, values, SECTOR_BYTES), "they are the disk's, too", FirstDifference(held, values, SECTOR_BYTES));
                }
                if (Check(AskVerdict(disk, &verdict, held), "its verdict", 0)) {
                    Same("all is well", verdict, 0);
                    Check(AreTheSame(held, values, SECTOR_BYTES), "the values with the verdict", FirstDifference(held, values, SECTOR_BYTES));
                }
                part = AnswerNamed(&parts, name);
                if (Check(part != NULL, "its values part by part are there", 0)) CheckSmartParts(part, values);
                function = AnswerNamed(&functions, name);
                if (Check(function != NULL, "its functions are there", 0)) CheckDiskMethods(disk, function);
            }
        }
        CloseHandle(disk);
    }
    Same("every disk with SMART was found", withSmart, data.Count);
    CheckWrongCalls();
    Forget(&functions);
    Forget(&parts);
    Forget(&limits);
    Forget(&data);
    Release(g_drivers);
    g_drivers = NULL;
}
