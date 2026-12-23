/*===========================================================================
  exc_registryversion.c -- ExCompat: the kernel's record of its service pack
                           in the registry, as the Windows a presented process
                           is shown keeps it.

  WHY THIS IS NEEDED
  ------------------
  Windows NT keeps the number of the installed service pack in the registry,

      HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Windows
          CSDVersion   REG_DWORD   (service pack major << 8) | minor

  -- 0x300 on Windows XP SP3, 0x400 on Windows 2000 SP4. The kernel reads it
  while it starts (CmNtCSDVersion), and every process's PEB.OSCSDVersion, the
  service pack GetVersionEx and RtlGetVersion report, is filled from it. It
  is the source of the service pack number; the PEB is a copy.

  ExCompat (and ExSpoof, which writes the same PEB fields when it launches a
  program) presents a listed program with a newer Windows by writing the
  PEB's copy (excompat.c) and the version of the kernel image it reads
  (exc_kernelimage.c). Microsoft's package installer, update.exe, version
  6.3.13.0 -- the one in the XML Paper Specification Shared Components Pack
  that .NET Framework 3.5 SP1 installs (XPSEPSC-x86-en-US.exe, KB954550-v5)
  -- reads the source itself. Its CheckSystem compares the update.inf limits

      MinNtServicePackVersion = 256     (service pack 1)
      MaxNtServicePackVersion = 768     (service pack 3)

  with the DWORD it reads by RegOpenKeyExA / RegQueryValueExA from that key,
  while the major and minor version and the build come from GetVersionEx. On
  Windows 2000 SP4 the record says 0x400, more than 768: "Setup has detected
  that the Service Pack version of this system is newer than the update you
  are applying" (0xF06B, masked to 1603 for the custom action), and the whole
  .NET Framework 3.5 SP1 setup rolls back -- although the same process was
  told, through GetVersionEx, that it runs on Windows XP SP3. It is the
  presented Windows' service pack, asked another way.

  WHAT EXCOMPAT DOES
  ------------------
  In a presented process -- one whose PEB reports a newer Windows than the
  running system, whoever wrote it (ExCompat, ExSpoof, or a presented parent
  through ExCompat's CreateProcess hook) -- the value CSDVersion of the
  current control set's Control\Windows key reads as the presented PEB's
  OSCSDVersion. Every reader of a registry value ends in one of two native
  services, so the presentation is made there, in ntdll:

    * NtQueryValueKey (advapi32's RegQueryValueEx, RtlQueryRegistryValues,
      shlwapi's SHGetValue and every other reader by name) and
      NtEnumerateValueKey (RegEnumValue) run first, unchanged.
    * When the answer is a REG_DWORD of four bytes, whose name is CSDVersion
      (compared without regard to case, as the registry compares names), in a
      key whose full name is that of the current control set's
      Control\Windows key, its four data bytes become the presented value.
      The key's full name is asked from the object manager
      (NtQueryObject, ObjectNameInformation: \REGISTRY\MACHINE\SYSTEM\
      ControlSetNNN\Control\Windows -- the control set the CurrentControlSet
      link leads to), and compared with the name of the same key opened once
      when the presentation is armed. So the value is presented however the
      key was opened (through CurrentControlSet, through its ControlSetNNN
      name, relative to another key), and only there: the other control sets
      (the last known good one) and every other key and value keep their own
      bytes, as do the registry itself and the kernel.
    * The status, the type, the length and every other byte of the answer
      are the service's own.

  The redirects are five-byte jumps in this process's copy-on-write page of
  ntdll, armed only when each routine starts with the system-service stub's
  `mov eax, <service number>` (Windows 2000's own stubs, and those of
  ExWrapper's augmented ntdll alike); the trampoline is that instruction and
  a jump back after it, so the service is entered exactly as before.

  Programs that are not presented -- everything on the machine except the
  installers saved in ExCompat's store or launched through ExSpoof -- read the
  genuine Windows 2000 record, exactly as before.

  LANGUAGE INDEPENDENCE
  ---------------------
  Everything compared or written is numeric or a registry path the system
  defines in English on every localized Windows 2000 (\REGISTRY\MACHINE\SYSTEM,
  Control\Windows, CSDVersion); nothing depends on a drive letter or on the
  name of the Windows directory.
===========================================================================*/
#include "excore.h"
#include "exc_registryversion.h"

/*---------------------------------------------------------------------------
  kernel32 imports (ExCompat depends on kernel32 alone; ntdll's routines are
  resolved at run time from the already loaded ntdll).
---------------------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procName);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID address, SIZE_T size, DWORD newProtect,
                                                    DWORD *oldProtect);
__declspec(dllimport) BOOL    WINAPI FlushInstructionCache(HANDLE process, LPCVOID base, SIZE_T size);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);

#define EXR_PAGE_EXECUTE_READWRITE    0x00000040UL
#define EXR_OPCODE_MOV_EAX_IMM32      0xB8
#define EXR_OPCODE_JMP_REL32          0xE9
#define EXR_STOLEN_BYTES              5        /* mov eax, imm32 */

/*---------------------------------------------------------------------------
  The native registry interface (ntddk.h / wdm.h), at the x86 layouts.
---------------------------------------------------------------------------*/
typedef struct _EXR_UNICODE_STRING {
    USHORT Length;                       /* bytes, no terminator */
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXR_UNICODE_STRING;

typedef struct _EXR_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    EXR_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} EXR_OBJECT_ATTRIBUTES;

#define EXR_OBJ_CASE_INSENSITIVE      0x00000040UL
#define EXR_KEY_QUERY_VALUE           0x0001UL
#define EXR_REG_DWORD                 4UL
#define EXR_ObjectNameInformation     1UL

/* KEY_VALUE_INFORMATION_CLASS and the answers that carry data. */
#define EXR_KeyValueBasicInformation              0
#define EXR_KeyValueFullInformation               1
#define EXR_KeyValuePartialInformation            2
#define EXR_KeyValueFullInformationAlign64        3
#define EXR_KeyValuePartialInformationAlign64     4

typedef struct _EXR_KEY_VALUE_BASIC_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG NameLength;                    /* bytes */
    WCHAR Name[1];
} EXR_KEY_VALUE_BASIC_INFORMATION;

typedef struct _EXR_KEY_VALUE_FULL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;                    /* from the start of this structure */
    ULONG DataLength;
    ULONG NameLength;                    /* bytes */
    WCHAR Name[1];
} EXR_KEY_VALUE_FULL_INFORMATION;

typedef struct _EXR_KEY_VALUE_PARTIAL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} EXR_KEY_VALUE_PARTIAL_INFORMATION;

typedef struct _EXR_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 {
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} EXR_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64;

typedef NTSTATUS (WINAPI *EXR_PFN_NtQueryValueKey)(HANDLE keyHandle, EXR_UNICODE_STRING *valueName,
                                                    ULONG informationClass, PVOID information,
                                                    ULONG length, ULONG *resultLength);
typedef NTSTATUS (WINAPI *EXR_PFN_NtEnumerateValueKey)(HANDLE keyHandle, ULONG index, ULONG informationClass,
                                                        PVOID information, ULONG length, ULONG *resultLength);
typedef NTSTATUS (WINAPI *EXR_PFN_NtOpenKey)(HANDLE *keyHandle, ULONG desiredAccess,
                                              EXR_OBJECT_ATTRIBUTES *objectAttributes);
typedef NTSTATUS (WINAPI *EXR_PFN_NtQueryObject)(HANDLE handle, ULONG informationClass, PVOID information,
                                                  ULONG length, ULONG *resultLength);
typedef NTSTATUS (WINAPI *EXR_PFN_NtClose)(HANDLE handle);

/* A key's full name as the object manager gives it: the counted string, then
   its characters. The longest name compared here is the Control\Windows key
   of a control set, well under the room given. */
#define EXR_KEY_NAME_CHARACTERS       256
typedef struct _EXR_KEY_NAME {
    EXR_UNICODE_STRING name;
    WCHAR              characters[EXR_KEY_NAME_CHARACTERS];
} EXR_KEY_NAME;

/*---------------------------------------------------------------------------
  The presentation's state, set once by ExcPresentServicePackRecord before the
  redirects are armed and only read afterwards.
---------------------------------------------------------------------------*/
static DWORD        g_presentedCsdVersion;          /* the presented PEB's OSCSDVersion */
static EXR_KEY_NAME g_windowsKeyName;               /* ...\ControlSetNNN\Control\Windows */
static EXR_PFN_NtQueryObject g_ntQueryObject;
static EXR_PFN_NtQueryValueKey     g_realNtQueryValueKey;      /* -> trampoline */
static EXR_PFN_NtEnumerateValueKey g_realNtEnumerateValueKey;  /* -> trampoline */

/* The trampolines: the stolen `mov eax, <service number>`, then a jump back
   into the stub after it. Run as code for the life of the process (ExCompat
   is never unloaded). */
static BYTE g_queryValueTrampoline[16];
static BYTE g_enumerateValueTrampoline[16];

static const WCHAR kCsdVersionValueName[] = { 'C','S','D','V','e','r','s','i','o','n' };
#define EXR_CSD_VERSION_NAME_BYTES    sizeof(kCsdVersionValueName)

/*---------------------------------------------------------------------------
  Names.
---------------------------------------------------------------------------*/

/* Upper case for the letters a-z; registry names are compared without regard
   to case, and every name compared here is plain ASCII. */
static WCHAR ExrUpcase(WCHAR c)
{
    return (c >= 'a' && c <= 'z') ? (WCHAR)(c - ('a' - 'A')) : c;
}

static BOOL ExrSameCharacters(const WCHAR *a, const WCHAR *b, ULONG byteCount)
{
    ULONG i;
    for (i = 0; i < byteCount / sizeof(WCHAR); i++) {
        if (ExrUpcase(a[i]) != ExrUpcase(b[i])) return FALSE;
    }
    return TRUE;
}

static BOOL ExrIsCsdVersionName(const WCHAR *name, ULONG nameBytes)
{
    return name != NULL && nameBytes == EXR_CSD_VERSION_NAME_BYTES &&
           ExrSameCharacters(name, kCsdVersionValueName, nameBytes);
}

/* The full name of the key behind keyHandle; FALSE when the object manager
   does not give one that fits. */
static BOOL ExrKeyFullName(HANDLE keyHandle, EXR_KEY_NAME *keyName)
{
    ULONG    returned = 0;
    NTSTATUS status = g_ntQueryObject(keyHandle, EXR_ObjectNameInformation, keyName, sizeof(*keyName),
                                      &returned);
    return status >= 0 && keyName->name.Buffer != NULL && keyName->name.Length != 0;
}

/* TRUE when keyHandle is the current control set's Control\Windows key. */
static BOOL ExrIsWindowsControlKey(HANDLE keyHandle)
{
    EXR_KEY_NAME keyName;
    if (!ExrKeyFullName(keyHandle, &keyName)) return FALSE;
    return keyName.name.Length == g_windowsKeyName.name.Length &&
           ExrSameCharacters(keyName.name.Buffer, g_windowsKeyName.name.Buffer, keyName.name.Length);
}

/*---------------------------------------------------------------------------
  The data of an answer.
---------------------------------------------------------------------------*/

/* Where the four data bytes of a REG_DWORD answer of the given class lie
   (NULL for a class without data, another type or length, or data outside
   the caller's buffer), and the value's name when the answer carries it. */
static DWORD *ExrDwordDataOf(ULONG informationClass, PVOID information, ULONG length,
                             const WCHAR **name, ULONG *nameBytes)
{
    *name = NULL;
    *nameBytes = 0;
    switch (informationClass) {
    case EXR_KeyValueFullInformation:
    case EXR_KeyValueFullInformationAlign64: {
        EXR_KEY_VALUE_FULL_INFORMATION *full = (EXR_KEY_VALUE_FULL_INFORMATION *)information;
        if (length < sizeof(*full) - sizeof(WCHAR)) return NULL;
        if (full->Type != EXR_REG_DWORD || full->DataLength != sizeof(DWORD)) return NULL;
        if (full->DataOffset < sizeof(*full) - sizeof(WCHAR) || full->DataOffset > length - sizeof(DWORD))
            return NULL;
        if (full->NameLength <= length - (sizeof(*full) - sizeof(WCHAR))) {
            *name = full->Name;
            *nameBytes = full->NameLength;
        }
        return (DWORD *)((BYTE *)information + full->DataOffset);
    }
    case EXR_KeyValuePartialInformation: {
        EXR_KEY_VALUE_PARTIAL_INFORMATION *partial = (EXR_KEY_VALUE_PARTIAL_INFORMATION *)information;
        if (length < sizeof(*partial) - 1 + sizeof(DWORD)) return NULL;
        if (partial->Type != EXR_REG_DWORD || partial->DataLength != sizeof(DWORD)) return NULL;
        return (DWORD *)partial->Data;
    }
    case EXR_KeyValuePartialInformationAlign64: {
        EXR_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 *partial =
            (EXR_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 *)information;
        if (length < sizeof(*partial) - 1 + sizeof(DWORD)) return NULL;
        if (partial->Type != EXR_REG_DWORD || partial->DataLength != sizeof(DWORD)) return NULL;
        return (DWORD *)partial->Data;
    }
    default:
        return NULL;                             /* the basic class has no data */
    }
}

/* The data are written with a plain store: the caller's buffer is ordinary
   memory the service has just written the same four bytes to. */
static void ExrPresentDword(DWORD *data)
{
    *data = g_presentedCsdVersion;
}

/*---------------------------------------------------------------------------
  The redirect targets.
---------------------------------------------------------------------------*/
static NTSTATUS WINAPI ExrNtQueryValueKey(HANDLE keyHandle, EXR_UNICODE_STRING *valueName,
                                          ULONG informationClass, PVOID information, ULONG length,
                                          ULONG *resultLength)
{
    NTSTATUS status = g_realNtQueryValueKey(keyHandle, valueName, informationClass, information, length,
                                            resultLength);
    const WCHAR *answeredName;
    ULONG        answeredNameBytes;
    DWORD       *data;

    if (status < 0 || information == NULL || valueName == NULL) return status;
    if (!ExrIsCsdVersionName(valueName->Buffer, valueName->Length)) return status;
    data = ExrDwordDataOf(informationClass, information, length, &answeredName, &answeredNameBytes);
    if (data != NULL && ExrIsWindowsControlKey(keyHandle)) ExrPresentDword(data);
    return status;
}

static NTSTATUS WINAPI ExrNtEnumerateValueKey(HANDLE keyHandle, ULONG index, ULONG informationClass,
                                              PVOID information, ULONG length, ULONG *resultLength)
{
    NTSTATUS status = g_realNtEnumerateValueKey(keyHandle, index, informationClass, information, length,
                                                resultLength);
    const WCHAR *answeredName;
    ULONG        answeredNameBytes;
    DWORD       *data;

    if (status < 0 || information == NULL) return status;
    data = ExrDwordDataOf(informationClass, information, length, &answeredName, &answeredNameBytes);
    if (data == NULL || !ExrIsWindowsControlKey(keyHandle)) return status;

    if (answeredName == NULL) {
        /* A partial answer has no name: ask the same value's name once more
           (the basic class), in a buffer of this function's own. */
        union {
            EXR_KEY_VALUE_BASIC_INFORMATION basic;
            BYTE                            room[sizeof(EXR_KEY_VALUE_BASIC_INFORMATION) + 64];
        } nameAnswer;
        ULONG nameResult = 0;
        if (g_realNtEnumerateValueKey(keyHandle, index, EXR_KeyValueBasicInformation, &nameAnswer,
                                      sizeof(nameAnswer), &nameResult) < 0)
            return status;
        if (nameAnswer.basic.NameLength > sizeof(nameAnswer) - (sizeof(nameAnswer.basic) - sizeof(WCHAR)))
            return status;
        if (ExrIsCsdVersionName(nameAnswer.basic.Name, nameAnswer.basic.NameLength)) ExrPresentDword(data);
        return status;
    }
    if (ExrIsCsdVersionName(answeredName, answeredNameBytes)) ExrPresentDword(data);
    return status;
}

/*---------------------------------------------------------------------------
  Arming the presentation.
---------------------------------------------------------------------------*/

/* TRUE when address lies inside the image mapped at moduleBase. */
static BOOL ExrAddressInsideImage(const BYTE *address, const BYTE *moduleBase)
{
    DWORD peHeader    = *(const DWORD *)(moduleBase + 0x3C);
    DWORD sizeOfImage = *(const DWORD *)(moduleBase + peHeader + 0x18 + 0x38);
    return address >= moduleBase && address < moduleBase + sizeOfImage;
}

/* Write a five-byte 'jmp rel32' at 'at' that lands on 'destination'. */
static void ExrWriteJump(BYTE *at, const void *destination)
{
    LONG relative = (LONG)((const BYTE *)destination - (at + 5));
    at[0] = EXR_OPCODE_JMP_REL32;
    at[1] = (BYTE)(relative & 0xFF);
    at[2] = (BYTE)((relative >> 8) & 0xFF);
    at[3] = (BYTE)((relative >> 16) & 0xFF);
    at[4] = (BYTE)((relative >> 24) & 0xFF);
}

/* The stub of a native service in ntdll, verified to begin with
   `mov eax, <service number>`; NULL otherwise (not a stub, or already
   redirected by someone else). */
static BYTE *ExrServiceStub(HMODULE ntdll, const char *name)
{
    BYTE *stub = (BYTE *)GetProcAddress(ntdll, name);
    if (stub == NULL || !ExrAddressInsideImage(stub, (const BYTE *)ntdll)) return NULL;
    if (stub[0] != EXR_OPCODE_MOV_EAX_IMM32) return NULL;
    return stub;
}

/* Build the trampoline for `stub` (its first instruction, then a jump back)
   and make it executable. */
static BOOL ExrBuildTrampoline(BYTE *trampoline, ULONG trampolineSize, BYTE *stub)
{
    DWORD oldProtect = 0;
    ULONG i;
    for (i = 0; i < EXR_STOLEN_BYTES; i++) trampoline[i] = stub[i];
    ExrWriteJump(trampoline + EXR_STOLEN_BYTES, stub + EXR_STOLEN_BYTES);
    if (!VirtualProtect(trampoline, trampolineSize, EXR_PAGE_EXECUTE_READWRITE, &oldProtect)) return FALSE;
    FlushInstructionCache(GetCurrentProcess(), trampoline, trampolineSize);
    return TRUE;
}

/* Point `stub` at `destination`, in this process's copy-on-write page. */
static BOOL ExrRedirectStub(BYTE *stub, const void *destination)
{
    DWORD oldProtect = 0;
    if (!VirtualProtect(stub, EXR_STOLEN_BYTES, EXR_PAGE_EXECUTE_READWRITE, &oldProtect)) return FALSE;
    ExrWriteJump(stub, destination);
    VirtualProtect(stub, EXR_STOLEN_BYTES, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), stub, EXR_STOLEN_BYTES);
    return TRUE;
}

/* Open the current control set's Control\Windows key and keep its full name
   (the ControlSetNNN the CurrentControlSet link leads to). */
static BOOL ExrCaptureWindowsKeyName(HMODULE ntdll)
{
    static const WCHAR kWindowsKeyPath[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\',
        'S','y','s','t','e','m','\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t','\\',
        'C','o','n','t','r','o','l','\\','W','i','n','d','o','w','s'
    };
    EXR_PFN_NtOpenKey  ntOpenKey = (EXR_PFN_NtOpenKey)GetProcAddress(ntdll, "NtOpenKey");
    EXR_PFN_NtClose    ntClose = (EXR_PFN_NtClose)GetProcAddress(ntdll, "NtClose");
    EXR_UNICODE_STRING path;
    EXR_OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    BOOL   captured;

    if (ntOpenKey == NULL || ntClose == NULL) return FALSE;
    path.Length = path.MaximumLength = (USHORT)sizeof(kWindowsKeyPath);
    path.Buffer = (PWSTR)kWindowsKeyPath;
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &path;
    attributes.Attributes = EXR_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (ntOpenKey(&key, EXR_KEY_QUERY_VALUE, &attributes) < 0) return FALSE;
    captured = ExrKeyFullName(key, &g_windowsKeyName);
    ntClose(key);
    /* The counted string points at its own characters (the object manager
       writes the name right after it), so it stays valid. */
    return captured;
}

BOOL ExcPresentServicePackRecord(USHORT presentedCsdVersion)
{
    static const WCHAR kNtdll[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE ntdll = GetModuleHandleW(kNtdll);
    BYTE   *queryStub, *enumerateStub;

    if (ntdll == NULL) return FALSE;
    g_ntQueryObject = (EXR_PFN_NtQueryObject)GetProcAddress(ntdll, "NtQueryObject");
    if (g_ntQueryObject == NULL) return FALSE;
    queryStub = ExrServiceStub(ntdll, "NtQueryValueKey");
    enumerateStub = ExrServiceStub(ntdll, "NtEnumerateValueKey");
    if (queryStub == NULL || enumerateStub == NULL) return FALSE;
    if (!ExrCaptureWindowsKeyName(ntdll)) return FALSE;
    g_presentedCsdVersion = presentedCsdVersion;

    /* Both trampolines first, then both redirects: a reader never meets one
       redirected service whose trampoline is not ready. */
    if (!ExrBuildTrampoline(g_queryValueTrampoline, sizeof(g_queryValueTrampoline), queryStub) ||
        !ExrBuildTrampoline(g_enumerateValueTrampoline, sizeof(g_enumerateValueTrampoline), enumerateStub))
        return FALSE;
    g_realNtQueryValueKey = (EXR_PFN_NtQueryValueKey)(void *)g_queryValueTrampoline;
    g_realNtEnumerateValueKey = (EXR_PFN_NtEnumerateValueKey)(void *)g_enumerateValueTrampoline;

    if (!ExrRedirectStub(queryStub, (const void *)&ExrNtQueryValueKey)) return FALSE;
    if (!ExrRedirectStub(enumerateStub, (const void *)&ExrNtEnumerateValueKey)) {
        /* The query redirect is armed and stays (its trampoline is valid);
           enumeration keeps the genuine record. */
        return FALSE;
    }
    return TRUE;
}
