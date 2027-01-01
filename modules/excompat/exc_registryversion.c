/*===========================================================================
  exc_registryversion.c -- ExCompat: what the registry says of the Windows
                           version, as the Windows a presented process is
                           shown has it.

  WHY THIS IS NEEDED
  ------------------
  ExCompat (and ExSpoof, which writes the same PEB fields when it launches a
  program) presents a listed program with a newer Windows by writing the PEB's
  copy of the version (excompat.c) and the versions of the system files it
  reads (exc_systemfiles.c). Installers ask the registry as well, in two places.

  The kernel's record of its service pack:

      HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Windows
          CSDVersion           REG_DWORD   (major << 8) | minor

  -- 0x300 on Windows XP SP3, 0x400 on Windows 2000 SP4. The kernel reads it
  while it starts (CmNtCSDVersion), and every process's PEB.OSCSDVersion, the
  service pack GetVersionEx and RtlGetVersion report, is filled from it.
  Microsoft's package installer, update.exe, version 6.3.13.0 -- the one in the
  XML Paper Specification Shared Components Pack that .NET Framework 3.5 SP1
  installs (XPSEPSC-x86-en-US.exe, KB954550-v5) -- reads it by RegOpenKeyExA /
  RegQueryValueExA. Its CheckSystem compares the update.inf limits

      MinNtServicePackVersion = 256     (service pack 1)
      MaxNtServicePackVersion = 768     (service pack 3)

  with it, while the major and minor version and the build come from
  GetVersionEx. On Windows 2000 SP4 the record says 0x400, more than 768:
  "Setup has detected that the Service Pack version of this system is newer
  than the update you are applying" (0xF06B, masked to 1603 for the custom
  action), and the whole .NET Framework 3.5 SP1 setup rolls back.

  The description Windows' own setup leaves for programs:

      HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion
          CurrentVersion       REG_SZ      "5.1"
          CurrentBuildNumber   REG_SZ      "2600"
          CSDVersion           REG_SZ      "Service Pack 3"
          ProductName          REG_SZ      "Microsoft Windows XP"

  Windows Media Player 10's setup (setup_wm.exe 10.0.0.3802) takes the version
  from GetVersionEx and the build from here. Told "5.1" by the one and "2195" by
  the other it finds its packages for Windows XP older than asked for, leaves
  out the player, the media codecs and the drivers for portable devices,
  installs the skins, and says that it has succeeded.

  It is the presented Windows' version each time, asked another way.

  WHAT EXCOMPAT DOES
  ------------------
  In a presented process -- one whose PEB reports a newer Windows than the
  running system, whoever wrote it (ExCompat, ExSpoof, or a presented parent
  through ExCompat's CreateProcess hook) -- these values read as the presented
  Windows has them. Every reader of a registry value ends in one of two native
  services, so the presentation is made there, in ntdll:

    * NtQueryValueKey (advapi32's RegQueryValueEx, RtlQueryRegistryValues,
      shlwapi's SHGetValue and every other reader by name) and
      NtEnumerateValueKey (RegEnumValue) run first, unchanged: whether the key
      may be read, whether the value is there and whether the caller's memory can
      be written is for the kernel to say.
    * When the answer is about one of the values (names are compared without
      regard to case, as the registry compares them), in a key whose full name
      is that of one of the two keys, the answer is written anew with the
      presented data, in the form the kernel gives it (AnswerWith below): the
      data's length can be another, and with it the room the caller needs.
      The key's full name is asked from the object manager (NtQueryObject,
      ObjectNameInformation: \REGISTRY\MACHINE\SYSTEM\ControlSetNNN\Control\
      Windows -- the control set the CurrentControlSet link leads to), and
      compared with the name of the same key opened once when the presentation
      is armed. So the values are presented however the key was opened
      (through CurrentControlSet, through its ControlSetNNN name, relative to
      another key), and only there: the other control sets (the last known good
      one) and every other key and value keep their own bytes, as do the
      registry itself and the kernel.
    * A Windows without a service pack has no text for it: asked for by its
      name, CSDVersion is not there; in an enumeration, where its place cannot
      be left out, it is an empty text.

  What is not covered: NtQueryMultipleValueKey (RegQueryMultipleValues), which
  no installer has been seen to use for this, and the values that only later
  versions have (BuildLab, EditionID, InstallationType and the like).

  The redirects are five-byte jumps in this process's copy-on-write page of
  ntdll, armed only when each routine starts with the system-service stub's
  `mov eax, <service number>` (Windows 2000's own stubs, and those of
  ExWrapper's augmented ntdll alike); the trampoline is that instruction and
  a jump back after it, so the service is entered exactly as before.

  Programs that are not presented -- everything on the machine except the
  installers saved in ExCompat's store or launched through ExSpoof -- read the
  genuine values of Windows 2000, exactly as before.

  LANGUAGE INDEPENDENCE
  ---------------------
  The registry paths, the names and the texts of these values are the same in
  every language of Windows; nothing depends on a drive letter or on the name
  of the Windows directory.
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
#define EXR_REG_SZ                    1UL
#define EXR_REG_DWORD                 4UL
#define EXR_ObjectNameInformation     1UL

#define EXR_STATUS_BUFFER_OVERFLOW        ((NTSTATUS)0x80000005L)   /* a part of the answer */
#define EXR_STATUS_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023L)   /* none of it           */
#define EXR_STATUS_OBJECT_NAME_NOT_FOUND  ((NTSTATUS)0xC0000034L)

#define EXR_PRODUCT_TYPE_WORKSTATION  1UL
#define EXR_SHARED_NT_PRODUCT_TYPE    (*(const volatile ULONG *)(ULONG_PTR)0x7FFE0264UL)  /* KUSER_SHARED_DATA */

/* KEY_VALUE_INFORMATION_CLASS and the answers. */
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
  The presentation's state, set once by ExcPresentRegistryVersion before the
  redirects are armed and only read afterwards.
---------------------------------------------------------------------------*/

/* One of the values, as the presented Windows has it. */
#define EXR_TEXT_CHARACTERS           40
typedef struct _EXR_VALUE {
    const char *Name;
    ULONG       KeyIndex;                           /* in g_keys                          */
    ULONG       Type;                               /* 0: this value is not presented     */
    ULONG       DataBytes;                          /* a text with its terminator         */
    BOOL        IsAbsent;                           /* the presented Windows has no such  */
    union { DWORD Number; WCHAR Text[EXR_TEXT_CHARACTERS]; } Data;
} EXR_VALUE;

enum { EXR_KEY_CONTROL_WINDOWS, EXR_KEY_NT_CURRENT_VERSION, EXR_KEY_COUNT };
static const char *const kKeyPaths[EXR_KEY_COUNT] = {
    "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Windows",
    "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion"
};
static EXR_KEY_NAME g_keys[EXR_KEY_COUNT];          /* their full names; empty: not presented */

enum {
    EXR_VALUE_SERVICE_PACK_RECORD, EXR_VALUE_VERSION, EXR_VALUE_BUILD_NUMBER, EXR_VALUE_BUILD,
    EXR_VALUE_SERVICE_PACK_TEXT, EXR_VALUE_PRODUCT_NAME, EXR_VALUE_COUNT
};
static EXR_VALUE g_values[EXR_VALUE_COUNT] = {
    { "CSDVersion",         EXR_KEY_CONTROL_WINDOWS },
    { "CurrentVersion",     EXR_KEY_NT_CURRENT_VERSION },
    { "CurrentBuildNumber", EXR_KEY_NT_CURRENT_VERSION },
    { "CurrentBuild",       EXR_KEY_NT_CURRENT_VERSION },
    { "CSDVersion",         EXR_KEY_NT_CURRENT_VERSION },
    { "ProductName",        EXR_KEY_NT_CURRENT_VERSION }
};
#define EXR_LONGEST_VALUE_NAME        18            /* "CurrentBuildNumber" */

static EXR_PFN_NtQueryObject g_ntQueryObject;
static EXR_PFN_NtQueryValueKey     g_realNtQueryValueKey;      /* -> trampoline */
static EXR_PFN_NtEnumerateValueKey g_realNtEnumerateValueKey;  /* -> trampoline */

/* The trampolines: the stolen `mov eax, <service number>`, then a jump back
   into the stub after it. Run as code for the life of the process (ExCompat
   is never unloaded). */
static BYTE g_queryValueTrampoline[16];
static BYTE g_enumerateValueTrampoline[16];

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

/* Whether a counted name of the registry's is this one. */
static BOOL ExrIsName(const WCHAR *name, ULONG nameBytes, const char *wanted)
{
    ULONG i;
    for (i = 0; i < nameBytes / sizeof(WCHAR); i++) {
        if (wanted[i] == 0 || ExrUpcase(name[i]) != ExrUpcase((WCHAR)(unsigned char)wanted[i])) return FALSE;
    }
    return wanted[i] == 0;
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

/* The presented value of this name in the key behind keyHandle, or NULL. The
   names come first: only a value that has one of them costs the question for
   the key's own name. */
static const EXR_VALUE *ExrPresentedValue(HANDLE keyHandle, const WCHAR *name, ULONG nameBytes)
{
    EXR_KEY_NAME keyName;
    BOOL         isKeyNameKnown = FALSE;
    ULONG        i;

    if (name == NULL || nameBytes > EXR_LONGEST_VALUE_NAME * sizeof(WCHAR)) return NULL;
    for (i = 0; i < EXR_VALUE_COUNT; i++) {
        const EXR_UNICODE_STRING *wantedKey = &g_keys[g_values[i].KeyIndex].name;
        if (g_values[i].Type == 0 || !ExrIsName(name, nameBytes, g_values[i].Name)) continue;
        if (!isKeyNameKnown) {
            if (!ExrKeyFullName(keyHandle, &keyName)) return NULL;
            isKeyNameKnown = TRUE;
        }
        if (keyName.name.Length == wantedKey->Length &&
            ExrSameCharacters(keyName.name.Buffer, wantedKey->Buffer, wantedKey->Length)) return &g_values[i];
    }
    return NULL;
}

/*---------------------------------------------------------------------------
  The answer, as the kernel gives it (Windows 2000's and Windows XP's
  CmpQueryKeyValueData): what there is room for, and in *resultLength how much
  would be needed.
---------------------------------------------------------------------------*/

/* Writes the part of the data that the buffer has room for at `offset`; FALSE when
   that is not all of it. */
static BOOL ExrPutData(BYTE *information, ULONG length, ULONG offset, const void *data, ULONG dataBytes)
{
    ULONG room = length > offset ? length - offset : 0;
    ULONG count = dataBytes < room ? dataBytes : room, i;
    for (i = 0; i < count; i++) information[offset + i] = ((const BYTE *)data)[i];
    return count == dataBytes;
}

/* The same for the value's name, of which the kernel writes whole characters: the
   registry keeps a name of ASCII letters as bytes (CmpCopyCompressedName). */
static BOOL ExrPutName(BYTE *information, ULONG length, ULONG offset, const WCHAR *name, ULONG nameBytes)
{
    ULONG room = length > offset ? length - offset : 0;
    ULONG characters = (nameBytes < room ? nameBytes : room) / sizeof(WCHAR), i;
    for (i = 0; i < characters; i++) ((WCHAR *)(information + offset))[i] = name[i];
    return nameBytes <= room;
}

/* `name` is the value's name as it is written in the registry. */
static NTSTATUS ExrAnswerWith(const EXR_VALUE *value, const WCHAR *name, ULONG nameBytes, ULONG informationClass,
                              PVOID information, ULONG length, ULONG *resultLength)
{
    /* What comes before the name or the data. */
    const ULONG basicHeader = __builtin_offsetof(EXR_KEY_VALUE_BASIC_INFORMATION, Name);
    const ULONG fullHeader = __builtin_offsetof(EXR_KEY_VALUE_FULL_INFORMATION, Name);
    const ULONG partialHeader = __builtin_offsetof(EXR_KEY_VALUE_PARTIAL_INFORMATION, Data);
    const ULONG alignedPartialHeader = __builtin_offsetof(EXR_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64, Data);
    ULONG dataOffset, alignment = sizeof(ULONG);
    BYTE *bytes = (BYTE *)information;
    BOOL  isComplete;

    switch (informationClass) {
    case EXR_KeyValueBasicInformation: {
        EXR_KEY_VALUE_BASIC_INFORMATION *basic = (EXR_KEY_VALUE_BASIC_INFORMATION *)information;
        *resultLength = basicHeader + nameBytes;
        if (length < basicHeader) return EXR_STATUS_BUFFER_TOO_SMALL;
        basic->TitleIndex = 0;
        basic->Type = value->Type;
        basic->NameLength = nameBytes;
        isComplete = ExrPutName(bytes, length, basicHeader, name, nameBytes);
        break;
    }
    case EXR_KeyValueFullInformationAlign64:
        alignment = 2 * sizeof(ULONG);
        /* fall through */
    case EXR_KeyValueFullInformation: {
        EXR_KEY_VALUE_FULL_INFORMATION *full = (EXR_KEY_VALUE_FULL_INFORMATION *)information;
        dataOffset = (fullHeader + nameBytes + alignment - 1) & ~(alignment - 1);
        *resultLength = dataOffset + value->DataBytes;
        if (length < fullHeader) return EXR_STATUS_BUFFER_TOO_SMALL;
        full->TitleIndex = 0;
        full->Type = value->Type;
        full->DataOffset = dataOffset;
        full->DataLength = value->DataBytes;
        full->NameLength = nameBytes;
        isComplete = ExrPutName(bytes, length, fullHeader, name, nameBytes);
        isComplete &= ExrPutData(bytes, length, dataOffset, &value->Data, value->DataBytes);
        break;
    }
    case EXR_KeyValuePartialInformation: {
        EXR_KEY_VALUE_PARTIAL_INFORMATION *partial = (EXR_KEY_VALUE_PARTIAL_INFORMATION *)information;
        *resultLength = partialHeader + value->DataBytes;
        if (length < partialHeader) return EXR_STATUS_BUFFER_TOO_SMALL;
        partial->TitleIndex = 0;
        partial->Type = value->Type;
        partial->DataLength = value->DataBytes;
        isComplete = ExrPutData(bytes, length, partialHeader, &value->Data, value->DataBytes);
        break;
    }
    default: {                                      /* EXR_KeyValuePartialInformationAlign64 */
        EXR_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 *partial =
            (EXR_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 *)information;
        *resultLength = alignedPartialHeader + value->DataBytes;
        if (length < alignedPartialHeader) return EXR_STATUS_BUFFER_TOO_SMALL;
        partial->Type = value->Type;
        partial->DataLength = value->DataBytes;
        isComplete = ExrPutData(bytes, length, alignedPartialHeader, &value->Data, value->DataBytes);
        break;
    }
    }
    return isComplete ? 0 : EXR_STATUS_BUFFER_OVERFLOW;
}

/* Whether the service has found the value and was able to write to the caller's
   memory, all of it or a part. */
static BOOL ExrWasAnswered(NTSTATUS status)
{
    return status >= 0 || status == EXR_STATUS_BUFFER_OVERFLOW || status == EXR_STATUS_BUFFER_TOO_SMALL;
}

/*---------------------------------------------------------------------------
  The redirect targets. The value's name as the registry has it is asked for once
  more, in the basic class: not every answer has it, and a caller may write it in
  another case. A name too long for the room is none of those looked for.
---------------------------------------------------------------------------*/
typedef union _EXR_NAME_ANSWER {
    EXR_KEY_VALUE_BASIC_INFORMATION Basic;
    BYTE Room[sizeof(EXR_KEY_VALUE_BASIC_INFORMATION) + EXR_LONGEST_VALUE_NAME * sizeof(WCHAR)];
} EXR_NAME_ANSWER;

static NTSTATUS WINAPI ExrNtQueryValueKey(HANDLE keyHandle, EXR_UNICODE_STRING *valueName,
                                          ULONG informationClass, PVOID information, ULONG length,
                                          ULONG *resultLength)
{
    NTSTATUS status = g_realNtQueryValueKey(keyHandle, valueName, informationClass, information, length,
                                            resultLength);
    const EXR_VALUE *value;
    EXR_NAME_ANSWER  name;
    ULONG            nameResult;

    if (!ExrWasAnswered(status) || informationClass > EXR_KeyValuePartialInformationAlign64) return status;
    value = ExrPresentedValue(keyHandle, valueName->Buffer, valueName->Length);
    if (value == NULL) return status;
    if (value->IsAbsent) return EXR_STATUS_OBJECT_NAME_NOT_FOUND;
    if (g_realNtQueryValueKey(keyHandle, valueName, EXR_KeyValueBasicInformation, &name, sizeof(name),
                              &nameResult) != 0)
        return status;
    return ExrAnswerWith(value, name.Basic.Name, name.Basic.NameLength, informationClass, information, length,
                         resultLength);
}

static NTSTATUS WINAPI ExrNtEnumerateValueKey(HANDLE keyHandle, ULONG index, ULONG informationClass,
                                              PVOID information, ULONG length, ULONG *resultLength)
{
    NTSTATUS status = g_realNtEnumerateValueKey(keyHandle, index, informationClass, information, length,
                                                resultLength);
    const EXR_VALUE *value;
    EXR_NAME_ANSWER  name;
    ULONG            nameResult;

    if (!ExrWasAnswered(status) || informationClass > EXR_KeyValuePartialInformationAlign64) return status;
    if (g_realNtEnumerateValueKey(keyHandle, index, EXR_KeyValueBasicInformation, &name, sizeof(name),
                                  &nameResult) != 0)
        return status;
    value = ExrPresentedValue(keyHandle, name.Basic.Name, name.Basic.NameLength);
    if (value == NULL) return status;
    return ExrAnswerWith(value, name.Basic.Name, name.Basic.NameLength, informationClass, information, length,
                         resultLength);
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

/* Opens one of the keys and keeps its full name (for the first: the ControlSetNNN
   the CurrentControlSet link leads to). */
static BOOL ExrCaptureKeyName(HMODULE ntdll, ULONG keyIndex)
{
    EXR_PFN_NtOpenKey  ntOpenKey = (EXR_PFN_NtOpenKey)GetProcAddress(ntdll, "NtOpenKey");
    EXR_PFN_NtClose    ntClose = (EXR_PFN_NtClose)GetProcAddress(ntdll, "NtClose");
    WCHAR              pathText[EXR_KEY_NAME_CHARACTERS];
    EXR_UNICODE_STRING path;
    EXR_OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    ULONG  i;
    BOOL   captured;

    if (ntOpenKey == NULL || ntClose == NULL) return FALSE;
    for (i = 0; kKeyPaths[keyIndex][i] != 0; i++) pathText[i] = (WCHAR)(unsigned char)kKeyPaths[keyIndex][i];
    path.Length = path.MaximumLength = (USHORT)(i * sizeof(WCHAR));
    path.Buffer = pathText;
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &path;
    attributes.Attributes = EXR_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (ntOpenKey(&key, EXR_KEY_QUERY_VALUE, &attributes) < 0) return FALSE;
    captured = ExrKeyFullName(key, &g_keys[keyIndex]);
    ntClose(key);
    if (!captured) g_keys[keyIndex].name.Length = 0;
    /* The counted string points at its own characters (the object manager
       writes the name right after it), so it stays valid. */
    return captured;
}

/*---------------------------------------------------------------------------
  What the presented Windows has in the values.
---------------------------------------------------------------------------*/

/* The names the released versions have: for a workstation the edition that is
   Windows 2000 Professional's successor, for a server Windows 2000 Server's. */
static const struct { USHORT Major, Minor; const char *Workstation, *Server; } kProductNames[] = {
    {  5, 1, "Microsoft Windows XP",        "Microsoft Windows XP" },
    {  5, 2, "Microsoft Windows XP",        "Microsoft Windows Server 2003" },
    {  6, 0, "Windows Vista (TM) Business", "Windows Server (R) 2008 Standard" },
    {  6, 1, "Windows 7 Professional",      "Windows Server 2008 R2 Standard" },
    {  6, 2, "Windows 8 Pro",               "Windows Server 2012 Standard" },
    {  6, 3, "Windows 8.1 Pro",             "Windows Server 2012 R2 Standard" },
    { 10, 0, "Windows 10 Pro",              "Windows Server 2019 Standard" }
};
#define EXR_PRODUCT_NAME_COUNT (sizeof(kProductNames) / sizeof(kProductNames[0]))

static ULONG ExrAppendText(WCHAR *text, ULONG length, const char *more)
{
    while (*more != 0 && length + 1 < EXR_TEXT_CHARACTERS) text[length++] = (WCHAR)(unsigned char)*more++;
    text[length] = 0;
    return length;
}

static ULONG ExrAppendNumber(WCHAR *text, ULONG length, ULONG number)
{
    char  digits[12];
    ULONG first = sizeof(digits) - 1;
    digits[first] = 0;
    do { digits[--first] = (char)('0' + number % 10); number /= 10; } while (number != 0);
    return ExrAppendText(text, length, &digits[first]);
}

static void ExrFinishText(EXR_VALUE *value, ULONG length)
{
    value->Type = EXR_REG_SZ;
    value->DataBytes = (length + 1) * sizeof(WCHAR);
}

static void ExrFillValues(const EXC_PRESENTED_WINDOWS *presented, USHORT serviceRecord)
{
    EXR_VALUE *value = &g_values[EXR_VALUE_SERVICE_PACK_RECORD];
    ULONG length, i;

    value->Data.Number = serviceRecord;
    value->Type = EXR_REG_DWORD;
    value->DataBytes = sizeof(DWORD);

    /* Windows 10 goes on calling itself 6.3 here. */
    value = &g_values[EXR_VALUE_VERSION];
    length = ExrAppendNumber(value->Data.Text, 0, presented->major >= 10 ? 6 : presented->major);
    length = ExrAppendText(value->Data.Text, length, ".");
    length = ExrAppendNumber(value->Data.Text, length, presented->major >= 10 ? 3 : presented->minor);
    ExrFinishText(value, length);

    value = &g_values[EXR_VALUE_BUILD_NUMBER];
    ExrFinishText(value, ExrAppendNumber(value->Data.Text, 0, presented->build));
    /* CurrentBuild is "1.511.1 () (Obsolete data - do not use)" up to Windows Server 2003, as on
       Windows 2000, and the build again since Windows Vista. */
    if (presented->major >= 6) {
        value = &g_values[EXR_VALUE_BUILD];
        ExrFinishText(value, ExrAppendNumber(value->Data.Text, 0, presented->build));
    }

    value = &g_values[EXR_VALUE_SERVICE_PACK_TEXT];
    length = 0;
    value->Data.Text[0] = 0;
    if (presented->servicePack != 0) {
        length = ExrAppendText(value->Data.Text, 0, "Service Pack ");
        length = ExrAppendNumber(value->Data.Text, length, presented->servicePack);
    } else value->IsAbsent = TRUE;
    ExrFinishText(value, length);

    for (i = 0; i < EXR_PRODUCT_NAME_COUNT; i++) {
        if (kProductNames[i].Major != presented->major || kProductNames[i].Minor != presented->minor) continue;
        value = &g_values[EXR_VALUE_PRODUCT_NAME];
        ExrFinishText(value, ExrAppendText(value->Data.Text, 0, EXR_SHARED_NT_PRODUCT_TYPE == EXR_PRODUCT_TYPE_WORKSTATION
                                                                ? kProductNames[i].Workstation : kProductNames[i].Server));
    }
}

BOOL ExcPresentRegistryVersion(const EXC_PRESENTED_WINDOWS *presented, USHORT serviceRecord)
{
    static const WCHAR kNtdll[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE ntdll = GetModuleHandleW(kNtdll);
    BYTE   *queryStub, *enumerateStub;
    ULONG   i, captured = 0;

    if (ntdll == NULL) return FALSE;
    g_ntQueryObject = (EXR_PFN_NtQueryObject)GetProcAddress(ntdll, "NtQueryObject");
    if (g_ntQueryObject == NULL) return FALSE;
    queryStub = ExrServiceStub(ntdll, "NtQueryValueKey");
    enumerateStub = ExrServiceStub(ntdll, "NtEnumerateValueKey");
    if (queryStub == NULL || enumerateStub == NULL) return FALSE;
    for (i = 0; i < EXR_KEY_COUNT; i++) captured += ExrCaptureKeyName(ntdll, i);
    if (captured == 0) return FALSE;
    ExrFillValues(presented, serviceRecord);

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
           enumeration keeps the genuine values. */
        return FALSE;
    }
    return TRUE;
}
