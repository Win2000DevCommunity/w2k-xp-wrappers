/*============================================================================
 * exntos_ks.c -- Windows XP's KsGetObjectFromFileObject in the kernel
 *                streaming library (ks.sys) of Windows 2000, for drivers
 *                built for Windows XP.
 *
 * WHY
 * ---
 * ks.sys is the kernel-streaming library audio, video and capture drivers
 * are built on (AVStream). Windows XP's adds KsGetObjectFromFileObject: the
 * AVStream object (a KSFILTER or a KSPIN) behind a file object opened on a
 * filter or a pin. Kaspersky Anti-Virus's file system filter (klif) imports
 * it -- with KsGetPinFromIrp, which Windows 2000's ks.sys has -- for its
 * webcam and microphone protection; a driver importing a name its module
 * does not export does not load at all.
 *
 * WHAT WINDOWS XP DOES (ks.sys 5.3.2600.5512)
 * --------------------------------------------
 *   KsGetObjectFromFileObject(FileObject)
 *       the object header FileObject->FsContext points at, the AVStream
 *       object that header names (header + 38h), and that object's public
 *       part (object + 40h) -- no checks: the caller passes a file object
 *       of an AVStream filter or pin.
 *   (KsGetPinFromIrp walks the same way from the IRP's file object and
 *   returns the public part only when the object's type is a pin.)
 *
 * ON WINDOWS 2000 (ks.sys 5.00.2195)
 * -----------------------------------
 * The same walk; Windows 2000's AVStream objects keep their public part at
 * another place (object + 30h). Both offsets are read, when the driver
 * starts, from Windows 2000's own KsGetPinFromIrp, whose code is exactly
 *       mov eax,[esp+4] / mov eax,[eax+60h] / mov eax,[eax+18h] /
 *       mov eax,[eax+0Ch] / mov eax,[eax] / mov eax,[eax+<object>] /
 *       cmp dword ptr [eax+<type>],3 / jne / add eax,<public>
 * -- when it reads otherwise, the name is not published.
 *
 * ks.sys is a library: the kernel loads it when the first driver importing
 * it loads, and binds that driver's imports against ks.sys's export table
 * at once. For the new name to be there in time, ks.sys must already be
 * loaded, and its table extended, before such a driver starts: ExNtos.sys
 * loads it at start, as the kernel's own loader would (ZwLoadDriver through
 * a volatile service key "ExNtosKs" naming \SystemRoot\System32\drivers\
 * ks.sys, removed again at once; ks.sys's DriverEntry does nothing but
 * return success, and it has no unload routine, so it stays as a library
 * must). exntos_exports.c then extends its export table as it extends the
 * kernel's.
 *============================================================================*/
#include "exntos.h"

#define FILE_OBJECT_FS_CONTEXT          0x0C

/* The kernel-streaming library and how it is loaded. */
static const WCHAR kKsServiceKey[]   = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\ExNtosKs";
static const WCHAR kKsServiceEnum[]  = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\ExNtosKs\\Enum";
static const WCHAR kKsImagePath[]    = L"\\SystemRoot\\System32\\drivers\\ks.sys";
#define SERVICE_KERNEL_DRIVER_TYPE      1
#define SERVICE_ERROR_IGNORE_CONTROL    0
#define REG_OPTION_VOLATILE_KEY         1
#define KEY_ALL_ACCESS_RIGHTS           0x000F003FUL
#define DELETE_ACCESS_RIGHT             0x00010000UL

/* Where Windows 2000's AVStream objects keep their parts (from its
   KsGetPinFromIrp). */
static ULONG   g_objectFromHeader;          /* header + this: the AVStream object */
static ULONG   g_publicFromObject;          /* object + this: its public part     */
static BOOLEAN g_ksOffsetsKnown;

/*----------------------------------------------------------------------------
 * Loading ks.sys.
 *--------------------------------------------------------------------------*/
static void InitializeKeyAttributes(OBJECT_ATTRIBUTES *attributes, UNICODE_STRING *name, const WCHAR *path)
{
    RtlInitUnicodeString(name, path);
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = NULL;
    attributes->ObjectName = name;
    attributes->Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

static void DeleteKeyByPath(const WCHAR *path)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;
    InitializeKeyAttributes(&attributes, &name, path);
    if (NT_SUCCESS(ZwOpenKey(&key, DELETE_ACCESS_RIGHT, &attributes))) {
        ZwDeleteKey(key);
        ZwClose(key);
    }
}

static NTSTATUS SetDwordValue(HANDLE key, const WCHAR *valueName, ULONG value)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, valueName);
    return ZwSetValueKey(key, &name, 0, REG_DWORD_TYPE, &value, sizeof(value));
}

/* ks.sys loaded (or found loaded already): through a volatile service key
   that is gone again when this returns. */
void ExnLoadKernelStreamingLibrary(void)
{
    UNICODE_STRING name, valueName;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;
    ULONG disposition = 0;
    NTSTATUS status;

    InitializeKeyAttributes(&attributes, &name, kKsServiceKey);
    status = ZwCreateKey(&key, KEY_ALL_ACCESS_RIGHTS, &attributes, 0, NULL, REG_OPTION_VOLATILE_KEY, &disposition);
    if (!NT_SUCCESS(status)) return;
    RtlInitUnicodeString(&valueName, L"ImagePath");
    status = ZwSetValueKey(key, &valueName, 0, REG_SZ_TYPE, (PVOID)kKsImagePath, sizeof(kKsImagePath));
    if (NT_SUCCESS(status)) status = SetDwordValue(key, L"Type", SERVICE_KERNEL_DRIVER_TYPE);
    if (NT_SUCCESS(status)) status = SetDwordValue(key, L"ErrorControl", SERVICE_ERROR_IGNORE_CONTROL);
    ZwClose(key);
    /* Loaded now, or already loaded by a driver that imports it
       (STATUS_IMAGE_ALREADY_LOADED): either way it is there. */
    if (NT_SUCCESS(status)) ZwLoadDriver(&name);
    DeleteKeyByPath(kKsServiceEnum);
    DeleteKeyByPath(kKsServiceKey);
}

/*----------------------------------------------------------------------------
 * The offsets, from Windows 2000's KsGetPinFromIrp.
 *--------------------------------------------------------------------------*/
static const UCHAR kPinFromIrpHead[] = {
    0x8B, 0x44, 0x24, 0x04,             /* mov eax,[esp+4]      the IRP                    */
    0x8B, 0x40, 0x60,                   /* mov eax,[eax+60h]    its current stack location */
    0x8B, 0x40, 0x18,                   /* mov eax,[eax+18h]    the file object            */
    0x8B, 0x40, 0x0C,                   /* mov eax,[eax+0Ch]    FsContext                  */
    0x8B, 0x00,                         /* mov eax,[eax]        the object header          */
    0x8B, 0x40                          /* mov eax,[eax+imm8]   the AVStream object        */
};

/* `routine` is ks.sys's KsGetPinFromIrp (exntos_exports.c finds it in the
   loaded image's export table). */
BOOLEAN ExnLearnKernelStreamingLayout(const UCHAR *routine)
{
    ULONG index;
    const UCHAR *after;
    if (routine == NULL) return FALSE;
    for (index = 0; index < sizeof(kPinFromIrpHead); index++)
        if (routine[index] != kPinFromIrpHead[index]) return FALSE;
    after = routine + sizeof(kPinFromIrpHead) + 1;
    /* cmp dword ptr [eax+imm8], 3 / jne rel8 / add eax, imm8 */
    if (after[0] != 0x83 || after[1] != 0x78 || after[3] != 0x03 || after[4] != 0x75 ||
        after[6] != 0x83 || after[7] != 0xC0)
        return FALSE;
    g_objectFromHeader = routine[sizeof(kPinFromIrpHead)];
    g_publicFromObject = after[8];
    g_ksOffsetsKnown = TRUE;
    return TRUE;
}

BOOLEAN ExnKernelStreamingLayoutKnown(void)
{
    return g_ksOffsetsKnown;
}

/*----------------------------------------------------------------------------
 * The export.
 *--------------------------------------------------------------------------*/
PVOID __stdcall ExnKsGetObjectFromFileObject(PVOID fileObject)
{
    UCHAR *header = **(UCHAR ***)((UCHAR *)fileObject + FILE_OBJECT_FS_CONTEXT);
    UCHAR *object = *(UCHAR **)(header + g_objectFromHeader);
    return object + g_publicFromObject;
}
