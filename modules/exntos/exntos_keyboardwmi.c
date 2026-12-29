/*============================================================================
 * exntos_keyboardwmi.c -- a keyboard's type and subtype in WMI, as Windows
 *                         XP's keyboard driver tells them.
 *
 * WHY
 * ---
 * Windows XP's driver for the keyboard controller (i8042prt.sys) has two blocks
 * of data for WMI, Windows 2000's one: the port's settings, class
 * MSKeyboard_PortInformation. The second, MSKeyboard_ExtendedID, has the
 * keyboard's type and subtype -- which layout of keys it is, a Japanese one or a
 * Korean one, an enhanced one with 101 keys. Windows XP's win32k.sys takes from
 * it what GetRawInputDeviceInfo tells about a keyboard, and so does ExUser.dll
 * (exuser_rawdevices.c).
 *
 * WHAT WINDOWS XP DOES (i8042prt.sys 5.1.2600.5512, read with its symbols)
 * ------------------------------------------------------------------------
 * The structure WMILIB.SYS works with lies in the keyboard's device extension.
 * When a keyboard starts, I8xInitWmi fills it -- the number of blocks, their
 * list, the driver's routines -- and registers the device with WMI. The data of
 * the second block are two numbers from the extension, which the driver keeps
 * for the keyboard's class driver as well (IOCTL_KEYBOARD_QUERY_ATTRIBUTES).
 *
 * ON WINDOWS 2000 (i8042prt.sys 5.0.2195.6655)
 * --------------------------------------------
 * The same, with a list of one block. The driver's import
 * IoWMIRegistrationControl leads here (in memory, exntos_imports.c). Before a
 * keyboard's registration goes on, its structure is looked for in the extension:
 * it is the one with a list of a single block, and that block is
 * MSKeyboard_PortInformation. It gets a list of two and this file's routine for
 * the data, which answers for the second and hands everything else to the
 * driver's own. The type and the subtype come from the driver by the request its
 * class driver sends. A mouse, and a structure that looks otherwise, is left
 * alone. A driver of another maker or for another kind of keyboard is not
 * touched: on Windows XP, too, only this one has the block.
 *
 * The class is in modules/exwmiprv/xpdrivers.mof.
 *============================================================================*/
#include "exntos_wmilib.h"

__declspec(dllimport) NTSTATUS __stdcall IoWMIRegistrationControl(PVOID deviceObject, ULONG action);

#define IOCTL_KEYBOARD_QUERY_ATTRIBUTES 0x000B0000UL
#define KEYBOARD_ATTRIBUTES_BYTES       0x1C            /* begins with the type and the subtype, a byte each */
#define DEVICE_OBJECT_SIZE              0x02            /* USHORT: with the extension behind it */
#define DEVICE_OBJECT_EXTENSION         0x28
#define DEVICE_OBJECT_BYTES             0xB8            /* without it                           */

enum { PORT_INFORMATION, EXTENDED_ID, KEYBOARD_BLOCK_COUNT };

static const EXN_GUID kPortInformationBlock =           /* MSKeyboard_PortInformation */
    { 0x4731F89A, 0x71CB, 0x11D1, { 0xA5, 0x2C, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } };
static const EXN_GUID kExtendedIdBlock =                /* MSKeyboard_ExtendedID      */
    { 0x6AC4E23D, 0xA950, 0x4518, { 0x8B, 0x2B, 0xAA, 0x4D, 0xCD, 0x5F, 0xE1, 0x4A } };

static WMILIB_BLOCK       g_keyboardBlocks[KEYBOARD_BLOCK_COUNT];
static WMILIB_QUERY_BLOCK g_driversQueryBlock;          /* the same for all keyboards of the driver */
static const UCHAR       *g_driverImage;
static ULONG              g_driverImageBytes;

static BOOLEAN IsInDriver(const void *address, ULONG bytes)
{
    ULONG offset = (ULONG)((const UCHAR *)address - g_driverImage);
    return (const UCHAR *)address >= g_driverImage && offset < g_driverImageBytes && bytes <= g_driverImageBytes - offset;
}

static NTSTATUS __stdcall QueryKeyboardBlock(PVOID device, PVOID irp, ULONG block, ULONG firstInstance, ULONG instanceCount,
                                             ULONG *instanceLengths, ULONG available, UCHAR *buffer)
{
    UCHAR attributes[KEYBOARD_ATTRIBUTES_BYTES];
    WMI_DATA data = { buffer, available, 0 };
    ULONG returned;
    NTSTATUS status;
    if (block != EXTENDED_ID)
        return g_driversQueryBlock(device, irp, block, firstInstance, instanceCount, instanceLengths, available, buffer);
    status = ExnSendInternalQuery(device, IOCTL_KEYBOARD_QUERY_ATTRIBUTES, attributes, sizeof(attributes), &returned);
    if (NT_SUCCESS(status) && returned < 2) status = STATUS_UNSUCCESSFUL;
    if (NT_SUCCESS(status)) {
        ExnPutWmiNumber(&data, attributes[0]);
        ExnPutWmiNumber(&data, attributes[1]);
    }
    return ExnCompleteWmiData(device, irp, status, &data, instanceLengths);
}

/* The structure WMILIB.SYS works with, in a keyboard's extension; NULL for a mouse. */
static WMILIB_CONTEXT *FindKeyboardContext(PVOID device)
{
    UCHAR *extension = *(UCHAR **)((UCHAR *)device + DEVICE_OBJECT_EXTENSION);
    ULONG deviceBytes = *(const USHORT *)((const UCHAR *)device + DEVICE_OBJECT_SIZE), offset;
    if (extension == NULL || deviceBytes < DEVICE_OBJECT_BYTES + sizeof(WMILIB_CONTEXT)) return NULL;
    for (offset = 0; offset <= deviceBytes - DEVICE_OBJECT_BYTES - sizeof(WMILIB_CONTEXT); offset += sizeof(ULONG)) {
        WMILIB_CONTEXT *context = (WMILIB_CONTEXT *)(extension + offset);
        if (context->BlockCount == 1 && IsInDriver(context->Blocks, sizeof(WMILIB_BLOCK)) &&
            IsInDriver(context->Blocks->Guid, sizeof(EXN_GUID)) && ExnIsSameGuid(context->Blocks->Guid, &kPortInformationBlock) &&
            IsInDriver((const void *)context->QueryRegistration, 1) && IsInDriver((const void *)context->QueryBlock, 1))
            return context;
    }
    return NULL;
}

/* IoWMIRegistrationControl for the driver. Its device does not answer WMI before it is
   registered, so the structure changes while nobody reads it. */
static NTSTATUS __stdcall RegisterInputDevice(PVOID device, ULONG action)
{
    if (action == WMIREG_ACTION_REGISTER && ExnFindWmiLibrary()) {
        WMILIB_CONTEXT *context = FindKeyboardContext(device);
        if (context != NULL && (g_driversQueryBlock == NULL || g_driversQueryBlock == context->QueryBlock)) {
            g_driversQueryBlock = context->QueryBlock;
            g_keyboardBlocks[PORT_INFORMATION] = context->Blocks[0];
            g_keyboardBlocks[EXTENDED_ID].Guid = &kExtendedIdBlock;
            g_keyboardBlocks[EXTENDED_ID].InstanceCount = 1;
            context->Blocks = g_keyboardBlocks;
            context->QueryBlock = QueryKeyboardBlock;
            context->BlockCount = KEYBOARD_BLOCK_COUNT;
        }
    }
    return IoWMIRegistrationControl(device, action);
}

void ExnBindKeyboardDriver(PVOID imageBase, ULONG imageSize)
{
    EXN_IMPORT_BINDING binding;
    if (ExnImageBuiltForWindowsXp((const UCHAR *)imageBase, imageSize)) return;     /* Windows XP's own has the block */
    binding.WindowsRoutine = (PVOID)IoWMIRegistrationControl;   /* assigned: in an initializer it would be this driver's own jump to it */
    binding.XpRoutine = (PVOID)RegisterInputDevice;
    g_driverImage = (const UCHAR *)imageBase;
    g_driverImageBytes = imageSize;
    g_driversQueryBlock = NULL;
    if (ExnReplaceImports(imageBase, imageSize, &binding, 1) != 0) ExnKeepLoadedUntilRestart();     /* it calls into ExNtos.sys now */
}
