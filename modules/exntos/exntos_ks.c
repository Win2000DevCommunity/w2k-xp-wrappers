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
 * another place (object + 30h). Both offsets are read, before ks.sys's
 * table is extended, from Windows 2000's own KsGetPinFromIrp, whose code is
 * exactly
 *       mov eax,[esp+4] / mov eax,[eax+60h] / mov eax,[eax+18h] /
 *       mov eax,[eax+0Ch] / mov eax,[eax] / mov eax,[eax+<object>] /
 *       cmp dword ptr [eax+<type>],3 / jne / add eax,<public>
 * -- when it reads otherwise, the name is not published.
 *
 * ks.sys is a library: the kernel loads it when the first driver importing
 * it loads, and binds that driver's imports against ks.sys's export table
 * at once. The new name must be in that table before the binding:
 * exntos_exports.c extends ks.sys's table as it extends the kernel's -- at
 * start when ks.sys is loaded already, otherwise from its load-image
 * notification routine, which the kernel calls while it loads ks.sys, after
 * ks.sys is mapped and before the driver that imports it is bound. ks.sys
 * is thus loaded only when a driver needs it, as on Windows XP.
 *============================================================================*/
#include "exntos.h"

#define FILE_OBJECT_FS_CONTEXT          0x0C

/* Where Windows 2000's AVStream objects keep their parts (from its
   KsGetPinFromIrp). */
static ULONG   g_objectFromHeader;          /* header + this: the AVStream object */
static ULONG   g_publicFromObject;          /* object + this: its public part     */
static BOOLEAN g_ksOffsetsKnown;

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
   loaded image's export table, each time the kernel loads ks.sys). */
BOOLEAN ExnLearnKernelStreamingLayout(const UCHAR *routine)
{
    ULONG index;
    const UCHAR *after;
    g_ksOffsetsKnown = FALSE;                       /* this image's answer replaces any earlier one */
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
