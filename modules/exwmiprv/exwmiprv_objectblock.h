/*===========================================================================
  exwmiprv_objectblock.h -- a WMI object as a piece of memory
                            (exwmiprv_objectblock.c). Also for the test programs.
===========================================================================*/
#ifndef EXWMIPRV_OBJECTBLOCK_H
#define EXWMIPRV_OBJECTBLOCK_H

#include "excore.h"

#define OBJECT_BYTES_AT_MOST            0x01000000u     /* 16 MB: no object of WMI's comes near it     */
#define OBJECT_SIGNATURE                0x12345678u     /* before a block and its length in a stream    */

/* The bytes at the beginning of an object that say what it is and where it comes from;
   0: these are not such. */
DWORD DecorationBytes(const BYTE *block, DWORD bytes);

/* Whether WMI can read the object without leaving its `bytes`. */
BOOL IsObjectBlock(const BYTE *block, DWORD bytes);

#endif
