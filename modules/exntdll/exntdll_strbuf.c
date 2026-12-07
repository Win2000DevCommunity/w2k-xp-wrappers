/*============================================================================
 * exntdll_strbuf.c -- RTL growable byte / string buffers for Windows 2000
 *
 * Windows XP's ntdll gained a family of "buffer" helpers built around two
 * structures:
 *
 *   RTL_BUFFER                -- a byte buffer that begins life pointing at a
 *                                caller-supplied static area and transparently
 *                                switches to a heap allocation the moment it
 *                                must grow beyond that area.
 *   RTL_UNICODE_STRING_BUFFER -- a UNICODE_STRING whose storage is an embedded
 *                                RTL_BUFFER, so the string can grow in place.
 *
 * Windows 2000's ntdll has neither the structures' helpers nor their exports.
 * This module provides the two foundational routines the rest of that family is
 * built on, implemented exactly as XP's (behaviour recovered by RE):
 *
 *   RtlpEnsureBufferSize              -- guarantee an RTL_BUFFER holds at least
 *                                        N bytes, growing onto the process heap
 *                                        and preserving existing contents.
 *   RtlMultiAppendUnicodeStringBuffer -- append several UNICODE_STRINGs to an
 *                                        RTL_UNICODE_STRING_BUFFER in one call,
 *                                        growing the backing buffer as needed
 *                                        and NUL-terminating the result.
 *
 * Both are pure user-mode logic over the process heap, so they behave
 * identically on every language edition of Windows 2000.
 *============================================================================*/
#include "excore.h"

/* NTSTATUS codes used here (NTSTATUS itself comes from excore.h). */
#define STATUS_SUCCESS_             ((NTSTATUS)0x00000000)
#define STATUS_INVALID_PARAMETER_   ((NTSTATUS)0xC000000D)
#define STATUS_NO_MEMORY_           ((NTSTATUS)0xC0000017)
#define STATUS_NAME_TOO_LONG_       ((NTSTATUS)0xC0000106)

/* Only bit 0 (skip the content copy when growing) is a defined flag. */
#define RTL_ENSURE_BUFFER_NO_COPY   0x00000001u

typedef unsigned char *EX_PUCHAR;

/* UNICODE_STRING, as used across the ExNtdll module. */
typedef struct _UNICODE_STRING {
    USHORT Length;          /* bytes currently used (excludes any NUL)         */
    USHORT MaximumLength;   /* bytes available in Buffer                       */
    PWSTR  Buffer;          /* the character storage                          */
} UNICODE_STRING, *PUNICODE_STRING;

/*
 * RTL_BUFFER. RtlpEnsureBufferSize touches only the first four fields; the two
 * trailing reserved fields exist in the real structure and are carried here so
 * the layout matches native callers byte-for-byte.
 */
typedef struct _RTL_BUFFER {
    EX_PUCHAR Buffer;                     /* current data pointer              */
    EX_PUCHAR StaticBuffer;               /* original caller-supplied area     */
    SIZE_T    Size;                       /* usable bytes at Buffer            */
    SIZE_T    StaticSize;                 /* bytes in StaticBuffer             */
    SIZE_T    ReservedForAllocatedSize;   /* (unused here)                     */
    PVOID     ReservedForIMalloc;         /* (unused here)                     */
} RTL_BUFFER, *PRTL_BUFFER;

typedef struct _RTL_UNICODE_STRING_BUFFER {
    UNICODE_STRING String;
    RTL_BUFFER     ByteBuffer;
} RTL_UNICODE_STRING_BUFFER, *PRTL_UNICODE_STRING_BUFFER;

/* Process-heap primitives (the allocation discipline used across ExNtdll). */
__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID hHeap, DWORD dwFlags, SIZE_T dwBytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID hHeap, DWORD dwFlags, PVOID lpMem);

/* Forward, non-overlapping byte copy (sources and destination are distinct
 * buffers in every documented use of these routines). */
static void ExBufferCopy(EX_PUCHAR dst, const unsigned char *src, SIZE_T n)
{
    SIZE_T i;
    for (i = 0; i < n; i++) dst[i] = src[i];
}

/*--------------------------------------------------------------------------
 * RtlpEnsureBufferSize
 *
 * Ensure Buffer can hold at least RequiredSize bytes.
 *
 *   Flags : only RTL_ENSURE_BUFFER_NO_COPY (bit 0) is defined; any other bit
 *           set yields STATUS_INVALID_PARAMETER.
 *
 * If the buffer is already large enough nothing happens. If the static area is
 * still in use and is itself large enough, only the recorded Size grows.

 * Otherwise a fresh process-heap block of RequiredSize bytes is allocated; the
 * existing contents are copied across (unless NO_COPY is set); any previous
 * heap block (i.e. not the static area) is released; and the buffer is
 * repointed at the new block.
 *--------------------------------------------------------------------------*/
NTSTATUS WINAPI ExNtdllRtlpEnsureBufferSize(ULONG Flags, PRTL_BUFFER Buffer, SIZE_T RequiredSize)
{
    EX_PUCHAR newBlock;

    if ((Flags & ~RTL_ENSURE_BUFFER_NO_COPY) != 0)
        return STATUS_INVALID_PARAMETER_;
    if (Buffer == NULL)
        return STATUS_INVALID_PARAMETER_;

    if (Buffer->Size >= RequiredSize)
        return STATUS_SUCCESS_;

    /* Growing. If we are still on the static area and it is big enough, the
     * block need not move -- just publish the larger size. */
    if (Buffer->Buffer == Buffer->StaticBuffer && Buffer->StaticSize >= RequiredSize) {
        Buffer->Size = RequiredSize;
        return STATUS_SUCCESS_;
    }

    newBlock = (EX_PUCHAR)HeapAlloc(GetProcessHeap(), 0, RequiredSize ? RequiredSize : 1);
    if (newBlock == NULL)
        return STATUS_NO_MEMORY_;

    if ((Flags & RTL_ENSURE_BUFFER_NO_COPY) == 0)
        ExBufferCopy(newBlock, Buffer->Buffer, Buffer->Size);   /* preserve old contents */

    if (Buffer->Buffer != Buffer->StaticBuffer)
        HeapFree(GetProcessHeap(), 0, Buffer->Buffer);          /* free prior heap block */

    Buffer->Buffer = newBlock;
    Buffer->Size   = RequiredSize;
    return STATUS_SUCCESS_;
}

/*--------------------------------------------------------------------------
 * RtlMultiAppendUnicodeStringBuffer
 *
 * Append Count UNICODE_STRINGs (Source[0..Count-1]) to the end of the string in
 * Destination, growing Destination->ByteBuffer if required and NUL-terminating
 * the result. The existing string contents are kept; the new total length must
 * leave room for a terminating NUL within a 16-bit MaximumLength, otherwise
 * STATUS_NAME_TOO_LONG is returned. On success Destination->String is updated to
 * span the combined text and returns STATUS_SUCCESS.
 *--------------------------------------------------------------------------*/
NTSTATUS WINAPI ExNtdllRtlMultiAppendUnicodeStringBuffer(PRTL_UNICODE_STRING_BUFFER Destination,
                                                         LONG Count, PUNICODE_STRING Source)
{
    ULONG    startLength = Destination->String.Length;   /* existing bytes */
    ULONG    totalLength = startLength;
    ULONG    required;
    ULONG    writeOffset;
    NTSTATUS status;
    LONG     i;

    for (i = 0; i < Count; i++)
        totalLength += Source[i].Length;

    required = totalLength + (ULONG)sizeof(WCHAR);        /* room for the NUL */
    if (required >= 0xFFFFu)
        return STATUS_NAME_TOO_LONG_;

    if (Destination->ByteBuffer.Size < required) {
        status = ExNtdllRtlpEnsureBufferSize(0, &Destination->ByteBuffer, required);
        if (status < 0)
            return status;
    }

    /* Retarget the UNICODE_STRING at the (possibly relocated) buffer and record
     * the new lengths before copying the pieces in. */
    Destination->String.MaximumLength = (USHORT)required;
    Destination->String.Length        = (USHORT)totalLength;
    Destination->String.Buffer        = (PWSTR)Destination->ByteBuffer.Buffer;

    writeOffset = startLength;
    for (i = 0; i < Count; i++) {
        ULONG n = Source[i].Length;
        ExBufferCopy(Destination->ByteBuffer.Buffer + (writeOffset & ~1u),
                     (const unsigned char *)Source[i].Buffer, n);
        writeOffset += n;
    }
    *(WCHAR *)(Destination->ByteBuffer.Buffer + (writeOffset & ~1u)) = 0;
    return STATUS_SUCCESS_;
}
