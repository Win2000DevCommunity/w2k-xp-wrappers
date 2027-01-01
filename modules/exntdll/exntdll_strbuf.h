/*============================================================================
 * exntdll_strbuf.h -- RTL's growable buffers, for the files of ExNtdll that use
 * them (exntdll_strbuf.c says what they are).
 *============================================================================*/
#ifndef EXNTDLL_STRBUF_H
#define EXNTDLL_STRBUF_H

#include "excore.h"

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

/* RtlpEnsureBufferSize: at least RequiredSize bytes in Buffer. */
NTSTATUS WINAPI ExNtdllRtlpEnsureBufferSize(ULONG Flags, PRTL_BUFFER Buffer, SIZE_T RequiredSize);

#endif /* EXNTDLL_STRBUF_H */
