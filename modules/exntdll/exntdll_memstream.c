/*============================================================================
 * exntdll_memstream.c -- ntdll RTL in-memory IStream for Windows 2000
 *
 * WHAT THIS IS
 * ------------
 * Windows XP added a family of "memory stream" helpers to ntdll.dll -- a
 * lightweight, read-only COM IStream whose backing store is a caller-provided
 * span of memory. Windows 2000 exports none of them, so an XP-era binary that
 * imports, say, RtlReadMemoryStream by name fails to load. This module supplies
 * the in-process family:
 *
 *   RtlInitMemoryStream            set up the object (vtable + zeroed fields)
 *   RtlReadMemoryStream            read forward from the cursor
 *   RtlSeekMemoryStream            move the cursor within [Begin, End]
 *   RtlStatMemoryStream            report the stream size (STATFLAG_NONAME)
 *   RtlAddRefMemoryStream          interlocked ++refcount
 *   RtlReleaseMemoryStream         interlocked --refcount, call the free hook at 0
 *   RtlQueryInterfaceMemoryStream  hand back IUnknown/ISequentialStream/IStream
 *   RtlCopyMemoryStreamTo          pump the remaining bytes into another stream
 *   RtlWriteMemoryStream / RtlSetMemoryStreamSize / RtlCommitMemoryStream /
 *   RtlRevertMemoryStream / RtlLockMemoryStreamRegion /
 *   RtlUnlockMemoryStreamRegion / RtlCloneMemoryStream /
 *   RtlCopyOutOfProcessMemoryStreamTo  -- E_NOTIMPL
 *
 * The last group returns E_NOTIMPL on Windows XP TOO (the stream is read-only
 * and non-resizable); reproducing that exactly is faithful, not a shortcut.
 *
 * LAYOUT (reverse-engineered from XP ntdll with Ghidra/REA)
 * ---------------------------------------------------------
 * The object is eight 32-bit words. RtlInitMemoryStream sets the vtable and
 * zeroes the rest; the caller then points Begin/End/Current at its buffer (the
 * way ntdll's own callers do). Confirmed field offsets:
 *     +0x00 Vtbl        IStream vtable (the fourteen methods below)
 *     +0x04 RefCount    AddRef/Release/QueryInterface interlock this
 *     +0x08 (reserved, zeroed)
 *     +0x0C Current     read/seek cursor
 *     +0x10 Begin       first byte of the backing span
 *     +0x14 End         one past the last byte
 *     +0x18 ReleaseHook optional void(*)(stream) called when RefCount hits 0
 *     +0x1C (reserved, zeroed)
 * Read copies min(End-Current, count) bytes and advances Current; Seek computes
 * a new cursor from SET/CUR/END and rejects anything outside [Begin, End]; Stat
 * reports cbSize = End-Begin with type STGTY_STREAM; CopyTo drives the
 * destination stream's own Write method with the remaining bytes.
 *==========================================================================*/

#include "excore.h"

#ifndef NULL
#define NULL ((void*)0)
#endif

/* COM / structured-storage result codes and constants (RE-confirmed values). */
#define MS_S_OK                 0x00000000L
#define MS_E_NOTIMPL            ((LONG)0x80004001L)
#define MS_E_NOINTERFACE        ((LONG)0x80004002L)
#define MS_STG_E_INVALIDFUNCTION ((LONG)0x80030001L)
#define MS_STG_E_INVALIDPOINTER  ((LONG)0x80030009L)
#define MS_STG_E_INVALIDFLAG     ((LONG)0x800300FFL)

#define MS_STREAM_SEEK_SET      0u
#define MS_STREAM_SEEK_CUR      1u
#define MS_STREAM_SEEK_END      2u
#define MS_STGTY_STREAM         2u
#define MS_STATFLAG_NONAME      1u

/* Unsigned 64-bit, as structured storage uses for sizes/positions (excore.h
   declares the signed LARGE_INTEGER but not this one). */
typedef union _ULARGE_INTEGER {
    struct { DWORD LowPart; DWORD HighPart; } u;
    ULONGLONG QuadPart;
} ULARGE_INTEGER;

__declspec(dllimport) LONG WINAPI InterlockedIncrement(LONG volatile*);
__declspec(dllimport) LONG WINAPI InterlockedDecrement(LONG volatile*);

/* The memory-stream object. Field order/offsets match XP exactly (see header),
   so a caller that fills Begin/End/Current after RtlInitMemoryStream -- as
   ntdll's own code does -- works identically against the shim and native. */
typedef struct _RTL_MEMORY_STREAM {
    const void *Vtbl;        /* +0x00 */
    LONG        RefCount;    /* +0x04 */
    PVOID       Reserved08;  /* +0x08 */
    BYTE       *Current;     /* +0x0C */
    BYTE       *Begin;       /* +0x10 */
    BYTE       *End;         /* +0x14 */
    PVOID       ReleaseHook; /* +0x18  void (WINAPI*)(RTL_MEMORY_STREAM*) */
    PVOID       Reserved1C;  /* +0x1C */
} RTL_MEMORY_STREAM;

typedef void (WINAPI *PFN_RELEASE_HOOK)(RTL_MEMORY_STREAM *);

/* A 16-byte interface id, compared word-for-word by QueryInterface. */
typedef struct { ULONG d[4]; } MS_IID;

/* IUnknown {00000000-0000-0000-C000-000000000046},
   ISequentialStream {0C733A30-2A1C-11CE-ADE5-00AA0044773D},
   IStream {0000000C-0000-0000-C000-000000000046}. */
static const MS_IID IID_Unknown    = { { 0x00000000u, 0x00000000u, 0x000000C0u, 0x46000000u } };
static const MS_IID IID_SeqStream   = { { 0x0C733A30u, 0x11CE2A1Cu, 0xAA00E5ADu, 0x3D774400u } };
static const MS_IID IID_Stream      = { { 0x0000000Cu, 0x00000000u, 0x000000C0u, 0x46000000u } };

static int IidEqual(const MS_IID *a, const MS_IID *b)
{
    return a->d[0] == b->d[0] && a->d[1] == b->d[1] &&
           a->d[2] == b->d[2] && a->d[3] == b->d[3];
}

/* The destination interface a CopyTo target must expose: the IStream vtable's
   fourth slot (index 3) is Read, the fifth (index 4) is Write. */
typedef LONG (WINAPI *PFN_STREAM_WRITE)(void *dest, const void *buf, ULONG cb, ULONG *written);

/*----------------------------------------------------------------------------
 * The fourteen IStream methods. Each takes the object as its first argument,
 * so one function body serves both the exported Rtl* name and the vtable slot.
 *--------------------------------------------------------------------------*/

LONG WINAPI ExNtdllRtlQueryInterfaceMemoryStream(RTL_MEMORY_STREAM *s, const MS_IID *iid, void **ppv)
{
    if (IidEqual(iid, &IID_Stream) || IidEqual(iid, &IID_SeqStream) ||
        IidEqual(iid, &IID_Unknown)) {
        InterlockedIncrement(&s->RefCount);
        *ppv = s;
        return MS_S_OK;
    }
    *ppv = NULL;
    return MS_E_NOINTERFACE;
}

LONG WINAPI ExNtdllRtlAddRefMemoryStream(RTL_MEMORY_STREAM *s)
{
    return InterlockedIncrement(&s->RefCount);
}

LONG WINAPI ExNtdllRtlReleaseMemoryStream(RTL_MEMORY_STREAM *s)
{
    LONG now = InterlockedDecrement(&s->RefCount);
    if (now == 0 && s->ReleaseHook != NULL)
        ((PFN_RELEASE_HOOK)s->ReleaseHook)(s);
    return now;
}

LONG WINAPI ExNtdllRtlReadMemoryStream(RTL_MEMORY_STREAM *s, void *buffer, ULONG count, ULONG *bytesRead)
{
    ULONG available = (ULONG)(s->End - s->Current);
    ULONG i;
    BYTE *dst = (BYTE *)buffer;
    if (count > available) count = available;
    for (i = 0; i < count; i++) dst[i] = s->Current[i];
    s->Current += count;
    if (bytesRead) *bytesRead = count;
    return MS_S_OK;
}

/* Seek within [Begin, End]. moveHigh is ignored (the span is < 4 GB); the new
   position is reported relative to Begin, as XP reports it. */
LONG WINAPI ExNtdllRtlSeekMemoryStream(RTL_MEMORY_STREAM *s, LONG moveLow, LONG moveHigh,
                                       ULONG origin, ULARGE_INTEGER *newPosition)
{
    ULONG_PTR base, target;
    (void)moveHigh;
    switch (origin) {
        case MS_STREAM_SEEK_SET: base = (ULONG_PTR)s->Begin;   break;
        case MS_STREAM_SEEK_CUR: base = (ULONG_PTR)s->Current; break;
        case MS_STREAM_SEEK_END: base = (ULONG_PTR)s->End;     break;
        default: return MS_STG_E_INVALIDFUNCTION;
    }
    target = base + (ULONG_PTR)(LONG_PTR)moveLow;
    if (target < (ULONG_PTR)s->Begin || target > (ULONG_PTR)s->End)
        return MS_STG_E_INVALIDPOINTER;
    s->Current = (BYTE *)target;
    if (newPosition) {
        newPosition->u.LowPart  = (DWORD)(target - (ULONG_PTR)s->Begin);
        newPosition->u.HighPart = 0;
    }
    return MS_S_OK;
}

/* Report the stream statistics. Only STATFLAG_NONAME is supported (as on XP);
   the caller's STATSTG is 18 dwords -- type STGTY_STREAM, cbSize = End-Begin. */
LONG WINAPI ExNtdllRtlStatMemoryStream(RTL_MEMORY_STREAM *s, ULONG *statstg, ULONG flag)
{
    int i;
    if (statstg == NULL) return MS_STG_E_INVALIDPOINTER;
    if (flag != MS_STATFLAG_NONAME) return MS_STG_E_INVALIDFLAG;
    for (i = 0; i < 18; i++) statstg[i] = 0;
    statstg[1] = MS_STGTY_STREAM;                          /* STATSTG.type       */
    statstg[2] = (ULONG)(s->End - s->Begin);               /* STATSTG.cbSize.low */
    return MS_S_OK;
}

/* Pump this stream's remaining bytes into another stream via its own Write. */
LONG WINAPI ExNtdllRtlCopyMemoryStreamTo(RTL_MEMORY_STREAM *s, void *dest, ULONG cbLow, ULONG cbHigh,
                                         ULARGE_INTEGER *bytesRead, ULARGE_INTEGER *bytesWritten)
{
    ULONG available = (ULONG)(s->End - s->Current);
    ULONG written = 0;
    LONG  hr;
    if (cbHigh != 0) cbLow = 0xFFFFFFFFu;                  /* > 4 GB request: cap */
    if (cbLow > available) cbLow = available;
    /* The destination exposes the IStream vtable; slot 4 (offset 0x10) is Write. */
    hr = (*(PFN_STREAM_WRITE *)((BYTE *)(*(void **)dest) + 0x10))(dest, s->Current, cbLow, &written);
    if (hr < 0) written = 0;
    else        s->Current += written;
    if (bytesRead)    { bytesRead->u.LowPart = written;    bytesRead->u.HighPart = 0; }
    if (bytesWritten) { bytesWritten->u.LowPart = written; bytesWritten->u.HighPart = 0; }
    return MS_S_OK;
}

/*---- the methods XP itself leaves unimplemented (read-only, fixed-size) -----
   Each keeps its true IStream signature so the __stdcall stack cleanup is
   correct whether called directly or through the vtable. */
LONG WINAPI ExNtdllRtlWriteMemoryStream(RTL_MEMORY_STREAM *s, const void *buf, ULONG cb, ULONG *written)
{ (void)s; (void)buf; (void)cb; (void)written; return MS_E_NOTIMPL; }

LONG WINAPI ExNtdllRtlSetMemoryStreamSize(RTL_MEMORY_STREAM *s, ULARGE_INTEGER newSize)
{ (void)s; (void)newSize; return MS_E_NOTIMPL; }

LONG WINAPI ExNtdllRtlCommitMemoryStream(RTL_MEMORY_STREAM *s, ULONG commitFlags)
{ (void)s; (void)commitFlags; return MS_E_NOTIMPL; }

LONG WINAPI ExNtdllRtlRevertMemoryStream(RTL_MEMORY_STREAM *s)
{ (void)s; return MS_E_NOTIMPL; }

LONG WINAPI ExNtdllRtlLockMemoryStreamRegion(RTL_MEMORY_STREAM *s, ULARGE_INTEGER offset,
                                             ULARGE_INTEGER cb, ULONG lockType)
{ (void)s; (void)offset; (void)cb; (void)lockType; return MS_E_NOTIMPL; }

LONG WINAPI ExNtdllRtlUnlockMemoryStreamRegion(RTL_MEMORY_STREAM *s, ULARGE_INTEGER offset,
                                               ULARGE_INTEGER cb, ULONG lockType)
{ (void)s; (void)offset; (void)cb; (void)lockType; return MS_E_NOTIMPL; }

LONG WINAPI ExNtdllRtlCloneMemoryStream(RTL_MEMORY_STREAM *s, void **ppstm)
{ (void)s; (void)ppstm; return MS_E_NOTIMPL; }

LONG WINAPI ExNtdllRtlCopyOutOfProcessMemoryStreamTo(RTL_MEMORY_STREAM *s, void *dest, ULONG cbLow,
                                                     ULONG cbHigh, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)dest; (void)cbLow; (void)cbHigh; (void)r; (void)w; return MS_E_NOTIMPL; }

/*----------------------------------------------------------------------------
 * The IStream vtable, in COM method order, pointing at the methods above. A
 * freshly initialized stream carries this, so QueryInterface hands back a
 * usable IStream and CopyTo-style callers can dispatch through it.
 *--------------------------------------------------------------------------*/
static const void *g_memoryStreamVtbl[14] = {
    (const void *)ExNtdllRtlQueryInterfaceMemoryStream,  /*  0 QueryInterface */
    (const void *)ExNtdllRtlAddRefMemoryStream,          /*  1 AddRef         */
    (const void *)ExNtdllRtlReleaseMemoryStream,         /*  2 Release        */
    (const void *)ExNtdllRtlReadMemoryStream,            /*  3 Read           */
    (const void *)ExNtdllRtlWriteMemoryStream,           /*  4 Write          */
    (const void *)ExNtdllRtlSeekMemoryStream,            /*  5 Seek           */
    (const void *)ExNtdllRtlSetMemoryStreamSize,         /*  6 SetSize        */
    (const void *)ExNtdllRtlCopyMemoryStreamTo,          /*  7 CopyTo         */
    (const void *)ExNtdllRtlCommitMemoryStream,          /*  8 Commit         */
    (const void *)ExNtdllRtlRevertMemoryStream,          /*  9 Revert         */
    (const void *)ExNtdllRtlLockMemoryStreamRegion,      /* 10 LockRegion     */
    (const void *)ExNtdllRtlUnlockMemoryStreamRegion,    /* 11 UnlockRegion   */
    (const void *)ExNtdllRtlStatMemoryStream,            /* 12 Stat           */
    (const void *)ExNtdllRtlCloneMemoryStream            /* 13 Clone          */
};

/* void RtlInitMemoryStream(PRTL_MEMORY_STREAM) -- install the vtable and clear
   every other field; the caller then attaches its buffer via Begin/End/Current. */
void WINAPI ExNtdllRtlInitMemoryStream(RTL_MEMORY_STREAM *s)
{
    s->RefCount    = 0;
    s->Reserved08  = NULL;
    s->Current     = NULL;
    s->Begin       = NULL;
    s->End         = NULL;
    s->ReleaseHook = NULL;
    s->Reserved1C  = NULL;
    s->Vtbl        = g_memoryStreamVtbl;
}
