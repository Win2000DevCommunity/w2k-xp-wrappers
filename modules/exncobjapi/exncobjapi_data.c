/*===========================================================================
  exncobjapi_data.c -- the values of an event: copies of what the program gives, and
                       the block they go to WMI in (include/exwmipipe.h).

  Windows XP's library writes an event into the pipe as such a block, and its provider
  ncprov.dll makes WMI's object of it at the other end. Here it is the provider host,
  ExWmiPrv.exe (modules/exwmiprv/exwmiprv_eventdata.c).

  The library itself needs nothing of COM. Only a program that puts one of WMI's own
  objects into its event ("%O") has COM, and with it ole32.dll: that is asked for then.
===========================================================================*/
#include "excore.h"
#include "exncobjapi.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR module);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) LPVOID  WINAPI GlobalLock(HANDLE memory);
__declspec(dllimport) BOOL    WINAPI GlobalUnlock(HANDLE memory);

#define MSHCTX_LOCAL_                   0u              /* for a process of this computer */
#define MSHLFLAGS_NORMAL_               0u
#define STREAM_SEEK_CURRENT             1u

/*---------------------------------------------------------------------------
  Copies.
---------------------------------------------------------------------------*/
void ReleaseValue(PROPERTY *property)
{
    Give(property->Value);
    property->Value = NULL;
    property->HasValue = FALSE;
    property->Count = property->Bytes = 0;
}

BOOL TakeBytes(PROPERTY *property, const void *bytes, DWORD count, DWORD byteCount)
{
    property->Value = (BYTE *)Take(byteCount + sizeof(WCHAR));          /* an empty list is a value, too */
    if (property->Value == NULL) return FALSE;
    CopyBytes(property->Value, bytes, byteCount);
    property->Count = count;
    property->Bytes = byteCount;
    property->HasValue = TRUE;
    return TRUE;
}

BOOL TakeTexts(PROPERTY *property, const LPCWSTR *texts, DWORD count)
{
    DWORD bytes = 0, index;
    for (index = 0; index < count; index++) bytes += TextBytes(texts[index]);
    property->Value = (BYTE *)Take(bytes + sizeof(WCHAR));
    if (property->Value == NULL) return FALSE;
    property->HasValue = TRUE;
    property->Count = count;
    for (index = 0; index < count; index++) {
        CopyBytes(property->Value + property->Bytes, texts[index], TextBytes(texts[index]));
        property->Bytes += TextBytes(texts[index]);
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  WMI's own objects: COM writes one into a stream as it would for a call to another
  process -- all of it, no reference to it.
---------------------------------------------------------------------------*/
typedef struct _STREAM STREAM;                                          /* IStream, as far as it is needed */
typedef struct {
    EXWMI_UNKNOWN_METHODS(STREAM);
    HRESULT (WINAPI *Read)(STREAM *self, PVOID bytes, DWORD count, DWORD *read);
    HRESULT (WINAPI *Write)(STREAM *self, const void *bytes, DWORD count, DWORD *written);
    HRESULT (WINAPI *Seek)(STREAM *self, LONGLONG distance, DWORD origin, LONGLONG *place);
} STREAM_METHODS;
struct _STREAM { const STREAM_METHODS *Methods; };

typedef HRESULT (WINAPI *MARSHAL_ROUTINE)(STREAM *stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved,
                                          DWORD flags);
typedef HRESULT (WINAPI *CREATE_STREAM_ROUTINE)(HANDLE memory, BOOL freeAtRelease, STREAM **stream);
typedef HRESULT (WINAPI *MEMORY_OF_STREAM_ROUTINE)(STREAM *stream, HANDLE *memory);

static const EXWMI_GUID kIidClassObject = { 0xDC12A681, 0x737F, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };

static BOOL TakeStream(PROPERTY *property, STREAM *stream, MEMORY_OF_STREAM_ROUTINE memoryOfStream)
{
    LONGLONG bytes = 0;
    HANDLE memory;
    PVOID place;
    BOOL isTaken = FALSE;
    if (EXWMI_FAILED(stream->Methods->Seek(stream, 0, STREAM_SEEK_CURRENT, &bytes)) || bytes <= 0 || bytes > PIPE_MESSAGE_BYTES_AT_MOST ||
        EXWMI_FAILED(memoryOfStream(stream, &memory))) return FALSE;
    place = GlobalLock(memory);
    if (place != NULL) isTaken = TakeBytes(property, place, 1, (DWORD)bytes);
    GlobalUnlock(memory);
    return isTaken;
}

BOOL TakeWmiObject(PROPERTY *property, PVOID object)
{
    HMODULE com = GetModuleHandleW(L"ole32.dll");
    CREATE_STREAM_ROUTINE createStream = com != NULL ? (CREATE_STREAM_ROUTINE)GetProcAddress(com, "CreateStreamOnHGlobal") : NULL;
    MARSHAL_ROUTINE marshal = com != NULL ? (MARSHAL_ROUTINE)GetProcAddress(com, "CoMarshalInterface") : NULL;
    MEMORY_OF_STREAM_ROUTINE memoryOfStream = com != NULL ? (MEMORY_OF_STREAM_ROUTINE)GetProcAddress(com, "GetHGlobalFromStream") : NULL;
    STREAM *stream;
    BOOL isTaken;
    if (createStream == NULL || marshal == NULL || memoryOfStream == NULL || EXWMI_FAILED(createStream(NULL, TRUE, &stream))) return FALSE;
    isTaken = EXWMI_SUCCEEDED(marshal(stream, &kIidClassObject, object, MSHCTX_LOCAL_, NULL, MSHLFLAGS_NORMAL_)) &&
              TakeStream(property, stream, memoryOfStream);
    stream->Methods->Release(stream);
    return isTaken;
}

/*---------------------------------------------------------------------------
  The block.
---------------------------------------------------------------------------*/
/* A value's room in it: one that is empty has a place, too. */
static DWORD RoomFor(const PROPERTY *property) { return property->HasValue ? PIPE_ALIGNED(property->Bytes) + PIPE_ALIGNED(1) : 0; }

DWORD BytesOfEventData(LPCWSTR className, const PROPERTY *properties, DWORD count)
{
    DWORD bytes = EVENT_DATA_BYTES(count) + PIPE_ALIGNED(TextBytes(className)), index;
    for (index = 0; index < count; index++) bytes += PIPE_ALIGNED(TextBytes(properties[index].Name)) + RoomFor(&properties[index]);
    return bytes;
}

/* `data`: zeros. */
void WriteEventData(EVENT_DATA *data, DWORD bytes, LPCWSTR className, const PROPERTY *properties, DWORD count)
{
    DWORD place = EVENT_DATA_BYTES(count), index;
    data->Bytes = bytes;
    data->PropertyCount = count;
    data->ClassName = place;
    CopyBytes((BYTE *)data + place, className, TextBytes(className));
    place += PIPE_ALIGNED(TextBytes(className));
    for (index = 0; index < count; index++) {
        const PROPERTY *from = &properties[index];
        DATA_PROPERTY *to = &data->Property[index];
        to->Type = from->Type;
        to->Name = place;
        CopyBytes((BYTE *)data + place, from->Name, TextBytes(from->Name));
        place += PIPE_ALIGNED(TextBytes(from->Name));
        if (!from->HasValue) continue;
        to->Value = place;
        to->Count = from->Count;
        to->Bytes = from->Bytes;
        CopyBytes((BYTE *)data + place, from->Value, from->Bytes);
        place += RoomFor(from);
    }
}
