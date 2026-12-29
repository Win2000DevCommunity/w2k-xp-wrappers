/*===========================================================================
  exwmiprv_received.c -- the objects in the messages of other computers.

  Windows XP's forwarded events come through wmimsg.dll, which takes them out of the
  messages. A whole object it leaves to WMI's own proxy of an object, an object with
  IMarshal that makes one from a stream -- and Windows 2000's makes it from anything
  (exwmiprv_objectblock.c). wmimsg.dll gets the proxy from COM; what it gets here
  (exwmiprv_imports.c) stands in front of that: the bytes are read, looked through, and
  only then the proxy is given them.
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiprv_objectblock.h"

typedef struct _COM_STREAM COM_STREAM;                                  /* IStream, as far as it is needed */
typedef struct {
    EXWMI_UNKNOWN_METHODS(COM_STREAM);
    HRESULT (WINAPI *Read)(COM_STREAM *self, PVOID buffer, ULONG bytes, ULONG *read);
    HRESULT (WINAPI *Write)(COM_STREAM *self, const void *buffer, ULONG bytes, ULONG *written);
    HRESULT (WINAPI *Seek)(COM_STREAM *self, ULONGLONG distance, DWORD from, ULONGLONG *place);
} COM_STREAM_METHODS;
struct _COM_STREAM { const COM_STREAM_METHODS *Methods; };

typedef struct _COM_MARSHAL COM_MARSHAL;                                /* IMarshal */
typedef struct {
    EXWMI_UNKNOWN_METHODS(COM_MARSHAL);
    HRESULT (WINAPI *GetUnmarshalClass)(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved,
                                        DWORD flags, EXWMI_GUID *classId);
    HRESULT (WINAPI *GetMarshalSizeMax)(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved,
                                        DWORD flags, DWORD *bytes);
    HRESULT (WINAPI *MarshalInterface)(COM_MARSHAL *self, COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD context,
                                       PVOID reserved, DWORD flags);
    HRESULT (WINAPI *UnmarshalInterface)(COM_MARSHAL *self, COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID *object);
    HRESULT (WINAPI *ReleaseMarshalData)(COM_MARSHAL *self, COM_STREAM *stream);
    HRESULT (WINAPI *DisconnectObject)(COM_MARSHAL *self, DWORD reserved);
} COM_MARSHAL_METHODS;
struct _COM_MARSHAL { const COM_MARSHAL_METHODS *Methods; };

__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context,
                                                      const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT WINAPI CreateStreamOnHGlobal(HANDLE memory, BOOL isFreedWithIt, COM_STREAM **stream);

static const EXWMI_GUID kClsidObjectProxy = { 0x4590F812, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const EXWMI_GUID kIidMarshal =       { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct {
    COM_MARSHAL   Interface;
    LONG volatile References;
    COM_MARSHAL  *Behind;                       /* Windows 2000's */
} OBJECT_PROXY;
#define BEHIND(self) (((OBJECT_PROXY *)(self))->Behind)

typedef struct { DWORD Signature, Bytes; } STREAM_HEAD;                 /* the block of the object follows */

static BOOL ReadAll(COM_STREAM *stream, PVOID buffer, ULONG bytes)
{
    ULONG read = 0;
    return stream->Methods->Read(stream, buffer, bytes, &read) == S_OK_ && read == bytes;
}

/* The proxy makes the object from a stream of its own, with nothing in it but this object. */
static HRESULT MakeObject(COM_MARSHAL *proxy, const STREAM_HEAD *whole, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_STREAM *stream;
    HRESULT result = CreateStreamOnHGlobal(NULL, TRUE, &stream);
    if (EXWMI_FAILED(result)) return result;
    result = stream->Methods->Write(stream, whole, sizeof(*whole) + whole->Bytes, NULL);
    if (EXWMI_SUCCEEDED(result)) result = stream->Methods->Seek(stream, 0, 0, NULL);
    if (EXWMI_SUCCEEDED(result)) result = proxy->Methods->UnmarshalInterface(proxy, stream, interfaceId, object);
    stream->Methods->Release(stream);
    return result;
}

static HRESULT WINAPI ProxyUnmarshalInterface(COM_MARSHAL *self, COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID *object)
{
    STREAM_HEAD head, *whole;
    HRESULT result = WBEM_E_INVALID_OBJECT_;
    if (stream == NULL || object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ReadAll(stream, &head, sizeof(head)) || head.Signature != OBJECT_SIGNATURE || head.Bytes > OBJECT_BYTES_AT_MOST) return result;
    whole = (STREAM_HEAD *)HeapAlloc(GetProcessHeap(), 0, sizeof(head) + head.Bytes);
    if (whole == NULL) return E_OUTOFMEMORY_;
    *whole = head;
    if (ReadAll(stream, whole + 1, head.Bytes) && IsObjectBlock((const BYTE *)(whole + 1), head.Bytes))
        result = MakeObject(BEHIND(self), whole, interfaceId, object);
    HeapFree(GetProcessHeap(), 0, whole);
    return result;
}

static HRESULT WINAPI ProxyQueryInterface(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidMarshal)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&((OBJECT_PROXY *)self)->References);
    return S_OK_;
}
static ULONG WINAPI ProxyAddRef(COM_MARSHAL *self) { return (ULONG)InterlockedIncrement(&((OBJECT_PROXY *)self)->References); }
static ULONG WINAPI ProxyRelease(COM_MARSHAL *self)
{
    LONG remaining = InterlockedDecrement(&((OBJECT_PROXY *)self)->References);
    if (remaining == 0) {
        BEHIND(self)->Methods->Release(BEHIND(self));
        HeapFree(GetProcessHeap(), 0, self);
    }
    return (ULONG)remaining;
}
static HRESULT WINAPI ProxyGetUnmarshalClass(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved,
                                             DWORD flags, EXWMI_GUID *classId)
{
    return BEHIND(self)->Methods->GetUnmarshalClass(BEHIND(self), interfaceId, object, context, reserved, flags, classId);
}
static HRESULT WINAPI ProxyGetMarshalSizeMax(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved,
                                             DWORD flags, DWORD *bytes)
{
    return BEHIND(self)->Methods->GetMarshalSizeMax(BEHIND(self), interfaceId, object, context, reserved, flags, bytes);
}
static HRESULT WINAPI ProxyMarshalInterface(COM_MARSHAL *self, COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD context,
                                            PVOID reserved, DWORD flags)
{
    return BEHIND(self)->Methods->MarshalInterface(BEHIND(self), stream, interfaceId, object, context, reserved, flags);
}
static HRESULT WINAPI ProxyReleaseMarshalData(COM_MARSHAL *self, COM_STREAM *stream)
{
    return BEHIND(self)->Methods->ReleaseMarshalData(BEHIND(self), stream);
}
static HRESULT WINAPI ProxyDisconnectObject(COM_MARSHAL *self, DWORD reserved) { return BEHIND(self)->Methods->DisconnectObject(BEHIND(self), reserved); }

static HRESULT MakeProxy(DWORD context, const EXWMI_GUID *interfaceId, PVOID *object)
{
    static const COM_MARSHAL_METHODS methods = {
        ProxyQueryInterface, ProxyAddRef, ProxyRelease, ProxyGetUnmarshalClass, ProxyGetMarshalSizeMax, ProxyMarshalInterface,
        ProxyUnmarshalInterface, ProxyReleaseMarshalData, ProxyDisconnectObject
    };
    OBJECT_PROXY *proxy = (OBJECT_PROXY *)HeapAlloc(GetProcessHeap(), 0, sizeof(*proxy));
    HRESULT result;
    if (proxy == NULL) return E_OUTOFMEMORY_;
    proxy->Interface.Methods = &methods;
    proxy->References = 1;
    result = CoCreateInstance(&kClsidObjectProxy, NULL, context, &kIidMarshal, (PVOID *)&proxy->Behind);
    if (EXWMI_FAILED(result)) {
        HeapFree(GetProcessHeap(), 0, proxy);
        return result;
    }
    result = ProxyQueryInterface(&proxy->Interface, interfaceId, object);
    ProxyRelease(&proxy->Interface);
    return result;
}

HRESULT WINAPI CreateForMessages(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (outer == NULL && object != NULL && ExWmiSameGuid(classId, &kClsidObjectProxy)) return MakeProxy(context, interfaceId, object);
    return CoCreateInstance(classId, outer, context, interfaceId, object);
}
