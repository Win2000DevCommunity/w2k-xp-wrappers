#!/usr/bin/env python3
"""
exwsock_extensions_hosttest.py -- ExWsock's Windows XP Winsock extension
functions (modules/exwsock/exwsock_extensions.c) in the CPU emulator: the
ExWsock.dll the installer ships, driven through the same entry points Windows
uses, with Windows 2000's msafd.dll and afd.sys played by Python, and Windows
XP SP3's own mswsock.dll beside it for the status mapping.

What is checked:
  * WSPStartup (the augmented msafd.dll forwards it here): the original is
    called through msafd's ordinal-only alias 1100 with every argument -- the
    60-byte upcall table by value included -- and its result returned; in the
    procedure table it filled, WSPIoctl and WSPSetSockOpt become ExWsock's and
    the other 28 entries stay msafd's; a table whose routines differ from the
    first one's is left alone; a msafd.dll with no alias whose WSPStartup name
    leads back into ExWsock is refused (WSASYSNOTREADY), never recursed into;
  * WSPIoctl: SIO_GET_EXTENSION_FUNCTION_POINTER with WSAID_CONNECTEX or
    WSAID_DISCONNECTEX gives a routine inside ExWsock, 4 bytes, without asking
    msafd; every other request -- another GUID, another code, a too small
    output, no byte count, unreadable buffers -- reaches msafd's WSPIoctl
    with exactly its 11 arguments and msafd's answer comes back; an overlapped
    lookup puts the routine in the caller's buffer BEFORE asking msafd (for
    GetAcceptExSockaddrs, into a scratch pointer, with the caller's OVERLAPPED,
    completion routine and thread), and restores the buffer if msafd fails;
  * ConnectEx: the checks Windows XP makes at once, in its order -- no
    OVERLAPPED (ERROR_INVALID_PARAMETER), a name shorter than 6 bytes or
    unreadable, or an unreadable send buffer (WSAEFAULT) -- and the socket
    states Windows XP's AFD refuses that Windows 2000's would take (datagram
    and raw: WSAEINVAL; connected: WSAEISCONN); then exactly one
    IOCTL_AFD_CONNECT on the socket handle: the caller's event, no APC, the
    OVERLAPPED as completion context (none when the event's low bit is set)
    and as I/O status block, Internal = STATUS_PENDING before the call, the
    request {SanActive 0, RootEndpoint 0, ConnectEndpoint 0, TAAddressCount 1,
    AddressLength namelen-2, the sockaddr} for names from 6 bytes to large
    ones; FALSE + ERROR_IO_PENDING for every status that is not an error,
    the error otherwise (an invalid EVENT handle reported as such);
  * ConnectEx with data: the continuation registered first (once-only, in a
    persistent thread), the connect issued with a private event and status
    block and NO completion context; when AFD completes it the continuation
    sends the data with the caller's OVERLAPPED (IOCTL_AFD_SEND, one buffer,
    AFD_OVERLAPPED), or completes the caller's OVERLAPPED with the connect's
    status through IOCTL_AFD_NO_OPERATION; a send refused at once goes the
    same way; a NO_OPERATION refused at once (the socket is gone) sets the
    status block and the event instead; resources released exactly once; a
    connect refused at once unregisters the wait and reports the error;
  * the NTSTATUS -> Winsock mapping of every refused request is Windows XP
    SP3's own: mswsock.dll's NtStatusToSocketError run in the same emulator
    for the whole error range 0xC0000000..0xC00003FF, every entry of its
    table and random statuses;
  * DisconnectEx: flags other than TF_REUSE_SOCKET or a non-zero reserved
    argument are WSAEINVAL without a call; otherwise the provider's
    TransmitFile (looked up once through msafd's WSPIoctl) is called with
    (s, NULL, 0, 0, OVERLAPPED, NULL, TF_DISCONNECT | flags) and its result
    and last error come back;
  * WSPSetSockOpt: SO_UPDATE_CONNECT_CONTEXT is WSAENOTCONN on a socket AFD
    does not report connected; on a connected one msafd is asked for
    SO_UPDATE_ACCEPT_CONTEXT naming the socket itself, then each of
    TCP_NODELAY, SO_KEEPALIVE, TCP_EXPEDITED_1122 and IP_TOS that is set goes
    to its default and back; every other option reaches msafd unchanged.

Usage:  python3 test/host/exwsock_extensions_hosttest.py
Environment:
    EXW_XP_MSWSOCK  Windows XP SP3's mswsock.dll 5.1.2600.5512 (default
                    /tmp/claude-0/steamre/XP/binary/dll/mswsock.dll)
    EXW_EXWSOCK     the ExWsock.dll under test (default build/ExWsock.dll)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import PeEmulator  # noqa: E402
from hosttest_common import ROOT, check, report  # noqa: E402

XP_MSWSOCK = os.environ.get("EXW_XP_MSWSOCK", "/tmp/claude-0/steamre/XP/binary/dll/mswsock.dll")
EXWSOCK = os.environ.get("EXW_EXWSOCK", os.path.join(ROOT, "build", "ExWsock.dll"))

# Windows XP SP3 mswsock.dll 5.1.2600.5512: NtStatusToSocketError (from its
# symbols, through the PDB's address map) and the bytes it starts with.
XP_STATUS_TO_SOCKET_ERROR = 0x71A53CB2
XP_STATUS_TO_SOCKET_ERROR_PROLOGUE = bytes.fromhex("8bff558bec568b750856ff15")

MSAFD_BASE = 0x74FD0000
SOCKET_HANDLE = 0x000004C4
CALLER_EVENT = 0x0000CA10
PRIVATE_EVENT = 0x0000E7E0
WAIT_HANDLE = 0x0000AA70
LAST_ERROR_MARK = 0xDEADBEEF

SIO_GET_EXTENSION_FUNCTION_POINTER = 0xC8000006
FIONBIO = 0x8004667E
IOCTL_AFD_CONNECT, IOCTL_AFD_SEND, IOCTL_AFD_NO_OPERATION = 0x12007, 0x1201F, 0x1209F
STATUS_PENDING = 0x103
STATUS_INVALID_HANDLE = 0xC0000008
STATUS_CONNECTION_REFUSED = 0xC0000236
SOL_SOCKET, IPPROTO_TCP, IPPROTO_IP = 0xFFFF, 6, 0
SO_TYPE, SO_KEEPALIVE, SO_CONNECT_TIME = 0x1008, 0x0008, 0x700C
SO_UPDATE_ACCEPT_CONTEXT, SO_UPDATE_CONNECT_CONTEXT = 0x700B, 0x7010
TCP_NODELAY, TCP_EXPEDITED_1122, IP_TOS = 1, 2, 3
WSAEFAULT, WSAEINVAL, WSAEISCONN, WSAENOTCONN, WSASYSNOTREADY = 10014, 10022, 10056, 10057, 10091
ERROR_INVALID_PARAMETER, ERROR_IO_PENDING, ERROR_INVALID_HANDLE = 87, 997, 6


def guid(data1, data2, data3, data4):
    return struct.pack("<IHH", data1, data2, data3) + bytes(data4)


WSAID_CONNECTEX = guid(0x25a207b9, 0xddf3, 0x4660, (0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e))
WSAID_DISCONNECTEX = guid(0x7fda2e11, 0x8630, 0x436f, (0xa0, 0x31, 0xf5, 0x36, 0xa6, 0xee, 0xc1, 0x57))
WSAID_ACCEPTEX = guid(0xb5367df1, 0xcbac, 0x11cf, (0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92))
WSAID_GETACCEPTEXSOCKADDRS = guid(0xb5367df2, 0xcbac, 0x11cf, (0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92))
WSAID_TRANSMITFILE = guid(0xb5367df0, 0xcbac, 0x11cf, (0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92))

PROC_TABLE_ENTRIES = 30
INDEX_GETSOCKOPT, INDEX_IOCTL, INDEX_SETSOCKOPT = 14, 16, 26


class Windows:
    """Windows 2000's msafd.dll, afd.sys and the kernel32 services ExWsock
    uses, played by Python: every call recorded, every answer configurable."""

    def __init__(self, em, exwsock_base):
        self.em = em
        self.exwsock_base = exwsock_base
        self.calls = []
        self.alias_present = True
        self.name_leads_back = False
        self.startup_result = 0
        self.ioctl_result = (0, 0)               # (return value, *lpErrno)
        self.ioctl_writes_output = None          # value msafd writes to *outBuffer
        self.ioctl_seen_output = None            # the caller's output buffer when msafd was asked
        self.afd_status = {}                     # IOCTL code -> NTSTATUS answered
        self.event_query_status = 0
        self.socket_options = {}                 # (level, name) -> int value or ("error", code)
        self.setsockopt_result = 0
        self.transmit_result = (1, 0)
        self.registered = None                   # (callback, context) of RegisterWaitForSingleObject
        self.register_fails = False
        self.events_created = 0
        self.interlocked = {}
        self.stubs = {}
        self._serve()

    def reset(self):
        self.calls = []

    def stub(self, name):
        if name not in self.stubs:
            self.stubs[name] = self.em.named_stub(name)
        return self.stubs[name]

    # ----------------------------------------------------------------- serve
    def _serve(self):
        em, windows = self.em, self

        @em.handle("KERNEL32.DLL!GetModuleHandleW", 1)
        def get_module_handle(em_, name):
            text = em_.read_wide_string(name).lower()
            if text == "msafd.dll":
                return MSAFD_BASE
            if text == "exwsock.dll":
                return windows.exwsock_base
            return 0

        @em.handle("KERNEL32.DLL!GetProcAddress", 2)
        def get_proc_address(em_, module, name):
            if module != MSAFD_BASE:
                return 0
            if name == 1100:
                return windows.stub("MSAFD.DLL!WSPStartup") if windows.alias_present else 0
            if name > 0xFFFF and em_.read_c_string(name) == b"WSPStartup":
                # A msafd.dll that forwards the name here without an alias.
                return windows.exwsock_base + 0x1000 if windows.name_leads_back else windows.stub(
                    "MSAFD.DLL!WSPStartup")
            return 0

        @em.handle("KERNEL32.DLL!InterlockedCompareExchange", 3)
        def interlocked_compare_exchange(em_, target, exchange, comparand):
            value = em_.read_u32(target)
            if value == comparand:
                em_.write_u32(target, exchange)
            return value

        @em.handle("KERNEL32.DLL!InterlockedExchange", 2)
        def interlocked_exchange(em_, target, value):
            old = em_.read_u32(target)
            em_.write_u32(target, value)
            return old

        @em.handle("KERNEL32.DLL!IsBadReadPtr", 2)
        def is_bad_read_ptr(em_, pointer, size):
            return 1 if pointer == 0 or (0x00010000 <= pointer < 0x00020000) else 0

        @em.handle("KERNEL32.DLL!IsBadWritePtr", 2)
        def is_bad_write_ptr(em_, pointer, size):
            return 1 if pointer == 0 or (0x00010000 <= pointer < 0x00020000) else 0

        @em.handle("KERNEL32.DLL!CreateEventW", 4)
        def create_event(em_, attributes, manual, initial, name):
            windows.calls.append(("CreateEventW", manual, initial, name))
            windows.events_created += 1
            return PRIVATE_EVENT

        @em.handle("KERNEL32.DLL!SetEvent", 1)
        def set_event(em_, event):
            windows.calls.append(("SetEvent", event))
            return 1

        @em.handle("KERNEL32.DLL!CloseHandle", 1)
        def close_handle(em_, handle):
            windows.calls.append(("CloseHandle", handle))
            return 1

        @em.handle("KERNEL32.DLL!RegisterWaitForSingleObject", 6)
        def register_wait(em_, wait_handle_out, event, callback, context, milliseconds, flags):
            windows.calls.append(("RegisterWait", event, milliseconds, flags))
            if windows.register_fails:
                return 0
            em_.write_u32(wait_handle_out, WAIT_HANDLE)
            windows.registered = (callback, context)
            return 1

        @em.handle("KERNEL32.DLL!UnregisterWait", 1)
        def unregister_wait(em_, handle):
            windows.calls.append(("UnregisterWait", handle))
            return 1

        # ---- msafd.dll
        @em.handle("MSAFD.DLL!WSPStartup", 19)
        def wsp_startup(em_, version, wsp_data, protocol_info, *rest):
            upcall_table, proc_table = rest[:15], rest[15]
            windows.calls.append(("WSPStartup", version, wsp_data, protocol_info, tuple(upcall_table), proc_table))
            for index in range(PROC_TABLE_ENTRIES):
                em_.write_u32(proc_table + 4 * index, windows.proc_routine(index))
            return windows.startup_result

        @em.handle("MSAFD.DLL!WSPIoctl", 11)
        def wsp_ioctl(em_, *arguments):
            windows.calls.append(("WSPIoctl",) + arguments)
            out_buffer = arguments[4]
            windows.ioctl_seen_output = em_.read_u32(out_buffer) if readable(em_, out_buffer, 4) else None
            if arguments[1] == SIO_GET_EXTENSION_FUNCTION_POINTER and readable(em_, arguments[2], 16) and \
                    em_.read(arguments[2], 16) == WSAID_TRANSMITFILE:
                em_.write_u32(out_buffer, windows.stub("MSAFD.DLL!TransmitFile"))
                em_.write_u32(arguments[6], 4)
                return 0
            if windows.ioctl_writes_output is not None and readable(em_, out_buffer, 4):
                em_.write_u32(out_buffer, windows.ioctl_writes_output)
            result, error = windows.ioctl_result
            if result != 0:
                em_.write_u32(arguments[10], error)
            return result

        @em.handle("MSAFD.DLL!WSPGetSockOpt", 6)
        def wsp_getsockopt(em_, s, level, name, value, length, errno):
            windows.calls.append(("WSPGetSockOpt", s, level, name))
            answer = windows.socket_options.get((level, name), ("error", 10042))
            if isinstance(answer, tuple):
                em_.write_u32(errno, answer[1])
                return 0xFFFFFFFF
            em_.write_u32(value, answer)
            em_.write_u32(length, 4)
            return 0

        @em.handle("MSAFD.DLL!WSPSetSockOpt", 6)
        def wsp_setsockopt(em_, s, level, name, value, length, errno):
            given = em_.read_u32(value) if value and length >= 4 else value
            windows.calls.append(("WSPSetSockOpt", s, level, name, given, length))
            if windows.setsockopt_result != 0:
                em_.write_u32(errno, windows.setsockopt_result)
                return 0xFFFFFFFF
            return 0

        @em.handle("MSAFD.DLL!TransmitFile", 7)
        def transmit_file(em_, *arguments):
            windows.calls.append(("TransmitFile",) + arguments)
            result, error = windows.transmit_result
            em_.last_error = error
            return result

        # ---- ntdll, through ExCore
        @em.handle("NTDLL.DLL!NtDeviceIoControlFile", 10)
        def nt_device_io_control(em_, handle, event, apc_routine, apc_context, iosb, code, inp, in_length, out,
                                 out_length):
            internal = em_.read_u32(iosb)
            windows.calls.append(("NtDeviceIoControlFile", handle, event, apc_routine, apc_context, iosb, code,
                                  em_.read(inp, in_length), out, out_length, internal))
            return windows.afd_status.get(code, STATUS_PENDING)

        @em.handle("NTDLL.DLL!NtQueryEvent", 5)
        def nt_query_event(em_, event, information_class, information, length, return_length):
            windows.calls.append(("NtQueryEvent", event, information_class, length))
            return windows.event_query_status

        @em.handle("NTDLL.DLL!RtlNtStatusToDosError", 1)
        def status_to_dos(em_, status):
            return ERROR_INVALID_HANDLE if status in (STATUS_INVALID_HANDLE, 0xC0000024) else 317

        services = ("NtDeviceIoControlFile", "NtQueryEvent", "RtlNtStatusToDosError")

        @em.handle("EXCORE.DLL!ExCoreGetNtRoutine", 1)
        def get_nt_routine(em_, name):
            text = em_.read_c_string(name).decode()
            return windows.stub("NTDLL.DLL!" + text) if text in services else 0

        # Windows XP's mswsock imports the same ntdll routine.
        em.handle("NTDLL.DLL!RtlNtStatusToDosError", 1)(status_to_dos)

    def proc_routine(self, index):
        names = {INDEX_GETSOCKOPT: "WSPGetSockOpt", INDEX_IOCTL: "WSPIoctl", INDEX_SETSOCKOPT: "WSPSetSockOpt"}
        return self.stub("MSAFD.DLL!" + names.get(index, "Routine%d" % index))

    def afd_requests(self):
        return [call for call in self.calls if call[0] == "NtDeviceIoControlFile"]


def readable(em, address, size):
    """Whether `size` bytes at `address` are mapped in the emulator (the
    suite's "unreadable" pointers are deliberately unmapped)."""
    if not address:
        return False
    try:
        em.read(address, size)
        return True
    except Exception:
        return False


def inside(em, path, address):
    base, pe = em.modules[path.lower()]
    return base <= address < base + pe.OPTIONAL_HEADER.SizeOfImage


def overlapped(em, event=CALLER_EVENT):
    return em.scratch(struct.pack("<IIIII", 0x11111111, 0x22222222, 0, 0, event))


def sockaddr_in(port=0x5000, address=0x0100007F, length=16):
    data = struct.pack("<HHI", 2, port, address) + bytes(8)
    return (data + bytes(max(0, length - len(data))))[:length]


def connect_request(name):
    """IOCTL_AFD_CONNECT's input for `name`: the zeroed 12-byte header, then
    the TRANSPORT_ADDRESS laid out as Windows XP's SockBuildTdiAddress."""
    return bytes(12) + struct.pack("<IH", 1, (len(name) - 2) & 0xFFFF) + name


def main():
    for path in (XP_MSWSOCK, EXWSOCK):
        if not os.path.exists(path):
            print("SKIP: %s not found" % path)
            return 0
    em = PeEmulator()
    exwsock_base = em.load(EXWSOCK)
    em.load(XP_MSWSOCK)
    windows = Windows(em, exwsock_base)
    wsp_startup = em.export(EXWSOCK, "WSPStartup")
    rng = random.Random(20261214)

    # ------------------------------------------------------------ WSPStartup
    upcall_table = [0x0F0A0000 + 0x10 * index for index in range(15)]
    proc_table = em.allocate(4 * PROC_TABLE_ENTRIES)
    windows.reset()
    result = em.call(wsp_startup, 0x0202, 0x5000, 0x6000, *upcall_table, proc_table)
    startup_calls = [call for call in windows.calls if call[0] == "WSPStartup"]
    check(result == 0 and len(startup_calls) == 1 and
          startup_calls[0][1:] == (0x0202, 0x5000, 0x6000, tuple(upcall_table), proc_table),
          "WSPStartup calls msafd's original (alias 1100) with every argument, the upcall table by value",
          str(startup_calls))
    routines = [em.read_u32(proc_table + 4 * index) for index in range(PROC_TABLE_ENTRIES)]
    check(inside(em, EXWSOCK, routines[INDEX_IOCTL]) and inside(em, EXWSOCK, routines[INDEX_SETSOCKOPT]),
          "WSPIoctl and WSPSetSockOpt become ExWsock's")
    check(all(routines[index] == windows.proc_routine(index) for index in range(PROC_TABLE_ENTRIES)
              if index not in (INDEX_IOCTL, INDEX_SETSOCKOPT)),
          "the other 28 entries (WSPGetSockOpt among them) stay msafd's")
    wrapped_ioctl, wrapped_setsockopt = routines[INDEX_IOCTL], routines[INDEX_SETSOCKOPT]

    second_table = em.allocate(4 * PROC_TABLE_ENTRIES)
    em.call(wsp_startup, 0x0202, 0x5000, 0x6000, *upcall_table, second_table)
    check(em.read_u32(second_table + 4 * INDEX_IOCTL) == wrapped_ioctl,
          "a second catalog entry with the same routines is wrapped the same way")

    windows.startup_result = 10091
    third_table = em.allocate(4 * PROC_TABLE_ENTRIES)
    result = em.call(wsp_startup, 0x0202, 0x5000, 0x6000, *upcall_table, third_table)
    check(result == 10091 and em.read_u32(third_table + 4 * INDEX_IOCTL) == windows.proc_routine(INDEX_IOCTL),
          "a failed msafd startup is returned and its table left alone")
    windows.startup_result = 0

    # A table whose WSPIoctl is not the recorded one is left alone.
    original_proc_routine = windows.proc_routine
    windows.proc_routine = lambda index: windows.stub("OTHER.DLL!Routine%d" % index)
    other_table = em.allocate(4 * PROC_TABLE_ENTRIES)
    em.call(wsp_startup, 0x0202, 0x5000, 0x6000, *upcall_table, other_table)
    check(em.read_u32(other_table + 4 * INDEX_IOCTL) == windows.stub("OTHER.DLL!Routine16"),
          "a table with other routines than the first one's is not wrapped")
    windows.proc_routine = original_proc_routine

    windows.alias_present, windows.name_leads_back = False, True
    windows.reset()
    result = em.call(wsp_startup, 0x0202, 0x5000, 0x6000, *upcall_table, em.allocate(4 * PROC_TABLE_ENTRIES))
    check(result == WSASYSNOTREADY and not [c for c in windows.calls if c[0] == "WSPStartup"],
          "a msafd with no alias whose WSPStartup leads back into ExWsock is refused, not recursed into")
    windows.alias_present, windows.name_leads_back = False, False
    windows.reset()
    result = em.call(wsp_startup, 0x0202, 0x5000, 0x6000, *upcall_table, em.allocate(4 * PROC_TABLE_ENTRIES))
    check(result == 0 and [c for c in windows.calls if c[0] == "WSPStartup"],
          "a msafd that does not redirect the name: its own WSPStartup by name")
    windows.alias_present = True

    # ----------------------------------------------------------- WSPIoctl
    def ioctl(code, guid_bytes, out_length=4, bytes_returned=True, overlap=0, routine=0, thread=0, in_length=16,
              in_pointer=None, out_pointer=None):
        inp = in_pointer if in_pointer is not None else (em.scratch(guid_bytes) if guid_bytes is not None else 0)
        out = out_pointer if out_pointer is not None else em.scratch(struct.pack("<I", 0x0BADF00D) +
                                                                     bytes(max(out_length, 4)))
        count = em.scratch(struct.pack("<I", 0x77777777)) if bytes_returned else 0
        errno = em.scratch(struct.pack("<I", 0))
        windows.reset()
        result = em.call(wrapped_ioctl, SOCKET_HANDLE, code, inp, in_length, out, out_length, count, overlap,
                         routine, thread, errno)
        return result, out, count, errno, inp

    extension = {}
    for name, guid_bytes in (("ConnectEx", WSAID_CONNECTEX), ("DisconnectEx", WSAID_DISCONNECTEX)):
        result, out, count, errno, _ = ioctl(SIO_GET_EXTENSION_FUNCTION_POINTER, guid_bytes)
        extension[name] = em.read_u32(out)
        check(result == 0 and inside(em, EXWSOCK, extension[name]) and em.read_u32(count) == 4 and
              not [c for c in windows.calls if c[0] == "WSPIoctl"],
              "WSPIoctl answers %s itself: a routine inside ExWsock, 4 bytes, msafd not asked" % name)
    check(extension["ConnectEx"] != extension["DisconnectEx"], "ConnectEx and DisconnectEx are two routines")

    pass_through = [
        ("another GUID (AcceptEx)", dict(code=SIO_GET_EXTENSION_FUNCTION_POINTER, guid_bytes=WSAID_ACCEPTEX)),
        ("another code (FIONBIO)", dict(code=FIONBIO, guid_bytes=b"\x01\0\0\0" + bytes(12))),
        ("an output too small for a pointer", dict(code=SIO_GET_EXTENSION_FUNCTION_POINTER,
                                                   guid_bytes=WSAID_CONNECTEX, out_length=2)),
        ("no byte count", dict(code=SIO_GET_EXTENSION_FUNCTION_POINTER, guid_bytes=WSAID_CONNECTEX,
                               bytes_returned=False)),
        ("an input shorter than a GUID", dict(code=SIO_GET_EXTENSION_FUNCTION_POINTER,
                                              guid_bytes=WSAID_CONNECTEX, in_length=15)),
        ("no input", dict(code=SIO_GET_EXTENSION_FUNCTION_POINTER, guid_bytes=None)),
        ("an unreadable GUID", dict(code=SIO_GET_EXTENSION_FUNCTION_POINTER, guid_bytes=None,
                                    in_pointer=0x00010040)),
        ("an unwritable output", dict(code=SIO_GET_EXTENSION_FUNCTION_POINTER, guid_bytes=WSAID_CONNECTEX,
                                      out_pointer=0x00010080)),
    ]
    for label, arguments in pass_through:
        for answer in ((0, 0), (0xFFFFFFFF, 10014)):
            windows.ioctl_result = answer
            result, out, count, errno, inp = ioctl(**arguments)
            asked = [c for c in windows.calls if c[0] == "WSPIoctl"]
            expected_arguments = (SOCKET_HANDLE, arguments["code"], inp, arguments.get("in_length", 16), out,
                                  arguments.get("out_length", 4), count, 0, 0, 0, errno)
            check(len(asked) == 1 and asked[0][1:] == expected_arguments and result == answer[0] and
                  (answer[0] == 0 or em.read_u32(errno) == answer[1]),
                  "WSPIoctl passes %s to msafd with its 11 arguments and returns msafd's answer %s" % (label, answer),
                  str(asked))
    windows.ioctl_result = (0, 0)

    # Overlapped lookups: the routine in the caller's buffer before msafd is
    # asked (for GetAcceptExSockaddrs, into a scratch pointer); restored if
    # msafd fails.
    overlapped_block = overlapped(em)
    for answer in ((0, 0), (0xFFFFFFFF, 10038)):
        windows.ioctl_result = answer
        windows.ioctl_writes_output = 0x51515151
        result, out, count, errno, _ = ioctl(SIO_GET_EXTENSION_FUNCTION_POINTER, WSAID_CONNECTEX,
                                             overlap=overlapped_block, routine=0x0C0C0C0C, thread=0x0D0D0D0D)
        asked = [c for c in windows.calls if c[0] == "WSPIoctl"]
        ok = len(asked) == 1
        if ok:
            _, s, code, inp, in_length, scratch_out, out_length, count_arg, ov, routine, thread, errno_arg = asked[0]
            ok = (s == SOCKET_HANDLE and code == SIO_GET_EXTENSION_FUNCTION_POINTER and
                  em.read(inp, 16) == WSAID_GETACCEPTEXSOCKADDRS and in_length == 16 and scratch_out != out and
                  out_length == 4 and count_arg == count and ov == overlapped_block and routine == 0x0C0C0C0C and
                  thread == 0x0D0D0D0D and errno_arg == errno and
                  windows.ioctl_seen_output != extension["ConnectEx"])   # msafd wrote the scratch, not ours
        final = em.read_u32(out)
        check(ok and result == answer[0] and
              (final == extension["ConnectEx"] if answer[0] == 0 else final == 0x0BADF00D),
              "an overlapped ConnectEx lookup %s: msafd completes it (GetAcceptExSockaddrs into a scratch "
              "pointer, the caller's OVERLAPPED, routine and thread)" %
              ("succeeds" if answer[0] == 0 else "msafd refuses: the caller's buffer restored"), str(asked))
    # And the routine is in place when msafd is asked (it may complete at once).
    windows.ioctl_result = (0, 0)
    windows.ioctl_writes_output = None
    probe_out = em.scratch(struct.pack("<I", 0x0BADF00D))
    ioctl(SIO_GET_EXTENSION_FUNCTION_POINTER, WSAID_DISCONNECTEX, overlap=overlapped_block, out_pointer=probe_out)
    check(em.read_u32(probe_out) == extension["DisconnectEx"],
          "an overlapped DisconnectEx lookup leaves the routine in the caller's buffer")

    connect_ex, disconnect_ex = extension["ConnectEx"], extension["DisconnectEx"]

    # ------------------------------------------------------------ ConnectEx
    def connect(name=None, name_length=None, data=b"", data_pointer=None, overlap=None, event=CALLER_EVENT,
                socket_type=1, connect_time=0xFFFFFFFF):
        name = sockaddr_in() if name is None else name
        name_pointer = em.scratch(name) if name else 0
        if name_length is None:
            name_length = len(name)
        if data_pointer is None:
            data_pointer = em.scratch(data) if data else 0
        if overlap is None:
            overlap = overlapped(em, event)
        windows.socket_options = {(SOL_SOCKET, SO_TYPE): socket_type, (SOL_SOCKET, SO_CONNECT_TIME): connect_time}
        windows.reset()
        windows.registered = None
        result = em.call(connect_ex, SOCKET_HANDLE, name_pointer, name_length, data_pointer, len(data), 0, overlap,
                         last_error=LAST_ERROR_MARK)
        return result, em.last_error, overlap

    result, error, _ = connect(overlap=0)
    check(result == 0 and error == ERROR_INVALID_PARAMETER and not windows.afd_requests(),
          "ConnectEx without an OVERLAPPED: ERROR_INVALID_PARAMETER, nothing issued")
    for label, kwargs in (("a 5-byte name", dict(name=sockaddr_in(length=5))),
                          ("a name of length 0", dict(name_length=0)),
                          ("a negative length", dict(name_length=-1 & 0xFFFFFFFF)),
                          ("an unreadable name", dict(name=b"", name_length=16)),
                          ("an unreadable send buffer", dict(data=b"x", data_pointer=0x00010010))):
        if label == "an unreadable send buffer":
            name = sockaddr_in()
            windows.reset()
            result = em.call(connect_ex, SOCKET_HANDLE, em.scratch(name), 16, 0x00010010, 5, 0, overlapped(em),
                             last_error=LAST_ERROR_MARK)
            error = em.last_error
        else:
            result, error, _ = connect(**kwargs)
        check(result == 0 and error == WSAEFAULT and not windows.afd_requests(),
              "ConnectEx with %s: WSAEFAULT at once, nothing issued" % label)
    for socket_type, label in ((2, "datagram"), (3, "raw")):
        result, error, _ = connect(socket_type=socket_type)
        check(result == 0 and error == WSAEINVAL and not windows.afd_requests(),
              "ConnectEx on a %s socket: WSAEINVAL (Windows XP's AFD refuses it)" % label)
    result, error, _ = connect(connect_time=7)
    check(result == 0 and error == WSAEISCONN and not windows.afd_requests(),
          "ConnectEx on a connected socket: WSAEISCONN (Windows XP's STATUS_CONNECTION_ACTIVE)")

    # The request: one IOCTL_AFD_CONNECT, as Windows XP issues SUPER_CONNECT.
    for name_length in (6, 8, 16, 28, 40, 64, 200):
        name = bytes([2, 0]) + bytes(rng.randrange(256) for _ in range(name_length - 2))
        for event in (CALLER_EVENT, CALLER_EVENT | 1, 0):
            for status in (STATUS_PENDING, 0, 0x00000001, 0x40000000):
                windows.afd_status = {IOCTL_AFD_CONNECT: status}
                result, error, overlap = connect(name=name, event=event)
                requests = windows.afd_requests()
                expected = (SOCKET_HANDLE, event, 0, 0 if event & 1 else overlap, overlap, IOCTL_AFD_CONNECT,
                            connect_request(name), 0, 0, STATUS_PENDING)
                check(result == 0 and error == ERROR_IO_PENDING and len(requests) == 1 and requests[0][1:] == expected,
                      "ConnectEx (name %d bytes, event 0x%X, AFD 0x%X): IOCTL_AFD_CONNECT on the socket with the "
                      "caller's OVERLAPPED, FALSE + ERROR_IO_PENDING" % (name_length, event, status),
                      "%s\n      expected %s" % (requests, expected))
    windows.afd_status = {}

    # Refused at once: an invalid EVENT handle is reported as such.
    windows.afd_status = {IOCTL_AFD_CONNECT: STATUS_INVALID_HANDLE}
    windows.event_query_status = STATUS_INVALID_HANDLE
    result, error, _ = connect()
    check(result == 0 and error == ERROR_INVALID_HANDLE and [c for c in windows.calls if c[0] == "NtQueryEvent"],
          "ConnectEx refused for an invalid event handle: ERROR_INVALID_HANDLE (Windows XP's check)")
    windows.event_query_status = 0
    result, error, _ = connect()
    check(result == 0 and error == 10038, "ConnectEx refused for an invalid socket handle: WSAENOTSOCK")
    result, error, _ = connect(event=0)
    check(result == 0 and error == 10038 and not [c for c in windows.calls if c[0] == "NtQueryEvent"],
          "ConnectEx without an event refused for an invalid handle: WSAENOTSOCK, no event query")

    # The mapping of every refusal is Windows XP's NtStatusToSocketError.
    xp_prologue = em.read(XP_STATUS_TO_SOCKET_ERROR, len(XP_STATUS_TO_SOCKET_ERROR_PROLOGUE))
    if xp_prologue != XP_STATUS_TO_SOCKET_ERROR_PROLOGUE:
        check(False, "Windows XP's mswsock.dll is 5.1.2600.5512 (NtStatusToSocketError where its symbols say)")
    else:
        statuses = list(range(0xC0000000, 0xC0000400)) + [0xC00002C5, 0xC0000350, 0xC0000184, 0xC000012D] + \
            [rng.randrange(0xC0000000, 0x100000000) for _ in range(300)]
        mismatches = []
        for status in statuses:
            windows.afd_status = {IOCTL_AFD_CONNECT: status}
            _, error, _ = connect(event=0)
            xp_error = em.call(XP_STATUS_TO_SOCKET_ERROR, status)
            if error != xp_error:
                mismatches.append("0x%08X: ExWsock %d, XP %d" % (status, error, xp_error))
        check(not mismatches, "the error of a refused request is Windows XP's NtStatusToSocketError for all %d "
              "statuses" % len(statuses), "; ".join(mismatches[:12]))
    windows.afd_status = {}

    # ConnectEx with data.
    data = b"hello, server"

    def continuation(connect_status, afd=None):
        """Complete the private connect with `connect_status` and run the
        registered continuation; returns the calls it made."""
        callback, context = windows.registered
        private = [c for c in windows.afd_requests() if c[6] == IOCTL_AFD_CONNECT][0]
        em.write_u32(private[5], connect_status)
        windows.afd_status = afd or {}
        windows.reset()
        em.call(callback, context, 0)
        return windows.calls

    windows.afd_status = {IOCTL_AFD_CONNECT: STATUS_PENDING}
    heap_before = set(em.heap_blocks)
    result, error, overlap = connect(data=data)
    calls = list(windows.calls)
    connects = [c for c in calls if c[0] == "NtDeviceIoControlFile"]
    registered = [c for c in calls if c[0] == "RegisterWait"]
    record = [block for block in em.heap_blocks if block not in heap_before]
    check(result == 0 and error == ERROR_IO_PENDING and len(registered) == 1 and
          registered[0][1:] == (PRIVATE_EVENT, 0xFFFFFFFF, 0x88) and
          calls.index(registered[0]) < calls.index(connects[0]) and len(connects) == 1 and
          connects[0][2:5] == (PRIVATE_EVENT, 0, 0) and connects[0][5] != overlap and connects[0][6] == IOCTL_AFD_CONNECT
          and connects[0][7] == connect_request(sockaddr_in()) and em.read_u32(overlap) == STATUS_PENDING,
          "ConnectEx with data: the continuation registered first (once, persistent thread), then the connect "
          "with a private event and status block and no completion context; FALSE + ERROR_IO_PENDING",
          str(calls))
    calls = continuation(0)
    sends = [c for c in calls if c[0] == "NtDeviceIoControlFile"]
    ok = len(sends) == 1 and sends[0][1:7] == (SOCKET_HANDLE, CALLER_EVENT, 0, overlap, overlap, IOCTL_AFD_SEND)
    if ok:
        buffers, count, afd_flags, tdi_flags = struct.unpack("<IIII", sends[0][7])
        length, pointer = struct.unpack("<II", em.read(buffers, 8)) if count == 1 else (0, 0)
        ok = count == 1 and afd_flags == 2 and tdi_flags == 0 and length == len(data) and em.read(pointer, length) == data
    released = ("UnregisterWait", WAIT_HANDLE) in calls and ("CloseHandle", PRIVATE_EVENT) in calls and \
        all(block not in em.heap_blocks for block in record)
    check(ok and released, "connected: the data sent with the caller's OVERLAPPED (IOCTL_AFD_SEND, one buffer, "
          "AFD_OVERLAPPED); the wait, the event and the request released", str(calls))

    for refusal, label in ((STATUS_CONNECTION_REFUSED, "the connect failed"),
                           (0xC0000120, "the connect was cancelled")):
        windows.afd_status = {IOCTL_AFD_CONNECT: STATUS_PENDING}
        result, error, overlap = connect(data=data, event=CALLER_EVENT | 1)
        calls = continuation(refusal)
        completions = [c for c in calls if c[0] == "NtDeviceIoControlFile"]
        check(len(completions) == 1 and completions[0][1:7] == (SOCKET_HANDLE, CALLER_EVENT | 1, 0, 0, overlap,
                                                                 IOCTL_AFD_NO_OPERATION) and
              completions[0][7] == struct.pack("<iI", refusal - (1 << 32), 0) and
              ("UnregisterWait", WAIT_HANDLE) in calls,
              "%s: the caller's OVERLAPPED completed with its status through IOCTL_AFD_NO_OPERATION "
              "(no completion context: the event's low bit)" % label, str(calls))

    windows.afd_status = {IOCTL_AFD_CONNECT: STATUS_PENDING}
    result, error, overlap = connect(data=data)
    calls = continuation(0, afd={IOCTL_AFD_SEND: 0xC000020D})
    requests = [c for c in calls if c[0] == "NtDeviceIoControlFile"]
    check([r[6] for r in requests] == [IOCTL_AFD_SEND, IOCTL_AFD_NO_OPERATION] and
          requests[1][7] == struct.pack("<iI", 0xC000020D - (1 << 32), 0),
          "a send refused at once completes the caller's OVERLAPPED with its status through AFD", str(calls))

    windows.afd_status = {IOCTL_AFD_CONNECT: STATUS_PENDING}
    result, error, overlap = connect(data=data, event=CALLER_EVENT | 1)
    calls = continuation(STATUS_CONNECTION_REFUSED, afd={IOCTL_AFD_NO_OPERATION: STATUS_INVALID_HANDLE})
    check(em.read_u32(overlap) == STATUS_CONNECTION_REFUSED and em.read_u32(overlap + 4) == 0 and
          ("SetEvent", CALLER_EVENT) in calls,
          "the socket gone (NO_OPERATION refused): the status block written and the event (low bit cleared) set",
          str(calls))

    windows.afd_status = {IOCTL_AFD_CONNECT: STATUS_CONNECTION_REFUSED}
    heap_before = set(em.heap_blocks)
    result, error, overlap = connect(data=data)
    calls = list(windows.calls)
    check(result == 0 and error == 10061 and ("UnregisterWait", WAIT_HANDLE) in calls and
          ("CloseHandle", PRIVATE_EVENT) in calls and set(em.heap_blocks) <= heap_before,
          "a connect with data refused at once: the wait unregistered, all released, the error reported",
          str(calls))

    windows.register_fails = True
    windows.afd_status = {}
    result, error, _ = connect(data=data)
    check(result == 0 and error == 10055 and not windows.afd_requests() and ("CloseHandle", PRIVATE_EVENT) in
          windows.calls, "no wait can be registered: WSAENOBUFS, nothing issued, the event closed")
    windows.register_fails = False

    # ---------------------------------------------------------- DisconnectEx
    for flags, reserved in ((1, 0), (4, 0), (0x80000000, 0), (0, 1)):
        windows.reset()
        result = em.call(disconnect_ex, SOCKET_HANDLE, 0, flags, reserved, last_error=LAST_ERROR_MARK)
        check(result == 0 and em.last_error == WSAEINVAL and not windows.calls,
              "DisconnectEx(flags 0x%X, reserved %d): WSAEINVAL, nothing called" % (flags, reserved))
    lookups = 0
    for flags, answer in ((0, (1, 0)), (2, (0, ERROR_IO_PENDING)), (0, (0, WSAENOTCONN))):
        windows.transmit_result = answer
        overlap = overlapped(em)
        windows.reset()
        result = em.call(disconnect_ex, SOCKET_HANDLE, overlap, flags, 0, last_error=LAST_ERROR_MARK)
        lookups += len([c for c in windows.calls if c[0] == "WSPIoctl"])
        transmits = [c for c in windows.calls if c[0] == "TransmitFile"]
        check(len(transmits) == 1 and transmits[0][1:] == (SOCKET_HANDLE, 0, 0, 0, overlap, 0, 1 | flags) and
              result == answer[0] and (answer[0] == 1 or em.last_error == answer[1]),
              "DisconnectEx(flags %d): the provider's TransmitFile(s, NULL, 0, 0, OVERLAPPED, NULL, "
              "TF_DISCONNECT|flags), its answer %s returned" % (flags, answer), str(windows.calls))
    check(lookups == 1, "TransmitFile is looked up once (through msafd's WSPIoctl), then reused")

    # ------------------------------------------------------- WSPSetSockOpt
    def setsockopt(level, name, value=0, length=0, options=None, setsockopt_result=0):
        windows.socket_options = options or {}
        windows.setsockopt_result = setsockopt_result
        value_pointer = em.scratch(struct.pack("<I", value)) if length else 0
        errno = em.scratch(struct.pack("<I", 0))
        windows.reset()
        result = em.call(wrapped_setsockopt, SOCKET_HANDLE, level, name, value_pointer, length, errno)
        return result, em.read_u32(errno)

    result, errno = setsockopt(SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT,
                               options={(SOL_SOCKET, SO_CONNECT_TIME): 0xFFFFFFFF})
    check(result == 0xFFFFFFFF and errno == WSAENOTCONN and
          not [c for c in windows.calls if c[0] == "WSPSetSockOpt"],
          "SO_UPDATE_CONNECT_CONTEXT on a socket AFD does not report connected: WSAENOTCONN")
    result, errno = setsockopt(SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, options={})
    check(result == 0xFFFFFFFF and errno == 10042,
          "SO_UPDATE_CONNECT_CONTEXT when msafd cannot answer SO_CONNECT_TIME: msafd's error")
    defaults = {(SOL_SOCKET, SO_CONNECT_TIME): 3, (IPPROTO_TCP, TCP_NODELAY): 0, (SOL_SOCKET, SO_KEEPALIVE): 0,
                (IPPROTO_TCP, TCP_EXPEDITED_1122): 0, (IPPROTO_IP, IP_TOS): 0}
    result, errno = setsockopt(SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, options=dict(defaults))
    sets = [c for c in windows.calls if c[0] == "WSPSetSockOpt"]
    check(result == 0 and sets == [("WSPSetSockOpt", SOCKET_HANDLE, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT,
                                    SOCKET_HANDLE, 4)],
          "SO_UPDATE_CONNECT_CONTEXT on a connected socket: msafd's SO_UPDATE_ACCEPT_CONTEXT naming the socket "
          "itself; options at their defaults left alone", str(sets))
    configured = dict(defaults)
    configured.update({(IPPROTO_TCP, TCP_NODELAY): 1, (IPPROTO_IP, IP_TOS): 0x10})
    result, errno = setsockopt(SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, options=configured)
    sets = [c for c in windows.calls if c[0] == "WSPSetSockOpt"]
    check(result == 0 and sets == [
        ("WSPSetSockOpt", SOCKET_HANDLE, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, SOCKET_HANDLE, 4),
        ("WSPSetSockOpt", SOCKET_HANDLE, IPPROTO_TCP, TCP_NODELAY, 0, 4),
        ("WSPSetSockOpt", SOCKET_HANDLE, IPPROTO_TCP, TCP_NODELAY, 1, 4),
        ("WSPSetSockOpt", SOCKET_HANDLE, IPPROTO_IP, IP_TOS, 0, 4),
        ("WSPSetSockOpt", SOCKET_HANDLE, IPPROTO_IP, IP_TOS, 0x10, 4)],
        "then TCP_NODELAY and IP_TOS, set before the connection, go to their defaults and back", str(sets))
    result, errno = setsockopt(SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, options=dict(defaults),
                               setsockopt_result=10038)
    check(result == 0xFFFFFFFF and errno == 10038,
          "msafd refusing SO_UPDATE_ACCEPT_CONTEXT: its error returned")
    for level, name, value, length in ((SOL_SOCKET, SO_KEEPALIVE, 1, 4), (IPPROTO_TCP, TCP_NODELAY, 1, 4),
                                       (SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, 0x99, 4), (SOL_SOCKET, 0x7011, 0, 0),
                                       (6, 0x7010, 1, 4)):
        result, errno = setsockopt(level, name, value, length, setsockopt_result=0)
        sets = [c for c in windows.calls if c[0] == "WSPSetSockOpt"]
        check(result == 0 and len(sets) == 1 and sets[0][2:4] == (level, name) and
              (length == 0 or sets[0][4] == value),
              "setsockopt(level 0x%X, option 0x%X) reaches msafd unchanged" % (level, name), str(sets))

    return report()


if __name__ == "__main__":
    sys.exit(main())
