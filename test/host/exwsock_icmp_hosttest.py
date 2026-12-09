#!/usr/bin/env python3
"""
exwsock_icmp_hosttest.py -- hold ExWsock's ICMP echo functions to Windows
XP's iphlpapi.

Windows XP's iphlpapi exports IcmpCreateFile, IcmpCloseHandle, IcmpSendEcho,
IcmpSendEcho2, IcmpParseReplies, the IPv6 forms Icmp6CreateFile,
Icmp6SendEcho2, Icmp6ParseReplies, and the older register_icmp / do_echo_req
/ do_echo_rep; Windows 2000's has none of them. ExWsock carries XP's code
(modules/exwsock/exwsock_icmp.c), and the augmented iphlpapi forwards to it.

This suite runs Windows XP SP3's iphlpapi.dll (the user's own file, never part
of this repository) and the ExWsock.dll the installer ships side by side in the
CPU emulator (pe_emulator.py). The TCP/IP driver is played by Python: it
records what each implementation asks of it -- the device name and every
NtCreateFile argument, the IOCTL, the request block byte for byte, the lengths,
the event, APC and where the I/O status block is -- and answers each case the
same way for both: a reply written at once, the request left pending and
completed (with success or an error), or refused. Compared for every case: the
calls made to the driver, the return value, the thread's last error, and the
reply buffer afterwards (offsets turned into pointers, the count cleared).

Cases: IPv4 echo synchronous and asynchronous (event, APC), every outcome,
data sizes 0..40 with and without IP options of sizes 0..12, reply buffers
from too small through just enough to large, odd buffer alignments (the I/O
status block's place at the end of IcmpSendEcho2's buffer); the parsers on
crafted replies (no reply and its status, IP_NEGOTIATING_IPSEC, several
replies); IPv6 likewise; register_icmp; do_echo_req / do_echo_rep for every
status (success, timed out, each entry of XP's status table, unknown ones),
too little room for the data, options truncated to the caller's room, and the
queue order with several handles.

Usage:  python3 test/host/exwsock_icmp_hosttest.py
Environment:
    EXW_XP_IPHLPAPI  Windows XP SP3's iphlpapi.dll (default /tmp/claude-0/xp-system32/IPHLPAPI.DLL)
    EXW_EXWSOCK      the ExWsock.dll under test (default build/ExWsock.dll)
"""
import itertools
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import EmulationError, PeEmulator  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

XP_IPHLPAPI = os.environ.get("EXW_XP_IPHLPAPI", "/tmp/claude-0/xp-system32/IPHLPAPI.DLL")
# iphlpapi 5.1.2600.5512's _Platform: 0 selects the Windows NT path, which XP's
# DllMain chooses on every NT system (its initial value selects Windows 9x's
# WsControl path). The emulator does not run DllMain, so the suite sets it.
XP_PLATFORM_GLOBAL = 0x76D74248
EXWSOCK = os.environ.get("EXW_EXWSOCK", os.path.join(ROOT, "build", "ExWsock.dll"))

INVALID_HANDLE = 0xFFFFFFFF
STATUS_PENDING = 0x103
DEVICE_HANDLE = 0x0000D1C0
EVENT_HANDLE = 0x0000E7E0
CALLER_EVENT = 0x0000CA11
APC_ROUTINE = 0x0BADA9C0
APC_CONTEXT = 0x0C0C0C0C
LAST_ERROR_MARK = 0x5EED

# The NTSTATUS -> Win32 error translations the cases need (RtlNtStatusToDosError).
NT_TO_DOS = {0: 0, STATUS_PENDING: 997, 0xC0000034: 2, 0xC000000D: 87, 0xC0000023: 122,
             0xC0000008: 6, 0xC00000B5: 1460, 0xC0000001: 31}

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 40:
            print("FAIL:", description)


class Driver:
    """The TCP/IP driver and the kernel services both implementations use."""

    def __init__(self, em):
        self.em = em
        self.calls = []                  # what the code asked, in order
        self.create_status = 0           # NtCreateFile's answer
        self.close_status = 0
        self.ioctl = None                # (immediate status, final status, reply bytes, write reply?)
        self.event_fails = False

    def reset(self):
        self.calls = []

    def serve(self):
        em = self.em
        driver = self

        def nt_create_file(em_, handle_out, access, attributes, io_status, allocation, file_attributes,
                           share, disposition, options, ea, ea_length):
            length, root, name, flags = struct.unpack("<IIII", em_.read(attributes, 16))
            name_length, _, name_buffer = struct.unpack("<HHI", em_.read(name, 8))
            device = em_.read(name_buffer, name_length).decode("utf-16-le")
            driver.calls.append(("NtCreateFile", device, access, length, root, flags, allocation,
                                 file_attributes, share, disposition, options, ea, ea_length))
            if driver.create_status == 0:
                em_.write_u32(handle_out, DEVICE_HANDLE)
            return driver.create_status

        def nt_device_io_control(em_, handle, event, apc, apc_context, io_status, code, input_buffer,
                                 input_length, output_buffer, output_length):
            driver.calls.append(("NtDeviceIoControlFile", handle, event, apc, apc_context, code,
                                 em_.read(input_buffer, input_length), input_length, output_length,
                                 io_status - output_buffer if output_buffer <= io_status < output_buffer + 0x10000
                                 else "stack"))
            immediate, final, reply = driver.ioctl
            if reply is not None:
                em_.uc.mem_write(output_buffer, reply[:output_length])
            em_.write_u32(io_status, final)
            em_.write_u32(io_status + 4, min(len(reply or b""), output_length))
            return immediate

        def nt_wait(em_, handle, alertable, timeout):
            driver.calls.append(("NtWaitForSingleObject", handle, alertable, timeout))
            return 0

        def nt_close(em_, handle):
            driver.calls.append(("NtClose", handle))
            return driver.close_status

        def init_unicode(em_, target, source):
            text = em_.read_wide_string(source)
            raw = text.encode("utf-16-le")
            em_.uc.mem_write(target, struct.pack("<HHI", len(raw), len(raw) + 2, source))

        def status_to_dos(em_, status):
            return NT_TO_DOS.get(status, 317)

        def create_event(em_, attributes, manual, initial, name):
            driver.calls.append(("CreateEventA", attributes, manual, initial, name))
            if driver.event_fails:
                em_.last_error = 1450
                return 0
            return EVENT_HANDLE

        def close_handle(em_, handle):
            driver.calls.append(("CloseHandle", handle))
            return 1

        services = {"NtCreateFile": (nt_create_file, 11), "NtDeviceIoControlFile": (nt_device_io_control, 10),
                    "NtWaitForSingleObject": (nt_wait, 3), "NtClose": (nt_close, 1),
                    "RtlInitUnicodeString": (init_unicode, 2), "RtlNtStatusToDosError": (status_to_dos, 1)}
        stubs = {}
        for name, (function, count) in services.items():
            em.handle("NTDLL.DLL!" + name, count)(function)
            stubs[name] = em._stub_for("NTDLL.DLL!" + name)
        em.handle("KERNEL32.DLL!CreateEventA", 4)(create_event)
        em.handle("KERNEL32.DLL!CloseHandle", 1)(close_handle)
        for name in ("EnterCriticalSection", "LeaveCriticalSection", "InitializeCriticalSection",
                     "DeleteCriticalSection"):
            em.handle("KERNEL32.DLL!" + name, 1)(lambda em_, lock: 0)

        # ExWsock resolves the native services through ExCore.
        @em.handle("EXCORE.DLL!ExCoreGetNtRoutine", 1)
        def get_nt_routine(em_, name):
            return stubs.get(em_.read_c_string(name).decode(), 0)


def options_block(em, options):
    """An ip_option_information: TTL, TOS, flags, size, data pointer."""
    if options is None:
        return 0
    ttl, tos, flags, data = options
    data_address = em.scratch(data) if data else 0
    return em.scratch(struct.pack("<BBBBI", ttl, tos, flags, len(data), data_address))


class Region:
    """A fixed caller buffer both implementations use in turn (same address,
    so pointers the parsers make compare equal)."""

    def __init__(self, em, size):
        self.address = em.allocate(size + 64)
        self.size = size

    def fill(self, em, data=b"", pad=0xCD):
        em.uc.mem_write(self.address, data + bytes([pad]) * (self.size + 64 - len(data)))


def run(em, driver, function, *arguments):
    driver.reset()
    try:
        result = em.call(function, *arguments, last_error=LAST_ERROR_MARK)
    except EmulationError as error:
        return ("emulation stopped: %s" % error,)
    return result, em.last_error, tuple(driver.calls)


def reply_bytes(replies, base_offset=0):
    """Driver-format replies: each 28 bytes, offsets relative to the reply."""
    blob = b""
    tail = b""
    for index, (address, status, rtt, data, ttl, tos, flags, options) in enumerate(replies):
        here = index * 28
        data_offset = len(replies) * 28 + len(tail) - here
        tail += data
        options_offset = len(replies) * 28 + len(tail) - here
        tail += options
        count = len(replies) if index == 0 else 0
        blob += struct.pack("<IIIHHIBBBBI", address, status, rtt, len(data), count, data_offset,
                            ttl, tos, flags, len(options), options_offset)
    return blob + tail


def compare(label, em, xp_function, ex_function, driver, region, arguments_for, setup=None):
    outcomes = []
    for function in (xp_function, ex_function):
        if setup:
            setup()
        region.fill(em)
        outcome = run(em, driver, function, *arguments_for())
        outcomes.append((outcome, em.read(region.address, region.size)))
    check(outcomes[0] == outcomes[1], "%s:\n   XP      %s\n   ExWsock %s" % (label, outcomes[0][0], outcomes[1][0])
          + ("" if outcomes[0][0] != outcomes[1][0] else "\n   (reply buffers differ)"))


def main():
    for path in (XP_IPHLPAPI, EXWSOCK):
        if not os.path.exists(path):
            print("SKIP: %s not found" % path)
            return 0
    em = PeEmulator()
    em.load(XP_IPHLPAPI)
    em.write_u32(XP_PLATFORM_GLOBAL, 0)
    em.load(EXWSOCK)
    driver = Driver(em)
    driver.serve()
    xp = lambda name: em.export(XP_IPHLPAPI, name)          # noqa: E731
    ex = lambda name: em.export(EXWSOCK, name)              # noqa: E731
    region = Region(em, 1024)
    rng = random.Random(20261209)

    # ---- opening and closing the device
    for status in (0, 0xC0000034, 0xC0000022 & 0xFFFFFFFF):
        driver.create_status = status
        for name in ("IcmpCreateFile", "Icmp6CreateFile"):
            compare("%s, NtCreateFile 0x%08X" % (name, status), em, xp(name), ex(name), driver, region,
                    lambda: ())
        compare("register_icmp, NtCreateFile 0x%08X" % status, em, xp("register_icmp"), ex("register_icmp"),
                driver, region, lambda: ())
    driver.create_status = 0
    for status in (0, 0xC0000008):
        driver.close_status = status
        compare("IcmpCloseHandle, NtClose 0x%08X" % status, em, xp("IcmpCloseHandle"), ex("IcmpCloseHandle"),
                driver, region, lambda: (DEVICE_HANDLE,))
    driver.close_status = 0

    # ---- IPv4 echo
    one_reply = [(0x0100007F, 0, 1, b"abcdefgh", 128, 0, 0, b"")]
    outcomes = [
        ("immediate success", (0, 0, reply_bytes(one_reply))),
        ("pending then success", (STATUS_PENDING, 0, reply_bytes(one_reply))),
        ("pending then failure", (STATUS_PENDING, 0xC00000B5, None)),
        ("immediate failure", (0xC000000D, 0xC000000D, None)),
        ("two replies", (0, 0, reply_bytes(one_reply + [(0x0200007F, 0, 3, b"xy", 64, 0x10, 2, b"\1\2\3")]))),
        ("no reply, timed out", (0, 0, struct.pack("<IIIHHIBBBBI", 0, 11010, 0, 0, 0, 0, 0, 0, 0, 0, 0))),
        ("no reply, negotiating IPsec", (0, 0, struct.pack("<IIIHHIBBBBI", 0, 11032, 0, 0, 0, 0, 0, 0, 0, 0, 0))),
        ("one reply, negotiating IPsec", (0, 0, struct.pack("<IIIHHIBBBBI", 0x0100007F, 11032, 0, 0, 1, 28,
                                                            0, 0, 0, 0, 28))),
    ]
    sizes = (0, 1, 3, 8, 32, 40)
    option_sets = (None, (32, 0, 0, b""), (1, 0x28, 2, b"\x94\x04\0\0"), (255, 0xFF, 0xFF, bytes(range(12))))
    reply_sizes = (0, 27, 28, 35, 36, 64, 200)
    for (label, ioctl), size, options, reply_size in itertools.product(outcomes, sizes, option_sets, reply_sizes):
        driver.ioctl = ioctl
        data = em.scratch(bytes(rng.randrange(256) for _ in range(size)) or b"\0")
        opts = options_block(em, options)
        compare("IcmpSendEcho %s, data %d, options %s, reply %d" % (label, size, options, reply_size), em,
                xp("IcmpSendEcho"), ex("IcmpSendEcho"), driver, region,
                lambda: (DEVICE_HANDLE, 0x0100007F, data, size, opts, region.address, reply_size, 4000))
        for event, apc in ((0, 0), (CALLER_EVENT, 0), (0, APC_ROUTINE), (CALLER_EVENT, APC_ROUTINE)):
            for misalign in (0, 3, 5):
                compare("IcmpSendEcho2 %s, data %d, options %s, reply %d, event %x apc %x, +%d"
                        % (label, size, options, reply_size, event, apc, misalign), em,
                        xp("IcmpSendEcho2"), ex("IcmpSendEcho2"), driver, region,
                        lambda: (DEVICE_HANDLE, event, apc, APC_CONTEXT, 0x0100007F, data, size, opts,
                                 region.address + misalign, reply_size, 4000))
    driver.event_fails = True
    driver.ioctl = outcomes[0][1]
    compare("IcmpSendEcho, CreateEventA fails", em, xp("IcmpSendEcho"), ex("IcmpSendEcho"), driver, region,
            lambda: (DEVICE_HANDLE, 0x0100007F, 0, 0, 0, region.address, 64, 4000))
    compare("IcmpSendEcho2, CreateEventA fails", em, xp("IcmpSendEcho2"), ex("IcmpSendEcho2"), driver, region,
            lambda: (DEVICE_HANDLE, 0, 0, 0, 0x0100007F, 0, 0, 0, region.address, 64, 4000))
    driver.event_fails = False

    # ---- the parser on its own
    for label, blob in (("one reply", reply_bytes(one_reply)),
                        ("three replies", reply_bytes(one_reply * 3)),
                        ("no reply", struct.pack("<IIIHHIBBBBI", 0, 11003, 0, 0, 0, 0, 0, 0, 0, 0, 0)),
                        ("IPsec, no reply", struct.pack("<IIIHHIBBBBI", 0, 11032, 0, 0, 0, 0, 0, 0, 0, 0, 0))):
        for size in (0, len(blob)):
            outcomes_here = []
            for function in (xp("IcmpParseReplies"), ex("IcmpParseReplies")):
                region.fill(em, blob)
                outcomes_here.append((run(em, driver, function, region.address, size),
                                      em.read(region.address, region.size)))
            check(outcomes_here[0] == outcomes_here[1], "IcmpParseReplies %s, size %d: XP %s, ExWsock %s"
                  % (label, size, outcomes_here[0][0], outcomes_here[1][0]))
        outcomes_here = [run(em, driver, function, 0, 64) for function in (xp("IcmpParseReplies"),
                                                                            ex("IcmpParseReplies"))]
        check(outcomes_here[0] == outcomes_here[1], "IcmpParseReplies NULL buffer")

    # ---- IPv6
    source = em.scratch(struct.pack("<HHI", 23, 0, 0) + bytes(16) + struct.pack("<I", 0))
    destination = em.scratch(struct.pack("<HHI", 23, 0, 0) + bytes(15) + b"\1" + struct.pack("<I", 0))
    for status, label in ((0, "success"), (11013, "hop limit"), (11032, "IPsec"), (11003, "unreachable")):
        reply6 = bytes(28) + struct.pack("<II", status, 1)
        for immediate, final in ((0, 0), (STATUS_PENDING, 0), (STATUS_PENDING, 0xC00000B5), (0xC000000D, 0)):
            driver.ioctl = (immediate, final, reply6)
            for size, reply_size, (event, apc) in itertools.product((0, 5, 32), (0, 35, 36, 44, 45, 128),
                                                                   ((0, 0), (CALLER_EVENT, 0), (0, APC_ROUTINE))):
                data = em.scratch(bytes(range(size)) or b"\0")
                opts = options_block(em, (rng.randrange(256), 0, rng.choice((0, 2)), b""))
                compare("Icmp6SendEcho2 %s 0x%x/0x%x data %d reply %d event %x apc %x"
                        % (label, immediate, final, size, reply_size, event, apc), em,
                        xp("Icmp6SendEcho2"), ex("Icmp6SendEcho2"), driver, region,
                        lambda: (DEVICE_HANDLE, event, apc, APC_CONTEXT, source, destination, data, size, opts,
                                 region.address, reply_size, 2000))
        for size in (0, 64):
            outcomes_here = []
            for function in (xp("Icmp6ParseReplies"), ex("Icmp6ParseReplies")):
                region.fill(em, reply6)
                outcomes_here.append((run(em, driver, function, region.address, size),
                                      em.read(region.address, region.size)))
            check(outcomes_here[0] == outcomes_here[1], "Icmp6ParseReplies %s size %d: XP %s, ExWsock %s"
                  % (label, size, outcomes_here[0][0], outcomes_here[1][0]))

    # ---- do_echo_req / do_echo_rep
    statuses = [0, 11010, 11002, 11003, 11032, 11004, 11013, 11014, 11015, 11012, 11007, 11001, 11009, 11018,
                11050, 11005, 10999, 87]
    for status, data_size, capacity, option_room, dont_fragment, ttl in itertools.product(
            statuses, (0, 4, 16), (0, 4, 64), (0, 2, 40), (0, 1), (0, 9)):
        reply = struct.pack("<IIIHHIBBBBI", 0x0100007F, status, 2, data_size, 1, 28, 33, 0x5A,
                            2 if dont_fragment else 0, 3, 28 + data_size) + bytes(range(data_size)) + b"\x07\x08\x09"
        results = []
        for request, collect in ((xp("do_echo_req"), xp("do_echo_rep")), (ex("do_echo_req"), ex("do_echo_rep"))):
            driver.ioctl = (0, 0, reply) if status != 87 else (0xC000000D, 0xC000000D, None)
            data = em.scratch(bytes(range(16)))
            optdata = em.scratch(b"\1\1\1\1")
            queued = run(em, driver, request, DEVICE_HANDLE, 0x0100007F, data, data_size, optdata, 4,
                         dont_fragment, ttl, 5, 3)
            outputs = em.scratch(bytes(4 * 7) + struct.pack("<I", option_room))
            out_data = em.scratch(64)
            out_options = em.scratch(64)
            answer = run(em, driver, collect, DEVICE_HANDLE, out_data, capacity, outputs, outputs + 4,
                         outputs + 8, outputs + 12, outputs + 16, out_options, outputs + 28)
            again = run(em, driver, collect, DEVICE_HANDLE, out_data, capacity, outputs, outputs + 4,
                        outputs + 8, outputs + 12, outputs + 16, out_options, outputs + 28)
            results.append((queued, answer, em.read(outputs, 32), em.read(out_data, 16),
                            em.read(out_options, 8), again))
        check(results[0] == results[1], "do_echo_req/rep status %d data %d room %d options %d df %d ttl %d:"
              "\n   XP      %s\n   ExWsock %s" % (status, data_size, capacity, option_room, dont_fragment, ttl,
                                                  results[0][:2], results[1][:2]))
    # several handles queued: each reply goes back to its own handle, in turn
    sequences = []
    for request, collect in ((xp("do_echo_req"), xp("do_echo_rep")), (ex("do_echo_req"), ex("do_echo_rep"))):
        seen = []
        for handle in (0x11, 0x22, 0x33, 0x22):
            driver.ioctl = (0, 0, struct.pack("<IIIHHIBBBBI", handle, 0, 1, 1, 1, 28, 1, 0, 0, 0, 29) +
                            bytes([handle]))
            run(em, driver, request, handle, handle, em.scratch(b"\0"), 1, 0, 0, 0, 0, 0, 0)
        for handle in (0x22, 0x11, 0x33, 0x22, 0x22, 0x44):
            out_data = em.scratch(4)
            outputs = em.scratch(32)
            answer = run(em, driver, collect, handle, out_data, 4, outputs, outputs + 4, outputs + 8,
                         outputs + 12, outputs + 16, 0, outputs + 28)
            seen.append((answer[:2], em.read(out_data, 1)))
        sequences.append(seen)
    check(sequences[0] == sequences[1], "do_echo queue order: XP %s, ExWsock %s" % tuple(sequences))

    print("%d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
