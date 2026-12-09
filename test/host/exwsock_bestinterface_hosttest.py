#!/usr/bin/env python3
"""
exwsock_bestinterface_hosttest.py -- verify ExWsock's GetBestInterfaceEx
(modules/exwsock/exwsock_bestinterface.c), Windows XP's protocol-independent
GetBestInterface for Windows 2000, on the build host.

The module source is compiled 32-bit under AddressSanitizer +
UndefinedBehaviorSanitizer with test/host/exwsock_bestinterface_hostdriver.c,
which fakes iphlpapi's GetBestInterface (recording what it is asked) and the
pointer probes. What is checked is Windows XP SP3's own behaviour
(iphlpapi.dll 5.1.2600.5512, GetBestInterfaceEx at 0x76d6a35b):

  * an address that cannot be read for 16 bytes: ERROR_INVALID_PARAMETER,
    nothing asked of iphlpapi;
  * AF_INET: Windows 2000's GetBestInterface with sin_addr and the caller's
    own index pointer (NULL too: GetBestInterface answers for it), its result
    returned unchanged;
  * AF_INET6: readable for 28 bytes or ERROR_INVALID_PARAMETER; an
    IPv4-mapped address (::ffff:a.b.c.d, exactly ten zero bytes and 0xFFFF)
    goes to GetBestInterface with its IPv4 part; any other IPv6 address is
    ERROR_NOT_SUPPORTED (no IPv6 stack) with a writable index pointer and
    ERROR_INVALID_PARAMETER without one; the index is never written then;
  * any other family: ERROR_INVALID_PARAMETER;
  * iphlpapi.dll that cannot be loaded: ERROR_NOT_SUPPORTED for IPv4, as XP's
    GetBestInterface answers without an IPv4 stack.

Usage:  python3 test/host/exwsock_bestinterface_hosttest.py   (exit status 0 = all pass)
"""
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, HERE, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exwsock_bestinterface_hostdriver")
ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER = 50, 87
AF_INET, AF_INET6 = 2, 23


def build():
    build_driver(DRIVER, [os.path.join(HERE, "exwsock_bestinterface_hostdriver.c"),
                          os.path.join(ROOT, "modules", "exwsock", "exwsock_bestinterface.c")],
                 target_32bit=True, extra_flags=["-fshort-wchar"])


def sockaddr_in(address):
    return struct.pack("<HH", AF_INET, 0x5000) + bytes(address) + bytes(8)


def sockaddr_in6(address):
    return struct.pack("<HHI", AF_INET6, 0x5000, 0) + bytes(address) + struct.pack("<I", 0)


class Driver:
    def __init__(self, *arguments):
        self.process = subprocess.Popen([DRIVER] + list(arguments), stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True, bufsize=1)

    def call(self, address, readable=None, index="ok"):
        hex_address = "null" if address is None else address.hex()
        readable = len(address) if readable is None and address is not None else (readable or 0)
        self.process.stdin.write("call %s %d %s\n" % (hex_address, readable, index))
        self.process.stdin.flush()
        reply = self.process.stdout.readline().split()
        return {word.split("=")[0]: word.split("=")[1] for word in reply}

    def close(self):
        self.process.stdin.close()
        check(self.process.wait() == 0, "driver exits cleanly (no sanitizer finding)")


def expect(reply, label, result, called=None, address=None, index=None, out=None):
    ok = reply.get("result") == str(result)
    if called is not None:
        ok = ok and reply.get("called") == str(called)
    if address is not None:
        ok = ok and reply.get("address") == "%08x" % address
    if index is not None:
        ok = ok and reply.get("index") == index
    if out is not None:
        ok = ok and reply.get("out") == "%08x" % out
    check(ok, label, str(reply))


def main():
    build()
    driver = Driver()
    loopback, remote = [127, 0, 0, 1], [192, 0, 2, 77]
    # the address itself
    expect(driver.call(None), "NULL address", ERROR_INVALID_PARAMETER, called=0)
    expect(driver.call(sockaddr_in(loopback), readable=15), "address readable for 15 bytes only",
           ERROR_INVALID_PARAMETER, called=0)
    # IPv4: GetBestInterface with sin_addr (network order) and the caller's index pointer
    expect(driver.call(sockaddr_in(remote)), "AF_INET: GetBestInterface's answer", 0, called=1,
           address=0x4D0200C0, index="same", out=0x10C0)
    expect(driver.call(sockaddr_in(loopback), index="null"), "AF_INET with no index: GetBestInterface decides",
           ERROR_INVALID_PARAMETER, called=1, address=0x0100007F, index="null")
    expect(driver.call(sockaddr_in(loopback), index="readonly"),
           "AF_INET with an unwritable index: handed to GetBestInterface as it is", 0, called=1,
           address=0x0100007F, index="same")
    # IPv6
    mapped = [0] * 10 + [0xFF, 0xFF] + remote
    expect(driver.call(sockaddr_in6(mapped)), "AF_INET6 ::ffff:192.0.2.77 -> GetBestInterface(192.0.2.77)", 0,
           called=1, address=0x4D0200C0, index="same", out=0x10C0)
    expect(driver.call(sockaddr_in6(mapped), index="null"), "IPv4-mapped with no index: GetBestInterface decides",
           ERROR_INVALID_PARAMETER, called=1, index="null")
    loopback6 = [0] * 15 + [1]
    expect(driver.call(sockaddr_in6(loopback6)), "AF_INET6 ::1: no IPv6 stack", ERROR_NOT_SUPPORTED, called=0,
           out=0xDEADBEEF)
    expect(driver.call(sockaddr_in6(loopback6), index="null"), "AF_INET6 ::1 with no index",
           ERROR_INVALID_PARAMETER, called=0)
    expect(driver.call(sockaddr_in6(loopback6), index="readonly"), "AF_INET6 ::1 with an unwritable index",
           ERROR_INVALID_PARAMETER, called=0)
    for label, address in (("::fffe:a.b.c.d", [0] * 10 + [0xFF, 0xFE] + remote),
                           ("::1:ffff:a.b.c.d", [0] * 9 + [1, 0xFF, 0xFF] + remote),
                           ("::a.b.c.d (IPv4-compatible)", [0] * 12 + remote),
                           ("2001:db8::1", [0x20, 0x01, 0x0D, 0xB8] + [0] * 11 + [1])):
        expect(driver.call(sockaddr_in6(address)), "AF_INET6 %s is not IPv4-mapped" % label, ERROR_NOT_SUPPORTED,
               called=0)
    expect(driver.call(sockaddr_in6(mapped), readable=27), "AF_INET6 readable for 27 bytes only",
           ERROR_INVALID_PARAMETER, called=0)
    expect(driver.call(sockaddr_in6(mapped)[:16] + bytes(12), readable=16), "AF_INET6 in a 16-byte buffer",
           ERROR_INVALID_PARAMETER, called=0)
    # other families
    for family in (0, 1, 6, 17, 22, 24, 0x102):
        address = struct.pack("<H", family) + bytes(26)
        expect(driver.call(address), "family %d" % family, ERROR_INVALID_PARAMETER, called=0)
    driver.close()

    # without iphlpapi there is no IPv4 stack to ask
    driver = Driver("noiphlpapi")
    expect(driver.call(sockaddr_in(loopback)), "no iphlpapi: AF_INET is ERROR_NOT_SUPPORTED", ERROR_NOT_SUPPORTED,
           called=0, out=0xDEADBEEF)
    expect(driver.call(sockaddr_in6(loopback6)), "no iphlpapi: AF_INET6 ::1 as before", ERROR_NOT_SUPPORTED,
           called=0)
    driver.close()
    return report()


if __name__ == "__main__":
    sys.exit(main())
