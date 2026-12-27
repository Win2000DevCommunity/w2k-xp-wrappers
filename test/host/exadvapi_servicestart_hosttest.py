#!/usr/bin/env python3
"""
exadvapi_servicestart_hosttest.py -- the service controller that serves programs
while it is still starting the automatic services
(modules/exadvapi/exadvapi_servicestart.c, DEFERRED_LOWLEVEL.md "The service
controller serves programs while Windows starts") on the build host.

services.exe is the one process of Windows that must not make a mistake -- when
it ends, the machine goes down --, so its part of ExWrapper is held to account
here before it runs there: the module's own source, built 32-bit (services.exe's
records hold) under AddressSanitizer and UndefinedBehaviorSanitizer, inside a
model of Windows 2000's service controller with real threads
(test/host/exadvapi_servicestart_hostdriver.c says how the model is made).

What is held to account:
  * recognition: the controller's interface is registered with the two start
    routines and nothing else changed; another interface, a start routine that
    differs in one byte, another program named services.exe are left alone;
  * the scenes the module describes, one by one: which requests join the
    automatic start, which go Windows 2000's way, and what each is answered;
  * rounds of chance: another set of services every time -- load order groups,
    dependencies, slow, failing, disabled and deleted ones -- and up to 43
    programs that ask for them while the automatic start is going on. Every
    request returns with the controller's answer; no service is started twice,
    before what it needs, or, if automatic, before its group has its turn;
    no request is left behind; every automatic service starts as ever;
  * the announcements to the Server service: a busy one holds the controller up
    for a moment only, the newest value arrives, a refusal is reported.

With --services-exe FILE[:RVA] (a lab's own services.exe files, never part of
this repository) the start routine of each is shown to the module, too: RVA is
its RStartServiceW, found through the interface's table when it is not given.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exadvapi_servicestart_hosttest.py [--rounds N] [--seed N]
                                                            [--services-exe FILE]...
"""
import argparse
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER_SOURCE = os.path.join(ROOT, "test", "host", "exadvapi_servicestart_hostdriver.c")

SERVICE_CONTROLLER_INTERFACE = bytes.fromhex("81bb7a364498f135ad3298f038001003")
OPERATION_START_SERVICE_W = 19
START_ROUTINE_BYTES = 0x100


def start_routine_of(path):
    """The first bytes of RStartServiceW in a services.exe, found as the module finds it."""
    with open(path, "rb") as stream:
        data = stream.read()
    header = struct.unpack_from("<I", data, 0x3C)[0]
    section_count, optional_size = struct.unpack_from("<H", data, header + 6)[0], struct.unpack_from("<H", data, header + 20)[0]
    image_base = struct.unpack_from("<I", data, header + 24 + 28)[0]
    sections = [struct.unpack_from("<IIII", data, header + 24 + optional_size + 40 * index + 8) for index in range(section_count)]

    def offset_of(address):
        rva = address - image_base
        for virtual_size, virtual_address, raw_size, raw_offset in sections:
            if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
                return rva - virtual_address + raw_offset
        raise ValueError("%s: no section holds %#x" % (path, address))

    interface = data.index(SERVICE_CONTROLLER_INTERFACE) - 4                  # RPC_SERVER_INTERFACE.InterfaceId
    server_routines = struct.unpack_from("<I", data, interface + 0x3C)[0]     # .InterpreterInfo
    table = struct.unpack_from("<I", data, offset_of(server_routines) + 4)[0]  # MIDL_SERVER_INFO.DispatchTable
    routine = struct.unpack_from("<I", data, offset_of(table) + 4 * OPERATION_START_SERVICE_W)[0]
    return data[offset_of(routine):offset_of(routine) + START_ROUTINE_BYTES]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=150)
    parser.add_argument("--seed", type=int, default=20261227)
    parser.add_argument("--services-exe", action="append", default=[], metavar="FILE")
    arguments = parser.parse_args()

    driver = temporary_path("exadvapi_servicestart_hostdriver")
    build_driver(driver, [DRIVER_SOURCE], target_32bit=True, libraries=("-lpthread",),
                 # Windows' wide characters have 16 bits; the module's imports are functions of the driver.
                 extra_flags=("-fshort-wchar", "-finput-charset=UTF-8", "-Wno-unused-function"))
    routines = []
    for index, path in enumerate(arguments.services_exe):
        routine_file = temporary_path("servicestart_routine_%d" % index)
        with open(routine_file, "wb") as stream:
            stream.write(start_routine_of(path))
        routines.append(routine_file)

    completed = subprocess.run([driver, str(arguments.rounds), str(arguments.seed)] + routines,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600 + 2 * arguments.rounds)
    reported = False
    for line in completed.stdout.decode(errors="replace").splitlines():
        if line.startswith("PASS "):
            check(True, line[5:])
        elif line.startswith("FAIL "):
            check(False, line[5:])
        elif line.startswith("RESULT "):
            reported = True
    check(reported and completed.returncode == 0,
          "the driver ran to its end (sanitizers silent, exit status 0)",
          "exit status %d; %s" % (completed.returncode, completed.stderr.decode(errors="replace")[-3000:]))
    return report()


if __name__ == "__main__":
    sys.exit(main())
