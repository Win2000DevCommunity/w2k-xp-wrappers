#!/usr/bin/env python3
"""
exwmiprv_eventdata_hosttest.py -- WMI events of programs that do not use COM, on
their way from the program (modules/exncobjapi: ncobjapi.dll) to the provider host
(modules/exwmiprv/exwmiprv_eventdata.c), on the build host.

The host runs as the system, the program need not: whatever comes out of the pipe is
looked at before it is used. Both ends' own sources, built 32-bit under
AddressSanitizer and UndefinedBehaviorSanitizer, stand face to face in
test/host/exwmiprv_eventdata_hostdriver.c, which says what is checked: events of
chance arrive as they were sent; blocks cut short, changed or made to do harm are
refused or do none; nothing is lost when there is no memory.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwmiprv_eventdata_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER_SOURCE = os.path.join(ROOT, "test", "host", "exwmiprv_eventdata_hostdriver.c")
LIBRARY_FOLDER = os.path.join(ROOT, "modules", "exncobjapi")
HOST_FOLDER = os.path.join(ROOT, "modules", "exwmiprv")
SOURCES = [
    DRIVER_SOURCE,
    os.path.join(LIBRARY_FOLDER, "exncobjapi.c"),
    os.path.join(LIBRARY_FOLDER, "exncobjapi_data.c"),
    os.path.join(HOST_FOLDER, "exwmiprv_eventdata.c"),
    os.path.join(ROOT, "core", "exformat.c"),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=400)
    parser.add_argument("--seed", type=int, default=20261229)
    arguments = parser.parse_args()

    driver = temporary_path("exwmiprv_eventdata_hostdriver")
    build_driver(driver, SOURCES, include_dirs=(LIBRARY_FOLDER, HOST_FOLDER), target_32bit=True,
                 # Windows' wide characters have 16 bits; exformat.c's floating point is written for clang.
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-DEXFORMAT_NO_FLOATING_POINT", "-Wno-unused-function"))
    completed = subprocess.run([driver, str(arguments.rounds), str(arguments.seed)], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=1800)
    passed, failed = 0, 0
    for line in completed.stdout.decode(errors="replace").splitlines():
        if line.startswith("FAIL "):
            check(False, line[5:])
        elif line.startswith("RESULT "):
            total, failed = (int(number) for number in line.split()[1:3])
            passed = total - failed
    for _ in range(passed):
        check(True, "the driver's")
    check(passed != 0 and completed.returncode == 0,
          "the driver ran to its end (sanitizers silent, exit status 0)",
          "exit status %d; %s" % (completed.returncode, completed.stderr.decode(errors="replace")[-3000:]))
    return report()


if __name__ == "__main__":
    sys.exit(main())
