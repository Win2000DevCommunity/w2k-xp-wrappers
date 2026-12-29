#!/usr/bin/env python3
"""
exwmiprv_objectblock_hosttest.py -- WMI objects as other computers send them, looked
through before Windows 2000's WMI reads them (modules/exwmiprv/exwmiprv_objectblock.c),
on the build host.

The source, built 32-bit under AddressSanitizer and UndefinedBehaviorSanitizer, judges
objects made by chance, cut short and changed; what it takes is read the way Windows
2000 reads it, by a reader that believes everything. See
test/host/exwmiprv_objectblock_hostdriver.c.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwmiprv_objectblock_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

HOST_FOLDER = os.path.join(ROOT, "modules", "exwmiprv")
SOURCES = [
    os.path.join(ROOT, "test", "host", "exwmiprv_objectblock_hostdriver.c"),
    os.path.join(HOST_FOLDER, "exwmiprv_objectblock.c"),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=3000)
    parser.add_argument("--seed", type=int, default=20261229)
    arguments = parser.parse_args()

    driver = temporary_path("exwmiprv_objectblock_hostdriver")
    build_driver(driver, SOURCES, include_dirs=(HOST_FOLDER,), target_32bit=True,
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function"))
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
