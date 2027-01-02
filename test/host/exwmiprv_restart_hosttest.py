#!/usr/bin/env python3
"""
exwmiprv_restart_hosttest.py -- WMI's service started again after its libraries have been
registered anew (modules/exwmiprv/exwmiprv_restart.c), on the build host.

exwmiprv_restart_hostdriver.c has the unit in a model of the registry, the service controller and
the service's process, whose clock its waits turn on. In thirteen cases -- nothing has changed; the
event system, the locator or both have; the service is starting, does not run, refuses to stop,
takes its time, never ends -- it is stopped and started exactly when it should be, never before its
process is gone, and no handle stays open. Under AddressSanitizer and UndefinedBehaviorSanitizer,
with the target's 32 bits.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwmiprv_restart_hosttest.py
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

NAME = "exwmiprv_restart"
HOST_FOLDER = os.path.join(ROOT, "test", "host")


def main():
    program = temporary_path(NAME + "_driver")
    build_driver(program, [os.path.join(HOST_FOLDER, NAME + "_hostdriver.c")],
                 include_dirs=(os.path.join(ROOT, "modules", "exwmiprv"), os.path.join(ROOT, "modules", "exwbem")), target_32bit=True,
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes"))
    completed = subprocess.run([program], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    passed = 0
    for line in completed.stdout.decode(errors="replace").splitlines():
        if line.startswith("FAIL "):
            check(False, line[5:])
        elif line.startswith("RESULT "):
            total, failed = (int(number) for number in line.split()[1:3])
            passed = total - failed
    for _ in range(passed):
        check(True, "the driver's")
    check(passed != 0 and completed.returncode == 0, "the driver ran to its end (sanitizers silent)",
          "exit status %d; %s" % (completed.returncode, completed.stderr.decode(errors="replace")[-3000:]))
    return report()


if __name__ == "__main__":
    sys.exit(main())
