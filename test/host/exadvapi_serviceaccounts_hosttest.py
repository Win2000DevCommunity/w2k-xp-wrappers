#!/usr/bin/env python3
"""
exadvapi_serviceaccounts_hosttest.py -- services that run as LocalService and
NetworkService (modules/exadvapi/exadvapi_serviceaccounts.c, DEFERRED_LOWLEVEL.md B33)
on the build host.

The module's own source runs, built 32-bit, on a model of Windows 2000's service
controller (test/host/exadvapi_serviceaccounts_hostdriver.c) under AddressSanitizer and
UndefinedBehaviorSanitizer. Programs of chance make, change, read, start and remove
services with every spelling of the accounts' names, through the W and the A functions;
each answer has to be the one Windows XP's controller gives, whose rules the driver has
in terms of accounts:

  * a service can be made and changed with the names Windows XP takes, and no others;
  * the account a service has already needs no password, another one does;
  * the settings read back have the name Windows XP documents, the other texts whole,
    and the size asked for is enough -- the block given is exactly that large;
  * the first start works, and every later one, whatever the service was before.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exadvapi_serviceaccounts_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER_SOURCE = os.path.join(ROOT, "test", "host", "exadvapi_serviceaccounts_hostdriver.c")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=60000)
    parser.add_argument("--seed", type=int, default=20261230)
    arguments = parser.parse_args()
    driver = temporary_path("exadvapi_serviceaccounts_hostdriver")
    build_driver(driver, [DRIVER_SOURCE], include_dirs=[os.path.join(ROOT, "modules", "exadvapi")], target_32bit=True,
                 extra_flags=("-fshort-wchar", "-fms-extensions"))
    for seed in range(arguments.seed, arguments.seed + 4):
        completed = subprocess.run([driver, str(arguments.rounds), str(seed)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900)
        passed = 0
        for line in completed.stdout.decode(errors="replace").splitlines():
            if line.startswith("FAIL "):
                check(False, "seed %d: %s" % (seed, line[5:]))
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
