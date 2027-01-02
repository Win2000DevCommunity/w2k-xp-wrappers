#!/usr/bin/env python3
"""
excore_redirect_hosttest.py -- ExCoreRedirectImport (core/excore.c) when several threads come at
once, on the build host.

Every module of ExWrapper's that goes between a DLL and what it imports does it with this one
function, and some are asked again after each LoadLibrary, by whatever thread loads a DLL. If a
second thread took the replacement for the original, the replacement would call itself until the
stack is used up; and if it made the page read-only while the first one is about to write, the
program would end there. excore_redirect_hostdriver.c has four threads redirect two slots of one
page, which is really write-protected, and a fifth one call through them. It runs with the target's
32 bits, as it is and under AddressSanitizer and UndefinedBehaviorSanitizer.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/excore_redirect_hosttest.py [--rounds N]
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

NAME = "excore_redirect"
DRIVER = os.path.join(ROOT, "test", "host", NAME + "_hostdriver.c")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=20000)
    arguments = parser.parse_args()
    for variant, sanitizers in (("plain", None), ("memory", "address,undefined")):
        program = temporary_path("%s_%s" % (NAME, variant))
        build_driver(program, [DRIVER], include_dirs=(os.path.join(ROOT, "include"),), sanitizers=sanitizers, target_32bit=True,
                     libraries=("-lpthread",),
                     extra_flags=("-DEXCORE_HOSTED", "-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes"))
        completed = subprocess.run([program, str(arguments.rounds)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900)
        passed = 0
        for line in completed.stdout.decode(errors="replace").splitlines():
            if line.startswith("FAIL "):
                check(False, "%s: %s" % (variant, line[5:]))
            elif line.startswith("RESULT "):
                total, failed = (int(number) for number in line.split()[1:3])
                passed = total - failed
        check(passed != 0 and completed.returncode == 0, "%s: the driver ran to its end: %d checks passed" % (variant, passed),
              "exit status %d; %s" % (completed.returncode, completed.stderr.decode(errors="replace")[-3000:]))
    return report()


if __name__ == "__main__":
    sys.exit(main())
