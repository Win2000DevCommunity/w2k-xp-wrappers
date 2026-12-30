#!/usr/bin/env python3
"""
exsvcauth_sessions_hosttest.py -- many logons of LocalService and NetworkService at once
(modules/exsvcauth/exsvcauth.c, DEFERRED_LOWLEVEL.md B33) on the build host.

The package works inside lsass.exe. Its own source runs here in a model of Windows 2000's
LSA and of the kernel's logon sessions (test/host/exsvcauth_sessions_hostdriver.c), with
eight threads that are the services: 32-bit under AddressSanitizer and
UndefinedBehaviorSanitizer, and once more under ThreadSanitizer.

What is held to account: every service of an account starts, whichever others run or have
just ended; the account's logon session and its names in the LSA stay for good, also after
logons that were refused, and are those LookupAccountSid gives; no two logons put their
names into the LSA's record at the same time, a program's LogonUser among the service
controller's; with no memory or no token there is an error and nothing else, and the next
logon works; nothing of the LSA's memory is lost.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exsvcauth_sessions_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, report, run_threaded_driver    # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=500)
    parser.add_argument("--seed", type=int, default=20261230)
    arguments = parser.parse_args()
    run_threaded_driver("exsvcauth_sessions", os.path.join(ROOT, "test", "host", "exsvcauth_sessions_hostdriver.c"),
                        [os.path.join(ROOT, "modules", "exsvcauth")], [arguments.rounds, arguments.seed])
    return report()


if __name__ == "__main__":
    sys.exit(main())
