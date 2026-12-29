#!/usr/bin/env python3
"""
exadvapi_serviceevents_hosttest.py -- what the service controller tells WMI about its
services (modules/exadvapi/exadvapi_serviceevents.c, DEFERRED_LOWLEVEL.md A34) on the
build host.

The module works inside services.exe, the one process of Windows that must not make a
mistake. Its own source, built 32-bit, runs here in a model of the controller
(test/host/exadvapi_serviceevents_hostdriver.c) under AddressSanitizer and
UndefinedBehaviorSanitizer, and once more under ThreadSanitizer.

What is held to account:
  * every message of Windows 2000's controller becomes the event Windows XP has for it,
    with the values in their places; the log gets what it always got;
  * what a program tells a service, and by whom; a service's new state, after the
    automatic start and before what the controller says about it; a service whose user
    cannot log on, by its name;
  * the words of a French, a German and a Polish Windows, one that lacks some of them,
    and an English one, whose words are Windows XP's;
  * the controller never waits: with a WMI that hangs, no memory, no thread, no
    ncobjapi.dll; from many threads at once each one's reports arrive in their order.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exadvapi_serviceevents_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER_SOURCE = os.path.join(ROOT, "test", "host", "exadvapi_serviceevents_hostdriver.c")
LANGUAGES = {
    "0": "English, without the console's file", "1": "French, without user32.dll", "0x0409": "English",
    "0x040C": "French", "0x0407": "German", "0x0415": "Polish, without some of the words",
}


def run(driver, language, arguments, description):
    completed = subprocess.run([driver, language, str(arguments.rounds), str(arguments.seed)], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=900)
    passed = 0
    for line in completed.stdout.decode(errors="replace").splitlines():
        if line.startswith("FAIL "):
            check(False, description + ": " + line[5:])
        elif line.startswith("     "):
            print(line)
        elif line.startswith("RESULT "):
            total, failed = (int(number) for number in line.split()[1:3])
            passed = total - failed
    for _ in range(passed):
        check(True, "the driver's")
    check(passed != 0 and completed.returncode == 0,
          description + ": the driver ran to its end (sanitizers silent, exit status 0)",
          "exit status %d; %s" % (completed.returncode, completed.stderr.decode(errors="replace")[-3000:]))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=20261229)
    arguments = parser.parse_args()

    # Windows' wide characters have 16 bits; a routine's address is a number in 32 bits.
    flags = ("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-pointer-to-int-cast")
    driver = temporary_path("exadvapi_serviceevents_hostdriver")
    build_driver(driver, [DRIVER_SOURCE], target_32bit=True, libraries=("-lpthread",), extra_flags=flags)
    for language, description in LANGUAGES.items():
        run(driver, language, arguments, description)

    # ThreadSanitizer has no 32-bit version. The controller's records have other sizes in 64
    # bits, which nobody here minds: only the checks of their offsets have to go.
    driver = temporary_path("exadvapi_serviceevents_threads")
    build_driver(driver, [DRIVER_SOURCE], sanitizers="thread", libraries=("-lpthread",),
                 extra_flags=flags + ("-Wno-int-to-pointer-cast", "-D_Static_assert(condition,text)="))
    run(driver, "0x040C", arguments, "French, under ThreadSanitizer")
    return report()


if __name__ == "__main__":
    sys.exit(main())
