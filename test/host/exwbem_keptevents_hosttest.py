#!/usr/bin/env python3
"""
exwbem_keptevents_hosttest.py -- a filter's events while WMI's providers are asked about it
(modules/exwbem/exwbem_keptevents.c), on the build host.

exwbem_keptevents_hostdriver.c has the module in a model of Windows 2000's event system, in
which classes change all the time, and says what is wrong. It runs under AddressSanitizer and
UndefinedBehaviorSanitizer, and once more under ThreadSanitizer: three providers give events to
three filters, each on a thread of its own, and two threads change classes.

  * The model without the module loses events, as Windows 2000 does.
  * With it each filter gets every event, once, those of one provider in the order in which they
    were given, and with the time at which they came.
  * Nothing goes on before every provider has answered; nobody gets what has been kept for a
    filter that is switched off, or that the providers admit to nothing.
  * There is an end to how much is kept; without memory an event is lost and the next one is not;
    a filter can go at any time, and nothing is left of it.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_keptevents_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, check, report, run_threaded_driver, temporary_path    # noqa: E402

NAME = "exwbem_keptevents"
HOST_FOLDER = os.path.join(ROOT, "test", "host")
INCLUDE_FOLDERS = (os.path.join(ROOT, "modules", "exwbem"), HOST_FOLDER)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=150)
    parser.add_argument("--seed", type=int, default=2027)
    arguments = parser.parse_args()
    run_threaded_driver(NAME, os.path.join(HOST_FOLDER, NAME + "_hostdriver.c"), INCLUDE_FOLDERS, (arguments.rounds, arguments.seed))
    completed = subprocess.run([temporary_path(NAME + "_memory"), "alone", str(arguments.seed)], stdout=subprocess.PIPE, timeout=600)
    said = completed.stdout.decode(errors="replace").split()
    check(len(said) == 2 and said[0] == "LOST" and int(said[1]) > 100, "the model of Windows 2000 alone loses events, as Windows 2000 does: %s" % said)
    return report()


if __name__ == "__main__":
    sys.exit(main())
