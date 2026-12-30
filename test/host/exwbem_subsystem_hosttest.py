#!/usr/bin/env python3
"""
exwbem_subsystem_hosttest.py -- who begins to listen to WMI's events and who ends, in front of
the event system of WMI's service (modules/exwbem/exwbem_subsystem.c), on the build host.

exwbem_subsystem_hostdriver.c has the module in front of a model of Windows 2000's event
system, and says what is wrong. It runs under AddressSanitizer and UndefinedBehaviorSanitizer,
and once more under ThreadSanitizer: eight programs begin and end at once, and some are ended.

  * A program hears why nothing begins once, and it is Windows XP's reason: the event system
    tells its sink the error itself before it returns it.
  * What ends somebody's listening, and what other threads say, goes on to him at once.
  * Whatever happens, every sink is let go, also without memory, without a thread, and when the
    service ends.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_subsystem_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, report, run_threaded_driver    # noqa: E402

HOST_FOLDER = os.path.join(ROOT, "test", "host")
MODULE_FOLDER = os.path.join(ROOT, "modules", "exwbem")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=2000)
    arguments = parser.parse_args()
    run_threaded_driver("exwbem_subsystem", os.path.join(HOST_FOLDER, "exwbem_subsystem_hostdriver.c"), (MODULE_FOLDER, HOST_FOLDER),
                        (arguments.rounds, arguments.seed))
    return report()


if __name__ == "__main__":
    sys.exit(main())
