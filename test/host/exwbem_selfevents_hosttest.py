#!/usr/bin/env python3
"""
exwbem_selfevents_hosttest.py -- the events with which WMI's service tells about itself, on
their way from where something happens to those who listen
(modules/exwbem/exwbem_selfevents.c), on the build host.

exwbem_selfevents_hostdriver.c has the module in a model of Windows and WMI, and says what is
wrong. It runs under AddressSanitizer and UndefinedBehaviorSanitizer, and once more under
ThreadSanitizer: the events are written down by any of the service's threads and given out by
one of the module's.

  * An event is written down only when somebody listens to its class, or to one above it.
  * The events come in their order. One of which it is not known yet whether it has happened
    keeps those behind it back until that is said, or for a second; one that has not happened
    never comes, nor one whose object is not there any more.
  * The thread is there as long as there is a query, and when the event system has a new object
    of the provider the events are that one's.
  * From many threads at once each one's events come once, in their order.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_selfevents_hosttest.py [--rounds N] [--seed N]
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
    parser.add_argument("--rounds", type=int, default=3000)
    parser.add_argument("--seed", type=int, default=2000)
    arguments = parser.parse_args()
    run_threaded_driver("exwbem_selfevents", os.path.join(HOST_FOLDER, "exwbem_selfevents_hostdriver.c"), (MODULE_FOLDER, HOST_FOLDER),
                        (arguments.rounds, arguments.seed))
    return report()


if __name__ == "__main__":
    sys.exit(main())
