#!/usr/bin/env python3
"""
exwbem_calls_hosttest.py -- the calls of programs as they arrive in WMI's service
(modules/exwbem/exwbem_calls.c), on the build host.

exwbem_calls_hostdriver.c has the module in front of a model of Windows 2000's namespace,
and says what is wrong. It runs under AddressSanitizer and UndefinedBehaviorSanitizer, and once
more under ThreadSanitizer: eight programs ask at once, some with one context.

  * A query for events that is refused: the model loses the event system's answer when the
    service's thread is quicker than the calling one, as Windows 2000 does; the program learns
    it all the same, and gets no enumerator.
  * What the event system asks itself meanwhile, and what others are told at the same moment,
    is not taken for it.
  * What a program has put into its context arrives; a context of another kind and a call
    without memory go on as they are.
  * A query with LIKE is asked as another one, and its answers go through what is made for
    them; the end of a call that has ended already is no error.
  * The other methods pass on what they get.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_calls_hosttest.py [--rounds N] [--seed N]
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
    parser.add_argument("--rounds", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=2000)
    arguments = parser.parse_args()
    run_threaded_driver("exwbem_calls", os.path.join(HOST_FOLDER, "exwbem_calls_hostdriver.c"), (MODULE_FOLDER, HOST_FOLDER),
                        (arguments.rounds, arguments.seed))
    return report()


if __name__ == "__main__":
    sys.exit(main())
