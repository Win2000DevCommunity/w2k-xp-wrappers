#!/usr/bin/env python3
"""
exwbem_requestqueue_hosttest.py -- requests that Windows 2000's WMI core puts into its queue a
second time (modules/exwbem/exwbem_requestqueue.c), on the build host.

exwbem_requestqueue_hostdriver.c has the module in a model of that queue, and says what is
wrong. It runs under AddressSanitizer and UndefinedBehaviorSanitizer, and once more under
ThreadSanitizer: four threads ask, three work, and a fourth of the requests come twice.

  * The model without the module soon takes a request that is not in the queue, as Windows 2000
    does.
  * With it every request is done once, and the queue is empty in the end.
  * Both ways of the core's into the queue go through the module, once; what they pass and what
    the queue answers stays; a request for which there was no memory never gets to the queue.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_requestqueue_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, check, report, run_threaded_driver, temporary_path    # noqa: E402

NAME = "exwbem_requestqueue"
HOST_FOLDER = os.path.join(ROOT, "test", "host")
INCLUDE_FOLDERS = (os.path.join(ROOT, "modules", "exwbem"), HOST_FOLDER)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=100)
    parser.add_argument("--seed", type=int, default=2027)
    arguments = parser.parse_args()
    run_threaded_driver(NAME, os.path.join(HOST_FOLDER, NAME + "_hostdriver.c"), INCLUDE_FOLDERS, (arguments.rounds, arguments.seed))
    completed = subprocess.run([temporary_path(NAME + "_memory"), "alone", str(arguments.seed)], stdout=subprocess.PIPE, timeout=600)
    said = completed.stdout.decode(errors="replace").split()
    check(len(said) == 2 and said[0] == "WRONG" and int(said[1]) > 0, "the model of Windows 2000 alone goes wrong, as Windows 2000 does: %s" % said)
    return report()


if __name__ == "__main__":
    sys.exit(main())
