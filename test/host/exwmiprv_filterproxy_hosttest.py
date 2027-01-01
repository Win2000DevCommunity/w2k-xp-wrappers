#!/usr/bin/env python3
"""
exwmiprv_filterproxy_hosttest.py -- the way of a provider's events to WMI's service
(modules/exwmiprv/exwmiprv_filterproxy.c), on the build host.

exwmiprv_filterproxy_hostdriver.c has the module between a model of fastprox.dll's filter proxy,
with its locks as they are, and a model of the service's event system, and says what is wrong. It
runs under AddressSanitizer and UndefinedBehaviorSanitizer, and once more under ThreadSanitizer:
up to four threads of a provider send events while listeners come and go and the event system
builds itself anew.

  * The model hangs as Windows 2000 does when the provider has fastprox.dll's proxy as it is: an
    event and the end of all queries wait for each other, when a proxy of a process that has
    ended is registered, too, and when the service's lock and a program's event come on the same
    thread. With the module between them nothing waits for ever.
  * Whoever listens gets every event he asks for, once, and no other, whatever changes meanwhile
    and whatever threads the calls come on. (When a process has ended the service itself does not
    hold the events back.)
  * The provider learns the service's answer; a call goes with all its events at once.
  * The ways it can end: the provider lets go first, the service does, a call comes too late.
    Nothing is left of any of them, nor of a message from a stranger, an empty one or one that
    nobody wants.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwmiprv_filterproxy_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, check, report, run_threaded_driver, temporary_path    # noqa: E402

NAME = "exwmiprv_filterproxy"
HOST_FOLDER = os.path.join(ROOT, "test", "host")
INCLUDE_FOLDERS = (os.path.join(ROOT, "modules", "exwmiprv"), os.path.join(ROOT, "modules", "exwbem"), HOST_FOLDER)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=600)
    parser.add_argument("--seed", type=int, default=2027)
    arguments = parser.parse_args()
    run_threaded_driver(NAME, os.path.join(HOST_FOLDER, NAME + "_hostdriver.c"), INCLUDE_FOLDERS, (arguments.rounds, arguments.seed))
    # The driver for 32 bits is there now: the same rounds without the module between.
    for case in ("ended", "threads"):
        completed = subprocess.run([temporary_path(NAME + "_memory"), case, str(arguments.seed)], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=600)
        check(b"HANG" in completed.stdout, "%s: the model of Windows 2000 alone hangs, as Windows 2000 does" % case,
              completed.stdout.decode(errors="replace")[-500:] + completed.stderr.decode(errors="replace")[-1500:])
    return report()


if __name__ == "__main__":
    sys.exit(main())
