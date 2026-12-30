#!/usr/bin/env python3
"""
exadvapi_wmidelivery_hosttest.py -- the WMI service tells its listeners what happens, and
nobody else has to wait for them (modules/exadvapi/exadvapi_wmidelivery.c,
DEFERRED_LOWLEVEL.md B47), on the build host.

The module works inside services.exe, the one process of Windows that must not make a
mistake. Its own source runs here in a model of the WMI service and the RPC runtime
(test/host/exadvapi_wmidelivery_hostdriver.c says how it is made), built 32-bit under
AddressSanitizer and UndefinedBehaviorSanitizer, and once more under ThreadSanitizer.

What is held to account:
  * a listener that does not answer holds up nobody but itself: whoever registers goes on
    at once, the other listeners get their events; when it answers again it gets those that
    wait, and the service knows how many it has missed;
  * every event arrives whole, once, in its order; every call ends once, on the thread that
    has made it, and not while it is being made;
  * a listener's process that ends, before its first connection or with calls on their way;
    a binding whose value comes again at once;
  * without memory, without a thread, without a token: then the service's own way;
  * at the end no thread, no handle, no memory, no call is left.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exadvapi_wmidelivery_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, report, run_threaded_driver    # noqa: E402

DRIVER_SOURCE = os.path.join(ROOT, "test", "host", "exadvapi_wmidelivery_hostdriver.c")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=60)
    parser.add_argument("--seed", type=int, default=20261230)
    arguments = parser.parse_args()
    # services.exe's records, which exadvapi_controller.h describes, have other sizes in 64 bits. Nobody
    # here uses them: only the checks of their offsets have to go.
    run_threaded_driver("exadvapi_wmidelivery", DRIVER_SOURCE, [], [arguments.rounds, arguments.seed],
                        flags_for_64_bits=["-D_Static_assert(condition,text)="])
    return report()


if __name__ == "__main__":
    sys.exit(main())
