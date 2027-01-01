#!/usr/bin/env python3
"""
exwbem_writtenclass_hosttest.py -- classes of events that a program with a provider of its own
writes (modules/exwbem/exwbem_writtenclass.c, with exwbem_eventclasses.c), on the build host.

Such a program gets every class of events with two properties more than Windows 2000's service
has. exwbem_writtenclass_hostdriver.c has the modules with a model of a class, of the service
and of wbemcomn.dll, and says what is wrong:
  * a class made from one of them goes to the service under the service's own class, without the
    two; one of the service's that the program has changed goes back without them;
  * a class whose author has declared them stays as it is, and so does everything when the
    program has no provider, the class is none of events, the service has the two itself or does
    not know the class above, or the library cannot do it;
  * the program's object is never changed, and every object is given back.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_writtenclass_hosttest.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, report, run_threaded_driver                            # noqa: E402

NAME = "exwbem_writtenclass"
HOST_FOLDER = os.path.join(ROOT, "test", "host")

if __name__ == "__main__":
    run_threaded_driver(NAME, os.path.join(HOST_FOLDER, NAME + "_hostdriver.c"), (os.path.join(ROOT, "modules", "exwbem"), HOST_FOLDER), (1, 1))
    sys.exit(report())
