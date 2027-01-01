#!/usr/bin/env python3
"""
exntos_usbtransfer_hosttest.py -- ExNtos.sys's USB transfers of any length
(modules/exntos/exntos_usbtransfer.c) on the build host: the module's own source,
built 32-bit (the driver's x86 layouts hold) under AddressSanitizer and
UndefinedBehaviorSanitizer, with the kernel, usbhub.sys, a host controller's
driver, a device and its driver played by
test/host/exntos_usbtransfer_hostdriver.c, which says what is held to account.

Each run is a sequence of transfers, short and long, on three pipes, of pieces that
complete at once, later, short or with an error, of cancelled requests and aborted
pipes, drawn by chance from a seed; wherever the module holds no lock, a second
processor may do any of these in between. In one run of four, memory is short.

Requires gcc with 32-bit support (gcc-multilib) and its AddressSanitizer runtime.

Usage:  python3 test/host/exntos_usbtransfer_hosttest.py [SEEDS]     (exit status 0 = all pass)
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER = temporary_path("exntos_usbtransfer_hostdriver")
STEPS_OF_A_RUN = 250


def main():
    seeds = int(sys.argv[1]) if len(sys.argv) > 1 else 1500
    build_driver(DRIVER,
                 [os.path.join(ROOT, "test", "host", "exntos_usbtransfer_hostdriver.c"),
                  os.path.join(ROOT, "modules", "exntos", "exntos_usbtransfer.c")],
                 include_dirs=[os.path.join(ROOT, "modules", "exntos")],
                 target_32bit=True,
                 # exntos.h declares the kernel's memcpy/memset with the
                 # driver's own prototypes; the calling conventions have no meaning here.
                 extra_flags=("-fshort-wchar", "-D__fastcall=", "-D__cdecl=", "-Wno-builtin-declaration-mismatch"))
    completed = subprocess.run([DRIVER, "1", str(seeds), str(STEPS_OF_A_RUN)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3600)
    reported = False
    for line in completed.stdout.decode(errors="replace").splitlines():
        if line.startswith("PASS "):
            check(True, line[5:])
        elif line.startswith("FAIL "):
            check(False, line[5:])
        elif line.startswith("RESULT "):
            reported = True
    check(reported and completed.returncode == 0,
          "the driver ran to its end (sanitizers silent, exit status 0)",
          "exit status %d; %s" % (completed.returncode, completed.stderr.decode(errors="replace")[-2000:]))
    return report()


if __name__ == "__main__":
    sys.exit(main())
