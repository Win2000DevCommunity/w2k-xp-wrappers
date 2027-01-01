#!/usr/bin/env python3
"""
exntos_usbmsdescriptors_hosttest.py -- ExNtos.sys's reading of Microsoft's
descriptors of USB devices (modules/exntos/exntos_usbmsdescriptors.c) on the build
host: the module's own source, built 32-bit (the driver's x86 layouts hold) under
AddressSanitizer and UndefinedBehaviorSanitizer, with the kernel, Windows 2000's hub
driver, usbd.sys, the registry and the devices played by
test/host/exntos_usbmsdescriptors_hostdriver.c, which says what is held to account.

Each run plugs in 24 devices drawn by chance from a seed: of one interface or several,
with and without such descriptors, right ones and ones with a wrong bit anywhere,
devices that do not answer and devices that answer nothing after the question
until they are reset. In one run of five, memory is short.

Requires gcc with 32-bit support (gcc-multilib) and its AddressSanitizer runtime.

Usage:  python3 test/host/exntos_usbmsdescriptors_hosttest.py [SEEDS]     (exit status 0 = all pass)
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER = temporary_path("exntos_usbmsdescriptors_hostdriver")


def main():
    seeds = int(sys.argv[1]) if len(sys.argv) > 1 else 4000
    build_driver(DRIVER,
                 [os.path.join(ROOT, "test", "host", "exntos_usbmsdescriptors_hostdriver.c"),
                  os.path.join(ROOT, "modules", "exntos", "exntos_usbmsdescriptors.c")],
                 include_dirs=[os.path.join(ROOT, "modules", "exntos")],
                 target_32bit=True,
                 # exntos.h declares the kernel's memcpy/memset with the driver's own
                 # prototypes; the calling conventions have no meaning here. Nothing in the
                 # descriptors is aligned, and x86 does not ask for it.
                 sanitizers_off=("alignment",),
                 extra_flags=("-fshort-wchar", "-D__fastcall=", "-D__cdecl=", "-Wno-builtin-declaration-mismatch"))
    completed = subprocess.run([DRIVER, "1", str(seeds)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3600)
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
