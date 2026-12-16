#!/usr/bin/env python3
"""
exntos_imagename_hosttest.py -- ExNtos.sys's process image names
(modules/exntos/exntos_imagename.c, DEFERRED_LOWLEVEL.md A13) on the build
host: the module's own source, built 32-bit (the driver's x86 layouts hold)
under AddressSanitizer and UndefinedBehaviorSanitizer, with the kernel played
by test/host/exntos_imagename_hostdriver.c.

What is held to account:
  * the names: the whole file-system name of the image file for a long name,
    a name in Cyrillic, Chinese and Greek letters, a name whose characters'
    low bytes are 0, a file started under another case of its name; a path
    past the first name buffer asked for again with the size reported;
  * what keeps Windows 2000's name (XP's own fallback): the idle process,
    System, a process that has ended, a section handle closed and reused for
    another image or another kind of object, a data section, a file system
    that fails or cannot report the size, a name ending in a backslash, the
    same process id with another creation time;
  * the kept names (XP keeps each process's name in its EPROCESS): a name is
    asked of the file system once per process; queries share it; a query in
    flight keeps its names when a newer query lets them go; two queries
    overlapping in the unlocked window ask once and keep one name per
    process; an ended process's name is let go; unload frees everything;
  * class 27 (ExnHoldProcessImageFileName, A14): the whole name, the kept
    name shared with class 5, asked of the file system once and then kept,
    XP's statuses where there is none (System, a file system that fails, a
    reused section handle), a name kept by class 27 let go by the next class
    5 query once its process has ended;
  * the rules: the kept names' lock never taken twice and never held while
    the file system or a handle table is asked; every object reference and
    every pool allocation balanced -- also with each allocation failing in
    turn.

Requires gcc with 32-bit support (gcc-multilib) and its AddressSanitizer
runtime.

Usage:  python3 test/host/exntos_imagename_hosttest.py     (exit status 0 = all pass)
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER = temporary_path("exntos_imagename_hostdriver")


def main():
    build_driver(DRIVER,
                 [os.path.join(ROOT, "test", "host", "exntos_imagename_hostdriver.c"),
                  os.path.join(ROOT, "modules", "exntos", "exntos_imagename.c")],
                 include_dirs=[os.path.join(ROOT, "modules", "exntos")],
                 target_32bit=True,
                 # exntos.h declares the kernel's memcpy/memset with the
                 # driver's own prototypes; __fastcall has no meaning here.
                 extra_flags=("-D__fastcall=", "-Wno-builtin-declaration-mismatch"))
    completed = subprocess.run([DRIVER], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
    output = completed.stdout.decode(errors="replace")
    reported = False
    for line in output.splitlines():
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
