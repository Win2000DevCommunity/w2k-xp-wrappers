#!/usr/bin/env python3
"""
exntdll_vistasync_hosttest.py -- hold ExNtdll's port of Windows Vista's slim
reader/writer locks, condition variables and one-time initialization
(modules/exntdll/exntdll_vistasync.c) to Vista's behavior under many threads.

The driver (exntdll_vistasync_hostdriver.c) checks every word and status of
Vista SP2's code from one thread, then races the primitives from many: SRW
owners that must never overlap, readers beside writers, producers and
consumers over a critical section and over an SRW lock, waiters in shared
mode, waits with short timeouts racing wakes, racing one-time initializers,
threads that cannot create their park event, and the failures Vista turns
into an exception or the end of the process. A lost wake-up hangs a scenario:
the driver's watchdog reports it.

Three builds, each run as Windows Vista runs on one processor (no spinning,
no backing off; pinned to one CPU with taskset when there is one) and on
several:
  * 32-bit (the i386 data model) over ExNtdll's own keyed-event engine
    (exntdll_keyedevent.c) and a threaded Windows shim, optimized, at a
    larger scale;
  * the same under AddressSanitizer (with stack-use-after-return: a waiter's
    wait block lives on its stack) and UndefinedBehaviorSanitizer;
  * 64-bit under ThreadSanitizer, over a pthread keyed event with the same
    rendezvous semantics (ThreadSanitizer runs only 64-bit).

Usage:  python3 test/host/exntdll_vistasync_hosttest.py [--scale N]
"""
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER = os.path.join(HERE, "exntdll_vistasync_hostdriver.c")
SHIM = os.path.join(HERE, "exntdll_vistasync_hostshim.c")
VISTASYNC = os.path.join(ROOT, "modules", "exntdll", "exntdll_vistasync.c")
KEYED_EVENT = os.path.join(ROOT, "modules", "exntdll", "exntdll_keyedevent.c")
SCENARIOS = ("layout", "srw-exclusive", "srw-mixed", "cv-cs", "cv-srw", "cv-srw-shared", "cv-timeouts",
             "runonce", "eventless", "failures")


def build(name, sanitizers, target_32bit, engine, optimization):
    output = temporary_path(name)
    sources = [DRIVER, SHIM, VISTASYNC] + ([KEYED_EVENT] if engine else [])
    flags = ["-DEXNTDLL_HOSTED"] + ([] if engine else ["-DHOST_KEYED_EVENT"])
    build_driver(output, sources, sanitizers=sanitizers, optimization=optimization, extra_flags=flags,
                 libraries=["-lpthread"], target_32bit=target_32bit)
    return output


def run(label, executable, processors, scale, environment=None):
    command = [executable, str(processors), str(scale)]
    if processors == 1 and shutil.which("taskset"):
        command = ["taskset", "-c", "0"] + command
    env = dict(os.environ)
    env.update(environment or {})
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                            timeout=3600)
    passed = [line.split()[1] for line in result.stdout.splitlines() if line.startswith("PASS ")]
    problems = [line for line in result.stdout.splitlines() if line.startswith(("FAIL", "HANG"))]
    sanitizer = [line for line in result.stderr.splitlines()
                 if "Sanitizer" in line or "runtime error" in line]
    check(result.returncode == 0, "%s: exit status" % label, "%d %s" % (result.returncode, problems[:5]))
    check(not sanitizer, "%s: sanitizer reports" % label, "\n".join(sanitizer[:20]))
    for scenario in SCENARIOS:
        check(scenario in passed, "%s: %s passed" % (label, scenario))
    print("%-44s %s" % (label, "ok" if result.returncode == 0 and not sanitizer else "FAILED"))


def main(argv):
    scale = 1
    if len(argv) > 2 and argv[1] == "--scale":
        scale = max(1, int(argv[2]))
    processors = max(2, os.cpu_count() or 2)

    plain = build("exntdll_vistasync_plain", None, True, True, "-O2")
    asan = build("exntdll_vistasync_asan", "address,undefined", True, True, "-O1")
    tsan = build("exntdll_vistasync_tsan", "thread", False, False, "-O1")

    asan_options = {"ASAN_OPTIONS": "detect_stack_use_after_return=1"}
    for count in (1, processors):
        run("32-bit, ExNtdll's engine, %d processor(s)" % count, plain, count, 10 * scale)
        run("32-bit ASan+UBSan, %d processor(s)" % count, asan, count, 2 * scale, asan_options)
        run("64-bit TSan, %d processor(s)" % count, tsan, count, 2 * scale)
    return report()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
